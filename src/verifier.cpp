#include "verifier.hpp"

#include <syslog.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <utility>

#include "auth_limits.h"
#include "camera.hpp"
#include "liveness.hpp"
#include "security.hpp"
#include "store.hpp"

namespace irhello {

namespace {
using Clock = std::chrono::steady_clock;
constexpr int64_t kMaxDualSensorSkewUs = 150000;  // 150 ms max skew between IR and RGB timestamps
}

bool frame_is_usable(const Frame& f, const Config& cfg) {
    return f.stats.mean >= cfg.min_frame_mean &&
           f.stats.mean <= cfg.max_frame_mean &&
           f.stats.stdev >= cfg.min_frame_stdev;
}

bool frame_is_dark_ambient(const Frame& f, const Config& cfg) {
    return f.stats.mean <= cfg.dark_frame_max_mean;
}

bool frame_is_pitch_black_cover(const Frame& f, const Config& cfg) {
    return f.stats.mean <= cfg.cover_closed_max_mean &&
           f.stats.max_val <= cfg.cover_closed_max_pixel;
}

const FaceDetection* pick_best_face(const std::vector<FaceDetection>& faces) {
    if (faces.empty()) return nullptr;
    return &(*std::max_element(faces.begin(), faces.end(),
                               [](const FaceDetection& a, const FaceDetection& b) {
                                   return (a.w * a.h * a.score) < (b.w * b.h * b.score);
                               }));
}

VerifyOutcome run_ir_verification(
    const Config& cfg,
    const std::string& argv0,
    const std::string& user,
    bool verbose,
    bool strict_pam,
    const std::string& save_debug_prefix,
    FaceEngine* warm_engine,
    const std::function<void()>& on_cover_closed,
    const std::function<bool()>& is_cancelled,
    const std::function<bool()>& is_stopping) {
    VerifyOutcome out;

    if (cfg.check_lid_state && IrCamera::is_lid_closed()) {
        if (verbose) std::cout << "Laptop lid is closed — skipping IR verification.\n";
        out.status = VerifyStatus::Skip;
        out.detail = "lid_closed";
        return out;
    }

    if (strict_pam) {
        auto lo = check_lockout(user, cfg.max_failures, cfg.lockout_seconds);
        if (lo.locked) {
            audit_log(LOG_WARNING, "Biometric auth blocked by lockout for user '" + user +
                                       "' (" + std::to_string(lo.retry_after_sec) + "s left)");
            out.status = VerifyStatus::LockedOut;
            out.retry_after_sec = lo.retry_after_sec;
            out.detail = "locked_out";
            return out;
        }
    }

    FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
    std::vector<StoredFace> enrolled;
    std::string err;
    if (!store.load_user_checked(user, strict_pam, enrolled, err, !strict_pam)) {
        if (strict_pam) {
            audit_log(LOG_CRIT, "Face store integrity check failed for '" + user + "': " + err);
        }
        if (verbose) std::cerr << "Security error: " << err << "\n";
        out.status = VerifyStatus::Skip;
        out.detail = err;
        return out;
    }
    if (enrolled.empty()) {
        if (verbose) {
            std::cerr << "No enrolled faces for user '" << user << "'. Run: irhello enroll\n";
        }
        out.status = VerifyStatus::Skip;
        out.detail = "no_enrolled_faces";
        return out;
    }

    std::unique_ptr<FaceEngine> local_engine;
    FaceEngine* engine = warm_engine;
    if (!engine) {
        local_engine = std::make_unique<FaceEngine>();
        if (!local_engine->init(cfg.resolve_models_dir(argv0), cfg.num_threads, err, true)) {
            if (strict_pam) audit_log(LOG_CRIT, "Model integrity/load failure: " + err);
            if (verbose) std::cerr << "Error: " << err << "\n";
            out.status = VerifyStatus::Skip;
            out.detail = err;
            return out;
        }
        engine = local_engine.get();
    }

    auto t0 = Clock::now();
    IrCamera cam;
    if (!cam.open(cfg, err)) {
        if (strict_pam) audit_log(LOG_WARNING, "Camera verification/open failed: " + err);
        if (verbose) std::cerr << "Error: " << err << "\n";
        out.status = VerifyStatus::Skip;
        out.detail = err;
        return out;
    }

    if (cfg.check_privacy_shutter) {
        if (auto priv = cam.is_privacy_shutter_closed(); priv.has_value() && *priv) {
            if (strict_pam) audit_log(LOG_INFO, "IR privacy shutter closed; skipping biometric auth");
            if (verbose) {
                std::cout << "Camera cover is closed — open the camera cover and try again.\n";
            }
            out.status = VerifyStatus::CoverClosed;
            out.detail = "privacy_shutter_closed";
            return out;
        }
    }

    if (!cam.start_streaming(err)) {
        if (verbose) std::cerr << "Error: " << err << "\n";
        out.status = VerifyStatus::Skip;
        out.detail = err;
        return out;
    }

    // Open companion built-in RGB sensor concurrently so AE settles during IR warmup
    RgbCamera rgb_cam;
    const bool use_rgb = cfg.require_rgb_antispoof && !cfg.resolve_rgb_device_path().empty();
    if (cfg.require_rgb_antispoof) {
        if (!use_rgb) {
            cam.close();
            std::string rerr = "Companion RGB camera not configured (run 'sudo irhello pin-camera')";
            if (strict_pam) audit_log(LOG_WARNING, rerr);
            if (verbose) std::cerr << "Error: " << rerr << "\n";
            out.status = VerifyStatus::Skip;
            out.detail = rerr;
            return out;
        }
        bool rgb_busy = false;
        std::string rgb_err;
        if (!rgb_cam.open(cfg, cam.hardware_id(), rgb_err, &rgb_busy) ||
            !rgb_cam.start_streaming(rgb_err, &rgb_busy)) {
            rgb_cam.close();
            cam.close();
            if (rgb_busy) {
                // Never silently downgrade to IR-only on EBUSY, and never burn a lockout strike
                if (strict_pam) {
                    audit_log(LOG_INFO, "AUTH SKIPPED user=" + user + " reason=rgb_camera_busy");
                }
                if (verbose) {
                    std::cout << "RGB camera is busy (e.g. video call) — falling back to password.\n";
                }
                out.status = VerifyStatus::Skip;
                out.detail = "rgb_camera_busy";
                return out;
            }
            if (strict_pam) audit_log(LOG_WARNING, "Companion RGB camera check failed: " + rgb_err);
            if (verbose) std::cerr << "Error: " << rgb_err << "\n";
            out.status = VerifyStatus::Skip;
            out.detail = rgb_err;
            return out;
        }
    }

    // Extending the deadline (cover wait) must never outlast what PAM is prepared to wait
    const auto budget_end = t0 + std::chrono::milliseconds(IRHELLO_SCAN_BUDGET_MS);
    auto deadline_in = [budget_end](int ms) {
        return std::min(Clock::now() + std::chrono::milliseconds(ms), budget_end);
    };
    auto deadline = deadline_in(cfg.timeout_ms);
    int frame_idx = 0;
    int dark_frames = 0;
    int pitch_black_streak = 0;
    bool saw_lit_frame = false;
    bool waiting_for_cover_open = false;
    int match_hits = 0;
    int liveness_rejects = 0;
    bool saw_face = false;
    bool saved_debug = false;
    std::string last_reject_reason;

    DarkFramePair dark_pair;
    std::optional<Frame> prev_raw_frame;
    std::optional<Embedding> prev_emb;

    while (Clock::now() < deadline) {
        if (is_stopping && is_stopping()) {
            rgb_cam.close();
            cam.close();
            out.status = VerifyStatus::Skip;
            out.detail = "daemon_stopping";
            return out;
        }
        if (is_cancelled && is_cancelled()) {
            rgb_cam.close();
            cam.close();
            if (strict_pam && saw_face) {
                record_auth_failure(user, cfg.max_failures, cfg.lockout_seconds);
                audit_log(LOG_WARNING, "AUTH ABORTED after a face was seen, counted as a failure, user=" + user);
            }
            out.status = VerifyStatus::Skip;
            out.detail = "client_disconnected";
            return out;
        }
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          deadline - Clock::now())
                          .count();
        if (rem_ms <= 0) break;

        Frame f;
        if (!cam.grab_frame(f, static_cast<int>(std::min<long>(rem_ms, 400)), err)) {
            if (use_rgb) rgb_cam.drain();
            continue;
        }
        ++frame_idx;
        if (frame_idx <= cfg.warmup_frames) {
            // Keep RGB V4L2 buffers drained during warmup so the first lit frame is fresh
            if (use_rgb) rgb_cam.drain();
            continue;
        }

        if (!saw_lit_frame && cfg.cover_closed_frames > 0 && frame_is_pitch_black_cover(f, cfg)) {
            ++pitch_black_streak;
            if (!waiting_for_cover_open && pitch_black_streak >= cfg.cover_closed_frames) {
                if (cfg.cover_wait_ms > 0) {
                    waiting_for_cover_open = true;
                    deadline = deadline_in(cfg.cover_wait_ms);
                    if (on_cover_closed) on_cover_closed();
                    if (verbose) {
                        std::cout << "Camera cover is closed — slide it open now to unlock (waiting "
                                  << (cfg.cover_wait_ms / 1000.0) << "s)...\n";
                    }
                    continue;
                }
                rgb_cam.close();
                cam.close();
                out.duration_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
                if (verbose) {
                    std::cout << "Camera cover is closed — open the camera cover and try again ("
                              << out.duration_ms << " ms).\n";
                }
                if (strict_pam) {
                    audit_log(LOG_INFO, "AUTH SKIPPED user=" + user +
                                            " reason=camera_cover_closed ms=" +
                                            std::to_string(out.duration_ms));
                }
                out.status = VerifyStatus::CoverClosed;
                out.detail = "camera_cover_closed";
                return out;
            }
            if (waiting_for_cover_open) continue;
        } else if (!frame_is_dark_ambient(f, cfg)) {
            if (waiting_for_cover_open) {
                waiting_for_cover_open = false;
                deadline = deadline_in(cfg.timeout_ms);
                if (verbose) {
                    std::cout << "Camera cover opened — verifying face...\n";
                }
            }
            saw_lit_frame = true;
            pitch_black_streak = 0;
        }

        if (frame_is_dark_ambient(f, cfg)) {
            ++dark_frames;
            dark_pair.store(std::move(f), frame_idx);
            if (use_rgb) rgb_cam.drain();
            continue;
        }

        // Every lit frame must earn its place in the streak
        const int streak = std::exchange(match_hits, 0);
        if (!frame_is_usable(f, cfg)) continue;

        const Frame* fresh_dark = dark_pair.adjacent_to(frame_idx);
        Frame proc = (cfg.use_ambient_subtraction && fresh_dark != nullptr)
                         ? subtract_ir_ambient(f, *fresh_dark)
                         : f;

        auto faces = engine->detect(proc, static_cast<float>(cfg.detect_threshold));
        const auto* best = pick_best_face(faces);
        if (!best) {
            if (verbose) {
                std::cout << "  frame " << frame_idx << ": no face (mean=" << std::fixed
                          << std::setprecision(1) << f.stats.mean << ")\n";
            }
            continue;
        }
        saw_face = true;

        // Fail-fast cheap alignment & IR liveness/occlusion before 43ms ArcFace
        std::vector<uint8_t> aligned = engine->align_normalized(proc, *best);
        if (aligned.empty()) continue;

        auto raw_aligned = FaceEngine::align_raw(f, *best);
        std::optional<std::vector<uint8_t>> prev_raw_aligned;
        if (prev_raw_frame) {
            prev_raw_aligned = FaceEngine::align_raw(*prev_raw_frame, *best);
        }
        auto live = evaluate_liveness(f, fresh_dark, faces, *best, aligned, raw_aligned,
                                      prev_raw_aligned ? &*prev_raw_aligned : nullptr, cfg);

        if (!save_debug_prefix.empty() && !saved_debug && live.has_dark_pair) {
            std::string serr;
            save_pgm(save_debug_prefix + "_ir.pgm", proc, serr);
            Frame af;
            af.width = 112;
            af.height = 112;
            af.gray = aligned;
            save_pgm(save_debug_prefix + "_aligned.pgm", af, serr);
            saved_debug = true;
        }

        if (!live.passed) {
            ++liveness_rejects;
            last_reject_reason = live.reject_reason;
            if (verbose) {
                std::cout << "  frame " << frame_idx << ": LIVENESS REJECT ("
                          << live.reject_reason << ", dIR=" << std::fixed << std::setprecision(1)
                          << live.ir_delta << ", sharp=" << live.sharpness
                          << ", mcnt=" << live.mouth_contrast
                          << ", alb=" << std::setprecision(2) << live.albedo_ratio
                          << (live.temporal_mad >= 0
                                  ? (", mad=" + std::to_string(live.temporal_mad).substr(0, 4))
                                  : "")
                          << ")\n";
            }
            continue;
        }

        double eff_match_thresh = cfg.match_threshold;
        double eff_min_delta = cfg.min_ir_pulse_delta;
        int eff_req_matches = cfg.required_matches;

        // Whenever RGB neural anti-spoofing is disabled (IR-only mode), enforce the raised IR bar
        if (!use_rgb) {
            eff_match_thresh = std::max(eff_match_thresh, 0.75);
            eff_min_delta = std::max(eff_min_delta, 35.0);
            eff_req_matches = std::max(eff_req_matches, 4);
            if (live.ir_delta < eff_min_delta) {
                ++liveness_rejects;
                last_reject_reason = "ir_only_low_delta";
                if (verbose) {
                    std::cout << "  frame " << frame_idx
                              << ": IR-ONLY REJECT (dIR=" << std::fixed << std::setprecision(1)
                              << live.ir_delta << " < " << eff_min_delta << ")\n";
                }
                continue;
            }
        }

        // Dual-camera RGB MiniFASNet-V2 neural anti-spoofing + anti-downgrade policy
        RgbFrame rgb_frame;
        FaceDetection rgb_best_copy;
        bool have_usable_rgb = false;
        if (use_rgb) {
            std::string rgb_err;
            if (!rgb_cam.grab_latest(rgb_frame, 60, rgb_err)) {
                ++liveness_rejects;
                last_reject_reason = "rgb_grab_failed";
                if (verbose) {
                    std::cout << "  frame " << frame_idx << ": RGB REJECT (" << rgb_err << ")\n";
                }
                continue;
            }
            if (f.timestamp_us > 0 && rgb_frame.timestamp_us > 0 &&
                std::abs(rgb_frame.timestamp_us - f.timestamp_us) > kMaxDualSensorSkewUs) {
                ++liveness_rejects;
                last_reject_reason = "rgb_timestamp_skew";
                if (verbose) {
                    std::cout << "  frame " << frame_idx << ": RGB REJECT (timestamp skew > 150ms)\n";
                }
                continue;
            }

            RgbLightState rlight = classify_rgb_lighting(rgb_frame.luma_stats, fresh_dark, cfg);
            if (rlight == RgbLightState::OccludedTaped) {
                ++liveness_rejects;
                last_reject_reason = "rgb_occluded_taped";
                if (verbose) {
                    std::cout << "  frame " << frame_idx
                              << ": RGB REJECT (RGB lens occluded/taped while room is lit)\n";
                }
                continue;
            }
            if (rlight == RgbLightState::Saturated) {
                ++liveness_rejects;
                last_reject_reason = "rgb_saturated";
                if (verbose) {
                    std::cout << "  frame " << frame_idx
                              << ": RGB REJECT (RGB sensor saturated/whiteout)\n";
                }
                continue;
            }
            if (rlight == RgbLightState::DimDark) {
                const bool room_truly_dark = (fresh_dark != nullptr && fresh_dark->stats.mean < 8.0);
                if (!cfg.allow_dark_ir_fallback || !room_truly_dark) {
                    ++liveness_rejects;
                    last_reject_reason = "rgb_too_dark";
                    if (verbose) {
                        std::cout << "  frame " << frame_idx
                                  << ": RGB REJECT (RGB too dark, mean=" << std::fixed
                                  << std::setprecision(1) << rgb_frame.luma_stats.mean << ")\n";
                    }
                    continue;
                }
                // Hardened dark-room IR fallback: raise all compensating IR thresholds
                live.rgb_dark_fallback = true;
                eff_match_thresh = std::max(eff_match_thresh, 0.75);
                eff_min_delta = std::max(eff_min_delta, 35.0);
                eff_req_matches = std::max(eff_req_matches, 4);
                if (live.ir_delta < eff_min_delta) {
                    ++liveness_rejects;
                    last_reject_reason = "dark_fallback_low_delta";
                    if (verbose) {
                        std::cout << "  frame " << frame_idx
                                  << ": DARK-FALLBACK REJECT (dIR=" << std::fixed
                                  << std::setprecision(1) << live.ir_delta
                                  << " < " << eff_min_delta << ")\n";
                    }
                    continue;
                }
            } else {
                // RGB is usable: MiniFASNet-V2 + cross-sensor geometry MUST pass
                auto rgb_faces = engine->detect_bgr(rgb_frame, static_cast<float>(cfg.detect_threshold));
                const auto* rgb_best = pick_best_face(rgb_faces);
                if (!rgb_best) {
                    ++liveness_rejects;
                    last_reject_reason = "rgb_no_face";
                    if (verbose) {
                        std::cout << "  frame " << frame_idx
                                  << ": RGB REJECT (no face in RGB frame, mean=" << std::fixed
                                  << std::setprecision(1) << rgb_frame.luma_stats.mean << ")\n";
                    }
                    continue;
                }
                std::string geo_reason;
                if (!verify_cross_sensor_geometry(*best, f.width, f.height,
                                                  *rgb_best, rgb_frame.width, rgb_frame.height,
                                                  rgb_faces, cfg, geo_reason)) {
                    ++liveness_rejects;
                    last_reject_reason = geo_reason;
                    if (verbose) {
                        std::cout << "  frame " << frame_idx << ": RGB REJECT (" << geo_reason << ")\n";
                    }
                    continue;
                }
                auto spoof = engine->classify_antispoof_rgb(rgb_frame, *rgb_best);
                live.antispoof_score = spoof.live_prob;
                out.last_antispoof = spoof.live_prob;
                if (!spoof.ok || spoof.live_prob < static_cast<float>(cfg.min_antispoof_score) ||
                    spoof.live_prob < spoof.print_prob || spoof.live_prob < spoof.replay_prob) {
                    ++liveness_rejects;
                    last_reject_reason = "antispoof_reject";
                    if (verbose) {
                        std::cout << "  frame " << frame_idx << ": ANTISPOOF REJECT (live="
                                  << std::fixed << std::setprecision(3) << spoof.live_prob
                                  << ", print=" << spoof.print_prob
                                  << ", replay=" << spoof.replay_prob << ")\n";
                    }
                    continue;
                }
                rgb_best_copy = *rgb_best;
                have_usable_rgb = true;
            }
        }

        // Batched OCEC-S open-eye check (~0.7 ms): prefer synchronized RGB (model's native
        // training domain) when usable, falling back to per-crop normalized IR in IR-only/dark mode
        if (cfg.require_open_eyes) {
            auto eyes = have_usable_rgb ? engine->classify_eyes_bgr(rgb_frame, rgb_best_copy)
                                        : engine->classify_eyes_ir(proc, *best);
            live.eye_open_right = eyes.right_prob;
            live.eye_open_left = eyes.left_prob;
            out.last_eye_open = std::min(eyes.right_prob, eyes.left_prob);
            if (!eyes.ok || eyes.right_prob < static_cast<float>(cfg.min_eye_open_prob) ||
                eyes.left_prob < static_cast<float>(cfg.min_eye_open_prob)) {
                ++liveness_rejects;
                last_reject_reason = have_usable_rgb ? "eyes_closed_rgb" : "eyes_closed_ir";
                if (verbose) {
                    std::cout << "  frame " << frame_idx << ": EYES REJECT ("
                              << (have_usable_rgb ? "RGB " : "IR ")
                              << "R=" << std::fixed << std::setprecision(2) << eyes.right_prob
                              << ", L=" << eyes.left_prob
                              << ", min=" << cfg.min_eye_open_prob << ")\n";
                }
                continue;
            }
        }

        // All cheap liveness, eye-openness, and MiniFASNet-V2 checks passed — run 512-d ArcFace!
        auto emb = engine->embed_aligned(aligned);
        if (!emb) continue;

        if (prev_emb.has_value()) {
            float consistency = FaceEngine::cosine_similarity(*prev_emb, *emb);
            if (consistency < 0.70f) {
                prev_emb = *emb;
                prev_raw_frame = f;
                if (verbose) {
                    std::cout << "  frame " << frame_idx << ": embedding jump (cons="
                              << std::fixed << std::setprecision(3) << consistency << ")\n";
                }
                continue;
            }
        }
        prev_emb = *emb;
        prev_raw_frame = f;

        float top_sim = -1.0f;
        int top_id = -1;
        std::string top_label;
        for (const auto& sf : enrolled) {
            float sim = FaceEngine::cosine_similarity(*emb, sf.embedding);
            if (sim > top_sim) {
                top_sim = sim;
                top_id = sf.id;
                top_label = sf.label;
            }
        }
        if (top_sim > out.best_sim) {
            out.best_sim = top_sim;
            out.best_delta = live.ir_delta;
            out.matched_id = top_id;
            out.matched_label = top_label;
        }

        bool is_match = (top_sim >= static_cast<float>(eff_match_thresh));

        // On the confirming hit, bind RGB and IR identities via cross-modal ArcFace embedding
        // to defeat split-sensor attacks (live face on RGB + print of victim on IR).
        if (is_match && (streak + 1 >= eff_req_matches) && have_usable_rgb) {
            auto rgb_emb = engine->extract_embedding_bgr(rgb_frame, rgb_best_copy);
            float xmod = rgb_emb ? FaceEngine::cosine_similarity(*emb, *rgb_emb) : -1.0f;
            live.cross_modal_sim = xmod;
            if (!rgb_emb || xmod < static_cast<float>(cfg.min_cross_modal_sim)) {
                ++liveness_rejects;
                is_match = false;
                if (verbose) {
                    std::cout << "  frame " << frame_idx << ": SPLIT-SENSOR REJECT (xmod="
                              << std::fixed << std::setprecision(3) << xmod
                              << " < " << cfg.min_cross_modal_sim << ")\n";
                }
            }
        }

        if (verbose) {
            std::cout << "  frame " << frame_idx << ": det=" << std::fixed << std::setprecision(2)
                      << best->score << " sim=" << std::setprecision(3) << top_sim
                      << " dIR=+" << std::setprecision(1) << live.ir_delta
                      << " sharp=" << live.sharpness;
            if (live.eye_open_right >= 0.0f) {
                std::cout << " eye=" << std::setprecision(2)
                          << std::min(live.eye_open_right, live.eye_open_left);
            }
            if (live.rgb_dark_fallback) {
                std::cout << " rgb=DARK_FB";
            } else if (live.antispoof_score >= 0.0f) {
                std::cout << " spoof=" << std::setprecision(2) << live.antispoof_score;
            }
            if (live.cross_modal_sim >= 0.0f) {
                std::cout << " xmod=" << std::setprecision(2) << live.cross_modal_sim;
            }
            if (live.temporal_mad >= 0) {
                std::cout << " mad=" << std::to_string(live.temporal_mad).substr(0, 4);
            }
            std::cout << (is_match ? " [LIVE+MATCH]" : " [NO]") << "\n";
        }

        if (is_match) {
            match_hits = streak + 1;
            if (match_hits >= eff_req_matches) {
                rgb_cam.close();
                cam.close();
                out.duration_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
                out.used_dark_fallback = live.rgb_dark_fallback;
                out.status = VerifyStatus::Success;
                if (strict_pam) {
                    clear_lockout(user);
                    std::ostringstream logm;
                    logm << "AUTH SUCCESS user=" << user << " model=#" << top_id
                         << " sim=" << std::fixed << std::setprecision(3) << top_sim
                         << " dIR=" << std::setprecision(1) << live.ir_delta;
                    if (live.eye_open_right >= 0.0f) {
                        logm << " eye=" << std::setprecision(2)
                             << std::min(live.eye_open_right, live.eye_open_left);
                    }
                    if (live.rgb_dark_fallback) {
                        logm << " mode=ir_dark_fallback";
                    } else if (live.antispoof_score >= 0.0f) {
                        logm << " spoof=" << std::setprecision(2) << live.antispoof_score
                             << " xmod=" << std::setprecision(2) << live.cross_modal_sim;
                    }
                    logm << " hits=" << match_hits << " ms=" << out.duration_ms;
                    audit_log(LOG_INFO, logm.str());
                }
                if (verbose) {
                    std::cout << "MATCHED user '" << user << "' (model #" << top_id
                              << " '" << top_label << "', sim=" << std::fixed
                              << std::setprecision(3) << top_sim << ", dIR=+"
                              << std::setprecision(1) << live.ir_delta << ", "
                              << out.duration_ms << " ms)\n";
                }
                return out;
            }
        }
    }

    rgb_cam.close();
    cam.close();
    out.duration_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());

    if (strict_pam && saw_face) {
        record_auth_failure(user, cfg.max_failures, cfg.lockout_seconds);
        std::ostringstream logm;
        logm << "AUTH FAILED user=" << user << " best_sim=" << std::fixed << std::setprecision(3)
             << out.best_sim << " liveness_rejects=" << liveness_rejects;
        if (!last_reject_reason.empty()) {
            logm << " last_reject=\"" << last_reject_reason << "\"";
        }
        logm << " ms=" << out.duration_ms;
        audit_log(LOG_WARNING, logm.str());
    }
    if (verbose) {
        std::cout << "NO MATCH for '" << user << "' (best_sim=" << std::fixed
                  << std::setprecision(3) << out.best_sim << ", dark_frames=" << dark_frames
                  << ", liveness_rejects=" << liveness_rejects << ", " << out.duration_ms
                  << " ms)\n";
    }
    out.status = VerifyStatus::NoMatch;
    out.detail = "no_match";
    return out;
}

}  // namespace irhello
