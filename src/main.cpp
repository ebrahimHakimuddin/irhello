#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "camera.hpp"
#include "config.hpp"
#include "face_engine.hpp"
#include "liveness.hpp"
#include "security.hpp"
#include "store.hpp"
#include "verifier.hpp"

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

std::string current_username() {
    if (const char* sudo_user = std::getenv("SUDO_USER")) {
        if (*sudo_user) return sudo_user;
    }
    if (passwd* pw = getpwuid(getuid())) {
        if (pw->pw_name) return pw->pw_name;
    }
    if (const char* user = std::getenv("USER")) {
        if (*user) return user;
    }
    return "root";
}

std::string fourcc_str(uint32_t f) {
    std::string s(4, ' ');
    s[0] = static_cast<char>(f & 0xFF);
    s[1] = static_cast<char>((f >> 8) & 0xFF);
    s[2] = static_cast<char>((f >> 16) & 0xFF);
    s[3] = static_cast<char>((f >> 24) & 0xFF);
    return s;
}

void print_usage() {
    std::cout
        << "irhello - High-Security IR Face Authentication for Linux\n\n"
        << "Usage:\n"
        << "  irhello status [--user USER] [--config PATH]\n"
        << "  irhello security-check [--user USER] [--config PATH]\n"
        << "  irhello pin-camera [--config PATH]   (pins local IR camera USB VID:PID & path)\n"
        << "  irhello write-config                 (root-only; reads validated INI from stdin)\n"
        << "  irhello probe [--frames N] [--save PATH] [--config PATH]\n"
        << "  irhello probe-emitter [--config PATH]\n"
        << "  irhello enroll [--user USER] [--label LABEL] [--samples N] [--config PATH]\n"
        << "  irhello test [--user USER] [--save-debug PATH] [--config PATH]\n"
        << "  irhello verify --user USER [--quiet] [--config PATH]\n"
        << "  irhello verify-pam --user USER       (hardened PAM entrypoint; root-only)\n"
        << "  irhello list [--user USER] [--config PATH]\n"
        << "  irhello remove [--user USER] <id|all> [--config PATH]\n";
}

int cmd_status(const irhello::Config& cfg, const std::string& argv0, const std::string& user) {
    std::cout << "=== irhello status ===\n";
    std::cout << "User:             " << user << "\n";
    std::cout << "Config device:    " << cfg.device_path << "\n";
    std::cout << "Resolved device:  " << cfg.resolve_device_path() << "\n";
    std::string hw_pin_str = "disabled";
    if (cfg.verify_hardware) {
        hw_pin_str = (!cfg.pinned_usb_vid.empty() && !cfg.pinned_usb_pid.empty())
                         ? ("uvcvideo " + cfg.pinned_usb_vid + ":" + cfg.pinned_usb_pid)
                         : "uvcvideo (any USB ID)";
    }
    std::cout << "IR-only / HW pin: " << (cfg.ir_only ? "yes" : "no")
              << " / " << hw_pin_str << "\n";
    std::cout << "Active IR pulse:  " << (cfg.require_ir_pulse ? "required" : "optional")
              << " (min_delta=" << cfg.min_ir_pulse_delta
              << ", ambient_sub=" << (cfg.use_ambient_subtraction ? "on" : "off") << ")\n";
    std::cout << "Thresholds:       match>=" << cfg.match_threshold
              << " required_frames=" << cfg.required_matches
              << " sharpness>=" << cfg.min_sharpness << "\n";
    std::cout << "Lid closed:       " << (irhello::IrCamera::is_lid_closed() ? "yes" : "no") << "\n";
    std::cout << "SSH session:      " << (irhello::IrCamera::is_ssh_session() ? "yes" : "no") << "\n";

    irhello::IrCamera cam;
    std::string err;
    if (cam.open(cfg, err)) {
        std::cout << "Camera open:      OK (" << cam.card_name() << ", "
                  << cam.width() << "x" << cam.height() << " "
                  << fourcc_str(cam.pixel_format()) << ")\n";
        auto priv = cam.is_privacy_shutter_closed();
        std::cout << "Privacy shutter:  "
                  << (!priv.has_value() ? "not reported" : (*priv ? "CLOSED" : "open")) << "\n";
        if (auto xu = cam.xu_inspect(cfg.ir_xu_unit, cfg.ir_xu_selector)) {
            std::cout << "UVC XU (u=" << static_cast<int>(xu->unit)
                      << ", s=0x" << std::hex << static_cast<int>(xu->selector) << std::dec
                      << "): len=" << xu->length
                      << " cur=" << irhello::to_hex_bytes(xu->cur)
                      << " def=" << irhello::to_hex_bytes(xu->def_v) << "\n";
        }
        cam.close();
    } else {
        std::cout << "Camera open:      FAILED (" << err << ")\n";
    }

    std::string models_dir = cfg.resolve_models_dir(argv0);
    std::string sha_err;
    bool yunet_ok = irhello::verify_file_sha256(
        (fs::path(models_dir) / irhello::kYuNetModelFile).string(),
        irhello::kYuNetSha256, sha_err);
    bool arc_ok = irhello::verify_file_sha256(
        (fs::path(models_dir) / irhello::kRecModelFile).string(),
        irhello::kRecModelSha256, sha_err);
    std::cout << "Models dir:       " << models_dir
              << " (YuNet SHA256=" << (yunet_ok ? "VERIFIED" : "FAIL")
              << ", ArcFace512 SHA256=" << (arc_ok ? "VERIFIED" : "FAIL") << ")\n";

    std::string store_dir = cfg.resolve_store_dir();
    std::string hmac_path = cfg.resolve_hmac_key_path();
    irhello::FaceStore store(store_dir, hmac_path);
    std::vector<irhello::StoredFace> faces;
    std::string serr;
    bool store_ok = store.load_user_checked(user, false, faces, serr);
    std::cout << "Store dir:        " << store_dir << " (HMAC=" << (store_ok ? "OK" : serr) << ")\n";
    std::cout << "Enrolled faces:   " << faces.size() << " (for " << user << ")\n";

    auto lo = irhello::check_lockout(user, cfg.max_failures, cfg.lockout_seconds);
    std::cout << "Lockout state:    "
              << (lo.locked ? ("LOCKED (" + std::to_string(lo.retry_after_sec) + "s remaining)")
                            : ("unlocked (failures=" + std::to_string(lo.failures) + ")"))
              << "\n";
    std::cout << "PAM module:       "
              << (fs::exists("/usr/lib/security/pam_irhello.so") ? "installed" : "not installed")
              << "\n";
    std::cout << "Auth daemon sock: "
              << (fs::exists("/run/irhello/auth.sock") ? "ACTIVE (/run/irhello/auth.sock)"
                                                       : "INACTIVE (enable irhellod.socket)")
              << "\n";
    return 0;
}

int cmd_security_check(const irhello::Config& cfg, const std::string& argv0, const std::string& user) {
    int issues = 0;
    auto check = [&](const std::string& name, bool ok, const std::string& detail) {
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << ": " << detail << "\n";
        if (!ok) ++issues;
    };

    std::string err;
    // 1. Hardware camera verification
    {
        irhello::IrCamera cam;
        bool ok = cam.open(cfg, err);
        check("Camera UVC driver & USB VID:PID pin", ok,
              ok ? ("verified uvcvideo " + cfg.pinned_usb_vid + ":" + cfg.pinned_usb_pid) : err);
        cam.close();
    }

    // 2. ONNX model SHA-256 verification
    std::string models_dir = cfg.resolve_models_dir(argv0);
    {
        bool ok = irhello::verify_file_sha256(
            (fs::path(models_dir) / irhello::kYuNetModelFile).string(),
            irhello::kYuNetSha256, err);
        check("YuNet ONNX SHA-256", ok, ok ? irhello::kYuNetSha256 : err);
    }
    {
        bool ok = irhello::verify_file_sha256(
            (fs::path(models_dir) / irhello::kRecModelFile).string(),
            irhello::kRecModelSha256, err);
        check("ArcFace w600k_r50 (512-d) ONNX SHA-256", ok, ok ? irhello::kRecModelSha256 : err);
    }

    // 3. Local or system HMAC face store
    {
        irhello::FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
        std::vector<irhello::StoredFace> faces;
        bool ok = store.load_user_checked(user, geteuid() == 0, faces, err);
        check("Face store HMAC-SHA256", ok,
              ok ? (std::to_string(faces.size()) + " enrolled model(s) verified") : err);
    }

    // 4. System PAM installation checks
    std::string sys_bin;
    if (fs::exists("/usr/bin/irhello")) sys_bin = "/usr/bin/irhello";
    else if (fs::exists("/usr/local/bin/irhello")) sys_bin = "/usr/local/bin/irhello";

    if (!sys_bin.empty()) {
        bool ok = irhello::verify_root_owned_secure(sys_bin, false, false, err);
        check("System binary " + sys_bin, ok, ok ? "root-owned, non-writable" : err);
    } else {
        std::cout << "[INFO] System binary not installed yet (install via paru -S irhello or sudo ./scripts/install.sh)\n";
    }
    if (fs::exists("/etc/irhello/config.ini")) {
        bool ok = irhello::verify_root_owned_secure("/etc/irhello/config.ini", false, false, err);
        check("System config /etc/irhello/config.ini", ok, ok ? "root-owned, non-writable" : err);
    }
    if (fs::exists("/etc/irhello/hmac.key")) {
        bool ok = irhello::verify_root_owned_secure("/etc/irhello/hmac.key", true, false, err);
        check("System HMAC key /etc/irhello/hmac.key", ok, ok ? "root-owned, 0600" : err);
    }

    // 5. Active liveness settings
    check("Active IR pulse liveness", cfg.require_ir_pulse && cfg.use_ambient_subtraction,
          "require_ir_pulse=" + std::string(cfg.require_ir_pulse ? "true" : "false") +
              ", ambient_sub=" + std::string(cfg.use_ambient_subtraction ? "true" : "false") +
              ", min_delta=" + std::to_string(cfg.min_ir_pulse_delta));

    return issues == 0 ? 0 : 1;
}

int cmd_probe(const irhello::Config& cfg, int frame_count, const std::string& save_path) {
    irhello::IrCamera cam;
    std::string err;
    if (!cam.open(cfg, err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }
    if (auto priv = cam.is_privacy_shutter_closed(); priv.has_value() && *priv) {
        std::cerr << "Warning: Hardware privacy shutter reports CLOSED.\n";
    }
    if (!cam.start_streaming(err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }

    std::cout << "Probing " << cam.device_path() << " (" << cam.width() << "x" << cam.height()
              << " " << fourcc_str(cam.pixel_format()) << ") for " << frame_count << " frames...\n";

    int usable = 0;
    int dark_pairs = 0;
    irhello::Frame best_frame;
    double best_contrast = -1.0;
    double min_mean = 999.0, max_mean = -1.0;

    for (int i = 0; i < frame_count; ++i) {
        irhello::Frame f;
        if (!cam.grab_frame(f, 1500, err)) {
            std::cerr << "  frame " << i << ": ERROR (" << err << ")\n";
            break;
        }
        bool ok = frame_is_usable(f, cfg);
        bool dark = frame_is_dark_ambient(f, cfg);
        if (ok) ++usable;
        if (dark) ++dark_pairs;
        min_mean = std::min(min_mean, f.stats.mean);
        max_mean = std::max(max_mean, f.stats.mean);
        if (ok && f.stats.stdev > best_contrast) {
            best_contrast = f.stats.stdev;
            best_frame = f;
        }
        std::cout << "  frame " << std::setw(2) << i
                  << ": min=" << std::setw(3) << static_cast<int>(f.stats.min_val)
                  << " max=" << std::setw(3) << static_cast<int>(f.stats.max_val)
                  << " mean=" << std::fixed << std::setprecision(1) << std::setw(5) << f.stats.mean
                  << " stdev=" << std::setw(5) << f.stats.stdev
                  << " p05=" << std::setw(3) << static_cast<int>(f.stats.p05)
                  << " p95=" << std::setw(3) << static_cast<int>(f.stats.p95)
                  << (ok ? " [LIT/OK]" : (dark ? " [DARK/AMBIENT]" : " [SKIP]")) << "\n";
    }
    cam.close();

    std::cout << "\nSummary: " << usable << " lit + " << dark_pairs << " dark-ambient out of "
              << frame_count << " frames (mean range " << std::fixed << std::setprecision(1)
              << min_mean << ".." << max_mean << ").\n";
    if (!save_path.empty() && !best_frame.gray.empty()) {
        if (irhello::save_pgm(save_path, best_frame, err)) {
            std::cout << "Saved best-contrast IR frame to " << save_path << "\n";
        } else {
            std::cerr << "Failed to save debug frame: " << err << "\n";
        }
    }
    return usable > 0 ? 0 : 1;
}

int cmd_probe_emitter(const irhello::Config& cfg) {
    irhello::IrCamera cam;
    std::string err;
    irhello::Config probe_cfg = cfg;
    probe_cfg.ir_xu_enabled = false;
    if (!cam.open(probe_cfg, err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }

    std::cout << "=== Inspecting UVC Extension Units on " << cam.device_path() << " ===\n";
    for (uint8_t unit : {uint8_t{7}, uint8_t{4}}) {
        for (uint8_t sel = 1; sel <= 16; ++sel) {
            if (auto info = cam.xu_inspect(unit, sel)) {
                std::cout << "  Unit " << static_cast<int>(unit)
                          << " sel 0x" << std::hex << std::setw(2) << std::setfill('0')
                          << static_cast<int>(sel) << std::dec << std::setfill(' ')
                          << ": len=" << std::setw(2) << info->length
                          << " cur=" << irhello::to_hex_bytes(info->cur)
                          << " def=" << irhello::to_hex_bytes(info->def_v) << "\n";
            }
        }
    }
    cam.close();

    struct Mode {
        const char* name;
        std::vector<uint8_t> payload;
    };
    const std::vector<Mode> modes = {
        {"MS-XU FaceAuth Background Subtraction (010302...)", {1, 3, 2, 0, 0, 0, 0, 0, 0}},
        {"MS-XU FaceAuth Alternating Illumination (010301...)", {1, 3, 1, 0, 0, 0, 0, 0, 0}},
        {"MS-XU FaceAuth Off/Raw (010300...)", {1, 3, 0, 0, 0, 0, 0, 0, 0}},
    };

    std::cout << "\n=== Testing MS-XU Unit 7 Selector 0x06 modes ===\n";
    std::string best_hex;
    double best_score = -1.0;

    for (const auto& m : modes) {
        irhello::Config c = cfg;
        c.ir_xu_enabled = true;
        c.ir_xu_unit = 7;
        c.ir_xu_selector = 6;
        c.ir_xu_control = m.payload;

        irhello::IrCamera tc;
        if (!tc.open(c, err)) {
            std::cout << "  " << m.name << ": open failed (" << err << ")\n";
            continue;
        }
        std::string xu_err;
        if (!tc.xu_set_cur(7, 6, m.payload, xu_err)) {
            std::cout << "  " << m.name << ": rejected (" << xu_err << ")\n";
            tc.close();
            continue;
        }
        if (!tc.start_streaming(err)) {
            std::cout << "  " << m.name << ": stream failed (" << err << ")\n";
            tc.close();
            continue;
        }

        double max_mean = 0.0, max_std = 0.0;
        int lit_count = 0;
        for (int i = 0; i < 15; ++i) {
            irhello::Frame f;
            if (!tc.grab_frame(f, 1000, err)) break;
            max_mean = std::max(max_mean, f.stats.mean);
            max_std = std::max(max_std, f.stats.stdev);
            if (frame_is_usable(f, cfg)) ++lit_count;
        }
        tc.close();

        std::cout << "  " << m.name << " -> lit=" << lit_count << "/15"
                  << " max_mean=" << std::fixed << std::setprecision(1) << max_mean
                  << " max_stdev=" << max_std << "\n";
        double score = max_mean + max_std;
        if (lit_count > 0 && score > best_score) {
            best_score = score;
            best_hex = irhello::to_hex_bytes(m.payload);
        }
    }

    if (!best_hex.empty()) {
        irhello::Config restore_cfg = cfg;
        restore_cfg.ir_xu_enabled = true;
        restore_cfg.ir_xu_unit = 7;
        restore_cfg.ir_xu_selector = 6;
        restore_cfg.ir_xu_control = irhello::parse_hex_bytes(best_hex);
        irhello::IrCamera rc;
        if (rc.open(restore_cfg, err)) rc.close();

        std::cout << "\nRecommended config.ini settings:\n"
                  << "  ir_xu_enabled = true\n"
                  << "  ir_xu_unit = 7\n"
                  << "  ir_xu_selector = 6\n"
                  << "  ir_xu_control = " << best_hex << "\n";
    }
    return 0;
}

int cmd_enroll(const irhello::Config& cfg, const std::string& argv0,
               const std::string& user, const std::string& label, int samples) {
    irhello::FaceEngine engine;
    std::string err;
    if (!engine.init(cfg.resolve_models_dir(argv0), cfg.num_threads, err, true)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }

    irhello::IrCamera cam;
    if (!cam.open(cfg, err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }
    if (cfg.check_privacy_shutter) {
        if (auto priv = cam.is_privacy_shutter_closed(); priv.has_value() && *priv) {
            std::cerr << "Camera cover is closed — open the camera cover and try again.\n";
            return 3;
        }
    }
    if (!cam.start_streaming(err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }

    std::cout << "Enrolling face for '" << user << "' (label='" << label
              << "', active IR liveness ON) — look directly at the IR camera...\n";

    std::vector<irhello::Embedding> collected;
    const auto deadline = Clock::now() + std::chrono::seconds(12);
    int frame_idx = 0;
    int pitch_black_streak = 0;
    bool saw_lit_frame = false;
    std::optional<irhello::Frame> last_dark;
    std::optional<std::vector<uint8_t>> prev_aligned;

    while (static_cast<int>(collected.size()) < samples && Clock::now() < deadline) {
        irhello::Frame f;
        if (!cam.grab_frame(f, 1000, err)) {
            std::cerr << "Frame error: " << err << "\n";
            break;
        }
        ++frame_idx;
        if (frame_idx <= cfg.warmup_frames) continue;

        if (!saw_lit_frame && cfg.cover_closed_frames > 0 && frame_is_pitch_black_cover(f, cfg)) {
            ++pitch_black_streak;
            if (pitch_black_streak >= cfg.cover_closed_frames) {
                cam.close();
                std::cerr << "Camera cover is closed — open the camera cover and try again.\n";
                return 3;
            }
        } else if (!frame_is_dark_ambient(f, cfg)) {
            saw_lit_frame = true;
            pitch_black_streak = 0;
        }

        if (frame_is_dark_ambient(f, cfg)) {
            last_dark = std::move(f);
            continue;
        }
        if (!frame_is_usable(f, cfg)) continue;

        irhello::Frame proc = (cfg.use_ambient_subtraction && last_dark.has_value())
                                  ? irhello::subtract_ir_ambient(f, *last_dark)
                                  : f;

        auto faces = engine.detect(proc, static_cast<float>(cfg.detect_threshold));
        const auto* best = pick_best_face(faces);
        if (!best) continue;

        std::vector<uint8_t> aligned;
        auto emb = engine.extract_embedding(proc, *best, &aligned);
        if (!emb) continue;

        auto live = irhello::evaluate_liveness(
            f, last_dark.has_value() ? &(*last_dark) : nullptr,
            faces, *best, aligned,
            prev_aligned.has_value() ? &(*prev_aligned) : nullptr, cfg);
        if (!live.passed) {
            std::cout << "  Skipped frame (" << live.reject_reason << ")\n";
            continue;
        }

        if (!collected.empty()) {
            float sim = irhello::FaceEngine::cosine_similarity(collected[0], *emb);
            if (sim < 0.65f) {
                std::cout << "  Skipped inconsistent sample (self-sim=" << std::fixed
                          << std::setprecision(3) << sim << ")\n";
                continue;
            }
        }

        prev_aligned = aligned;
        collected.push_back(*emb);
        std::cout << "  Captured sample " << collected.size() << "/" << samples
                  << " (det=" << std::fixed << std::setprecision(2) << best->score
                  << ", dIR=+" << std::setprecision(1) << live.ir_delta
                  << ", sharp=" << live.sharpness << ")\n";
        usleep(180000);
    }
    cam.close();

    if (static_cast<int>(collected.size()) < samples) {
        std::cerr << "Enrollment failed: only captured " << collected.size() << "/" << samples
                  << " live IR face samples.\n";
        return 1;
    }

    irhello::Embedding avg{};
    for (const auto& e : collected) {
        for (size_t i = 0; i < avg.size(); ++i) avg[i] += e[i];
    }
    double norm2 = 0.0;
    for (float v : avg) norm2 += static_cast<double>(v) * v;
    float inv = static_cast<float>(1.0 / std::sqrt(norm2));
    for (float& v : avg) v *= inv;

    irhello::FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
    int new_id = 0;
    if (!store.add_face(user, label, avg, new_id, err)) {
        std::cerr << "Error saving model: " << err << "\n";
        return 1;
    }

    if (geteuid() == 0) {
        irhello::audit_log(LOG_INFO, "Enrolled HMAC-signed IR face model #" +
                                         std::to_string(new_id) + " for user '" + user + "'");
    }
    std::cout << "Enrolled HMAC-signed face model #" << new_id << " for '" << user
              << "' in " << store.user_file_path(user) << "\n";
    return 0;
}

int run_verification(const irhello::Config& cfg, const std::string& argv0,
                     const std::string& user, bool verbose, bool strict_pam,
                     const std::string& save_debug_prefix) {
    auto res = irhello::run_ir_verification(cfg, argv0, user, verbose, strict_pam, save_debug_prefix);
    switch (res.status) {
        case irhello::VerifyStatus::Success: return 0;
        case irhello::VerifyStatus::NoMatch: return 1;
        case irhello::VerifyStatus::CoverClosed: return 3;
        case irhello::VerifyStatus::Skip:
        case irhello::VerifyStatus::LockedOut: return 2;
    }
    return 2;
}

int cmd_pin_camera(const irhello::Config& cfg, const std::string& explicit_cfg_path) {
    std::string dev = cfg.resolve_device_path();
    std::string vid, pid, bypath, err;
    if (!irhello::detect_uvc_usb_ids(dev, vid, pid, bypath, err)) {
        std::cerr << "Error detecting IR camera USB ID: " << err << "\n";
        return 1;
    }

    std::string target_cfg = explicit_cfg_path;
    if (target_cfg.empty()) {
        if (geteuid() == 0) target_cfg = "/etc/irhello/config.ini";
        else if (const char* h = std::getenv("HOME"))
            target_cfg = std::string(h) + "/.config/irhello/config.ini";
        else target_cfg = "./config.ini";
    }

    std::vector<std::string> lines;
    if (fs::exists(target_cfg)) {
        std::ifstream in(target_cfg);
        std::string line;
        while (std::getline(in, line)) lines.push_back(line);
    }

    auto set_key = [&](const std::string& k, const std::string& v) {
        bool found = false;
        for (auto& l : lines) {
            std::string t = l;
            size_t b = t.find_first_not_of(" \t");
            if (b != std::string::npos) t = t.substr(b);
            if (t.rfind(k, 0) == 0 && t.find('=') != std::string::npos) {
                std::string lhs = t.substr(0, t.find('='));
                while (!lhs.empty() && std::isspace(static_cast<unsigned char>(lhs.back())))
                    lhs.pop_back();
                if (lhs == k) {
                    l = k + " = " + v;
                    found = true;
                    break;
                }
            }
        }
        if (!found) lines.push_back(k + " = " + v);
    };

    if (!bypath.empty()) set_key("device_path", bypath);
    set_key("verify_hardware", "true");
    set_key("pinned_usb_vid", vid);
    set_key("pinned_usb_pid", pid);

    std::error_code ec;
    fs::create_directories(fs::path(target_cfg).parent_path(), ec);
    std::string tmp = target_cfg + ".tmp";
    std::ofstream out(tmp, std::ios::trunc);
    if (!out.is_open()) {
        std::cerr << "Failed to write " << tmp << " (run with sudo for /etc/irhello/config.ini)\n";
        return 1;
    }
    for (const auto& l : lines) out << l << "\n";
    out.close();
    fs::rename(tmp, target_cfg, ec);
    if (ec) {
        std::cerr << "Failed to update " << target_cfg << ": " << ec.message() << "\n";
        return 1;
    }

    std::cout << "Pinned IR camera in " << target_cfg << ":\n"
              << "  device_path    = " << (bypath.empty() ? dev : bypath) << "\n"
              << "  pinned_usb_vid = " << vid << "\n"
              << "  pinned_usb_pid = " << pid << "\n";
    return 0;
}

int cmd_write_config() {
    if (geteuid() != 0) {
        std::cerr << "write-config must be run as root.\n";
        return 1;
    }

    // Read bounded INI text from stdin (zero /tmp files -> eliminates TOCTOU)
    std::string input;
    char buf[4096];
    while (std::cin.good() && input.size() < 32768) {
        std::cin.read(buf, sizeof(buf));
        input.append(buf, static_cast<size_t>(std::cin.gcount()));
    }
    if (input.empty()) {
        std::cerr << "Empty config on stdin.\n";
        return 1;
    }

    // Load current system config to preserve hardware pin if omitted
    irhello::Config cur = irhello::Config::load();

    // Parse candidate via a temporary file inside root-only /etc/irhello
    std::error_code ec;
    fs::create_directories("/etc/irhello", ec);
    std::string stage = "/etc/irhello/.config.stage." + std::to_string(getpid());
    ::unlink(stage.c_str());
    int sfd = ::open(stage.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (sfd < 0) {
        std::cerr << "Failed staging config.\n";
        return 1;
    }
    ssize_t wr = ::write(sfd, input.data(), input.size());
    ::close(sfd);
    if (wr != static_cast<ssize_t>(input.size())) {
        ::unlink(stage.c_str());
        std::cerr << "Short write staging config.\n";
        return 1;
    }

    // Parse & enforce safe security bounds before committing
    irhello::Config cfg;
    {
        // Temporarily read staged INI via Config parser logic by reading line by line safely
        std::ifstream in(stage);
        std::string line;
        while (std::getline(in, line)) {
            auto hash = line.find('#');
            if (hash != std::string::npos) line = line.substr(0, hash);
            auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            auto trim_s = [](std::string s) {
                size_t b = 0;
                while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
                size_t e = s.size();
                while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
                return s.substr(b, e - b);
            };
            std::string k = trim_s(line.substr(0, eq));
            std::string v = trim_s(line.substr(eq + 1));
            auto pbool = [](std::string s) {
                for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                return s == "1" || s == "true" || s == "yes" || s == "on";
            };
            try {
                if (k == "detect_threshold") cfg.detect_threshold = std::stod(v);
                else if (k == "match_threshold") cfg.match_threshold = std::stod(v);
                else if (k == "required_matches") cfg.required_matches = std::stoi(v);
                else if (k == "timeout_ms") cfg.timeout_ms = std::stoi(v);
                else if (k == "cover_wait_ms") cfg.cover_wait_ms = std::stoi(v);
                else if (k == "min_frame_mean") cfg.min_frame_mean = std::stod(v);
                else if (k == "max_frame_mean") cfg.max_frame_mean = std::stod(v);
                else if (k == "min_frame_stdev") cfg.min_frame_stdev = std::stod(v);
                else if (k == "check_privacy_shutter") cfg.check_privacy_shutter = pbool(v);
                else if (k == "check_lid_state") cfg.check_lid_state = pbool(v);
                else if (k == "skip_ssh") cfg.skip_ssh = pbool(v);
            } catch (...) {}
        }
    }
    ::unlink(stage.c_str());

    // Preserve hardware identity & clamp security invariants (cannot be weakened via GUI)
    cfg.device_path = cur.device_path;
    cfg.pinned_usb_vid = cur.pinned_usb_vid;
    cfg.pinned_usb_pid = cur.pinned_usb_pid;
    cfg.ir_xu_enabled = cur.ir_xu_enabled;
    cfg.ir_xu_unit = cur.ir_xu_unit;
    cfg.ir_xu_selector = cur.ir_xu_selector;
    cfg.ir_xu_control = cur.ir_xu_control;
    cfg.ir_only = true;
    cfg.verify_hardware = true;
    cfg.require_fixed_usb = true;
    cfg.require_ir_pulse = true;
    cfg.use_ambient_subtraction = true;
    cfg.match_threshold = std::clamp(cfg.match_threshold, 0.50, 0.90);
    cfg.detect_threshold = std::clamp(cfg.detect_threshold, 0.55, 0.95);
    cfg.required_matches = std::clamp(cfg.required_matches, 2, 6);
    cfg.timeout_ms = std::clamp(cfg.timeout_ms, 1000, 6000);
    cfg.cover_wait_ms = std::clamp(cfg.cover_wait_ms, 0, 8000);
    cfg.min_frame_mean = std::clamp(cfg.min_frame_mean, 5.0, 150.0);
    cfg.max_frame_mean = std::clamp(cfg.max_frame_mean, 100.0, 250.0);
    cfg.min_frame_stdev = std::clamp(cfg.min_frame_stdev, 5.0, 100.0);

    std::ostringstream out;
    out << "# irhello high-security configuration\n\n"
        << "[camera]\n"
        << "device_path = " << cfg.device_path << "\n"
        << "width = " << cfg.width << "\n"
        << "height = " << cfg.height << "\n"
        << "ir_only = true\n"
        << "verify_hardware = true\n"
        << "require_fixed_usb = true\n"
        << "pinned_usb_vid = " << cfg.pinned_usb_vid << "\n"
        << "pinned_usb_pid = " << cfg.pinned_usb_pid << "\n"
        << "ir_xu_enabled = " << (cfg.ir_xu_enabled ? "true" : "false") << "\n"
        << "ir_xu_unit = " << static_cast<int>(cfg.ir_xu_unit) << "\n"
        << "ir_xu_selector = " << static_cast<int>(cfg.ir_xu_selector) << "\n"
        << "ir_xu_control = " << irhello::to_hex_bytes(cfg.ir_xu_control) << "\n\n"
        << "[quality]\n"
        << "min_frame_mean = " << cfg.min_frame_mean << "\n"
        << "max_frame_mean = " << cfg.max_frame_mean << "\n"
        << "min_frame_stdev = " << cfg.min_frame_stdev << "\n"
        << "dark_frame_max_mean = " << cfg.dark_frame_max_mean << "\n"
        << "warmup_frames = " << cfg.warmup_frames << "\n"
        << "cover_closed_frames = " << cfg.cover_closed_frames << "\n"
        << "cover_closed_max_mean = " << cfg.cover_closed_max_mean << "\n"
        << "cover_closed_max_pixel = " << static_cast<int>(cfg.cover_closed_max_pixel) << "\n"
        << "cover_wait_ms = " << cfg.cover_wait_ms << "\n\n"
        << "[liveness]\n"
        << "require_ir_pulse = true\n"
        << "use_ambient_subtraction = true\n"
        << "min_ir_pulse_delta = " << cfg.min_ir_pulse_delta << "\n"
        << "min_face_size = " << cfg.min_face_size << "\n"
        << "min_eye_distance = " << cfg.min_eye_distance << "\n"
        << "min_sharpness = " << cfg.min_sharpness << "\n"
        << "min_temporal_mad = " << cfg.min_temporal_mad << "\n"
        << "min_eye_contrast = " << cfg.min_eye_contrast << "\n\n"
        << "[recognition]\n"
        << "detect_threshold = " << cfg.detect_threshold << "\n"
        << "match_threshold = " << cfg.match_threshold << "\n"
        << "required_matches = " << cfg.required_matches << "\n"
        << "timeout_ms = " << cfg.timeout_ms << "\n"
        << "num_threads = " << cfg.num_threads << "\n\n"
        << "[safety]\n"
        << "max_failures = " << cfg.max_failures << "\n"
        << "lockout_seconds = " << cfg.lockout_seconds << "\n"
        << "check_privacy_shutter = " << (cfg.check_privacy_shutter ? "true" : "false") << "\n"
        << "check_lid_state = " << (cfg.check_lid_state ? "true" : "false") << "\n"
        << "skip_ssh = " << (cfg.skip_ssh ? "true" : "false") << "\n";

    std::string final_str = out.str();
    std::string tmp = "/etc/irhello/.config.ini." + std::to_string(getpid());
    ::unlink(tmp.c_str());
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        std::cerr << "Failed creating config temp file.\n";
        return 1;
    }
    ssize_t w = ::write(fd, final_str.data(), final_str.size());
    int crc = ::close(fd);
    if (w != static_cast<ssize_t>(final_str.size()) || crc != 0) {
        ::unlink(tmp.c_str());
        std::cerr << "Failed writing config.\n";
        return 1;
    }
    ::chmod(tmp.c_str(), 0644);
    fs::rename(tmp, "/etc/irhello/config.ini", ec);
    if (ec) {
        ::unlink(tmp.c_str());
        std::cerr << "Failed installing /etc/irhello/config.ini: " << ec.message() << "\n";
        return 1;
    }
    irhello::audit_log(LOG_INFO, "Updated /etc/irhello/config.ini via validated write-config");
    return 0;
}

int cmd_list(const irhello::Config& cfg, const std::string& user) {
    irhello::FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
    auto faces = store.load_user(user);
    if (faces.empty()) {
        std::cout << "No enrolled face models for '" << user << "'.\n";
        return 0;
    }
    std::cout << "Enrolled face models for '" << user << "' (" << store.user_file_path(user) << "):\n";
    for (const auto& f : faces) {
        std::cout << "  #" << f.id << "  " << f.created_at << "  " << f.label << "\n";
    }
    return 0;
}

int cmd_remove(const irhello::Config& cfg, const std::string& user, const std::string& target) {
    irhello::FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
    std::string err;
    if (target == "all") {
        if (!store.clear_user(user, err)) {
            std::cerr << "Error: " << err << "\n";
            return 1;
        }
        std::cout << "Removed all face models for '" << user << "'.\n";
        return 0;
    }
    int id = 0;
    try {
        id = std::stoi(target);
    } catch (...) {
        std::cerr << "Invalid face ID: " << target << "\n";
        return 1;
    }
    if (!store.remove_face(user, id, err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }
    std::cout << "Removed face model #" << id << " for '" << user << "'.\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::string cmd = argv[1];
    std::string config_path;
    std::string user = current_username();
    std::string label = "default";
    std::string save_path;
    std::string positional;
    int frames = 20;
    int samples = 3;
    bool quiet = false;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) config_path = argv[++i];
        else if (a == "--user" && i + 1 < argc) user = argv[++i];
        else if (a == "--label" && i + 1 < argc) label = argv[++i];
        else if ((a == "--save" || a == "--save-debug") && i + 1 < argc) save_path = argv[++i];
        else if (a == "--frames" && i + 1 < argc) frames = std::max(1, std::stoi(argv[++i]));
        else if (a == "--samples" && i + 1 < argc) samples = std::max(1, std::stoi(argv[++i]));
        else if (a == "--quiet" || a == "-q") quiet = true;
        else if (a == "--help" || a == "-h") {
            print_usage();
            return 0;
        } else if (a[0] != '-' && positional.empty()) {
            positional = a;
        }
    }

    if (cmd == "verify-pam") {
        if (geteuid() != 0) {
            std::cerr << "verify-pam must be invoked by root/PAM.\n";
            return 2;
        }
        irhello::Config pam_cfg;
        std::string err;
        if (!irhello::Config::load_strict_pam(pam_cfg, err)) {
            irhello::audit_log(LOG_CRIT, "PAM strict config load failed: " + err);
            return 2;
        }
        return run_verification(pam_cfg, argv[0], user, false, true, "");
    }

    irhello::Config cfg = irhello::Config::load(config_path);

    if (cmd == "status") return cmd_status(cfg, argv[0], user);
    if (cmd == "security-check") return cmd_security_check(cfg, argv[0], user);
    if (cmd == "pin-camera") return cmd_pin_camera(cfg, config_path);
    if (cmd == "write-config") return cmd_write_config();
    if (cmd == "probe") return cmd_probe(cfg, frames, save_path);
    if (cmd == "probe-emitter") return cmd_probe_emitter(cfg);
    if (cmd == "enroll") return cmd_enroll(cfg, argv[0], user, label, samples);
    if (cmd == "test") return run_verification(cfg, argv[0], user, true, false, save_path);
    if (cmd == "verify") return run_verification(cfg, argv[0], user, !quiet, geteuid() == 0, "");
    if (cmd == "list") return cmd_list(cfg, user);
    if (cmd == "remove") {
        if (positional.empty()) {
            std::cerr << "Usage: irhello remove [--user USER] <id|all>\n";
            return 1;
        }
        return cmd_remove(cfg, user, positional);
    }

    std::cerr << "Unknown command: " << cmd << "\n\n";
    print_usage();
    return 1;
}
