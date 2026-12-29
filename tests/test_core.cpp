// Config, face store, camera identity, liveness maths and connection limits. Runs as root of a
// throwaway namespace whose /etc/irhello is a private directory (see run.sh).
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>

#include "auth_limits.h"
#include "config.hpp"
#include "conn_limiter.hpp"
#include "face_engine.hpp"
#include "liveness.hpp"
#include "security.hpp"
#include "store.hpp"

using namespace irhello;
namespace fs = std::filesystem;

static int failures;
static void check(bool ok, const std::string& what) {
    if (!ok) { std::printf("FAIL %s\n", what.c_str()); ++failures; }
}
static void put(const std::string& path, const std::string& text, mode_t mode = 0644) {
    fs::remove(path);
    std::ofstream(path) << text;
    ::chmod(path.c_str(), mode);
}
static std::string get(const std::string& path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static const std::string kPins =
    "device_path = /dev/v4l/by-path/pci-x\n"
    "rgb_device_path = /dev/v4l/by-path/pci-rgb\n"
    "pinned_usb_vid = 0408\npinned_usb_pid = 546a\n";
static bool strict(const std::string& ini, Config& c) {
    std::string err;
    put("/etc/irhello/config.ini", ini);
    return Config::load_strict_pam(c, err);
}

static void test_config() {
    const Config d;
    Config c;
    check(strict(kPins, c), "pinned config loads");
    for (const char* bad : {"nan", "-nan", "inf", "-inf", "1e999", "abc", ""}) {
        std::string ini = kPins;
        for (const char* k : {"min_ir_pulse_delta", "min_sharpness", "min_raw_temporal_mad", "min_eye_contrast",
                              "min_face_size", "min_eye_distance", "detect_threshold", "match_threshold",
                              "min_frame_mean", "max_frame_mean", "min_frame_stdev", "dark_frame_max_mean",
                              "cover_closed_max_mean"}) {
            ini += std::string(k) + " = " + bad + "\n";
        }
        check(strict(ini, c), std::string("loads with ") + bad);
        Config want = d;
        want.device_path = c.device_path;
        want.rgb_device_path = c.rgb_device_path;
        want.pinned_usb_vid = c.pinned_usb_vid;
        want.pinned_usb_pid = c.pinned_usb_pid;
        check(c.to_ini() == want.to_ini(), std::string("value '") + bad + "' falls back to the defaults");
        std::istringstream in("timeout_ms = 2000\ndetect_threshold = " + std::string(bad) + "\n");
        check(Config{}.apply_ini(in, false) == "detect_threshold", std::string("reports ") + bad);
    }
    auto extreme = [&](const char* v) {
        std::string ini;
        std::istringstream keys(d.to_ini());
        for (std::string l; std::getline(keys, l);) {
            auto eq = l.find(" = ");
            if (eq != std::string::npos && std::isdigit(static_cast<unsigned char>(l[eq + 3]))) ini += l.substr(0, eq) + " = " + v + "\n";
        }
        check(strict(ini + kPins, c), std::string("loads with all = ") + v);
        Config again = c;
        again.enforce_strict_bounds();
        check(again.to_ini() == c.to_ini(), "bounds are stable");
        check(c.min_ir_pulse_delta >= 25 && c.min_sharpness >= 18 && c.min_raw_temporal_mad >= 1.0 &&
                  c.min_eye_contrast >= 10 && c.min_mouth_contrast >= 7 && c.min_face_size >= 96 &&
                  c.min_eye_distance >= 32 && c.match_threshold >= 0.60 && c.required_matches >= 2 &&
                  c.min_eye_open_prob >= 0.55 && c.min_antispoof_score >= 0.75 &&
                  c.min_cross_modal_sim >= 0.35 && c.rgb_min_luma_mean <= 20.0 &&
                  c.dark_frame_max_mean <= 40.0 && c.require_open_eyes && c.require_rgb_antispoof &&
                  c.lockout_seconds >= 60 && c.max_failures >= 1 && c.max_failures <= 10,
              std::string("security floors hold for all = ") + v);
        check(c.timeout_ms + c.cover_wait_ms <= IRHELLO_SCAN_BUDGET_MS && c.warmup_frames <= 30 &&
                  c.width >= 320 && c.width <= 1920 && c.num_threads >= 1 && c.num_threads <= 8,
              std::string("operational limits hold for all = ") + v);
    };
    extreme("0"); extreme("-5"); extreme("1000000");

    for (const char* dev : {"", "/dev/video2", "/dev/v4l/by-id/x", "/dev/v4l/by-path/../../video9"}) {
        check(!strict(kPins + "device_path = " + dev + "\n", c), std::string("refuses device_path '") + dev + "'");
        check(!strict(kPins + "rgb_device_path = " + dev + "\n", c), std::string("refuses rgb_device_path '") + dev + "'");
    }
    check(!strict(kPins + "rgb_device_path = /dev/v4l/by-path/pci-x\n", c), "refuses RGB aliasing IR path");
    check(!strict("device_path = /dev/v4l/by-path/x\n", c), "refuses missing USB pins");
    check(strict(kPins + "min_temporal_mad = 9\nskip_ssh = true\n", c) && c.min_raw_temporal_mad == 1.0,
          "keys retired in 1.4 are ignored");
    // L6 + N3: strict parsing rejects trailing garbage, negative unsigned, out-of-range uint8, unknown bool, bad hex
    for (const auto& [bad_ini, bad_key] : std::vector<std::pair<std::string, std::string>>{
             {"width = -1\n", "width"},
             {"ir_xu_unit = 300\n", "ir_xu_unit"},
             {"detect_threshold = 0.7junk\n", "detect_threshold"},
             {"require_ir_pulse = maybe\n", "require_ir_pulse"},
             {"timeout_ms = 2000ms\n", "timeout_ms"},
             {"ir_xu_control = zzzz\n", "ir_xu_control"},
             {"ir_xu_control = 0x010302\n", "ir_xu_control"},
             {"ir_xu_control = 01 03 zz\n", "ir_xu_control"},
             {"ir_xu_control = 01030\n", "ir_xu_control"},
         }) {
        std::istringstream bad_in(bad_ini);
        check(Config{}.apply_ini(bad_in, false) == bad_key, "rejects malformed " + bad_key);
    }
    check(parse_hex_bytes("01 03 02") == std::vector<uint8_t>({0x01, 0x03, 0x02}), "accepts spaced hex");
    check(strict(kPins + "detect_threshold = nope\n", c) && c.load_warning == "detect_threshold",
          "load_strict_pam records malformed key warning");
    Config custom;
    custom.lockout_seconds = 3600;
    custom.min_ir_pulse_delta = 42.5;
    std::istringstream in(custom.to_ini());
    Config back;
    check(back.apply_ini(in, false).empty() && back.to_ini() == custom.to_ini(), "to_ini round trip");
}

static void test_store() {
    fs::create_directories("/etc/irhello/users");
    ::chmod("/etc/irhello/users", 0700);
    FaceStore store("/etc/irhello/users", "/etc/irhello/hmac.key");
    std::vector<StoredFace> faces;
    std::string err;
    int id = 0;
    Embedding e{};
    e[0] = 1.0f;
    const std::string bob = "/etc/irhello/users/bob.faces", alice = "/etc/irhello/users/alice.faces";
    check(store.add_face("bob", "one", e, id, err) && store.add_face("bob", "two", e, id, err), "enroll v4 " + err);
    const std::string v4_blob = get(bob);
    check(v4_blob.size() > 64 && v4_blob.rfind("IRHELLO-V4-GCM", 0) == 0, "stored in v4-aes256gcm binary format");
    check(v4_blob.find("one") == std::string::npos && v4_blob.find("bob") == std::string::npos,
          "v4 face store is encrypted at rest (no plaintext labels or usernames)");
    check(store.load_user_checked("bob", true, faces, err) && faces.size() == 2, "v4 encrypted file loads " + err);

    // AAD binds ciphertext to exact username
    put(alice, v4_blob, 0600);
    check(!store.load_user_checked("alice", true, faces, err) && faces.empty(), "bob's v4 file fails AAD as alice");
    check(!store.load_user_checked("alice", false, faces, err), "also refused outside PAM");
    fs::remove(alice);

    // Flip salt, IV, tag, and ciphertext bytes — every single bit-flip must fail GCM authentication
    for (size_t pos : {size_t(16), size_t(32), size_t(44), size_t(64)}) {
        std::string bad = v4_blob;
        bad[pos] ^= 0x01;
        put(bob, bad, 0600);
        check(!store.load_user_checked("bob", true, faces, err), "bit-flip at " + std::to_string(pos) + " refused");
        check(!store.remove_face("bob", 1, err) && get(bob) == bad, "remove never re-encrypts tampered v4");
        check(!store.add_face("bob", "three", e, id, err) && get(bob) == bad, "add_face never overwrites tampered v4");
    }
    put(bob, v4_blob, 0600);
    check(store.remove_face("bob", 1, err) && store.load_user_checked("bob", true, faces, err) && faces.size() == 1,
          "remove works on valid v4 file " + err);

    // Tamper-safe v3 -> v4 migration test
    std::vector<uint8_t> hkey;
    check(ensure_hmac_key("/etc/irhello/hmac.key", hkey, err), "create legacy hmac.key for migration test");
    std::ostringstream v3_body;
    v3_body << "# irhello face embeddings v3-arcface512 user=carol\n1|2026-01-01T00:00:00|legacy|1";
    for (int i = 1; i < 512; ++i) v3_body << ",0";
    v3_body << "\n";
    const std::string carol = "/etc/irhello/users/carol.faces";
    const std::string v3_valid = v3_body.str() + "# HMAC-SHA256:" + compute_hmac_sha256_hex(hkey, v3_body.str()) + "\n";
    put(carol, v3_valid, 0600);
    // Strict daemon load rejects unmigrated v3
    check(!store.load_user_checked("carol", true, faces, err, false), "strict daemon rejects unmigrated v3");
    int mig = 0, already = 0;
    check(store.migrate_all_v3_to_v4(mig, already, err) && mig == 1 && already == 1, "v3 -> v4 migration succeeds " + err);
    check(get(carol).rfind("IRHELLO-V4-GCM", 0) == 0 && store.load_user_checked("carol", true, faces, err) && faces.size() == 1,
          "migrated carol loads strictly as v4");

    // L3: ensure_system_master_cred refuses to silently mint a new key when v4 stores exist
    std::string backend;
    check(!ensure_system_master_cred(backend, err) && err.find("rekey --reset") != std::string::npos,
          "ensure_system_master_cred refuses to overwrite existing v4 stores with a new key");

    // Tampered v3 file must be refused by migrate_all_v3_to_v4 and left untouched
    const std::string dave = "/etc/irhello/users/dave.faces";
    const std::string v3_bad = "# irhello face embeddings v3-arcface512 user=dave\n# HMAC-SHA256:" + std::string(64, '0') + "\n";
    put(dave, v3_bad, 0600);
    check(!store.migrate_all_v3_to_v4(mig, already, err) && get(dave) == v3_bad, "tampered v3 refused by migration");
    fs::remove(dave);
}

static void test_camera_identity() {
    const std::string dir = "/etc/irhello/usb";
    fs::create_directories(dir);
    std::string err;
    check(!usb_device_is_fixed(dir, err), "missing attribute is refused");
    for (const char* v : {"", "\n", "removable\n", "unknown\n", "fixed?\n"}) {
        put(dir + "/removable", v);
        check(!usb_device_is_fixed(dir, err), std::string("refuses removable=") + v);
    }
    put(dir + "/removable", "fixed\n");
    check(usb_device_is_fixed(dir, err), "accepts fixed");
}

// Smooth face-like texture plus sensor noise, optionally moved sideways
static Frame scene(double shift, double noise, unsigned seed) {
    std::mt19937 rng(seed);
    std::normal_distribution<double> n(0.0, noise);
    Frame f;
    f.width = 640;
    f.height = 480;
    f.gray.resize(640 * 480);
    for (int y = 0; y < 480; ++y)
        for (int x = 0; x < 640; ++x) {
            double u = x - shift;
            double v = 95 + 35 * std::sin(u / 9.0) * std::cos(y / 11.0) + 20 * std::sin((u + y) / 23.0);
            f.gray[static_cast<size_t>(y) * 640 + x] =
                static_cast<uint8_t>(std::clamp(std::lround(v + n(rng)), 0L, 255L));
        }
    f.stats = compute_frame_stats(f.gray);
    return f;
}

static void test_liveness() {
    DarkFramePair p;
    check(p.adjacent_to(1) == nullptr, "no dark frame yet");
    p.store(Frame{}, 10);
    check(p.adjacent_to(11) && p.adjacent_to(12) && !p.adjacent_to(13), "dark frame is valid for 2 frames");

    FaceDetection face;  // 200 px wide face in the middle of the frame
    const float ref[5][2] = {{38.3f, 51.7f}, {73.5f, 51.5f}, {56.0f, 71.7f}, {41.5f, 92.4f}, {70.7f, 92.2f}};
    for (int i = 0; i < 5; ++i) face.landmarks[i] = {220 + 1.8f * ref[i][0], 130 + 1.8f * ref[i][1]};
    const double limit = Config{}.min_raw_temporal_mad;
    auto mad = [&](const Frame& a, const Frame& b) {
        return compute_crop_mad(FaceEngine::align_raw(a, face), FaceEngine::align_raw(b, face));
    };
    double frozen = mad(scene(0, 1, 1), scene(0, 1, 1));
    double still = mad(scene(0, 1, 1), scene(0, 1, 2));
    double moved = mad(scene(0, 1, 1), scene(1, 1, 2));
    Frame a = scene(0, 1, 1), b = scene(0, 1, 2);
    a.gray = normalize_ir_frame(a);
    b.gray = normalize_ir_frame(b);
    double stretched = mad(a, b);
    std::printf("     MAD: frozen %.2f, motionless+noise %.2f (stretched, as before 1.4: %.2f), 1 px motion %.2f, limit %.2f\n",
                frozen, still, stretched, moved, limit);
    check(frozen == 0 && still < limit && moved > limit, "raw MAD separates noise from motion");
    check(stretched > still, "contrast stretch inflates noise");

    // through the full evaluation
    face.x = 230; face.y = 140; face.w = 180; face.h = 220; face.score = 0.9f;
    Frame lit = scene(0, 1, 1), dark = lit;
    for (auto& v : dark.gray) v /= 8;
    Config cfg;
    cfg.min_sharpness = cfg.min_eye_contrast = cfg.min_mouth_contrast = 0;
    auto raw = [&](const Frame& f) { return FaceEngine::align_raw(f, face); };
    const auto r0 = raw(lit), same = raw(scene(0, 1, 2)), other = raw(scene(1, 1, 2));
    auto eval = [&](const Frame* d, const std::vector<uint8_t>& cur, const std::vector<uint8_t>* prev) {
        return evaluate_liveness(lit, d, {face}, face, r0, cur, prev, cfg);
    };
    check(eval(&dark, r0, nullptr).passed, "live frame passes: " + eval(&dark, r0, nullptr).reject_reason);
    check(!eval(nullptr, r0, nullptr).passed, "no adjacent dark frame");
    check(!eval(&dark, same, &r0).passed, "motionless subject is refused");
    check(eval(&dark, other, &r0).passed, "moving subject passes");
    check(!eval(&dark, {}, &r0).passed, "missing raw crop is refused");

    // Empty raw crop must be rejected even when there is no previous frame
    check(!eval(&dark, {}, nullptr).passed, "empty raw crop without prev frame is refused");

    // Specular saturation check must inspect raw_aligned_112 (not p95-stretched aligned_112)
    {
        std::vector<uint8_t> stretched_clipped(112 * 112, 255);
        auto rep_ok = evaluate_liveness(lit, &dark, {face}, face, stretched_clipped, r0, nullptr, cfg);
        check(rep_ok.passed, "p95-clipped stretched crop passes when raw IR is unsaturated: " + rep_ok.reject_reason);
        std::vector<uint8_t> raw_saturated(112 * 112, 254);
        auto rep_sat = evaluate_liveness(lit, &dark, {face}, face, r0, raw_saturated, nullptr, cfg);
        check(!rep_sat.passed && rep_sat.reject_reason.find("specular") != std::string::npos,
              "genuinely saturated raw IR crop is refused");
    }

    // Real model-backed OCEC-S IR eye check (guards against min-max contrast amplification on closed eyes)
    {
        std::string mdir;
        for (const char* cand : {"./models", "/usr/share/irhello/models"}) {
            if (fs::exists(fs::path(cand) / kEyeModelFile)) { mdir = cand; break; }
        }
        if (!mdir.empty()) {
            FaceEngine eng;
            std::string merr;
            if (eng.init(mdir, 2, merr, false)) {
                auto make_eye_frame = [&](int mode) {
                    // mode 0 = bare skin, 1 = closed faint lash line, 2 = open eye (sclera + dark iris + pupil)
                    Frame f; f.width = 640; f.height = 480;
                    f.gray.assign(640 * 480, 145);
                    for (int e = 0; e < 2; ++e) {
                        const int cx = static_cast<int>(face.landmarks[e].x);
                        const int cy = static_cast<int>(face.landmarks[e].y);
                        for (int dy = -16; dy <= 16; ++dy) {
                            for (int dx = -24; dx <= 24; ++dx) {
                                int px = cx + dx, py = cy + dy;
                                uint8_t v = 145;
                                if (mode == 1) {
                                    // Faint closed eyelid crease
                                    if (std::abs(dy) <= 1 && std::abs(dx) <= 16) v = 112;
                                } else if (mode == 2) {
                                    // Bright sclera oval + dark iris + darker pupil + specular glint
                                    double ell = (dx * dx) / (18.0 * 18.0) + (dy * dy) / (8.0 * 8.0);
                                    if (ell <= 1.0) {
                                        v = 210;
                                        double r2 = dx * dx + dy * dy;
                                        if (r2 <= 42.0) v = 55;
                                        if (r2 <= 14.0) v = 18;
                                        if ((dx - 2) * (dx - 2) + (dy + 2) * (dy + 2) <= 2) v = 240;
                                    } else if (std::abs(dy + 9) <= 1 && std::abs(dx) <= 17) {
                                        v = 70;
                                    }
                                }
                                f.gray[static_cast<size_t>(py) * 640 + px] = v;
                            }
                        }
                    }
                    f.stats = compute_frame_stats(f.gray);
                    return f;
                };
                auto skin = eng.classify_eyes_ir(make_eye_frame(0), face);
                auto closed = eng.classify_eyes_ir(make_eye_frame(1), face);
                auto open = eng.classify_eyes_ir(make_eye_frame(2), face);
                check(skin.ok && skin.right_prob < 0.30f && skin.left_prob < 0.30f,
                      "OCEC-S IR rejects bare skin");
                check(closed.ok && closed.right_prob < 0.50f && closed.left_prob < 0.50f,
                      "OCEC-S IR rejects closed faint lash line");
                check(open.ok && open.right_prob > 0.60f && open.left_prob > 0.60f,
                      "OCEC-S IR accepts open eye");
            }
        }
    }

    // RGB lighting anti-downgrade classification
    Frame lit_ambient; lit_ambient.stats.mean = 15.0;
    Frame dark_ambient; dark_ambient.stats.mean = 2.0;
    FrameStats taped{}; taped.mean = 1.0; taped.max_val = 8; taped.stdev = 0.8;
    FrameStats flash{}; flash.mean = 248.0; flash.max_val = 255; flash.p95 = 255; flash.stdev = 3.0;
    FrameStats dim{}; dim.mean = 4.0; dim.max_val = 25; dim.stdev = 2.5; dim.p95 = 12;
    FrameStats ok_rgb{}; ok_rgb.mean = 90.0; ok_rgb.max_val = 220; ok_rgb.stdev = 35.0; ok_rgb.p95 = 180;
    check(classify_rgb_lighting(taped, &lit_ambient, cfg) == RgbLightState::OccludedTaped, "detects taped RGB lens in lit room");
    check(classify_rgb_lighting(flash, &lit_ambient, cfg) == RgbLightState::Saturated, "detects flashlight saturation");
    check(classify_rgb_lighting(dim, &dark_ambient, cfg) == RgbLightState::DimDark, "detects genuine dark room");
    check(classify_rgb_lighting(ok_rgb, &lit_ambient, cfg) == RgbLightState::Usable, "detects usable RGB frame");

    // Cross-sensor geometry binding
    std::string greason;
    FaceDetection shifted = face; shifted.x += 200;
    FaceDetection tiny = face; tiny.w *= 0.4f; tiny.h *= 0.4f;
    check(verify_cross_sensor_geometry(face, 640, 480, face, 640, 480, {face}, cfg, greason), "matching RGB/IR geometry passes");
    check(!verify_cross_sensor_geometry(face, 640, 480, shifted, 640, 480, {shifted}, cfg, greason), "shifted RGB face refused");
    check(!verify_cross_sensor_geometry(face, 640, 480, tiny, 640, 480, {tiny}, cfg, greason), "mismatched scale refused");
    check(!verify_cross_sensor_geometry(face, 640, 480, face, 640, 480, {face, shifted}, cfg, greason), "two RGB faces refused");
}

static void test_limiter() {
    ConnectionLimiter l;
    check(l.try_acquire(1) && l.try_acquire(1) && !l.try_acquire(1), "2 per user");
    check(l.try_acquire(2) && l.try_acquire(2) && l.try_acquire(3) && l.try_acquire(3), "3 users");
    check(!l.try_acquire(4), "last slots are not for users");
    check(l.try_acquire(0) && l.try_acquire(0) && !l.try_acquire(0), "root gets the reserved slots");
    l.release(1);
    check(l.active() == 7 && !l.try_acquire(1), "still reserved");
    l.release(0); l.release(0);
    check(l.active() == 5 && l.try_acquire(1) && !l.try_acquire(1), "slot is reusable");
    for (uid_t u : {1, 1, 2, 2, 3, 3}) l.release(u);
    l.release(9);
    check(l.active() == 0, "balanced");
}

int main() {
    test_config();
    test_store();
    test_camera_identity();
    test_liveness();
    test_limiter();
    if (!failures) std::puts("ok");
    return failures != 0;
}
