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
    "device_path = /dev/v4l/by-path/pci-x\npinned_usb_vid = 0408\npinned_usb_pid = 546a\n";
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
                  c.min_eye_contrast >= 10 && c.min_face_size >= 96 && c.min_eye_distance >= 32 &&
                  c.match_threshold >= 0.5 && c.required_matches >= 2 && c.lockout_seconds >= 60 &&
                  c.max_failures >= 1 && c.max_failures <= 10,
              std::string("security floors hold for all = ") + v);
        check(c.timeout_ms + c.cover_wait_ms <= IRHELLO_SCAN_BUDGET_MS && c.warmup_frames <= 30 &&
                  c.width >= 320 && c.width <= 1920 && c.num_threads >= 1 && c.num_threads <= 8,
              std::string("operational limits hold for all = ") + v);
    };
    extreme("0"); extreme("-5"); extreme("1000000");

    for (const char* dev : {"", "/dev/video2", "/dev/v4l/by-id/x", "/dev/v4l/by-path/../../video9"}) {
        check(!strict(kPins + "device_path = " + dev + "\n", c), std::string("refuses device_path '") + dev + "'");
    }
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
    check(store.add_face("bob", "one", e, id, err) && store.add_face("bob", "two", e, id, err), "enroll " + err);
    struct stat st{};
    check(::stat("/etc/irhello/hmac.key", &st) == 0 && (st.st_mode & 0777) == 0600 && st.st_size == 32, "key is 0600");
    check(store.load_user_checked("bob", true, faces, err) && faces.size() == 2, "signed file loads " + err);

    put(alice, get(bob), 0600);
    check(!store.load_user_checked("alice", true, faces, err) && faces.empty(), "bob's signed file is not alice's");
    check(!store.load_user_checked("alice", false, faces, err), "also refused outside PAM");

    const std::string signed_text = get(bob);
    const std::string body = signed_text.substr(0, signed_text.find("# HMAC"));
    for (const std::string& text : {body, body + "# HMAC-SHA256:" + std::string(64, '0') + "\n",
                                    signed_text.substr(signed_text.find('\n') + 1), std::string()}) {
        put(bob, text, 0600);
        check(!store.load_user_checked("bob", true, faces, err), "tampered file is refused");
        check(!store.remove_face("bob", 1, err) && get(bob) == text, "remove never re-signs a tampered file");
        check(!store.add_face("bob", "three", e, id, err) && get(bob) == text, "add_face never overwrites a tampered file");
    }
    put(bob, signed_text, 0600);
    check(store.remove_face("bob", 1, err) && store.load_user_checked("bob", true, faces, err) && faces.size() == 1,
          "remove works on a valid file " + err);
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
    cfg.min_sharpness = cfg.min_eye_contrast = 0;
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
