// Runs the real run_ir_verification() loop AND the real classify_rgb_lighting() /
// verify_cross_sensor_geometry() from src/liveness.cpp on scripted dual-sensor frames.
#include <chrono>
#include <cstdio>
#include <functional>
#include <thread>

#include "auth_limits.h"
#include "liveness.hpp"
#include "security.hpp"
#include "store.hpp"
#include "verifier.hpp"

using namespace irhello;

// One character per camera frame:
//   d dark IR-off (mean=2, dark room)     D dark IR-off (mean=14, lit room)
//   M lit, live, matches (sim=1.0, dIR=50)
//   n lit, no face        l lit, liveness fails (low sharpness)
//   x lit, other person   o lit overexposed    c pitch black until g_cover_opens
//   e closed eyes         s MiniFASNet spoof   t taped RGB lens   f flashlight RGB
//   k dark-room RGB (sim=1.0, dIR=50)    q dark-room RGB (sim=0.72, dIR=50)
//   r dark-room RGB (sim=1.0, dIR=28)    z skewed RGB timestamp (+300ms)
//   g shifted RGB face geometry          p split-sensor RGB embedding mismatch
static std::string g_frames;
static size_t g_pos;
static int g_failures_recorded, g_cleared, g_frame_ms;
static bool g_rgb_busy = false;
static std::chrono::steady_clock::time_point g_cover_opens;

static char current() { return g_frames[g_pos - 1]; }

static FaceDetection make_good_face(float dx = 0.0f) {
    FaceDetection f;
    f.x = 220.0f + dx;
    f.y = 130.0f;
    f.w = 180.0f;
    f.h = 220.0f;
    f.score = 0.92f;
    // Standard well-proportioned 5-point landmarks
    f.landmarks[0] = {280.0f + dx, 210.0f};
    f.landmarks[1] = {340.0f + dx, 210.0f};
    f.landmarks[2] = {310.0f + dx, 250.0f};
    f.landmarks[3] = {285.0f + dx, 290.0f};
    f.landmarks[4] = {335.0f + dx, 290.0f};
    return f;
}

static Frame make_textured_frame(uint8_t base, uint8_t amp) {
    Frame f;
    f.width = 640;
    f.height = 480;
    f.gray.resize(640 * 480);
    for (int y = 0; y < 480; ++y) {
        for (int x = 0; x < 640; ++x) {
            int delta = (((x + y) & 1) ? amp : -amp);
            int v = static_cast<int>(base) + delta;
            f.gray[static_cast<size_t>(y) * 640 + x] =
                static_cast<uint8_t>(v < 0 ? 0 : (v > 255 ? 255 : v));
        }
    }
    return f;
}

namespace irhello {
V4l2Stream::~V4l2Stream() = default;
void V4l2Stream::stop() {}
IrCamera::~IrCamera() = default;
bool IrCamera::open(const Config&, std::string&) { return true; }
void IrCamera::close() {}
bool IrCamera::is_lid_closed() { return false; }
std::optional<bool> IrCamera::is_privacy_shutter_closed() const { return false; }
bool IrCamera::start_streaming(std::string&) { return true; }
bool IrCamera::grab_frame(Frame& f, int, std::string&) {
    std::this_thread::sleep_for(std::chrono::milliseconds(g_frame_ms));
    const bool held = g_pos > 0 && current() == 'c' && std::chrono::steady_clock::now() < g_cover_opens;
    if (!held && g_pos < g_frames.size()) ++g_pos;
    const char c = current();
    if (c == 'd') {
        f = make_textured_frame(2, 1);
        f.stats.mean = 2.0; f.stats.max_val = 5; f.stats.stdev = 1.0;
    } else if (c == 'D') {
        f = make_textured_frame(14, 2);
        f.stats.mean = 14.0; f.stats.max_val = 20; f.stats.stdev = 2.0;
    } else if (c == 'c') {
        f = make_textured_frame(0, 0);
        f.stats.mean = 0.0; f.stats.max_val = 0; f.stats.stdev = 0.0;
    } else if (c == 'o') {
        f = make_textured_frame(250, 1);
        f.stats.mean = 250.0; f.stats.max_val = 255; f.stats.stdev = 2.0;
    } else if (c == 'r') {
        // Low active IR delta (~28 above dark mean 2 -> passes 25, fails dark-fallback 35!)
        f = make_textured_frame(30, 12);
        f.stats.mean = 30.0; f.stats.max_val = 50; f.stats.stdev = 20.0;
    } else {
        f = make_textured_frame(100, 18);
        f.stats.mean = 100.0; f.stats.max_val = 200; f.stats.stdev = 40.0;
    }
    f.timestamp_us = static_cast<int64_t>(g_pos) * 33000;
    return true;
}
RgbCamera::~RgbCamera() = default;
bool RgbCamera::open(const Config&, const UvcHardwareId&, std::string& err, bool* out_busy) {
    if (g_rgb_busy) {
        if (out_busy) *out_busy = true;
        err = "Device or resource busy";
        return false;
    }
    return true;
}
void RgbCamera::close() {}
bool RgbCamera::start_streaming(std::string&, bool*) { return true; }
void RgbCamera::drain() {}
bool RgbCamera::grab_latest(RgbFrame& out, int, std::string&) {
    const char c = current();
    out.width = 640;
    out.height = 480;
    out.timestamp_us = static_cast<int64_t>(g_pos) * 33000 + (c == 'z' ? 300000 : 0);
    if (c == 't') {
        // Pitch-black taped lens
        out.luma_stats.mean = 1.0; out.luma_stats.max_val = 8; out.luma_stats.stdev = 0.8; out.luma_stats.p95 = 4;
    } else if (c == 'f') {
        // Flashlight saturation
        out.luma_stats.mean = 248.0; out.luma_stats.max_val = 255; out.luma_stats.stdev = 3.0; out.luma_stats.p95 = 255;
    } else if (c == 'k' || c == 'q' || c == 'r') {
        // Dim/dark room RGB
        out.luma_stats.mean = 4.0; out.luma_stats.max_val = 22; out.luma_stats.stdev = 2.0; out.luma_stats.p95 = 10;
    } else {
        out.luma_stats.mean = 90.0; out.luma_stats.max_val = 220; out.luma_stats.stdev = 35.0; out.luma_stats.p95 = 180;
    }
    return true;
}
FrameStats compute_frame_stats(const std::vector<uint8_t>&) { return {}; }
bool save_pgm(const std::string&, const Frame&, std::string&) { return true; }

struct FaceEngine::Impl {};
FaceEngine::FaceEngine() = default;
FaceEngine::~FaceEngine() = default;
bool FaceEngine::init(const std::string&, int, std::string&, bool) { return true; }
std::vector<FaceDetection> FaceEngine::detect(const Frame&, float) const {
    if (current() == 'n') return {};
    return {make_good_face(0.0f)};
}
std::vector<FaceDetection> FaceEngine::detect_bgr(const RgbFrame&, float) const {
    return {make_good_face(current() == 'g' ? 220.0f : 0.0f)};
}
std::vector<uint8_t> FaceEngine::align_normalized(const Frame&, const FaceDetection&) const {
    std::vector<uint8_t> img(112 * 112);
    const char c = current();
    for (int y = 0; y < 112; ++y) {
        for (int x = 0; x < 112; ++x) {
            if (c == 'l') {
                img[static_cast<size_t>(y) * 112 + x] = 100;  // zero sharpness -> real liveness fails
            } else {
                img[static_cast<size_t>(y) * 112 + x] = ((x + y) & 1) ? 140 : 80;
            }
        }
    }
    return img;
}
std::optional<Embedding> FaceEngine::embed_aligned(const std::vector<uint8_t>&) const {
    Embedding e{};
    const char c = current();
    if (c == 'x') {
        e[1] = 1.0f;
    } else if (c == 'q') {
        // sim = 0.72 against enrolled (passes 0.70, fails dark-fallback/IR-only 0.75!)
        e[0] = 0.72f;
        e[1] = 0.693974f;
    } else {
        e[0] = 1.0f;
    }
    return e;
}
std::optional<Embedding> FaceEngine::extract_embedding(const Frame& f, const FaceDetection& d,
                                                       std::vector<uint8_t>* out) const {
    auto a = align_normalized(f, d);
    if (out) *out = a;
    return embed_aligned(a);
}
std::optional<Embedding> FaceEngine::extract_embedding_bgr(const RgbFrame&, const FaceDetection&) const {
    Embedding e{};
    e[0] = current() == 'p' ? 0.0f : 1.0f;
    if (current() == 'p') e[1] = 1.0f;
    return e;
}
EyeOpenResult FaceEngine::classify_eyes_ir(const Frame&, const FaceDetection&) const {
    if (current() == 'E') return {0.10f, 0.12f, true};
    return {0.95f, 0.96f, true};
}
EyeOpenResult FaceEngine::classify_eyes_bgr(const RgbFrame&, const FaceDetection&) const {
    if (current() == 'e') return {0.10f, 0.12f, true};
    return {0.95f, 0.96f, true};
}
AntiSpoofResult FaceEngine::classify_antispoof_rgb(const RgbFrame&, const FaceDetection&) const {
    if (current() == 's') return {0.08f, 0.85f, 0.07f, true};
    return {0.96f, 0.02f, 0.02f, true};
}
std::vector<uint8_t> FaceEngine::align_raw(const Frame& f, const FaceDetection&) {
    // Vary pixel pattern slightly by frame timestamp so consecutive distinct frames pass MAD >= 1.0
    std::vector<uint8_t> out(112 * 112);
    const int phase = static_cast<int>((f.timestamp_us / 33000) % 7);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(100 + ((static_cast<int>(i) + phase) % 7) * 2);
    }
    return out;
}
float FaceEngine::cosine_similarity(const Embedding& a, const Embedding& b) {
    double dot = 0.0;
    for (size_t i = 0; i < a.size(); ++i) dot += static_cast<double>(a[i]) * b[i];
    return static_cast<float>(dot);
}
FaceStore::FaceStore(std::string, std::string) {}
bool FaceStore::load_user_checked(const std::string&, bool, std::vector<StoredFace>& out,
                                  std::string&, bool) const {
    StoredFace f;
    f.embedding[0] = 1.0f;
    out.push_back(f);
    return true;
}
LockoutStatus check_lockout(const std::string&, int, int) { return {}; }
void record_auth_failure(const std::string&, int, int) { ++g_failures_recorded; }
void clear_lockout(const std::string&) { ++g_cleared; }
void audit_log(int, const std::string&) {}
std::string Config::resolve_rgb_device_path() const { return "/dev/v4l/by-path/mock-rgb"; }
std::string Config::resolve_models_dir(const std::string&) const { return ""; }
std::string Config::resolve_store_dir() const { return ""; }
std::string Config::resolve_hmac_key_path() const { return ""; }
}  // namespace irhello

static int failures;
static void check(bool ok, const char* what) {
    if (!ok) { std::printf("FAIL %s\n", what); ++failures; }
}
static VerifyOutcome run(const std::string& frames, Config cfg = {}, int cancel_at = -1, int stop_at = -1) {
    g_frames = frames + "d";
    g_pos = 0;
    g_failures_recorded = g_cleared = 0;
    cfg.warmup_frames = 0;
    if (cfg.timeout_ms == Config{}.timeout_ms) cfg.timeout_ms = 80;
    FaceEngine e;
    return run_ir_verification(cfg, "", "u", false, true, "", &e, {},
                               [&] { return cancel_at >= 0 && static_cast<int>(g_pos) >= cancel_at; },
                               [&] { return stop_at >= 0 && static_cast<int>(g_pos) >= stop_at; });
}

int main() {
    g_frame_ms = 1;
    auto ok = [](const VerifyOutcome& o) { return o.status == VerifyStatus::Success; };
    check(ok(run("dMdMdM")), "three consecutive matches succeed");
    check(g_cleared == 1 && g_failures_recorded == 0, "success clears the lockout");
    check(!ok(run("dMdMdndMdM")), "a frame without a face restarts the count");
    check(!ok(run("dMdMdldMdM")), "a liveness failure restarts the count");
    check(!ok(run("dMdModMdM")), "an unusable lit frame restarts the count");
    check(!ok(run("dMdMdxdMdM")), "another person restarts the count");
    check(!ok(run("dMdMdldMdldMdldM")), "matches scattered between misses never add up");
    check(ok(run("dMdMdldMdMdM")), "a fresh run of three after a miss succeeds");
    check(!ok(run("dMdMnnnM")), "a lit frame more than 2 frames after the dark one is refused");

    // Neural liveness, anti-downgrade & cross-sensor checks (using REAL liveness.cpp logic)
    check(!ok(run("dedede")) && g_failures_recorded == 1, "closed eyes (RGB) refused + failure");
    check(ok(run("dEdEdE")), "RGB mode calls RGB eye classifier, not IR");
    check(!ok(run("dsdsds")) && g_failures_recorded == 1, "MiniFASNet spoof refused + failure");
    check(!ok(run("DtDtDt")) && g_failures_recorded == 1, "taped RGB lens in lit room refused + failure");
    check(!ok(run("dfdfdf")) && g_failures_recorded == 1, "flashlight saturation refused + failure");
    check(!ok(run("dzdzdz")) && g_failures_recorded == 1, "RGB timestamp skew >150ms refused");
    check(!ok(run("dgdgdg")) && g_failures_recorded == 1, "RGB shifted geometry refused");
    check(!ok(run("dMdMdp")) && g_failures_recorded == 1, "split-sensor RGB/IR mismatch refused");

    // Default strict RGB mode refuses dark-room frames!
    check(!ok(run("dkdkdkdk")), "default strict RGB refuses dark-room fallback");

    // Opt-in dark-room fallback enforces ALL compensating rules (room dark, 4 hits, sim>=0.75, dIR>=35)
    Config opt_dark;
    opt_dark.allow_dark_ir_fallback = true;
    check(!ok(run("dkdkdk", opt_dark)), "dark-room fallback rejects only 3 hits");
    check(!ok(run("dqdqdqdq", opt_dark)), "dark-room fallback rejects sim=0.72 (< 0.75)");
    check(!ok(run("drdrdrdr", opt_dark)), "dark-room fallback rejects dIR=28 (< 35)");
    check(!ok(run("DkDkDkDk", opt_dark)), "dark-room fallback rejects lit-room IR ambient (mean=14 >= 8)");
    auto dk = run("dkdkdkdk", opt_dark);
    check(ok(dk) && dk.used_dark_fallback, "dark-room fallback succeeds with 4 hits + dark room + sim>=0.75 + dIR>=35");

    // Explicit IR-only mode enforces the same raised bar (4 hits, sim>=0.75, dIR>=35)
    Config ir_only;
    ir_only.require_rgb_antispoof = false;
    check(!ok(run("dMdMdM", ir_only)), "IR-only mode rejects 3 hits (needs 4)");
    check(!ok(run("dqdqdqdq", ir_only)), "IR-only mode rejects sim=0.72 (< 0.75)");
    check(!ok(run("drdrdrdr", ir_only)), "IR-only mode rejects dIR=28 (< 35)");
    check(!ok(run("dEdEdEdE", ir_only)), "IR-only mode calls IR eye classifier and rejects closed eyes");
    check(ok(run("dededede", ir_only)), "IR-only mode does not call RGB eye classifier");
    check(ok(run("dMdMdMdM", ir_only)), "IR-only mode succeeds with 4 hits + sim>=0.75 + dIR>=35");

    // RGB EBUSY: fast skip to password with ZERO lockout penalty and NO IR-only downgrade
    g_rgb_busy = true;
    auto busy = run("dMdMdM");
    g_rgb_busy = false;
    check(busy.status == VerifyStatus::Skip && busy.detail == "rgb_camera_busy" && g_failures_recorded == 0,
          "RGB EBUSY skips cleanly with zero lockout penalty");

    check(run("dndndn").status == VerifyStatus::NoMatch && g_failures_recorded == 0, "no face, no penalty");
    check(run("dxdxdx").status == VerifyStatus::NoMatch && g_failures_recorded == 1, "mismatch is one failure");
    check(run("dxdxdxdxdx", {}, 4).status == VerifyStatus::Skip && g_failures_recorded == 1,
          "hanging up after a face was seen is a failure");
    check(run("dxdxdxdxdx", {}, -1, 4).status == VerifyStatus::Skip && g_failures_recorded == 0,
          "daemon stop/restart does not penalize the user");
    check(run("dndndndn", {}, 4).status == VerifyStatus::Skip && g_failures_recorded == 0,
          "hanging up without a face is free");

    // Longest configuration: closed cover, opened at the last moment, no match
    Config slow;
    slow.timeout_ms = IRHELLO_MAX_TIMEOUT_MS;
    slow.cover_wait_ms = IRHELLO_MAX_COVER_WAIT_MS;
    slow.cover_closed_frames = 30;
    g_frame_ms = 40;
    auto t0 = std::chrono::steady_clock::now();
    g_cover_opens = t0 + std::chrono::milliseconds(IRHELLO_MAX_COVER_WAIT_MS);
    auto res = run("c" + std::string(400, 'x'), slow);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(res.status == VerifyStatus::NoMatch && g_failures_recorded == 1, "longest scan still records its failure");
    check(ms > 13500 && ms < IRHELLO_PAM_SCAN_WAIT_MS, "longest scan ends before PAM gives up");

    if (!failures) std::puts("ok");
    return failures != 0;
}
