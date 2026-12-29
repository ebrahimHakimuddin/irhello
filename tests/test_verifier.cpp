// Runs the real run_ir_verification() loop on scripted frames; camera, models, liveness, store and
// lockout are replaced below.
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
//   d dark   M lit, live, matches   n lit, no face   l lit, liveness fails
//   x lit, live, other person       o lit but overexposed   c pitch black until g_cover_opens
static std::string g_frames;
static size_t g_pos;
static int g_failures_recorded, g_cleared, g_frame_ms;
static std::chrono::steady_clock::time_point g_cover_opens;

static char current() { return g_frames[g_pos - 1]; }

namespace irhello {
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
    f.stats.mean = c == 'd' ? 10 : c == 'c' ? 0 : c == 'o' ? 250 : 100;
    f.stats.max_val = c == 'c' ? 0 : 200;
    f.stats.stdev = c == 'c' ? 0 : 40;
    return true;
}
bool save_pgm(const std::string&, const Frame&, std::string&) { return true; }

struct FaceEngine::Impl {};
FaceEngine::FaceEngine() = default;
FaceEngine::~FaceEngine() = default;
bool FaceEngine::init(const std::string&, int, std::string&, bool) { return true; }
std::vector<FaceDetection> FaceEngine::detect(const Frame&, float) const {
    return current() == 'n' ? std::vector<FaceDetection>{} : std::vector<FaceDetection>(1);
}
std::optional<Embedding> FaceEngine::extract_embedding(const Frame&, const FaceDetection&,
                                                       std::vector<uint8_t>*) const {
    Embedding e{};
    e[0] = current() == 'x' ? 0.0f : 1.0f;
    return e;
}
std::vector<uint8_t> FaceEngine::align_raw(const Frame&, const FaceDetection&) { return {1}; }
float FaceEngine::cosine_similarity(const Embedding& a, const Embedding& b) {
    return a[0] == 0.0f && b[0] == 0.0f ? 1.0f : a[0] * b[0];
}
Frame subtract_ir_ambient(const Frame& lit, const Frame&) { return lit; }
LivenessReport evaluate_liveness(const Frame&, const Frame* dark, const std::vector<FaceDetection>&,
                                 const FaceDetection&, const std::vector<uint8_t>&,
                                 const std::vector<uint8_t>&, const std::vector<uint8_t>*, const Config&) {
    LivenessReport r;
    r.passed = dark && current() != 'l';
    return r;
}
FaceStore::FaceStore(std::string, std::string) {}
bool FaceStore::load_user_checked(const std::string&, bool, std::vector<StoredFace>& out, std::string&) const {
    StoredFace f;
    f.embedding[0] = 1.0f;
    out.push_back(f);
    return true;
}
LockoutStatus check_lockout(const std::string&, int, int) { return {}; }
void record_auth_failure(const std::string&, int, int) { ++g_failures_recorded; }
void clear_lockout(const std::string&) { ++g_cleared; }
void audit_log(int, const std::string&) {}
std::string Config::resolve_models_dir(const std::string&) const { return ""; }
std::string Config::resolve_store_dir() const { return ""; }
std::string Config::resolve_hmac_key_path() const { return ""; }
}  // namespace irhello

static int failures;
static void check(bool ok, const char* what) {
    if (!ok) { std::printf("FAIL %s\n", what); ++failures; }
}
static VerifyOutcome run(const std::string& frames, Config cfg = {}, int cancel_at = -1, int stop_at = -1) {
    g_frames = frames + "d";  // repeats once the script ran out
    g_pos = 0;
    g_failures_recorded = g_cleared = 0;
    cfg.warmup_frames = 0;
    if (cfg.timeout_ms == Config{}.timeout_ms) cfg.timeout_ms = 60;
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
