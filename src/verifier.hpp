#pragma once

#include <functional>
#include <string>

#include "config.hpp"
#include "face_engine.hpp"

namespace irhello {

enum class VerifyStatus {
    Success = 0,
    NoMatch = 1,
    Skip = 2,
    CoverClosed = 3,
    LockedOut = 4,
};

struct VerifyOutcome {
    VerifyStatus status = VerifyStatus::Skip;
    float best_sim = -1.0f;
    double best_delta = 0.0;
    float last_antispoof = -1.0f;
    float last_eye_open = -1.0f;
    bool used_dark_fallback = false;
    int matched_id = -1;
    std::string matched_label;
    int duration_ms = 0;
    int retry_after_sec = 0;
    std::string detail;
};

bool frame_is_usable(const Frame& f, const Config& cfg);
bool frame_is_dark_ambient(const Frame& f, const Config& cfg);
bool frame_is_pitch_black_cover(const Frame& f, const Config& cfg);
const FaceDetection* pick_best_face(const std::vector<FaceDetection>& faces);

// Runs hardened dual-sensor (Active-IR + RGB MiniFASNet-V2 + IR OCEC-S) verification.
// If warm_engine is provided (non-null), reuses it instead of reloading ONNX models from disk.
VerifyOutcome run_ir_verification(
    const Config& cfg,
    const std::string& argv0,
    const std::string& user,
    bool verbose,
    bool strict_pam,
    const std::string& save_debug_prefix = "",
    FaceEngine* warm_engine = nullptr,
    const std::function<void()>& on_cover_closed = {},
    const std::function<bool()>& is_cancelled = {},
    const std::function<bool()>& is_stopping = {});

}  // namespace irhello
