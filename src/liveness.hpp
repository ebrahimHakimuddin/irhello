#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "camera.hpp"
#include "config.hpp"
#include "face_engine.hpp"

namespace irhello {

enum class RgbLightState {
    Usable = 0,         // Lit enough for MiniFASNet-V2 neural anti-spoofing
    DimDark = 1,        // Genuinely dark room (ambient IR-OFF is also dark)
    OccludedTaped = 2,  // RGB pitch-black while IR ambient is lit (tampered/taped RGB lens)
    Saturated = 3,      // Blown-out RGB exposure (flashlight downgrade attack)
};

struct LivenessReport {
    bool passed = false;
    bool has_dark_pair = false;
    double ir_delta = 0.0;         // Face-ROI brightness delta (lit - dark)
    double sharpness = 0.0;        // Laplacian variance on 112x112 aligned IR face
    double eye_contrast = 0.0;     // Local IR stdev across eye regions
    double mouth_contrast = 0.0;   // Local IR stdev across mouth region (occlusion guard)
    double albedo_ratio = 1.0;     // Lower-face / upper-face raw IR intensity ratio
    double temporal_mad = -1.0;    // Raw camera-level change vs previous accepted lit face
    double eye_distance = 0.0;
    float eye_open_right = -1.0f;  // OCEC-S right eye open probability [0..1]
    float eye_open_left = -1.0f;   // OCEC-S left eye open probability [0..1]
    float antispoof_score = -1.0f; // MiniFASNet-V2 real probability [0..1]
    float cross_modal_sim = -1.0f; // Cosine similarity between IR and RGB embeddings
    bool rgb_dark_fallback = false;
    std::string reject_reason;
};

// Remembers the last IR-off frame, but only hands it out for a lit frame right next to it.
class DarkFramePair {
public:
    void store(Frame&& dark, int frame_idx) {
        dark_ = std::move(dark);
        idx_ = frame_idx;
    }
    const Frame* adjacent_to(int lit_frame_idx) const {
        return dark_ && lit_frame_idx - idx_ <= kMaxFrameGap ? &*dark_ : nullptr;
    }

private:
    static constexpr int kMaxFrameGap = 2;
    std::optional<Frame> dark_;
    int idx_ = 0;
};

// Background-subtracted active IR frame: clamp(lit - dark, 0, 255)
Frame subtract_ir_ambient(const Frame& lit, const Frame& dark);

// Computes Laplacian variance (sharpness/texture) on a 112x112 greyscale aligned crop
double compute_laplacian_variance(const std::vector<uint8_t>& aligned_112);

// Mean pixel MAD between two 112x112 aligned crops (detects frozen/replayed frames)
double compute_crop_mad(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);

// Classifies RGB frame lighting to block tape-over-RGB and flashlight downgrade attacks
RgbLightState classify_rgb_lighting(const FrameStats& rgb_luma, const Frame* ir_dark,
                                    const Config& cfg);

// Verifies single prominent RGB face and geometric consistency with the IR face
bool verify_cross_sensor_geometry(const FaceDetection& ir_face, uint32_t ir_w, uint32_t ir_h,
                                  const FaceDetection& rgb_face, uint32_t rgb_w, uint32_t rgb_h,
                                  const std::vector<FaceDetection>& rgb_all_faces,
                                  const Config& cfg, std::string& reason);

// Evaluates active IR pulse liveness, face geometry, anti-shoulder-surfing, sharpness,
// mouth/face occlusion guards, & same-landmark raw temporal MAD.
LivenessReport evaluate_liveness(
    const Frame& lit_frame,
    const Frame* dark_pair,
    const std::vector<FaceDetection>& all_faces,
    const FaceDetection& primary_face,
    const std::vector<uint8_t>& aligned_112,
    const std::vector<uint8_t>& raw_aligned_112,
    const std::vector<uint8_t>* prev_raw_aligned_112,
    const Config& cfg);

}  // namespace irhello
