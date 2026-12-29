#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "camera.hpp"
#include "config.hpp"
#include "face_engine.hpp"

namespace irhello {

struct LivenessReport {
    bool passed = false;
    bool has_dark_pair = false;
    double ir_delta = 0.0;        // Face-ROI brightness delta (lit - dark)
    double sharpness = 0.0;       // Laplacian variance on 112x112 aligned IR face
    double eye_contrast = 0.0;    // Local IR stdev across eye regions (open-eye/corneal check)
    double temporal_mad = -1.0;   // Frame-to-frame pixel delta vs previous lit face
    double eye_distance = 0.0;
    std::string reject_reason;
};

// Background-subtracted active IR frame: clamp(lit - dark, 0, 255)
Frame subtract_ir_ambient(const Frame& lit, const Frame& dark);

// Computes Laplacian variance (sharpness/texture) on a 112x112 greyscale aligned crop
double compute_laplacian_variance(const std::vector<uint8_t>& aligned_112);

// Mean pixel MAD between two 112x112 aligned crops (detects frozen/replayed frames)
double compute_crop_mad(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);

// Evaluates active IR pulse liveness, face geometry, anti-shoulder-surfing, sharpness & replay
LivenessReport evaluate_liveness(
    const Frame& lit_frame,
    const Frame* dark_pair,
    const std::vector<FaceDetection>& all_faces,
    const FaceDetection& primary_face,
    const std::vector<uint8_t>& aligned_112,
    const std::vector<uint8_t>* prev_aligned_112,
    const Config& cfg);

}  // namespace irhello
