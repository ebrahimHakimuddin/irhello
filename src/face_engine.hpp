#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "camera.hpp"
#include "config.hpp"

namespace irhello {

struct Point2f {
    float x = 0.0f;
    float y = 0.0f;
};

struct FaceDetection {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;
    float score = 0.0f;
    std::array<Point2f, 5> landmarks{};  // right_eye, left_eye, nose, right_mouth, left_mouth
};

struct EyeOpenResult {
    float right_prob = 0.0f;
    float left_prob = 0.0f;
    bool ok = false;
};

struct AntiSpoofResult {
    float live_prob = 0.0f;
    float print_prob = 0.0f;
    float replay_prob = 0.0f;
    bool ok = false;
};

using Embedding = std::array<float, 512>;

class FaceEngine {
public:
    FaceEngine();
    ~FaceEngine();

    FaceEngine(const FaceEngine&) = delete;
    FaceEngine& operator=(const FaceEngine&) = delete;

    bool init(const std::string& models_dir, int num_threads, std::string& err,
              bool verify_integrity = true);

    std::vector<FaceDetection> detect(const Frame& frame, float score_threshold) const;
    std::vector<FaceDetection> detect_bgr(const RgbFrame& frame, float score_threshold) const;

    // Fast alignment split so ArcFace only runs after all cheap liveness/anti-spoof checks pass
    std::vector<uint8_t> align_normalized(const Frame& frame, const FaceDetection& face) const;
    std::optional<Embedding> embed_aligned(const std::vector<uint8_t>& aligned_112) const;

    std::optional<Embedding> extract_embedding(const Frame& frame,
                                               const FaceDetection& face,
                                               std::vector<uint8_t>* aligned_out = nullptr) const;
    // Extracts a 512-d ArcFace embedding from an RGB BGR24 frame for cross-modal split-sensor binding
    std::optional<Embedding> extract_embedding_bgr(const RgbFrame& frame,
                                                   const FaceDetection& face) const;

    // Batched OCEC-S open-eye classification on per-crop normalized IR eye crops (~0.7 ms CPU)
    EyeOpenResult classify_eyes_ir(const Frame& proc, const FaceDetection& face) const;

    // Batched OCEC-S open-eye classification on synchronized RGB BGR24 eye crops (~0.7 ms CPU)
    EyeOpenResult classify_eyes_bgr(const RgbFrame& rgb, const FaceDetection& rgb_face) const;

    // MiniFASNet-V2 neural presentation-attack detection on 2.7x RGB face crop (~4.3 ms CPU)
    AntiSpoofResult classify_antispoof_rgb(const RgbFrame& rgb,
                                           const FaceDetection& rgb_face) const;

    // 112x112 aligned crop in unmodified camera levels (no contrast stretch); empty on failure
    static std::vector<uint8_t> align_raw(const Frame& frame, const FaceDetection& face);

    static float cosine_similarity(const Embedding& a, const Embedding& b);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace irhello
