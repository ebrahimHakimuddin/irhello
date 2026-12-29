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

    std::optional<Embedding> extract_embedding(const Frame& frame,
                                               const FaceDetection& face,
                                               std::vector<uint8_t>* aligned_out = nullptr) const;

    // 112x112 aligned crop in unmodified camera levels (no contrast stretch); empty on failure
    static std::vector<uint8_t> align_raw(const Frame& frame, const FaceDetection& face);

    static float cosine_similarity(const Embedding& a, const Embedding& b);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace irhello
