#include "face_engine.hpp"
#include "security.hpp"

#include <onnxruntime_cxx_api.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <filesystem>

namespace fs = std::filesystem;

namespace irhello {

namespace {

constexpr int kDetInW = 640;
constexpr int kDetInH = 640;
constexpr int kRecSize = 112;

// Standard ArcFace/SFace 5-point reference landmarks on 112x112
constexpr std::array<Point2f, 5> kRefLandmarks = {{
    {38.2946f, 51.6963f},
    {73.5318f, 51.5014f},
    {56.0252f, 71.7366f},
    {41.5493f, 92.3655f},
    {70.7299f, 92.2041f},
}};

float iou(const FaceDetection& a, const FaceDetection& b) {
    float x1 = std::max(a.x, b.x);
    float y1 = std::max(a.y, b.y);
    float x2 = std::min(a.x + a.w, b.x + b.w);
    float y2 = std::min(a.y + a.h, b.y + b.h);
    float iw = std::max(0.0f, x2 - x1);
    float ih = std::max(0.0f, y2 - y1);
    float inter = iw * ih;
    float uni = a.w * a.h + b.w * b.h - inter;
    return uni > 0.0f ? inter / uni : 0.0f;
}

float sample_bilinear(const std::vector<uint8_t>& img, uint32_t w, uint32_t h,
                      float x, float y) {
    if (w == 0 || h == 0 || img.size() < static_cast<size_t>(w) * h) return 0.0f;
    if (!std::isfinite(x) || !std::isfinite(y)) return 0.0f;
    if (x < 0.0f || y < 0.0f || x >= static_cast<float>(w - 1) ||
        y >= static_cast<float>(h - 1)) {
        int ix = std::clamp(static_cast<int>(std::lround(x)), 0, static_cast<int>(w) - 1);
        int iy = std::clamp(static_cast<int>(std::lround(y)), 0, static_cast<int>(h) - 1);
        return static_cast<float>(img[static_cast<size_t>(iy) * w + ix]);
    }
    int x0 = static_cast<int>(x);
    int y0 = static_cast<int>(y);
    float dx = x - static_cast<float>(x0);
    float dy = y - static_cast<float>(y0);

    const size_t row0 = static_cast<size_t>(y0) * w;
    const size_t row1 = row0 + w;
    float v00 = img[row0 + x0];
    float v10 = img[row0 + x0 + 1];
    float v01 = img[row1 + x0];
    float v11 = img[row1 + x0 + 1];

    float top = v00 + dx * (v10 - v00);
    float bot = v01 + dx * (v11 - v01);
    return top + dy * (bot - top);
}

// Closed-form 2D similarity transform (Umeyama / complex least squares)
struct Sim2D {
    float a = 1.0f;
    float b = 0.0f;
    float tx = 0.0f;
    float ty = 0.0f;
};

Sim2D estimate_similarity_2d(const std::array<Point2f, 5>& src,
                             const std::array<Point2f, 5>& dst) {
    Point2f sm{}, dm{};
    for (int i = 0; i < 5; ++i) {
        sm.x += src[i].x;
        sm.y += src[i].y;
        dm.x += dst[i].x;
        dm.y += dst[i].y;
    }
    sm.x /= 5.0f;
    sm.y /= 5.0f;
    dm.x /= 5.0f;
    dm.y /= 5.0f;

    double num_a = 0.0, num_b = 0.0, denom = 0.0;
    for (int i = 0; i < 5; ++i) {
        double px = src[i].x - sm.x;
        double py = src[i].y - sm.y;
        double qx = dst[i].x - dm.x;
        double qy = dst[i].y - dm.y;
        num_a += px * qx + py * qy;
        num_b += px * qy - py * qx;
        denom += px * px + py * py;
    }

    Sim2D t;
    if (denom < 1e-6) return t;
    t.a = static_cast<float>(num_a / denom);
    t.b = static_cast<float>(num_b / denom);
    t.tx = dm.x - (t.a * sm.x - t.b * sm.y);
    t.ty = dm.y - (t.b * sm.x + t.a * sm.y);
    return t;
}

// Visits every pixel of the 112x112 aligned crop with its bilinear sample from gray
template <typename Fn>
void warp_to_reference(const std::vector<uint8_t>& gray, uint32_t w, uint32_t h, const Sim2D& sim,
                       Fn&& visit) {
    const float det = sim.a * sim.a + sim.b * sim.b;
    for (int v = 0; v < kRecSize; ++v) {
        for (int u = 0; u < kRecSize; ++u) {
            float dx = static_cast<float>(u) - sim.tx;
            float dy = static_cast<float>(v) - sim.ty;
            float sx = (sim.a * dx + sim.b * dy) / det;
            float sy = (-sim.b * dx + sim.a * dy) / det;
            visit(static_cast<size_t>(v) * kRecSize + u, sample_bilinear(gray, w, h, sx, sy));
        }
    }
}

}  // namespace

struct FaceEngine::Impl {
    Ort::Env env{ORT_LOGGING_LEVEL_ERROR, "irhello"};
    Ort::MemoryInfo mem_info =
        Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
    std::unique_ptr<Ort::Session> det_session;
    std::unique_ptr<Ort::Session> rec_session;
    std::string rec_in_name;
    std::string rec_out_name;
};

FaceEngine::FaceEngine() : impl_(std::make_unique<Impl>()) {}
FaceEngine::~FaceEngine() = default;

bool FaceEngine::init(const std::string& models_dir, int num_threads, std::string& err,
                      bool verify_integrity) {
    fs::path det_path = fs::path(models_dir) / kYuNetModelFile;
    fs::path rec_path = fs::path(models_dir) / kRecModelFile;

    if (!fs::exists(det_path)) {
        err = "Missing YuNet model: " + det_path.string();
        return false;
    }
    if (!fs::exists(rec_path)) {
        err = "Missing ArcFace ResNet50 model: " + rec_path.string();
        return false;
    }

    if (verify_integrity) {
        if (geteuid() == 0) {
            if (!verify_root_owned_secure(det_path.string(), false, false, err)) return false;
            if (!verify_root_owned_secure(rec_path.string(), false, false, err)) return false;
        }
        if (!verify_file_sha256(det_path.string(), kYuNetSha256, err)) return false;
        if (!verify_file_sha256(rec_path.string(), kRecModelSha256, err)) return false;
    }

    try {
        Ort::SessionOptions opts;
        opts.SetIntraOpNumThreads(std::max(1, num_threads));
        opts.SetInterOpNumThreads(1);
        opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);

        impl_->det_session = std::make_unique<Ort::Session>(impl_->env, det_path.c_str(), opts);
        impl_->rec_session = std::make_unique<Ort::Session>(impl_->env, rec_path.c_str(), opts);

        Ort::AllocatorWithDefaultOptions alloc;
        impl_->rec_in_name = impl_->rec_session->GetInputNameAllocated(0, alloc).get();
        impl_->rec_out_name = impl_->rec_session->GetOutputNameAllocated(0, alloc).get();
    } catch (const Ort::Exception& e) {
        err = std::string("ONNX Runtime init failed: ") + e.what();
        return false;
    }
    return true;
}

std::vector<FaceDetection> FaceEngine::detect(const Frame& frame, float score_threshold) const {
    std::vector<FaceDetection> results;
    if (!impl_->det_session || frame.gray.empty()) return results;

    std::vector<uint8_t> norm = normalize_ir_frame(frame);

    // Aspect-preserving scale to fit inside kDetInW x kDetInH (top-left aligned, zero padded)
    const float sx = static_cast<float>(kDetInW) / static_cast<float>(frame.width);
    const float sy = static_cast<float>(kDetInH) / static_cast<float>(frame.height);
    const float scale = std::min(sx, sy);
    const int resized_w = std::min(kDetInW, static_cast<int>(std::lround(frame.width * scale)));
    const int resized_h = std::min(kDetInH, static_cast<int>(std::lround(frame.height * scale)));

    const size_t plane = static_cast<size_t>(kDetInW) * kDetInH;
    std::vector<float> input_tensor(3 * plane, 0.0f);

    for (int y = 0; y < resized_h; ++y) {
        float src_y = (static_cast<float>(y) + 0.5f) / scale - 0.5f;
        for (int x = 0; x < resized_w; ++x) {
            float src_x = (static_cast<float>(x) + 0.5f) / scale - 0.5f;
            float val = sample_bilinear(norm, frame.width, frame.height, src_x, src_y);
            const size_t idx = static_cast<size_t>(y) * kDetInW + x;
            input_tensor[idx] = val;
            input_tensor[plane + idx] = val;
            input_tensor[2 * plane + idx] = val;
        }
    }

    const std::array<int64_t, 4> in_shape = {1, 3, kDetInH, kDetInW};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        impl_->mem_info, input_tensor.data(), input_tensor.size(),
        in_shape.data(), in_shape.size());

    static const char* kInNames[] = {"input"};
    static const char* kOutNames[] = {
        "cls_8", "cls_16", "cls_32",
        "obj_8", "obj_16", "obj_32",
        "bbox_8", "bbox_16", "bbox_32",
        "kps_8", "kps_16", "kps_32",
    };

    std::vector<Ort::Value> outputs;
    try {
        outputs = impl_->det_session->Run(
            Ort::RunOptions{nullptr}, kInNames, &in_val, 1, kOutNames, 12);
    } catch (const Ort::Exception&) {
        return results;
    }

    constexpr int kStrides[3] = {8, 16, 32};
    std::vector<FaceDetection> candidates;

    for (int si = 0; si < 3; ++si) {
        const int stride = kStrides[si];
        const int cols = kDetInW / stride;
        const int rows = kDetInH / stride;

        const float* cls = outputs[si].GetTensorData<float>();
        const float* obj = outputs[si + 3].GetTensorData<float>();
        const float* bbox = outputs[si + 6].GetTensorData<float>();
        const float* kps = outputs[si + 9].GetTensorData<float>();

        for (int r = 0; r < rows; ++r) {
            for (int c = 0; c < cols; ++c) {
                const int idx = r * cols + c;
                float c_score = std::clamp(cls[idx], 0.0f, 1.0f);
                float o_score = std::clamp(obj[idx], 0.0f, 1.0f);
                float score = std::sqrt(c_score * o_score);
                if (score < score_threshold) continue;

                float cx = (static_cast<float>(c) + bbox[idx * 4 + 0]) * stride;
                float cy = (static_cast<float>(r) + bbox[idx * 4 + 1]) * stride;
                float bw = std::exp(bbox[idx * 4 + 2]) * stride;
                float bh = std::exp(bbox[idx * 4 + 3]) * stride;

                FaceDetection det;
                det.x = (cx - bw * 0.5f) / scale;
                det.y = (cy - bh * 0.5f) / scale;
                det.w = bw / scale;
                det.h = bh / scale;
                det.score = score;
                for (int k = 0; k < 5; ++k) {
                    det.landmarks[k].x =
                        (static_cast<float>(c) + kps[idx * 10 + 2 * k + 0]) * stride / scale;
                    det.landmarks[k].y =
                        (static_cast<float>(r) + kps[idx * 10 + 2 * k + 1]) * stride / scale;
                }
                candidates.push_back(det);
            }
        }
    }

    // Greedy NMS
    std::sort(candidates.begin(), candidates.end(),
              [](const FaceDetection& a, const FaceDetection& b) { return a.score > b.score; });

    std::vector<bool> suppressed(candidates.size(), false);
    for (size_t i = 0; i < candidates.size(); ++i) {
        if (suppressed[i]) continue;
        results.push_back(candidates[i]);
        for (size_t j = i + 1; j < candidates.size(); ++j) {
            if (!suppressed[j] && iou(candidates[i], candidates[j]) > 0.3f) {
                suppressed[j] = true;
            }
        }
    }

    return results;
}

std::optional<Embedding> FaceEngine::extract_embedding(
    const Frame& frame, const FaceDetection& face,
    std::vector<uint8_t>* aligned_out) const {
    if (!impl_->rec_session || frame.gray.empty()) return std::nullopt;

    std::vector<uint8_t> norm = normalize_ir_frame(frame);
    Sim2D sim = estimate_similarity_2d(face.landmarks, kRefLandmarks);
    if (sim.a * sim.a + sim.b * sim.b < 1e-6f) return std::nullopt;

    const size_t plane = static_cast<size_t>(kRecSize) * kRecSize;
    std::vector<float> input_tensor(3 * plane);
    if (aligned_out) aligned_out->resize(plane);

    warp_to_reference(norm, frame.width, frame.height, sim, [&](size_t idx, float val) {
        // InsightFace ArcFace normalization: (x - 127.5) / 127.5 -> [-1, +1]
        float norm_val = (val - 127.5f) / 127.5f;
        input_tensor[idx] = norm_val;
        input_tensor[plane + idx] = norm_val;
        input_tensor[2 * plane + idx] = norm_val;
        if (aligned_out) (*aligned_out)[idx] = static_cast<uint8_t>(std::clamp(val, 0.0f, 255.0f));
    });

    const std::array<int64_t, 4> in_shape = {1, 3, kRecSize, kRecSize};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        impl_->mem_info, input_tensor.data(), input_tensor.size(),
        in_shape.data(), in_shape.size());

    const char* in_names[] = {impl_->rec_in_name.c_str()};
    const char* out_names[] = {impl_->rec_out_name.c_str()};

    std::vector<Ort::Value> outputs;
    try {
        outputs = impl_->rec_session->Run(
            Ort::RunOptions{nullptr}, in_names, &in_val, 1, out_names, 1);
    } catch (const Ort::Exception&) {
        return std::nullopt;
    }

    const float* feat = outputs[0].GetTensorData<float>();
    const size_t elem_count = outputs[0].GetTensorTypeAndShapeInfo().GetElementCount();
    Embedding emb{};
    if (elem_count != emb.size()) return std::nullopt;
    double norm2 = 0.0;
    for (size_t i = 0; i < emb.size(); ++i) {
        emb[i] = feat[i];
        norm2 += static_cast<double>(feat[i]) * feat[i];
    }
    if (norm2 < 1e-12) return std::nullopt;
    const float inv_norm = static_cast<float>(1.0 / std::sqrt(norm2));
    for (float& v : emb) v *= inv_norm;
    return emb;
}

std::vector<uint8_t> FaceEngine::align_raw(const Frame& frame, const FaceDetection& face) {
    std::vector<uint8_t> out;
    Sim2D sim = estimate_similarity_2d(face.landmarks, kRefLandmarks);
    if (frame.gray.empty() || sim.a * sim.a + sim.b * sim.b < 1e-6f) return out;
    out.resize(static_cast<size_t>(kRecSize) * kRecSize);
    warp_to_reference(frame.gray, frame.width, frame.height, sim, [&](size_t idx, float val) {
        out[idx] = static_cast<uint8_t>(std::clamp(val + 0.5f, 0.0f, 255.0f));
    });
    return out;
}

float FaceEngine::cosine_similarity(const Embedding& a, const Embedding& b) {
    double dot = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        dot += static_cast<double>(a[i]) * b[i];
    }
    return static_cast<float>(dot);
}

}  // namespace irhello
