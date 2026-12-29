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
constexpr int kSpoofSize = 80;
constexpr int kEyeW = 40;
constexpr int kEyeH = 24;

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

void sample_bilinear_bgr(const std::vector<uint8_t>& bgr, uint32_t w, uint32_t h,
                         float x, float y, float out_bgr[3]) {
    out_bgr[0] = out_bgr[1] = out_bgr[2] = 0.0f;
    if (w == 0 || h == 0 || bgr.size() < static_cast<size_t>(w) * h * 3) return;
    if (!std::isfinite(x) || !std::isfinite(y)) return;
    if (x < 0.0f || y < 0.0f || x >= static_cast<float>(w - 1) ||
        y >= static_cast<float>(h - 1)) {
        int ix = std::clamp(static_cast<int>(std::lround(x)), 0, static_cast<int>(w) - 1);
        int iy = std::clamp(static_cast<int>(std::lround(y)), 0, static_cast<int>(h) - 1);
        const size_t o = (static_cast<size_t>(iy) * w + ix) * 3;
        out_bgr[0] = bgr[o + 0];
        out_bgr[1] = bgr[o + 1];
        out_bgr[2] = bgr[o + 2];
        return;
    }
    int x0 = static_cast<int>(x);
    int y0 = static_cast<int>(y);
    float dx = x - static_cast<float>(x0);
    float dy = y - static_cast<float>(y0);

    const size_t r0 = (static_cast<size_t>(y0) * w + x0) * 3;
    const size_t r1 = r0 + static_cast<size_t>(w) * 3;
    for (int c = 0; c < 3; ++c) {
        float v00 = bgr[r0 + c];
        float v10 = bgr[r0 + 3 + c];
        float v01 = bgr[r1 + c];
        float v11 = bgr[r1 + 3 + c];
        float top = v00 + dx * (v10 - v00);
        float bot = v01 + dx * (v11 - v01);
        out_bgr[c] = top + dy * (bot - top);
    }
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

std::vector<FaceDetection> run_yunet_tensor(Ort::Session& det_session, Ort::MemoryInfo& mem_info,
                                            std::vector<float>& input_tensor, float scale,
                                            float score_threshold) {
    std::vector<FaceDetection> results;
    const std::array<int64_t, 4> in_shape = {1, 3, kDetInH, kDetInW};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        mem_info, input_tensor.data(), input_tensor.size(),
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
        outputs = det_session.Run(Ort::RunOptions{nullptr}, kInNames, &in_val, 1, kOutNames, 12);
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
                bool finite_ok = std::isfinite(det.x) && std::isfinite(det.y) &&
                                 std::isfinite(det.w) && std::isfinite(det.h) &&
                                 det.w > 0.0f && det.h > 0.0f && std::isfinite(det.score);
                for (int k = 0; k < 5; ++k) {
                    det.landmarks[k].x =
                        (static_cast<float>(c) + kps[idx * 10 + 2 * k + 0]) * stride / scale;
                    det.landmarks[k].y =
                        (static_cast<float>(r) + kps[idx * 10 + 2 * k + 1]) * stride / scale;
                    if (!std::isfinite(det.landmarks[k].x) || !std::isfinite(det.landmarks[k].y)) {
                        finite_ok = false;
                    }
                }
                if (finite_ok) candidates.push_back(det);
            }
        }
    }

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

std::optional<Embedding> run_arcface_tensor(Ort::Session& rec_session, Ort::MemoryInfo& mem_info,
                                            const std::string& in_name, const std::string& out_name,
                                            std::vector<float>& input_tensor) {
    const std::array<int64_t, 4> in_shape = {1, 3, kRecSize, kRecSize};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        mem_info, input_tensor.data(), input_tensor.size(),
        in_shape.data(), in_shape.size());

    const char* in_names[] = {in_name.c_str()};
    const char* out_names[] = {out_name.c_str()};

    std::vector<Ort::Value> outputs;
    try {
        outputs = rec_session.Run(Ort::RunOptions{nullptr}, in_names, &in_val, 1, out_names, 1);
    } catch (const Ort::Exception&) {
        return std::nullopt;
    }

    const float* feat = outputs[0].GetTensorData<float>();
    const size_t elem_count = outputs[0].GetTensorTypeAndShapeInfo().GetElementCount();
    Embedding emb{};
    if (elem_count != emb.size()) return std::nullopt;
    double norm2 = 0.0;
    for (size_t i = 0; i < emb.size(); ++i) {
        if (!std::isfinite(feat[i])) return std::nullopt;
        emb[i] = feat[i];
        norm2 += static_cast<double>(feat[i]) * feat[i];
    }
    if (norm2 < 1e-12) return std::nullopt;
    const float inv_norm = static_cast<float>(1.0 / std::sqrt(norm2));
    for (float& v : emb) v *= inv_norm;
    return emb;
}

}  // namespace

struct FaceEngine::Impl {
    Ort::Env env{ORT_LOGGING_LEVEL_ERROR, "irhello"};
    Ort::MemoryInfo mem_info =
        Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
    std::unique_ptr<Ort::Session> det_session;
    std::unique_ptr<Ort::Session> rec_session;
    std::unique_ptr<Ort::Session> spoof_session;
    std::unique_ptr<Ort::Session> eye_session;
    std::string rec_in_name;
    std::string rec_out_name;
    std::string spoof_in_name;
    std::string spoof_out_name;
    std::string eye_in_name;
    std::string eye_out_name;
};

FaceEngine::FaceEngine() : impl_(std::make_unique<Impl>()) {}
FaceEngine::~FaceEngine() = default;

bool FaceEngine::init(const std::string& models_dir, int num_threads, std::string& err,
                      bool verify_integrity) {
    fs::path det_path = fs::path(models_dir) / kYuNetModelFile;
    fs::path rec_path = fs::path(models_dir) / kRecModelFile;
    fs::path spoof_path = fs::path(models_dir) / kAntiSpoofModelFile;
    fs::path eye_path = fs::path(models_dir) / kEyeModelFile;

    auto require_model = [&](const fs::path& p, const char* label, const char* sha) -> bool {
        if (!fs::exists(p)) {
            err = std::string("Missing ") + label + " model: " + p.string();
            return false;
        }
        if (verify_integrity) {
            if (geteuid() == 0 && !verify_root_owned_secure(p.string(), false, false, err)) {
                return false;
            }
            if (!verify_file_sha256(p.string(), sha, err)) return false;
        }
        return true;
    };

    if (!require_model(det_path, "YuNet", kYuNetSha256)) return false;
    if (!require_model(rec_path, "ArcFace ResNet50", kRecModelSha256)) return false;
    if (!require_model(spoof_path, "MiniFASNet-V2 anti-spoof", kAntiSpoofSha256)) return false;
    if (!require_model(eye_path, "OCEC-S eye-openness", kEyeSha256)) return false;

    try {
        Ort::SessionOptions opts;
        opts.SetIntraOpNumThreads(std::max(1, num_threads));
        opts.SetInterOpNumThreads(1);
        opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);

        // Keep RSS lean on the two small auxiliary CNNs (MiniFASNet-V2 + OCEC-S)
        Ort::SessionOptions small_opts;
        small_opts.SetIntraOpNumThreads(std::clamp(num_threads, 1, 2));
        small_opts.SetInterOpNumThreads(1);
        small_opts.DisableCpuMemArena();
        small_opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);

        impl_->det_session = std::make_unique<Ort::Session>(impl_->env, det_path.c_str(), opts);
        impl_->rec_session = std::make_unique<Ort::Session>(impl_->env, rec_path.c_str(), opts);
        impl_->spoof_session =
            std::make_unique<Ort::Session>(impl_->env, spoof_path.c_str(), small_opts);
        impl_->eye_session =
            std::make_unique<Ort::Session>(impl_->env, eye_path.c_str(), small_opts);

        Ort::AllocatorWithDefaultOptions alloc;
        impl_->rec_in_name = impl_->rec_session->GetInputNameAllocated(0, alloc).get();
        impl_->rec_out_name = impl_->rec_session->GetOutputNameAllocated(0, alloc).get();
        impl_->spoof_in_name = impl_->spoof_session->GetInputNameAllocated(0, alloc).get();
        impl_->spoof_out_name = impl_->spoof_session->GetOutputNameAllocated(0, alloc).get();
        impl_->eye_in_name = impl_->eye_session->GetInputNameAllocated(0, alloc).get();
        impl_->eye_out_name = impl_->eye_session->GetOutputNameAllocated(0, alloc).get();
    } catch (const Ort::Exception& e) {
        err = std::string("ONNX Runtime init failed: ") + e.what();
        return false;
    }
    return true;
}

std::vector<FaceDetection> FaceEngine::detect(const Frame& frame, float score_threshold) const {
    if (!impl_->det_session || frame.gray.empty() || frame.width == 0 || frame.height == 0) {
        return {};
    }

    std::vector<uint8_t> norm = normalize_ir_frame(frame);
    const float sx = static_cast<float>(kDetInW) / static_cast<float>(frame.width);
    const float sy = static_cast<float>(kDetInH) / static_cast<float>(frame.height);
    const float scale = std::min(sx, sy);
    const size_t plane = static_cast<size_t>(kDetInW) * kDetInH;
    std::vector<float> input_tensor(3 * plane, 0.0f);

    if (frame.width == static_cast<uint32_t>(kDetInW) &&
        frame.height <= static_cast<uint32_t>(kDetInH)) {
        // 1:1 fast path for native 640x480 frames
        const size_t n = static_cast<size_t>(frame.width) * frame.height;
        for (size_t i = 0; i < n; ++i) {
            float val = static_cast<float>(norm[i]);
            input_tensor[i] = val;
            input_tensor[plane + i] = val;
            input_tensor[2 * plane + i] = val;
        }
    } else {
        const int resized_w = std::min(kDetInW, static_cast<int>(std::lround(frame.width * scale)));
        const int resized_h = std::min(kDetInH, static_cast<int>(std::lround(frame.height * scale)));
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
    }

    return run_yunet_tensor(*impl_->det_session, impl_->mem_info, input_tensor, scale,
                            score_threshold);
}

std::vector<FaceDetection> FaceEngine::detect_bgr(const RgbFrame& frame,
                                                  float score_threshold) const {
    if (!impl_->det_session || frame.bgr.empty() || frame.width == 0 || frame.height == 0) {
        return {};
    }

    const float sx = static_cast<float>(kDetInW) / static_cast<float>(frame.width);
    const float sy = static_cast<float>(kDetInH) / static_cast<float>(frame.height);
    const float scale = std::min(sx, sy);
    const size_t plane = static_cast<size_t>(kDetInW) * kDetInH;
    std::vector<float> input_tensor(3 * plane, 0.0f);

    if (frame.width == static_cast<uint32_t>(kDetInW) &&
        frame.height <= static_cast<uint32_t>(kDetInH)) {
        // YuNet expects BGR NCHW float32 in [0..255]
        const size_t n = static_cast<size_t>(frame.width) * frame.height;
        for (size_t i = 0; i < n; ++i) {
            input_tensor[i] = static_cast<float>(frame.bgr[i * 3 + 0]);
            input_tensor[plane + i] = static_cast<float>(frame.bgr[i * 3 + 1]);
            input_tensor[2 * plane + i] = static_cast<float>(frame.bgr[i * 3 + 2]);
        }
    } else {
        const int resized_w = std::min(kDetInW, static_cast<int>(std::lround(frame.width * scale)));
        const int resized_h = std::min(kDetInH, static_cast<int>(std::lround(frame.height * scale)));
        for (int y = 0; y < resized_h; ++y) {
            float src_y = (static_cast<float>(y) + 0.5f) / scale - 0.5f;
            for (int x = 0; x < resized_w; ++x) {
                float src_x = (static_cast<float>(x) + 0.5f) / scale - 0.5f;
                float pix[3];
                sample_bilinear_bgr(frame.bgr, frame.width, frame.height, src_x, src_y, pix);
                const size_t idx = static_cast<size_t>(y) * kDetInW + x;
                input_tensor[idx] = pix[0];
                input_tensor[plane + idx] = pix[1];
                input_tensor[2 * plane + idx] = pix[2];
            }
        }
    }

    return run_yunet_tensor(*impl_->det_session, impl_->mem_info, input_tensor, scale,
                            score_threshold);
}

std::vector<uint8_t> FaceEngine::align_normalized(const Frame& frame,
                                                  const FaceDetection& face) const {
    std::vector<uint8_t> out;
    if (frame.gray.empty()) return out;
    Sim2D sim = estimate_similarity_2d(face.landmarks, kRefLandmarks);
    if (sim.a * sim.a + sim.b * sim.b < 1e-6f) return out;
    std::vector<uint8_t> norm = normalize_ir_frame(frame);
    out.resize(static_cast<size_t>(kRecSize) * kRecSize);
    warp_to_reference(norm, frame.width, frame.height, sim, [&](size_t idx, float val) {
        out[idx] = static_cast<uint8_t>(std::clamp(val, 0.0f, 255.0f));
    });
    return out;
}

std::optional<Embedding> FaceEngine::embed_aligned(const std::vector<uint8_t>& aligned_112) const {
    const size_t plane = static_cast<size_t>(kRecSize) * kRecSize;
    if (!impl_->rec_session || aligned_112.size() != plane) return std::nullopt;
    std::vector<float> input_tensor(3 * plane);
    for (size_t i = 0; i < plane; ++i) {
        float nv = (static_cast<float>(aligned_112[i]) - 127.5f) / 127.5f;
        input_tensor[i] = nv;
        input_tensor[plane + i] = nv;
        input_tensor[2 * plane + i] = nv;
    }
    return run_arcface_tensor(*impl_->rec_session, impl_->mem_info,
                              impl_->rec_in_name, impl_->rec_out_name, input_tensor);
}

std::optional<Embedding> FaceEngine::extract_embedding(
    const Frame& frame, const FaceDetection& face,
    std::vector<uint8_t>* aligned_out) const {
    auto aligned = align_normalized(frame, face);
    if (aligned.empty()) return std::nullopt;
    if (aligned_out) *aligned_out = aligned;
    return embed_aligned(aligned);
}

std::optional<Embedding> FaceEngine::extract_embedding_bgr(const RgbFrame& frame,
                                                           const FaceDetection& face) const {
    if (!impl_->rec_session || frame.bgr.empty()) return std::nullopt;
    Sim2D sim = estimate_similarity_2d(face.landmarks, kRefLandmarks);
    const float det = sim.a * sim.a + sim.b * sim.b;
    if (det < 1e-6f) return std::nullopt;

    const size_t plane = static_cast<size_t>(kRecSize) * kRecSize;
    std::vector<float> input_tensor(3 * plane);
    for (int v = 0; v < kRecSize; ++v) {
        for (int u = 0; u < kRecSize; ++u) {
            float dx = static_cast<float>(u) - sim.tx;
            float dy = static_cast<float>(v) - sim.ty;
            float sx = (sim.a * dx + sim.b * dy) / det;
            float sy = (-sim.b * dx + sim.a * dy) / det;
            float pix[3];
            sample_bilinear_bgr(frame.bgr, frame.width, frame.height, sx, sy, pix);
            const size_t idx = static_cast<size_t>(v) * kRecSize + u;
            // InsightFace ArcFace expects RGB channel order in [-1, +1]
            input_tensor[idx] = (pix[2] - 127.5f) / 127.5f;
            input_tensor[plane + idx] = (pix[1] - 127.5f) / 127.5f;
            input_tensor[2 * plane + idx] = (pix[0] - 127.5f) / 127.5f;
        }
    }
    return run_arcface_tensor(*impl_->rec_session, impl_->mem_info,
                              impl_->rec_in_name, impl_->rec_out_name, input_tensor);
}

EyeOpenResult FaceEngine::classify_eyes_ir(const Frame& proc, const FaceDetection& face) const {
    EyeOpenResult out;
    if (!impl_->eye_session || proc.gray.empty()) return out;

    const auto& lm = face.landmarks;
    const float dx = lm[1].x - lm[0].x;
    const float dy = lm[1].y - lm[0].y;
    const float iod = std::hypot(dx, dy);
    if (!std::isfinite(iod) || iod < 16.0f) return out;

    const float cos_t = dx / iod;
    const float sin_t = dy / iod;
    const float ew = 0.56f * iod;
    const float eh = ew * (static_cast<float>(kEyeH) / static_cast<float>(kEyeW));

    const size_t plane = static_cast<size_t>(kEyeH) * kEyeW;
    const size_t one_img = 3 * plane;
    std::vector<float> batch(2 * one_img, 0.0f);
    std::vector<float> raw_crop(plane, 0.0f);

    // Pack [0] = right eye (lm[0]), [1] = left eye (lm[1]) as [2, 3, 24, 40] float32 in [0, 1].
    // Scale each raw eye crop by its peak brightness only (lo = 0): corrects side-mounted IR LED
    // illumination asymmetry without min-max stretching faint lash lines on closed eyes.
    for (int e = 0; e < 2; ++e) {
        const float cx = lm[e].x;
        const float cy = lm[e].y;
        float hi = 0.0f;
        for (int y = 0; y < kEyeH; ++y) {
            const float ly = ((static_cast<float>(y) + 0.5f) / kEyeH - 0.5f) * eh;
            for (int x = 0; x < kEyeW; ++x) {
                const float lx = ((static_cast<float>(x) + 0.5f) / kEyeW - 0.5f) * ew;
                const float sx = cx + lx * cos_t - ly * sin_t;
                const float sy = cy + lx * sin_t + ly * cos_t;
                const float v = sample_bilinear(proc.gray, proc.width, proc.height, sx, sy);
                raw_crop[static_cast<size_t>(y) * kEyeW + x] = v;
                hi = std::max(hi, v);
            }
        }
        const float span = std::max(hi, 24.0f);
        const size_t base = static_cast<size_t>(e) * one_img;
        for (size_t idx = 0; idx < plane; ++idx) {
            const float val = std::clamp(raw_crop[idx] / span, 0.0f, 1.0f);
            batch[base + idx] = val;
            batch[base + plane + idx] = val;
            batch[base + 2 * plane + idx] = val;
        }
    }

    const std::array<int64_t, 4> in_shape = {2, 3, kEyeH, kEyeW};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        impl_->mem_info, batch.data(), batch.size(), in_shape.data(), in_shape.size());

    const char* in_names[] = {impl_->eye_in_name.c_str()};
    const char* out_names[] = {impl_->eye_out_name.c_str()};
    try {
        auto outputs = impl_->eye_session->Run(Ort::RunOptions{nullptr},
                                               in_names, &in_val, 1, out_names, 1);
        const float* probs = outputs[0].GetTensorData<float>();
        const size_t n = outputs[0].GetTensorTypeAndShapeInfo().GetElementCount();
        if (n >= 2 && std::isfinite(probs[0]) && std::isfinite(probs[1])) {
            out.right_prob = std::clamp(probs[0], 0.0f, 1.0f);
            out.left_prob = std::clamp(probs[1], 0.0f, 1.0f);
            out.ok = true;
        }
    } catch (const Ort::Exception&) {
        return out;
    }
    return out;
}

EyeOpenResult FaceEngine::classify_eyes_bgr(const RgbFrame& rgb,
                                            const FaceDetection& rgb_face) const {
    EyeOpenResult out;
    if (!impl_->eye_session || rgb.bgr.empty() || rgb.width < 2 || rgb.height < 2) return out;

    const auto& lm = rgb_face.landmarks;
    const float dx = lm[1].x - lm[0].x;
    const float dy = lm[1].y - lm[0].y;
    const float iod = std::hypot(dx, dy);
    if (!std::isfinite(iod) || iod < 16.0f) return out;

    const float cos_t = dx / iod;
    const float sin_t = dy / iod;
    const float ew = 0.56f * iod;
    const float eh = ew * (static_cast<float>(kEyeH) / static_cast<float>(kEyeW));

    const size_t plane = static_cast<size_t>(kEyeH) * kEyeW;
    const size_t one_img = 3 * plane;
    std::vector<float> batch(2 * one_img, 0.0f);

    // Pack [0] = right eye (lm[0]), [1] = left eye (lm[1]) as [2, 3, 24, 40] BGR float32 in [0, 1]
    for (int e = 0; e < 2; ++e) {
        const float cx = lm[e].x;
        const float cy = lm[e].y;
        const size_t base = static_cast<size_t>(e) * one_img;
        for (int y = 0; y < kEyeH; ++y) {
            const float ly = ((static_cast<float>(y) + 0.5f) / kEyeH - 0.5f) * eh;
            for (int x = 0; x < kEyeW; ++x) {
                const float lx = ((static_cast<float>(x) + 0.5f) / kEyeW - 0.5f) * ew;
                const float sx = cx + lx * cos_t - ly * sin_t;
                const float sy = cy + lx * sin_t + ly * cos_t;
                float pix[3];
                sample_bilinear_bgr(rgb.bgr, rgb.width, rgb.height, sx, sy, pix);
                const size_t idx = static_cast<size_t>(y) * kEyeW + x;
                batch[base + idx] = pix[0] / 255.0f;
                batch[base + plane + idx] = pix[1] / 255.0f;
                batch[base + 2 * plane + idx] = pix[2] / 255.0f;
            }
        }
    }

    const std::array<int64_t, 4> in_shape = {2, 3, kEyeH, kEyeW};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        impl_->mem_info, batch.data(), batch.size(), in_shape.data(), in_shape.size());

    const char* in_names[] = {impl_->eye_in_name.c_str()};
    const char* out_names[] = {impl_->eye_out_name.c_str()};
    try {
        auto outputs = impl_->eye_session->Run(Ort::RunOptions{nullptr},
                                               in_names, &in_val, 1, out_names, 1);
        const float* probs = outputs[0].GetTensorData<float>();
        const size_t n = outputs[0].GetTensorTypeAndShapeInfo().GetElementCount();
        if (n >= 2 && std::isfinite(probs[0]) && std::isfinite(probs[1])) {
            out.right_prob = std::clamp(probs[0], 0.0f, 1.0f);
            out.left_prob = std::clamp(probs[1], 0.0f, 1.0f);
            out.ok = true;
        }
    } catch (const Ort::Exception&) {
        return out;
    }
    return out;
}

AntiSpoofResult FaceEngine::classify_antispoof_rgb(const RgbFrame& rgb,
                                                   const FaceDetection& rgb_face) const {
    AntiSpoofResult out;
    if (!impl_->spoof_session || rgb.bgr.empty() || rgb.width < 2 || rgb.height < 2) return out;
    if (!std::isfinite(rgb_face.w) || !std::isfinite(rgb_face.h) ||
        rgb_face.w < 8.0f || rgb_face.h < 8.0f) {
        return out;
    }

    // Exact Minivision 2.7x context crop centered on face bbox, shifted inside frame bounds
    const float src_w = static_cast<float>(rgb.width);
    const float src_h = static_cast<float>(rgb.height);
    const float scale = std::min({(src_h - 1.0f) / rgb_face.h, (src_w - 1.0f) / rgb_face.w, 2.7f});
    const float new_w = rgb_face.w * scale;
    const float new_h = rgb_face.h * scale;
    const float cx = rgb_face.x + rgb_face.w * 0.5f;
    const float cy = rgb_face.y + rgb_face.h * 0.5f;

    float x1 = cx - new_w * 0.5f;
    float y1 = cy - new_h * 0.5f;
    float x2 = cx + new_w * 0.5f;
    float y2 = cy + new_h * 0.5f;
    if (x1 < 0.0f) { x2 -= x1; x1 = 0.0f; }
    if (y1 < 0.0f) { y2 -= y1; y1 = 0.0f; }
    if (x2 > src_w - 1.0f) { x1 -= (x2 - (src_w - 1.0f)); x2 = src_w - 1.0f; }
    if (y2 > src_h - 1.0f) { y1 -= (y2 - (src_h - 1.0f)); y2 = src_h - 1.0f; }
    x1 = std::max(0.0f, x1);
    y1 = std::max(0.0f, y1);
    const float crop_w = std::max(1.0f, x2 - x1);
    const float crop_h = std::max(1.0f, y2 - y1);

    // MiniFASNetV2 expects [1, 3, 80, 80] BGR float32 in [0.0, 255.0]
    const size_t plane = static_cast<size_t>(kSpoofSize) * kSpoofSize;
    std::vector<float> input_tensor(3 * plane);
    for (int y = 0; y < kSpoofSize; ++y) {
        const float sy = y1 + (static_cast<float>(y) + 0.5f) * crop_h / kSpoofSize;
        for (int x = 0; x < kSpoofSize; ++x) {
            const float sx = x1 + (static_cast<float>(x) + 0.5f) * crop_w / kSpoofSize;
            float pix[3];
            sample_bilinear_bgr(rgb.bgr, rgb.width, rgb.height, sx, sy, pix);
            const size_t idx = static_cast<size_t>(y) * kSpoofSize + x;
            input_tensor[idx] = pix[0];
            input_tensor[plane + idx] = pix[1];
            input_tensor[2 * plane + idx] = pix[2];
        }
    }

    const std::array<int64_t, 4> in_shape = {1, 3, kSpoofSize, kSpoofSize};
    Ort::Value in_val = Ort::Value::CreateTensor<float>(
        impl_->mem_info, input_tensor.data(), input_tensor.size(),
        in_shape.data(), in_shape.size());

    const char* in_names[] = {impl_->spoof_in_name.c_str()};
    const char* out_names[] = {impl_->spoof_out_name.c_str()};
    try {
        auto outputs = impl_->spoof_session->Run(Ort::RunOptions{nullptr},
                                                 in_names, &in_val, 1, out_names, 1);
        const float* logits = outputs[0].GetTensorData<float>();
        const size_t n = outputs[0].GetTensorTypeAndShapeInfo().GetElementCount();
        if (n >= 3 && std::isfinite(logits[0]) && std::isfinite(logits[1]) &&
            std::isfinite(logits[2])) {
            float m = std::max({logits[0], logits[1], logits[2]});
            float e0 = std::exp(logits[0] - m);
            float e1 = std::exp(logits[1] - m);
            float e2 = std::exp(logits[2] - m);
            float sum = e0 + e1 + e2;
            if (sum > 0.0f) {
                out.print_prob = e0 / sum;
                out.live_prob = e1 / sum;   // Class 1 = Real
                out.replay_prob = e2 / sum;
                out.ok = true;
            }
        }
    } catch (const Ort::Exception&) {
        return out;
    }
    return out;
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
