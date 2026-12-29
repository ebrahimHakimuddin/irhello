#include "liveness.hpp"

#include <algorithm>
#include <cmath>

namespace irhello {

namespace {

double roi_mean(const Frame& f, float x0, float y0, float w, float h) {
    if (f.gray.empty() || f.width == 0 || f.height == 0) return 0.0;
    int ix0 = std::clamp(static_cast<int>(x0), 0, static_cast<int>(f.width) - 1);
    int iy0 = std::clamp(static_cast<int>(y0), 0, static_cast<int>(f.height) - 1);
    int ix1 = std::clamp(static_cast<int>(x0 + w), ix0 + 1, static_cast<int>(f.width));
    int iy1 = std::clamp(static_cast<int>(y0 + h), iy0 + 1, static_cast<int>(f.height));

    double sum = 0.0;
    size_t count = 0;
    for (int y = iy0; y < iy1; y += 2) {
        const size_t row = static_cast<size_t>(y) * f.width;
        for (int x = ix0; x < ix1; x += 2) {
            sum += f.gray[row + x];
            ++count;
        }
    }
    return count > 0 ? sum / static_cast<double>(count) : 0.0;
}

}  // namespace

Frame subtract_ir_ambient(const Frame& lit, const Frame& dark) {
    if (lit.width != dark.width || lit.height != dark.height ||
        lit.gray.size() != dark.gray.size()) {
        return lit;
    }
    Frame out;
    out.width = lit.width;
    out.height = lit.height;
    out.gray.resize(lit.gray.size());
    for (size_t i = 0; i < lit.gray.size(); ++i) {
        int d = static_cast<int>(lit.gray[i]) - static_cast<int>(dark.gray[i]);
        out.gray[i] = static_cast<uint8_t>(std::max(0, d));
    }
    out.stats = compute_frame_stats(out.gray);
    return out;
}

double compute_laplacian_variance(const std::vector<uint8_t>& aligned_112) {
    constexpr int S = 112;
    if (aligned_112.size() != S * S) return 0.0;

    // Evaluate central face region (x in [16..96), y in [16..96)) to avoid border padding
    double sum = 0.0;
    double sum2 = 0.0;
    size_t count = 0;

    for (int y = 16; y < S - 16; ++y) {
        for (int x = 16; x < S - 16; ++x) {
            int c = aligned_112[static_cast<size_t>(y) * S + x];
            int lap = -4 * c
                      + aligned_112[static_cast<size_t>(y - 1) * S + x]
                      + aligned_112[static_cast<size_t>(y + 1) * S + x]
                      + aligned_112[static_cast<size_t>(y) * S + (x - 1)]
                      + aligned_112[static_cast<size_t>(y) * S + (x + 1)];
            sum += lap;
            sum2 += static_cast<double>(lap) * lap;
            ++count;
        }
    }
    if (count == 0) return 0.0;
    double mean = sum / static_cast<double>(count);
    return std::max(0.0, (sum2 / static_cast<double>(count)) - mean * mean);
}

double compute_crop_mad(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size() || a.empty()) return -1.0;
    double sum = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        sum += std::abs(static_cast<int>(a[i]) - static_cast<int>(b[i]));
    }
    return sum / static_cast<double>(a.size());
}

LivenessReport evaluate_liveness(
    const Frame& lit_frame,
    const Frame* dark_pair,
    const std::vector<FaceDetection>& all_faces,
    const FaceDetection& primary_face,
    const std::vector<uint8_t>& aligned_112,
    const std::vector<uint8_t>& raw_aligned_112,
    const std::vector<uint8_t>* prev_raw_aligned_112,
    const Config& cfg) {
    LivenessReport rep;

    // 1. Face bounding box & landmark geometry checks
    if (primary_face.w < cfg.min_face_size || primary_face.h < cfg.min_face_size) {
        rep.reject_reason = "face too small/far";
        return rep;
    }

    const auto& lm = primary_face.landmarks;
    // lm[0]=right_eye (left side of image), lm[1]=left_eye, lm[2]=nose, lm[3]=r_mouth, lm[4]=l_mouth
    const double dx_eye = lm[1].x - lm[0].x;
    const double dy_eye = lm[1].y - lm[0].y;
    rep.eye_distance = std::hypot(dx_eye, dy_eye);
    if (dx_eye < cfg.min_eye_distance) {
        rep.reject_reason = "eye distance too small";
        return rep;
    }
    if (std::abs(dy_eye) > 0.35 * dx_eye) {
        rep.reject_reason = "head tilt too extreme";
        return rep;
    }
    const double eye_y = 0.5 * (lm[0].y + lm[1].y);
    const double mouth_y = 0.5 * (lm[3].y + lm[4].y);
    if (!(lm[2].y > eye_y + 0.15 * rep.eye_distance &&
          mouth_y > lm[2].y + 0.12 * rep.eye_distance)) {
        rep.reject_reason = "invalid facial geometry";
        return rep;
    }

    // 2. Anti-shoulder-surfing: reject if a second prominent face is in frame
    if (all_faces.size() > 1) {
        double primary_area = primary_face.w * primary_face.h;
        for (const auto& f : all_faces) {
            if (&f == &primary_face) continue;
            double area = f.w * f.h;
            if (area >= 0.65 * primary_area && f.score >= cfg.detect_threshold) {
                rep.reject_reason = "multiple prominent faces in frame";
                return rep;
            }
        }
    }

    // 3. Active IR flood pulse delta (lit frame vs adjacent dark/ambient frame)
    if (dark_pair != nullptr && !dark_pair->gray.empty()) {
        rep.has_dark_pair = true;
        double lit_roi = roi_mean(lit_frame, primary_face.x, primary_face.y,
                                  primary_face.w, primary_face.h);
        double dark_roi = roi_mean(*dark_pair, primary_face.x, primary_face.y,
                                   primary_face.w, primary_face.h);
        rep.ir_delta = lit_roi - dark_roi;
    }
    if (cfg.require_ir_pulse) {
        if (!rep.has_dark_pair) {
            rep.reject_reason = "awaiting active IR pulse pair";
            return rep;
        }
        if (rep.ir_delta < cfg.min_ir_pulse_delta) {
            rep.reject_reason = "active IR reflectance delta too low";
            return rep;
        }
    }

    // 4. Texture / sharpness & glossy-print specular-clipping check
    rep.sharpness = compute_laplacian_variance(aligned_112);
    if (rep.sharpness < cfg.min_sharpness) {
        rep.reject_reason = "IR face sharpness too low (possible spoof/blur)";
        return rep;
    }

    // Reject glossy/specular-flooded spoofs where >35% of central face is clipped at 255
    {
        constexpr int S = 112;
        size_t clipped = 0, total = 0;
        for (int y = 20; y < S - 20; ++y) {
            for (int x = 20; x < S - 20; ++x) {
                if (aligned_112[static_cast<size_t>(y) * S + x] >= 252) ++clipped;
                ++total;
            }
        }
        if (total > 0 && (static_cast<double>(clipped) / static_cast<double>(total)) > 0.35) {
            rep.reject_reason = "excessive IR specular saturation (possible glossy spoof)";
            return rep;
        }
    }

    // 4b. Eye regions must carry IR texture. Rejects covered eyes and flat prints; it does not
    //     tell open eyes from closed ones.
    // Right eye ~(38, 52), Left eye ~(74, 52) on 112x112 aligned crop
    {
        constexpr int S = 112;
        auto patch_stdev = [&](int cx, int cy, int rx, int ry) -> double {
            double s = 0.0, s2 = 0.0;
            size_t n = 0;
            for (int y = std::max(0, cy - ry); y <= std::min(S - 1, cy + ry); ++y) {
                for (int x = std::max(0, cx - rx); x <= std::min(S - 1, cx + rx); ++x) {
                    double v = aligned_112[static_cast<size_t>(y) * S + x];
                    s += v;
                    s2 += v * v;
                    ++n;
                }
            }
            if (n == 0) return 0.0;
            double m = s / static_cast<double>(n);
            return std::sqrt(std::max(0.0, s2 / static_cast<double>(n) - m * m));
        };
        double e1 = patch_stdev(38, 52, 10, 6);
        double e2 = patch_stdev(74, 52, 10, 6);
        rep.eye_contrast = std::min(e1, e2);
        if (rep.eye_contrast < cfg.min_eye_contrast) {
            rep.reject_reason = "eye-region IR contrast too low (covered eyes or flat print)";
            return rep;
        }
    }

    // 5. The face must have changed since the last accepted frame by more than sensor noise
    if (prev_raw_aligned_112 != nullptr) {
        rep.temporal_mad = compute_crop_mad(raw_aligned_112, *prev_raw_aligned_112);
        if (rep.temporal_mad < cfg.min_raw_temporal_mad) {
            rep.reject_reason = "static/replayed frame detected";
            return rep;
        }
    }

    rep.passed = true;
    return rep;
}

}  // namespace irhello
