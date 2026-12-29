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

double patch_stdev_112(const std::vector<uint8_t>& img, int cx, int cy, int rx, int ry) {
    constexpr int S = 112;
    if (img.size() != S * S) return 0.0;
    double s = 0.0, s2 = 0.0;
    size_t n = 0;
    for (int y = std::max(0, cy - ry); y <= std::min(S - 1, cy + ry); ++y) {
        for (int x = std::max(0, cx - rx); x <= std::min(S - 1, cx + rx); ++x) {
            double v = img[static_cast<size_t>(y) * S + x];
            s += v;
            s2 += v * v;
            ++n;
        }
    }
    if (n == 0) return 0.0;
    double m = s / static_cast<double>(n);
    return std::sqrt(std::max(0.0, s2 / static_cast<double>(n) - m * m));
}

double rect_mean_112(const std::vector<uint8_t>& img, int x0, int y0, int x1, int y1) {
    constexpr int S = 112;
    if (img.size() != S * S) return 0.0;
    double s = 0.0;
    size_t n = 0;
    for (int y = std::max(0, y0); y < std::min(S, y1); ++y) {
        for (int x = std::max(0, x0); x < std::min(S, x1); ++x) {
            s += img[static_cast<size_t>(y) * S + x];
            ++n;
        }
    }
    return n > 0 ? s / static_cast<double>(n) : 0.0;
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
    out.timestamp_us = lit.timestamp_us;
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

RgbLightState classify_rgb_lighting(const FrameStats& rgb_luma, const Frame* ir_dark,
                                    const Config& cfg) {
    // Flashlight / whiteout downgrade attempt
    if (rgb_luma.mean >= 240.0 || (rgb_luma.p95 >= 253 && rgb_luma.stdev < 8.0)) {
        return RgbLightState::Saturated;
    }
    // Tape-over-RGB-lens downgrade attempt: RGB is pitch-black while IR ambient shows room light
    const bool rgb_pitch_black =
        (rgb_luma.mean <= 3.5 && rgb_luma.max_val <= 20 && rgb_luma.stdev <= 3.0);
    if (rgb_pitch_black && ir_dark != nullptr && ir_dark->stats.mean > 8.0) {
        return RgbLightState::OccludedTaped;
    }
    if (rgb_luma.mean >= cfg.rgb_min_luma_mean && rgb_luma.stdev >= 5.0 && rgb_luma.p95 >= 24) {
        return RgbLightState::Usable;
    }
    return RgbLightState::DimDark;
}

bool verify_cross_sensor_geometry(const FaceDetection& ir_face, uint32_t ir_w, uint32_t ir_h,
                                  const FaceDetection& rgb_face, uint32_t rgb_w, uint32_t rgb_h,
                                  const std::vector<FaceDetection>& rgb_all_faces,
                                  const Config& cfg, std::string& reason) {
    if (ir_w == 0 || ir_h == 0 || rgb_w == 0 || rgb_h == 0 ||
        ir_face.w < 1.0f || ir_face.h < 1.0f || rgb_face.w < 1.0f || rgb_face.h < 1.0f) {
        reason = "invalid cross-sensor face geometry";
        return false;
    }

    // Anti-shoulder-surfing on RGB sensor as well
    if (rgb_all_faces.size() > 1) {
        const double primary_area = rgb_face.w * rgb_face.h;
        for (const auto& f : rgb_all_faces) {
            if (&f == &rgb_face) continue;
            if ((f.w * f.h) >= 0.65 * primary_area && f.score >= cfg.detect_threshold) {
                reason = "multiple prominent faces in RGB frame";
                return false;
            }
        }
    }

    const double wr = (rgb_face.w / static_cast<double>(rgb_w)) /
                      (ir_face.w / static_cast<double>(ir_w));
    const double hr = (rgb_face.h / static_cast<double>(rgb_h)) /
                      (ir_face.h / static_cast<double>(ir_h));
    if (wr < 0.55 || wr > 1.75 || hr < 0.55 || hr > 1.75) {
        reason = "RGB/IR face scale mismatch";
        return false;
    }

    const double ir_cx = (ir_face.x + ir_face.w * 0.5) / static_cast<double>(ir_w);
    const double ir_cy = (ir_face.y + ir_face.h * 0.5) / static_cast<double>(ir_h);
    const double rgb_cx = (rgb_face.x + rgb_face.w * 0.5) / static_cast<double>(rgb_w);
    const double rgb_cy = (rgb_face.y + rgb_face.h * 0.5) / static_cast<double>(rgb_h);
    if (std::abs(rgb_cx - ir_cx) > 0.24 || std::abs(rgb_cy - ir_cy) > 0.16) {
        reason = "RGB/IR face position mismatch";
        return false;
    }

    const double ir_roll = std::atan2(ir_face.landmarks[1].y - ir_face.landmarks[0].y,
                                      ir_face.landmarks[1].x - ir_face.landmarks[0].x);
    const double rgb_roll = std::atan2(rgb_face.landmarks[1].y - rgb_face.landmarks[0].y,
                                       rgb_face.landmarks[1].x - rgb_face.landmarks[0].x);
    if (std::abs(rgb_roll - ir_roll) > 0.25) {
        reason = "RGB/IR head roll mismatch";
        return false;
    }
    return true;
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
    const double mouth_w = std::hypot(lm[4].x - lm[3].x, lm[4].y - lm[3].y);
    if (mouth_w < 0.40 * rep.eye_distance || mouth_w > 1.35 * rep.eye_distance) {
        rep.reject_reason = "mouth geometry abnormal (possible occlusion)";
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
    if (raw_aligned_112.size() != 112 * 112) {
        rep.reject_reason = "raw alignment unavailable";
        return rep;
    }

    rep.sharpness = compute_laplacian_variance(aligned_112);
    if (rep.sharpness < cfg.min_sharpness) {
        rep.reject_reason = "IR face sharpness too low (possible spoof/blur)";
        return rep;
    }

    {
        constexpr int S = 112;
        size_t clipped = 0, total = 0;
        // Measure specular saturation on the RAW unstretched IR crop — normalize_ir_frame()
        // stretches [p05..p95] to [0..255], which legitimately clamps a bright face in a dark
        // room to 255 even when the physical IR sensor is nowhere near clipping.
        for (int y = 20; y < S - 20; ++y) {
            for (int x = 20; x < S - 20; ++x) {
                if (raw_aligned_112[static_cast<size_t>(y) * S + x] >= 252) ++clipped;
                ++total;
            }
        }
        if (total > 0 && (static_cast<double>(clipped) / static_cast<double>(total)) > 0.35) {
            rep.reject_reason = "excessive IR specular saturation (possible glossy spoof)";
            return rep;
        }
    }

    // 4b. Eye & mouth local IR contrast (rejects featureless/covered eye or mouth regions)
    {
        double e1 = patch_stdev_112(aligned_112, 38, 52, 10, 6);
        double e2 = patch_stdev_112(aligned_112, 74, 52, 10, 6);
        rep.eye_contrast = std::min(e1, e2);
        if (rep.eye_contrast < cfg.min_eye_contrast) {
            rep.reject_reason = "eye-region IR contrast too low";
            return rep;
        }
        rep.mouth_contrast = patch_stdev_112(aligned_112, 56, 92, 16, 10);
        if (rep.mouth_contrast < cfg.min_mouth_contrast) {
            rep.reject_reason = "mouth-region IR contrast too low (possible occlusion)";
            return rep;
        }
    }

    // 4c. Raw IR lower/upper face albedo balance (catches hand/mask over lower face via 1/d^2)
    if (raw_aligned_112.size() == 112 * 112) {
        double upper_mean = rect_mean_112(raw_aligned_112, 24, 24, 88, 46);
        double lower_mean = rect_mean_112(raw_aligned_112, 28, 78, 84, 104);
        if (upper_mean > 10.0) {
            rep.albedo_ratio = lower_mean / upper_mean;
            if (rep.albedo_ratio < 0.40 || rep.albedo_ratio > 1.45) {
                rep.reject_reason = "lower/upper IR reflectance abnormal (possible face occlusion)";
                return rep;
            }
        }
    }

    // 5. Anti-replay: raw pixel change across consecutive lit frames using identical landmarks
    if (prev_raw_aligned_112 != nullptr) {
        if (raw_aligned_112.size() != prev_raw_aligned_112->size()) {
            rep.reject_reason = "raw alignment unavailable";
            return rep;
        }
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
