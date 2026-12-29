#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "config.hpp"
#include "security.hpp"

namespace irhello {

struct FrameStats {
    uint8_t min_val = 255;
    uint8_t max_val = 0;
    double mean = 0.0;
    double stdev = 0.0;
    uint8_t p05 = 0;
    uint8_t p95 = 0;
};

struct Frame {
    uint32_t width = 0;
    uint32_t height = 0;
    int64_t timestamp_us = 0;   // CLOCK_MONOTONIC timestamp from v4l2_buffer
    std::vector<uint8_t> gray;  // width * height, 8-bit greyscale
    FrameStats stats;
};

struct RgbFrame {
    uint32_t width = 0;
    uint32_t height = 0;
    int64_t timestamp_us = 0;  // CLOCK_MONOTONIC timestamp from v4l2_buffer
    std::vector<uint8_t> bgr;  // width * height * 3 (BGR24)
    FrameStats luma_stats;     // computed from YUYV Y-bytes
};

struct XuControlInfo {
    uint8_t unit = 0;
    uint8_t selector = 0;
    uint16_t length = 0;
    uint8_t info = 0;
    std::vector<uint8_t> cur;
    std::vector<uint8_t> min_v;
    std::vector<uint8_t> max_v;
    std::vector<uint8_t> def_v;
};

// Shared RAII V4L2 mmap capture primitive used by both IrCamera and RgbCamera
class V4l2Stream {
public:
    V4l2Stream() = default;
    ~V4l2Stream();

    V4l2Stream(const V4l2Stream&) = delete;
    V4l2Stream& operator=(const V4l2Stream&) = delete;

    bool start(int fd, uint32_t num_buffers, std::string& err, bool* out_busy = nullptr);
    void stop();
    bool is_streaming() const { return streaming_; }

    // Blocks up to timeout_ms for next frame; invokes fn(data, bytesused, timestamp_us) before QBUF
    bool dequeue_one(int timeout_ms,
                     const std::function<void(const uint8_t*, size_t, int64_t)>& fn,
                     std::string& err);

    // Drains all immediately ready frames non-blockingly and keeps only the newest; falls back
    // to polling up to max_wait_ms if no frame is queued yet.
    bool dequeue_latest(int max_wait_ms,
                        const std::function<void(const uint8_t*, size_t, int64_t)>& fn,
                        std::string& err);

    // Discards any queued ready frames non-blockingly so V4L2 buffers never go stale
    void drain_pending();

private:
    struct MmapBuffer {
        void* start = nullptr;
        size_t length = 0;
    };

    int fd_ = -1;
    bool streaming_ = false;
    std::vector<MmapBuffer> buffers_;
};

class IrCamera {
public:
    IrCamera() = default;
    ~IrCamera();

    IrCamera(const IrCamera&) = delete;
    IrCamera& operator=(const IrCamera&) = delete;

    bool open(const Config& cfg, std::string& err);
    void close();

    // Returns privacy shutter state: true = shutter CLOSED, false = open, nullopt = unsupported
    std::optional<bool> is_privacy_shutter_closed() const;

    // Static hardware checks
    static bool is_lid_closed();

    // UVC Extension Unit helpers
    bool xu_set_cur(uint8_t unit, uint8_t selector, const std::vector<uint8_t>& payload,
                    std::string& err) const;
    std::optional<XuControlInfo> xu_inspect(uint8_t unit, uint8_t selector) const;

    // Capture lifecycle
    bool start_streaming(std::string& err);
    void stop_streaming();
    bool grab_frame(Frame& out, int timeout_ms, std::string& err);

    const std::string& device_path() const { return dev_path_; }
    const std::string& card_name() const { return card_name_; }
    const UvcHardwareId& hardware_id() const { return hw_id_; }
    uint32_t width() const { return width_; }
    uint32_t height() const { return height_; }
    uint32_t pixel_format() const { return pixfmt_; }

private:
    int fd_ = -1;
    std::string dev_path_;
    std::string card_name_;
    UvcHardwareId hw_id_;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    uint32_t pixfmt_ = 0;
    V4l2Stream stream_;
};

class RgbCamera {
public:
    RgbCamera() = default;
    ~RgbCamera();

    RgbCamera(const RgbCamera&) = delete;
    RgbCamera& operator=(const RgbCamera&) = delete;

    // Opens the companion built-in YUYV RGB sensor and verifies it shares ir_hw's USB parent device.
    // Sets out_busy=true if another application (e.g. Zoom/OBS) currently holds the RGB sensor.
    bool open(const Config& cfg, const UvcHardwareId& ir_hw, std::string& err,
              bool* out_busy = nullptr);
    void close();

    bool start_streaming(std::string& err, bool* out_busy = nullptr);
    void stop_streaming();
    bool is_open() const { return fd_ >= 0; }
    bool grab_latest(RgbFrame& out, int max_wait_ms, std::string& err);
    void drain();

    const std::string& device_path() const { return dev_path_; }
    uint32_t width() const { return width_; }
    uint32_t height() const { return height_; }

private:
    int fd_ = -1;
    std::string dev_path_;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    V4l2Stream stream_;
};

FrameStats compute_frame_stats(const std::vector<uint8_t>& gray);
bool save_pgm(const std::string& path, const Frame& frame, std::string& err);
std::vector<uint8_t> normalize_ir_frame(const Frame& frame);

}  // namespace irhello
