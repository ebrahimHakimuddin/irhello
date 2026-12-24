#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "config.hpp"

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
    std::vector<uint8_t> gray;  // width * height, 8-bit greyscale
    FrameStats stats;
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
    static bool is_ssh_session();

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
    uint32_t width() const { return width_; }
    uint32_t height() const { return height_; }
    uint32_t pixel_format() const { return pixfmt_; }

private:
    struct MmapBuffer {
        void* start = nullptr;
        size_t length = 0;
    };

    int fd_ = -1;
    std::string dev_path_;
    std::string card_name_;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    uint32_t pixfmt_ = 0;
    bool streaming_ = false;
    std::vector<MmapBuffer> buffers_;
};

FrameStats compute_frame_stats(const std::vector<uint8_t>& gray);
bool save_pgm(const std::string& path, const Frame& frame, std::string& err);
std::vector<uint8_t> normalize_ir_frame(const Frame& frame);

}  // namespace irhello
