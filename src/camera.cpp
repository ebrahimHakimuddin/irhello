#include "camera.hpp"
#include "security.hpp"

#include <errno.h>
#include <fcntl.h>
#include <linux/usb/video.h>
#include <linux/uvcvideo.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace irhello {

namespace {

int xioctl(int fd, unsigned long req, void* arg) {
    int r;
    do {
        r = ioctl(fd, req, arg);
    } while (r == -1 && errno == EINTR);
    return r;
}

}  // namespace

IrCamera::~IrCamera() {
    close();
}

bool IrCamera::is_lid_closed() {
    const fs::path lid_root("/proc/acpi/button/lid");
    if (!fs::exists(lid_root)) return false;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(lid_root, ec)) {
        std::ifstream f(entry.path() / "state");
        if (!f.is_open()) continue;
        std::string line;
        while (std::getline(f, line)) {
            if (line.find("closed") != std::string::npos) {
                return true;
            }
        }
    }
    return false;
}

bool IrCamera::is_ssh_session() {
    return std::getenv("SSH_CONNECTION") != nullptr ||
           std::getenv("SSH_CLIENT") != nullptr ||
           std::getenv("SSH_TTY") != nullptr;
}

bool IrCamera::open(const Config& cfg, std::string& err) {
    close();

    dev_path_ = cfg.resolve_device_path();
    fd_ = ::open(dev_path_.c_str(), O_RDWR | O_NONBLOCK);
    if (fd_ < 0) {
        err = "Failed to open " + dev_path_ + ": " + std::strerror(errno);
        return false;
    }

    if (cfg.verify_hardware) {
        if (!verify_uvc_hardware_fd(fd_, cfg.pinned_usb_vid, cfg.pinned_usb_pid,
                                    cfg.require_fixed_usb, err)) {
            close();
            return false;
        }
    }

    v4l2_capability cap{};
    if (xioctl(fd_, VIDIOC_QUERYCAP, &cap) < 0) {
        err = "VIDIOC_QUERYCAP failed on " + dev_path_ + ": " + std::strerror(errno);
        close();
        return false;
    }

    uint32_t caps = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ? cap.device_caps : cap.capabilities;
    if (!(caps & V4L2_CAP_VIDEO_CAPTURE) || !(caps & V4L2_CAP_STREAMING)) {
        err = dev_path_ + " does not support V4L2 streaming video capture";
        close();
        return false;
    }

    card_name_ = reinterpret_cast<const char*>(cap.card);

    // Check available formats; prefer GREY (8-bit IR) or Y16 (16-bit IR)
    uint32_t chosen_fmt = 0;
    v4l2_fmtdesc fmtdesc{};
    fmtdesc.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    for (fmtdesc.index = 0; xioctl(fd_, VIDIOC_ENUM_FMT, &fmtdesc) == 0; ++fmtdesc.index) {
        if (fmtdesc.pixelformat == V4L2_PIX_FMT_GREY) {
            chosen_fmt = V4L2_PIX_FMT_GREY;
            break;
        }
        if (fmtdesc.pixelformat == V4L2_PIX_FMT_Y16 && chosen_fmt == 0) {
            chosen_fmt = V4L2_PIX_FMT_Y16;
        }
    }

    if (chosen_fmt == 0) {
        if (cfg.ir_only) {
            err = dev_path_ + " does not expose an IR greyscale format (GREY/Y16)";
            close();
            return false;
        }
        chosen_fmt = V4L2_PIX_FMT_YUYV;
    }

    v4l2_format fmt{};
    fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    fmt.fmt.pix.width = cfg.width;
    fmt.fmt.pix.height = cfg.height;
    fmt.fmt.pix.pixelformat = chosen_fmt;
    fmt.fmt.pix.field = V4L2_FIELD_ANY;

    if (xioctl(fd_, VIDIOC_S_FMT, &fmt) < 0) {
        err = "VIDIOC_S_FMT failed on " + dev_path_ + ": " + std::strerror(errno);
        close();
        return false;
    }

    width_ = fmt.fmt.pix.width;
    height_ = fmt.fmt.pix.height;
    pixfmt_ = fmt.fmt.pix.pixelformat;

    if (cfg.ir_only && pixfmt_ != V4L2_PIX_FMT_GREY && pixfmt_ != V4L2_PIX_FMT_Y16) {
        err = "Refusing non-IR pixel format on " + dev_path_;
        close();
        return false;
    }

    // Apply UVC Extension Unit IR emitter control if configured
    if (cfg.ir_xu_enabled && !cfg.ir_xu_control.empty()) {
        std::string xu_err;
        // Non-fatal if a different camera doesn't expose this XU; caller can inspect via probe
        xu_set_cur(cfg.ir_xu_unit, cfg.ir_xu_selector, cfg.ir_xu_control, xu_err);
    }

    return true;
}

void IrCamera::close() {
    stop_streaming();
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

std::optional<bool> IrCamera::is_privacy_shutter_closed() const {
    if (fd_ < 0) return std::nullopt;
    v4l2_control ctrl{};
    ctrl.id = V4L2_CID_PRIVACY;
    if (xioctl(fd_, VIDIOC_G_CTRL, &ctrl) == 0) {
        return ctrl.value != 0;
    }
    return std::nullopt;
}

bool IrCamera::xu_set_cur(uint8_t unit, uint8_t selector,
                          const std::vector<uint8_t>& payload, std::string& err) const {
    if (fd_ < 0) {
        err = "Camera not open";
        return false;
    }
    std::vector<uint8_t> buf = payload;
    uvc_xu_control_query q{};
    q.unit = unit;
    q.selector = selector;
    q.query = UVC_SET_CUR;
    q.size = static_cast<uint16_t>(buf.size());
    q.data = buf.data();
    if (xioctl(fd_, UVCIOC_CTRL_QUERY, &q) < 0) {
        err = "UVCIOC_CTRL_QUERY SET_CUR failed: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

std::optional<XuControlInfo> IrCamera::xu_inspect(uint8_t unit, uint8_t selector) const {
    if (fd_ < 0) return std::nullopt;

    auto query_bytes = [&](uint8_t qtype, uint16_t sz) -> std::optional<std::vector<uint8_t>> {
        std::vector<uint8_t> buf(sz, 0);
        uvc_xu_control_query q{};
        q.unit = unit;
        q.selector = selector;
        q.query = qtype;
        q.size = sz;
        q.data = buf.data();
        if (xioctl(fd_, UVCIOC_CTRL_QUERY, &q) < 0) return std::nullopt;
        return buf;
    };

    auto len_b = query_bytes(UVC_GET_LEN, 2);
    if (!len_b) return std::nullopt;
    uint16_t length = static_cast<uint16_t>((*len_b)[0] | (static_cast<uint16_t>((*len_b)[1]) << 8));

    XuControlInfo out;
    out.unit = unit;
    out.selector = selector;
    out.length = length;

    if (auto info_b = query_bytes(UVC_GET_INFO, 1)) out.info = (*info_b)[0];
    if (length > 0 && length <= 64) {
        if (auto b = query_bytes(UVC_GET_CUR, length)) out.cur = std::move(*b);
        if (auto b = query_bytes(UVC_GET_MIN, length)) out.min_v = std::move(*b);
        if (auto b = query_bytes(UVC_GET_MAX, length)) out.max_v = std::move(*b);
        if (auto b = query_bytes(UVC_GET_DEF, length)) out.def_v = std::move(*b);
    }
    return out;
}

bool IrCamera::start_streaming(std::string& err) {
    if (fd_ < 0) {
        err = "Camera not open";
        return false;
    }
    if (streaming_) return true;

    v4l2_requestbuffers req{};
    req.count = 4;
    req.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    req.memory = V4L2_MEMORY_MMAP;
    if (xioctl(fd_, VIDIOC_REQBUFS, &req) < 0 || req.count < 2) {
        err = "VIDIOC_REQBUFS failed: " + std::string(std::strerror(errno));
        return false;
    }

    buffers_.resize(req.count);
    for (uint32_t i = 0; i < req.count; ++i) {
        v4l2_buffer buf{};
        buf.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        buf.memory = V4L2_MEMORY_MMAP;
        buf.index = i;
        if (xioctl(fd_, VIDIOC_QUERYBUF, &buf) < 0) {
            err = "VIDIOC_QUERYBUF failed: " + std::string(std::strerror(errno));
            stop_streaming();
            return false;
        }
        void* ptr = mmap(nullptr, buf.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, buf.m.offset);
        if (ptr == MAP_FAILED) {
            err = "mmap failed: " + std::string(std::strerror(errno));
            stop_streaming();
            return false;
        }
        buffers_[i] = {ptr, buf.length};
    }

    for (uint32_t i = 0; i < req.count; ++i) {
        v4l2_buffer buf{};
        buf.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        buf.memory = V4L2_MEMORY_MMAP;
        buf.index = i;
        if (xioctl(fd_, VIDIOC_QBUF, &buf) < 0) {
            err = "VIDIOC_QBUF failed: " + std::string(std::strerror(errno));
            stop_streaming();
            return false;
        }
    }

    v4l2_buf_type type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (xioctl(fd_, VIDIOC_STREAMON, &type) < 0) {
        err = "VIDIOC_STREAMON failed: " + std::string(std::strerror(errno));
        stop_streaming();
        return false;
    }

    streaming_ = true;
    return true;
}

void IrCamera::stop_streaming() {
    if (fd_ >= 0 && streaming_) {
        v4l2_buf_type type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        xioctl(fd_, VIDIOC_STREAMOFF, &type);
        streaming_ = false;
    }
    for (auto& b : buffers_) {
        if (b.start && b.start != MAP_FAILED) {
            munmap(b.start, b.length);
        }
    }
    buffers_.clear();
    if (fd_ >= 0) {
        v4l2_requestbuffers req{};
        req.count = 0;
        req.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        req.memory = V4L2_MEMORY_MMAP;
        xioctl(fd_, VIDIOC_REQBUFS, &req);
    }
}

bool IrCamera::grab_frame(Frame& out, int timeout_ms, std::string& err) {
    if (!streaming_) {
        err = "Camera is not streaming";
        return false;
    }

    pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = POLLIN;
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) {
        err = "Timed out waiting for IR frame";
        return false;
    }
    if (pr < 0) {
        err = "poll() failed: " + std::string(std::strerror(errno));
        return false;
    }

    v4l2_buffer buf{};
    buf.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    buf.memory = V4L2_MEMORY_MMAP;
    if (xioctl(fd_, VIDIOC_DQBUF, &buf) < 0) {
        err = "VIDIOC_DQBUF failed: " + std::string(std::strerror(errno));
        return false;
    }

    const uint8_t* src = static_cast<const uint8_t*>(buffers_[buf.index].start);
    const size_t pixels = static_cast<size_t>(width_) * height_;
    out.width = width_;
    out.height = height_;
    out.gray.resize(pixels);

    if (pixfmt_ == V4L2_PIX_FMT_GREY) {
        const size_t n = std::min(pixels, static_cast<size_t>(buf.bytesused));
        std::memcpy(out.gray.data(), src, n);
        if (n < pixels) std::memset(out.gray.data() + n, 0, pixels - n);
    } else if (pixfmt_ == V4L2_PIX_FMT_Y16) {
        const uint16_t* src16 = reinterpret_cast<const uint16_t*>(src);
        const size_t n = std::min(pixels, static_cast<size_t>(buf.bytesused) / 2);
        for (size_t i = 0; i < n; ++i) {
            out.gray[i] = static_cast<uint8_t>(src16[i] >> 8);
        }
    } else {
        // YUYV fallback (if ir_only=false): take Y luma bytes
        const size_t n = std::min(pixels, static_cast<size_t>(buf.bytesused) / 2);
        for (size_t i = 0; i < n; ++i) {
            out.gray[i] = src[2 * i];
        }
    }

    if (xioctl(fd_, VIDIOC_QBUF, &buf) < 0) {
        err = "VIDIOC_QBUF failed: " + std::string(std::strerror(errno));
        return false;
    }

    out.stats = compute_frame_stats(out.gray);
    return true;
}

FrameStats compute_frame_stats(const std::vector<uint8_t>& gray) {
    FrameStats s;
    if (gray.empty()) return s;

    std::array<uint32_t, 256> hist{};
    double sum = 0.0;
    double sum2 = 0.0;
    uint32_t count = 0;

    // Sample every 4th pixel for speed (~76k samples on 640x480)
    for (size_t i = 0; i < gray.size(); i += 4) {
        uint8_t v = gray[i];
        hist[v]++;
        if (v < s.min_val) s.min_val = v;
        if (v > s.max_val) s.max_val = v;
        sum += v;
        sum2 += static_cast<double>(v) * v;
        ++count;
    }

    s.mean = sum / count;
    double var = std::max(0.0, (sum2 / count) - (s.mean * s.mean));
    s.stdev = std::sqrt(var);

    uint32_t acc = 0;
    const uint32_t t05 = count / 20;
    const uint32_t t95 = (count * 19) / 20;
    bool got05 = false;
    for (int v = 0; v < 256; ++v) {
        acc += hist[v];
        if (!got05 && acc >= t05) {
            s.p05 = static_cast<uint8_t>(v);
            got05 = true;
        }
        if (acc >= t95) {
            s.p95 = static_cast<uint8_t>(v);
            break;
        }
    }
    return s;
}

std::vector<uint8_t> normalize_ir_frame(const Frame& frame) {
    // Percentile contrast stretch tailored for low-contrast IR greyscale images.
    std::vector<uint8_t> out(frame.gray.size());
    const int lo = frame.stats.p05;
    const int hi = std::max<int>(frame.stats.p95, lo + 16);
    const float scale = 255.0f / static_cast<float>(hi - lo);

    for (size_t i = 0; i < frame.gray.size(); ++i) {
        int v = static_cast<int>(frame.gray[i]) - lo;
        if (v <= 0) out[i] = 0;
        else {
            int stretched = static_cast<int>(v * scale + 0.5f);
            out[i] = static_cast<uint8_t>(std::min(255, stretched));
        }
    }
    return out;
}

bool save_pgm(const std::string& path, const Frame& frame, std::string& err) {
    ::unlink(path.c_str());
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        err = "Failed to securely create " + path + ": " + std::strerror(errno);
        return false;
    }
    std::string header = "P5\n" + std::to_string(frame.width) + " " +
                         std::to_string(frame.height) + "\n255\n";
    ssize_t w1 = ::write(fd, header.data(), header.size());
    ssize_t w2 = ::write(fd, frame.gray.data(), frame.gray.size());
    int rc = ::close(fd);
    if (w1 != static_cast<ssize_t>(header.size()) ||
        w2 != static_cast<ssize_t>(frame.gray.size()) || rc != 0) {
        err = "Failed writing PGM data to " + path;
        return false;
    }
    return true;
}

}  // namespace irhello
