#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

namespace irhello {

struct Config {
    // Camera settings (empty device_path auto-discovers IR GREY camera when fallback allowed)
    std::string device_path;
    std::string rgb_device_path;  // Companion built-in YUYV RGB sensor on the same USB device
    uint32_t width = 640;
    uint32_t height = 480;
    bool ir_only = true;

    // Hardware identity pinning (requires real uvcvideo + fixed built-in USB camera + VID:PID)
    bool verify_hardware = true;
    bool require_fixed_usb = true;
    bool allow_device_fallback = true;
    std::string pinned_usb_vid;
    std::string pinned_usb_pid;

    // UVC Extension Unit (IR emitter control)
    bool ir_xu_enabled = true;
    uint8_t ir_xu_unit = 7;
    uint8_t ir_xu_selector = 6;
    std::vector<uint8_t> ir_xu_control = {0x01, 0x03, 0x02, 0x00, 0x00,
                                          0x00, 0x00, 0x00, 0x00};

    // Frame quality / IR flood filtering
    double min_frame_mean = 15.0;
    double max_frame_mean = 220.0;
    double min_frame_stdev = 15.0;
    double dark_frame_max_mean = 20.0;
    int warmup_frames = 8;
    // Fast-fail / wait if physical lens cover is closed (N consecutive pitch-black frames)
    int cover_closed_frames = 6;
    double cover_closed_max_mean = 3.5;
    uint8_t cover_closed_max_pixel = 20;
    // How long to wait after prompting user to slide cover open (0 = immediate password fallback)
    int cover_wait_ms = 5000;

    // Active IR Liveness & Presentation Attack Detection
    bool require_ir_pulse = true;
    bool use_ambient_subtraction = true;
    double min_ir_pulse_delta = 25.0;
    double min_face_size = 96.0;
    double min_eye_distance = 32.0;
    double min_sharpness = 18.0;
    // Mean per-pixel change between lit face crops, in raw 8-bit camera levels.
    double min_raw_temporal_mad = 1.0;
    double min_eye_contrast = 10.0;
    double min_mouth_contrast = 7.0;

    // Neural Eye-Openness (OCEC-S on IR) & Dual-Camera Anti-Spoofing (MiniFASNet-V2 on RGB)
    bool require_open_eyes = true;
    double min_eye_open_prob = 0.55;
    bool require_rgb_antispoof = true;
    bool allow_dark_ir_fallback = false;  // Opt-in IR-only fallback in pitch-black rooms (disables RGB check)
    double min_antispoof_score = 0.75;
    double min_cross_modal_sim = 0.35;
    double rgb_min_luma_mean = 12.0;

    // Recognition settings
    double detect_threshold = 0.72;
    double match_threshold = 0.70;
    int required_matches = 3;
    int timeout_ms = 3500;
    int num_threads = 4;

    // Lockout & safety checks
    int max_failures = 3;
    int lockout_seconds = 300;
    bool check_privacy_shutter = true;
    bool check_lid_state = true;

    // Paths
    std::string models_dir;
    std::string store_dir;
    std::string hmac_key_path;

    // Non-serialized diagnostic: first malformed key ignored during load (if any)
    std::string load_warning;

    static Config load(const std::string& explicit_path = "");
    // Hardened loader for PAM: ignores all env vars and user-writable paths
    static bool load_strict_pam(Config& out, std::string& err);

    // Applies "key = value" lines. A malformed or non-finite value leaves its field unchanged;
    // the first such key is returned ("" if every value was valid).
    std::string apply_ini(std::istream& in, bool allow_path_overrides);
    std::string to_ini() const;
    // Forces every mandatory check on and clamps every number to a range that keeps it effective
    void enforce_strict_bounds();

    std::string resolve_device_path() const;
    std::string resolve_rgb_device_path() const;
    std::string resolve_models_dir(const std::string& argv0 = "") const;
    std::string resolve_store_dir() const;
    std::string resolve_hmac_key_path() const;
};

std::vector<uint8_t> parse_hex_bytes(const std::string& hex);
std::string to_hex_bytes(const std::vector<uint8_t>& bytes);

}  // namespace irhello
