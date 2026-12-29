#include "config.hpp"

#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>
#include <stdexcept>

#include "auth_limits.h"
#include "security.hpp"

namespace fs = std::filesystem;

namespace irhello {

namespace {

std::string trim(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

bool parse_bool(const std::string& v) {
    std::string low = v;
    std::transform(low.begin(), low.end(), low.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (low == "1" || low == "true" || low == "yes" || low == "on") return true;
    if (low == "0" || low == "false" || low == "no" || low == "off") return false;
    throw std::invalid_argument("not a boolean");
}

// NaN compares false with everything, so it would silently disable any limit it reaches
double parse_finite(const std::string& v) {
    size_t pos = 0;
    double d = std::stod(v, &pos);
    if (pos != v.size() || !std::isfinite(d)) throw std::invalid_argument("not a finite number");
    return d;
}

int parse_int(const std::string& v) {
    size_t pos = 0;
    int n = std::stoi(v, &pos, 10);
    if (pos != v.size()) throw std::invalid_argument("trailing characters");
    return n;
}

unsigned long parse_uint(const std::string& v, unsigned long max_val, int base = 10) {
    if (v.empty() || v.front() == '-') throw std::invalid_argument("negative value");
    size_t pos = 0;
    unsigned long u = std::stoul(v, &pos, base);
    if (pos != v.size() || u > max_val) throw std::out_of_range("value out of range");
    return u;
}

constexpr const char* kByPathPrefix = "/dev/v4l/by-path/";

}  // namespace

std::string Config::apply_ini(std::istream& in, bool allow_path_overrides) {
    Config& cfg = *this;
    std::string first_bad;
    std::string line;
    while (std::getline(in, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        auto semi = line.find(';');
        if (semi != std::string::npos) line = line.substr(0, semi);
        line = trim(line);
        if (line.empty() || line.front() == '[') continue;

        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));

        try {
            if (key == "device_path") cfg.device_path = val;
            else if (key == "rgb_device_path") cfg.rgb_device_path = val;
            else if (key == "width") cfg.width = static_cast<uint32_t>(parse_uint(val, 65535));
            else if (key == "height") cfg.height = static_cast<uint32_t>(parse_uint(val, 65535));
            else if (key == "ir_only") cfg.ir_only = parse_bool(val);
            else if (key == "verify_hardware") cfg.verify_hardware = parse_bool(val);
            else if (key == "require_fixed_usb") cfg.require_fixed_usb = parse_bool(val);
            else if (key == "pinned_usb_vid") cfg.pinned_usb_vid = val;
            else if (key == "pinned_usb_pid") cfg.pinned_usb_pid = val;
            else if (key == "ir_xu_enabled") cfg.ir_xu_enabled = parse_bool(val);
            else if (key == "ir_xu_unit") cfg.ir_xu_unit = static_cast<uint8_t>(parse_uint(val, 255, 0));
            else if (key == "ir_xu_selector") cfg.ir_xu_selector = static_cast<uint8_t>(parse_uint(val, 255, 0));
            else if (key == "ir_xu_control") {
                auto parsed = parse_hex_bytes(val);
                if (parsed.empty()) throw std::invalid_argument("invalid hex control payload");
                cfg.ir_xu_control = std::move(parsed);
            }
            else if (key == "min_frame_mean") cfg.min_frame_mean = parse_finite(val);
            else if (key == "max_frame_mean") cfg.max_frame_mean = parse_finite(val);
            else if (key == "min_frame_stdev") cfg.min_frame_stdev = parse_finite(val);
            else if (key == "dark_frame_max_mean") cfg.dark_frame_max_mean = parse_finite(val);
            else if (key == "warmup_frames") cfg.warmup_frames = parse_int(val);
            else if (key == "cover_closed_frames") cfg.cover_closed_frames = parse_int(val);
            else if (key == "cover_closed_max_mean") cfg.cover_closed_max_mean = parse_finite(val);
            else if (key == "cover_closed_max_pixel") cfg.cover_closed_max_pixel = static_cast<uint8_t>(parse_uint(val, 255));
            else if (key == "cover_wait_ms") cfg.cover_wait_ms = parse_int(val);
            else if (key == "require_ir_pulse") cfg.require_ir_pulse = parse_bool(val);
            else if (key == "use_ambient_subtraction") cfg.use_ambient_subtraction = parse_bool(val);
            else if (key == "min_ir_pulse_delta") cfg.min_ir_pulse_delta = parse_finite(val);
            else if (key == "min_face_size") cfg.min_face_size = parse_finite(val);
            else if (key == "min_eye_distance") cfg.min_eye_distance = parse_finite(val);
            else if (key == "min_sharpness") cfg.min_sharpness = parse_finite(val);
            else if (key == "min_raw_temporal_mad") cfg.min_raw_temporal_mad = parse_finite(val);
            else if (key == "min_eye_contrast") cfg.min_eye_contrast = parse_finite(val);
            else if (key == "min_mouth_contrast") cfg.min_mouth_contrast = parse_finite(val);
            else if (key == "require_open_eyes") cfg.require_open_eyes = parse_bool(val);
            else if (key == "min_eye_open_prob") cfg.min_eye_open_prob = parse_finite(val);
            else if (key == "require_rgb_antispoof") cfg.require_rgb_antispoof = parse_bool(val);
            else if (key == "allow_dark_ir_fallback") cfg.allow_dark_ir_fallback = parse_bool(val);
            else if (key == "min_antispoof_score") cfg.min_antispoof_score = parse_finite(val);
            else if (key == "min_cross_modal_sim") cfg.min_cross_modal_sim = parse_finite(val);
            else if (key == "rgb_min_luma_mean") cfg.rgb_min_luma_mean = parse_finite(val);
            else if (key == "detect_threshold") cfg.detect_threshold = parse_finite(val);
            else if (key == "match_threshold") cfg.match_threshold = parse_finite(val);
            else if (key == "required_matches") cfg.required_matches = parse_int(val);
            else if (key == "timeout_ms") cfg.timeout_ms = parse_int(val);
            else if (key == "num_threads") cfg.num_threads = parse_int(val);
            else if (key == "max_failures") cfg.max_failures = parse_int(val);
            else if (key == "lockout_seconds") cfg.lockout_seconds = parse_int(val);
            else if (key == "check_privacy_shutter") cfg.check_privacy_shutter = parse_bool(val);
            else if (key == "check_lid_state") cfg.check_lid_state = parse_bool(val);
            else if (allow_path_overrides && key == "models_dir") cfg.models_dir = val;
            else if (allow_path_overrides && key == "store_dir") cfg.store_dir = val;
            else if (allow_path_overrides && key == "hmac_key_path") cfg.hmac_key_path = val;
        } catch (const std::exception&) {
            if (first_bad.empty()) first_bad = key;
        }
    }
    return first_bad;
}

std::vector<uint8_t> parse_hex_bytes(const std::string& hex) {
    std::string clean;
    for (char c : hex) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (std::isxdigit(uc)) {
            clean.push_back(c);
        } else if (std::isspace(uc) || c == ':' || c == '-') {
            continue;
        } else {
            return {};
        }
    }
    if (clean.empty() || (clean.size() % 2) != 0) return {};
    std::vector<uint8_t> out;
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        uint8_t b = static_cast<uint8_t>(std::stoul(clean.substr(i, 2), nullptr, 16));
        out.push_back(b);
    }
    return out;
}

std::string to_hex_bytes(const std::vector<uint8_t>& bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : bytes) {
        oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

Config Config::load(const std::string& explicit_path) {
    Config cfg;

    std::vector<std::string> candidates;
    if (geteuid() == 0) {
        // When running as root, ignore IRHELLO_CONFIG / arbitrary paths; only trust /etc/irhello/config.ini
        candidates.emplace_back("/etc/irhello/config.ini");
    } else if (!explicit_path.empty()) {
        candidates.push_back(explicit_path);
    } else {
        if (const char* env_cfg = std::getenv("IRHELLO_CONFIG")) {
            candidates.emplace_back(env_cfg);
        }
        if (const char* home = std::getenv("HOME")) {
            candidates.emplace_back(std::string(home) + "/.config/irhello/config.ini");
        }
        candidates.emplace_back("/etc/irhello/config.ini");
        candidates.emplace_back("./config.ini");
    }

    for (const auto& p : candidates) {
        if (fs::exists(p)) {
            std::ifstream in(p);
            if (in.is_open()) {
                cfg.load_warning = cfg.apply_ini(in, geteuid() != 0);
                break;
            }
        }
    }
    return cfg;
}

bool Config::load_strict_pam(Config& out, std::string& err) {
    out = Config{};
    const std::string sys_cfg = "/etc/irhello/config.ini";
    if (!verify_root_owned_secure(sys_cfg, false, false, err)) {
        return false;
    }
    std::ifstream in(sys_cfg);
    if (!in.is_open()) {
        err = "Cannot open " + sys_cfg;
        return false;
    }
    out.load_warning = out.apply_ini(in, false);
    if (!out.load_warning.empty()) {
        audit_log(LOG_WARNING, "Ignored malformed value for key '" + out.load_warning +
                                   "' in " + sys_cfg + "; using safe default");
    }

    out.enforce_strict_bounds();
    out.models_dir = "/usr/share/irhello/models";
    out.store_dir = "/etc/irhello/users";
    out.hmac_key_path = "/etc/irhello/hmac.key";

    // Refuse PAM auth unless the built-in IR camera is pinned by USB ID and physical port
    if (out.pinned_usb_vid.empty() || out.pinned_usb_pid.empty() ||
        out.device_path.rfind(kByPathPrefix, 0) != 0 ||
        out.device_path.find("..") != std::string::npos) {
        err = "Camera is not pinned to a /dev/v4l/by-path/ device in /etc/irhello/config.ini "
              "(run 'sudo irhello pin-camera')";
        return false;
    }

    // When dual-camera RGB anti-spoofing is enabled, its node must also be a pinned /dev/v4l/by-path/
    if (out.require_rgb_antispoof) {
        if (out.rgb_device_path.rfind(kByPathPrefix, 0) != 0 ||
            out.rgb_device_path.find("..") != std::string::npos ||
            out.rgb_device_path == out.device_path) {
            err = "Companion RGB camera is not pinned to a /dev/v4l/by-path/ device in "
                  "/etc/irhello/config.ini (run 'sudo irhello pin-camera')";
            return false;
        }
    }
    return true;
}

void Config::enforce_strict_bounds() {
    ir_only = true;
    verify_hardware = true;
    require_fixed_usb = true;
    allow_device_fallback = false;
    require_ir_pulse = true;
    use_ambient_subtraction = true;
    require_open_eyes = true;
    if (!rgb_device_path.empty()) {
        // Once a companion RGB camera is pinned, RGB neural anti-spoofing cannot be switched off
        require_rgb_antispoof = true;
    }

    width = std::clamp(width, 320u, 1920u);
    height = std::clamp(height, 240u, 1080u);

    min_frame_mean = std::clamp(min_frame_mean, 5.0, 120.0);
    max_frame_mean = std::clamp(max_frame_mean, std::max(150.0, min_frame_mean + 30.0), 250.0);
    min_frame_stdev = std::clamp(min_frame_stdev, 5.0, 100.0);
    dark_frame_max_mean = std::clamp(dark_frame_max_mean, 5.0, 40.0);
    warmup_frames = std::clamp(warmup_frames, 0, 30);
    cover_closed_frames = std::clamp(cover_closed_frames, 0, 30);
    cover_closed_max_mean = std::clamp(cover_closed_max_mean, 1.0, 15.0);
    cover_closed_max_pixel = static_cast<uint8_t>(std::clamp<int>(cover_closed_max_pixel, 5, 60));
    cover_wait_ms = std::clamp(cover_wait_ms, 0, IRHELLO_MAX_COVER_WAIT_MS);

    min_ir_pulse_delta = std::clamp(min_ir_pulse_delta, 25.0, 150.0);
    min_face_size = std::clamp(min_face_size, 96.0, 400.0);
    min_eye_distance = std::clamp(min_eye_distance, 32.0, 200.0);
    min_sharpness = std::clamp(min_sharpness, 18.0, 200.0);
    min_raw_temporal_mad = std::clamp(min_raw_temporal_mad, 1.0, 30.0);
    min_eye_contrast = std::clamp(min_eye_contrast, 10.0, 60.0);
    min_mouth_contrast = std::clamp(min_mouth_contrast, 7.0, 60.0);

    min_eye_open_prob = std::clamp(min_eye_open_prob, 0.55, 0.95);
    min_antispoof_score = std::clamp(min_antispoof_score, 0.75, 0.98);
    min_cross_modal_sim = std::clamp(min_cross_modal_sim, 0.35, 0.80);
    rgb_min_luma_mean = std::clamp(rgb_min_luma_mean, 5.0, 20.0);

    detect_threshold = std::clamp(detect_threshold, 0.60, 0.95);
    match_threshold = std::clamp(match_threshold, 0.60, 0.90);
    required_matches = std::clamp(required_matches, 2, 10);
    timeout_ms = std::clamp(timeout_ms, 1000, IRHELLO_MAX_TIMEOUT_MS);
    num_threads = std::clamp(num_threads, 1, 8);

    max_failures = std::clamp(max_failures, 1, 10);
    lockout_seconds = std::clamp(lockout_seconds, 60, 86400);
}

std::string Config::to_ini() const {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    auto b = [](bool v) { return v ? "true" : "false"; };
    out << "# irhello v2.0 high-security configuration\n\n"
        << "[camera]\n"
        << "device_path = " << device_path << "\n"
        << "rgb_device_path = " << rgb_device_path << "\n"
        << "width = " << width << "\n"
        << "height = " << height << "\n"
        << "ir_only = " << b(ir_only) << "\n"
        << "verify_hardware = " << b(verify_hardware) << "\n"
        << "require_fixed_usb = " << b(require_fixed_usb) << "\n"
        << "pinned_usb_vid = " << pinned_usb_vid << "\n"
        << "pinned_usb_pid = " << pinned_usb_pid << "\n"
        << "ir_xu_enabled = " << b(ir_xu_enabled) << "\n"
        << "ir_xu_unit = " << static_cast<int>(ir_xu_unit) << "\n"
        << "ir_xu_selector = " << static_cast<int>(ir_xu_selector) << "\n"
        << "ir_xu_control = " << to_hex_bytes(ir_xu_control) << "\n\n"
        << "[quality]\n"
        << "min_frame_mean = " << min_frame_mean << "\n"
        << "max_frame_mean = " << max_frame_mean << "\n"
        << "min_frame_stdev = " << min_frame_stdev << "\n"
        << "dark_frame_max_mean = " << dark_frame_max_mean << "\n"
        << "warmup_frames = " << warmup_frames << "\n"
        << "cover_closed_frames = " << cover_closed_frames << "\n"
        << "cover_closed_max_mean = " << cover_closed_max_mean << "\n"
        << "cover_closed_max_pixel = " << static_cast<int>(cover_closed_max_pixel) << "\n"
        << "cover_wait_ms = " << cover_wait_ms << "\n\n"
        << "[liveness]\n"
        << "require_ir_pulse = " << b(require_ir_pulse) << "\n"
        << "use_ambient_subtraction = " << b(use_ambient_subtraction) << "\n"
        << "min_ir_pulse_delta = " << min_ir_pulse_delta << "\n"
        << "min_face_size = " << min_face_size << "\n"
        << "min_eye_distance = " << min_eye_distance << "\n"
        << "min_sharpness = " << min_sharpness << "\n"
        << "min_raw_temporal_mad = " << min_raw_temporal_mad << "\n"
        << "min_eye_contrast = " << min_eye_contrast << "\n"
        << "min_mouth_contrast = " << min_mouth_contrast << "\n"
        << "require_open_eyes = " << b(require_open_eyes) << "\n"
        << "min_eye_open_prob = " << min_eye_open_prob << "\n"
        << "require_rgb_antispoof = " << b(require_rgb_antispoof) << "\n"
        << "allow_dark_ir_fallback = " << b(allow_dark_ir_fallback) << "\n"
        << "min_antispoof_score = " << min_antispoof_score << "\n"
        << "min_cross_modal_sim = " << min_cross_modal_sim << "\n"
        << "rgb_min_luma_mean = " << rgb_min_luma_mean << "\n\n"
        << "[recognition]\n"
        << "detect_threshold = " << detect_threshold << "\n"
        << "match_threshold = " << match_threshold << "\n"
        << "required_matches = " << required_matches << "\n"
        << "timeout_ms = " << timeout_ms << "\n"
        << "num_threads = " << num_threads << "\n\n"
        << "[safety]\n"
        << "max_failures = " << max_failures << "\n"
        << "lockout_seconds = " << lockout_seconds << "\n"
        << "check_privacy_shutter = " << b(check_privacy_shutter) << "\n"
        << "check_lid_state = " << b(check_lid_state) << "\n";
    return out.str();
}

std::string Config::resolve_device_path() const {
    if (!device_path.empty()) {
        if (!allow_device_fallback) return device_path;
        if (fs::exists(device_path)) return device_path;
    }
    if (!allow_device_fallback) {
        return "";
    }

    // Auto-discover the first real uvcvideo IR/GREY camera
    std::error_code ec;
    if (fs::exists("/sys/class/video4linux")) {
        std::vector<fs::path> entries;
        for (const auto& entry : fs::directory_iterator("/sys/class/video4linux", ec)) {
            entries.push_back(entry.path());
        }
        std::sort(entries.begin(), entries.end());
        for (const auto& sys_v4l : entries) {
            std::string dev = "/dev/" + sys_v4l.filename().string();
            std::ifstream nf(sys_v4l / "name");
            std::string name;
            std::getline(nf, name);
            if (name.find("Virtual") != std::string::npos ||
                name.find("Loopback") != std::string::npos) {
                continue;
            }
            if (name.find("IR") != std::string::npos || name.find("ir") != std::string::npos) {
                if (fs::exists(dev)) return dev;
            }
        }
    }
    return "/dev/video2";
}

std::string Config::resolve_rgb_device_path() const {
    if (!rgb_device_path.empty()) {
        if (!allow_device_fallback) return rgb_device_path;
        if (fs::exists(rgb_device_path)) return rgb_device_path;
    }
    if (!allow_device_fallback) return "";
    std::string ir_dev = resolve_device_path();
    std::string rgb_bypath, err;
    if (!ir_dev.empty() && detect_companion_rgb_bypath(ir_dev, rgb_bypath, err)) {
        return rgb_bypath;
    }
    return "";
}

std::string Config::resolve_models_dir(const std::string& argv0) const {
    if (!models_dir.empty() && fs::exists(models_dir)) return models_dir;

    std::vector<fs::path> candidates;
    if (!argv0.empty()) {
        std::error_code ec;
        fs::path exe = fs::weakly_canonical(argv0, ec);
        if (!ec) {
            candidates.push_back(exe.parent_path().parent_path() / "models");
            candidates.push_back(exe.parent_path() / "models");
        }
    }
    candidates.emplace_back("./models");
    candidates.emplace_back("/usr/share/irhello/models");
    candidates.emplace_back("/usr/local/share/irhello/models");

    for (const auto& c : candidates) {
        if (fs::exists(c / kYuNetModelFile)) return c.string();
    }
    return "/usr/share/irhello/models";
}

std::string Config::resolve_store_dir() const {
    if (!store_dir.empty()) return store_dir;
    if (geteuid() == 0) return "/etc/irhello/users";
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && xdg[0] != '\0') {
        return std::string(xdg) + "/irhello/users";
    }
    if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        return std::string(home) + "/.local/share/irhello/users";
    }
    return "./data/users";
}

std::string Config::resolve_hmac_key_path() const {
    if (!hmac_key_path.empty()) return hmac_key_path;
    if (geteuid() == 0) return "/etc/irhello/hmac.key";
    return (fs::path(resolve_store_dir()).parent_path() / "hmac.key").string();
}

}  // namespace irhello
