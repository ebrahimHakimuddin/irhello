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

    // Refuse PAM auth unless the built-in camera is pinned by USB ID and physical port
    if (out.pinned_usb_vid.empty() || out.pinned_usb_pid.empty() ||
        out.device_path.rfind(kByPathPrefix, 0) != 0 ||
        out.device_path.find("..") != std::string::npos) {
        err = "Camera is not pinned to a /dev/v4l/by-path/ device in /etc/irhello/config.ini "
              "(run 'sudo irhello pin-camera')";
        return false;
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

    width = std::clamp(width, 320u, 1920u);
    height = std::clamp(height, 240u, 1080u);

    min_frame_mean = std::clamp(min_frame_mean, 5.0, 150.0);
    max_frame_mean = std::clamp(max_frame_mean, 160.0, 250.0);
    min_frame_stdev = std::clamp(min_frame_stdev, 5.0, 100.0);
    dark_frame_max_mean = std::clamp(dark_frame_max_mean, 5.0, 40.0);
    warmup_frames = std::clamp(warmup_frames, 0, 30);
    cover_closed_frames = std::clamp(cover_closed_frames, 0, 30);
    cover_closed_max_mean = std::clamp(cover_closed_max_mean, 0.0, 10.0);
    cover_closed_max_pixel = std::min<uint8_t>(cover_closed_max_pixel, 40);
    cover_wait_ms = std::clamp(cover_wait_ms, 0, IRHELLO_MAX_COVER_WAIT_MS);

    // Liveness: the shipped defaults are the floors, so a config can only make them stricter
    const Config defaults;
    min_ir_pulse_delta = std::clamp(min_ir_pulse_delta, defaults.min_ir_pulse_delta, 200.0);
    min_face_size = std::clamp(min_face_size, defaults.min_face_size, 400.0);
    min_eye_distance = std::clamp(min_eye_distance, defaults.min_eye_distance, 200.0);
    min_sharpness = std::clamp(min_sharpness, defaults.min_sharpness, 1000.0);
    min_raw_temporal_mad = std::clamp(min_raw_temporal_mad, defaults.min_raw_temporal_mad, 20.0);
    min_eye_contrast = std::clamp(min_eye_contrast, defaults.min_eye_contrast, 100.0);

    detect_threshold = std::clamp(detect_threshold, 0.55, 0.95);
    match_threshold = std::clamp(match_threshold, 0.50, 0.90);
    required_matches = std::clamp(required_matches, 2, 6);
    timeout_ms = std::clamp(timeout_ms, 1000, IRHELLO_MAX_TIMEOUT_MS);
    num_threads = std::clamp(num_threads, 1, 8);

    max_failures = std::clamp(max_failures, 1, 10);
    lockout_seconds = std::clamp(lockout_seconds, 60, 86400);
}

std::string Config::to_ini() const {
    auto flag = [](bool b) { return b ? "true" : "false"; };
    std::ostringstream out;
    out << "# irhello high-security configuration\n\n"
        << "[camera]\n"
        << "device_path = " << device_path << "\n"
        << "width = " << width << "\n"
        << "height = " << height << "\n"
        << "ir_only = " << flag(ir_only) << "\n"
        << "verify_hardware = " << flag(verify_hardware) << "\n"
        << "require_fixed_usb = " << flag(require_fixed_usb) << "\n"
        << "pinned_usb_vid = " << pinned_usb_vid << "\n"
        << "pinned_usb_pid = " << pinned_usb_pid << "\n"
        << "ir_xu_enabled = " << flag(ir_xu_enabled) << "\n"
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
        << "require_ir_pulse = " << flag(require_ir_pulse) << "\n"
        << "use_ambient_subtraction = " << flag(use_ambient_subtraction) << "\n"
        << "min_ir_pulse_delta = " << min_ir_pulse_delta << "\n"
        << "min_face_size = " << min_face_size << "\n"
        << "min_eye_distance = " << min_eye_distance << "\n"
        << "min_sharpness = " << min_sharpness << "\n"
        << "min_raw_temporal_mad = " << min_raw_temporal_mad << "\n"
        << "min_eye_contrast = " << min_eye_contrast << "\n\n"
        << "[recognition]\n"
        << "detect_threshold = " << detect_threshold << "\n"
        << "match_threshold = " << match_threshold << "\n"
        << "required_matches = " << required_matches << "\n"
        << "timeout_ms = " << timeout_ms << "\n"
        << "num_threads = " << num_threads << "\n\n"
        << "[safety]\n"
        << "max_failures = " << max_failures << "\n"
        << "lockout_seconds = " << lockout_seconds << "\n"
        << "check_privacy_shutter = " << flag(check_privacy_shutter) << "\n"
        << "check_lid_state = " << flag(check_lid_state) << "\n";
    return out.str();
}

std::string Config::resolve_device_path() const {
    if (!device_path.empty()) {
        if (fs::exists(device_path)) return device_path;
        if (!allow_device_fallback) return device_path;  // Strict PAM: never silently fall back
    }
    if (!allow_device_fallback) return "";

    // Dev/pin-camera auto-discovery: match word-boundary "IR" (never lowercase "ir" like "Virtual")
    for (int i = 0; i < 16; ++i) {
        std::string sys_name = "/sys/class/video4linux/video" + std::to_string(i) + "/name";
        std::ifstream f(sys_name);
        if (!f.is_open()) continue;
        std::string name;
        std::getline(f, name);
        bool has_ir = false;
        for (size_t pos = name.find("IR"); pos != std::string::npos; pos = name.find("IR", pos + 2)) {
            bool left_ok = (pos == 0 || !std::isalpha(static_cast<unsigned char>(name[pos - 1])));
            bool right_ok = (pos + 2 >= name.size() || !std::isalpha(static_cast<unsigned char>(name[pos + 2])));
            if (left_ok && right_ok) {
                has_ir = true;
                break;
            }
        }
        if (has_ir) {
            std::string dev = "/dev/video" + std::to_string(i);
            if (fs::exists(dev)) return dev;
        }
    }
    return device_path;
}

std::string Config::resolve_models_dir(const std::string& argv0) const {
    if (!models_dir.empty()) return models_dir;

    std::vector<fs::path> candidates;
    if (geteuid() != 0) {
        if (const char* env = std::getenv("IRHELLO_MODELS_DIR")) {
            candidates.emplace_back(env);
        }
    }
    candidates.emplace_back("/usr/share/irhello/models");
    candidates.emplace_back("/usr/local/share/irhello/models");
    if (geteuid() != 0 && !argv0.empty()) {
        std::error_code ec;
        fs::path exe = fs::weakly_canonical(argv0, ec);
        if (!ec) {
            candidates.push_back(exe.parent_path() / "models");
            candidates.push_back(exe.parent_path().parent_path() / "models");
        }
    }
    if (geteuid() != 0) {
        candidates.emplace_back("./models");
    }

    for (const auto& dir : candidates) {
        if (fs::exists(dir / kYuNetModelFile) &&
            fs::exists(dir / kRecModelFile)) {
            return dir.string();
        }
    }
    return "/usr/share/irhello/models";
}

std::string Config::resolve_store_dir() const {
    if (!store_dir.empty()) return store_dir;
    if (geteuid() == 0) return "/etc/irhello/users";
    if (const char* env = std::getenv("IRHELLO_STORE_DIR")) return env;
    if (const char* home = std::getenv("HOME")) {
        return std::string(home) + "/.local/share/irhello/users";
    }
    return "/etc/irhello/users";
}

std::string Config::resolve_hmac_key_path() const {
    if (!hmac_key_path.empty()) return hmac_key_path;
    if (geteuid() == 0) return "/etc/irhello/hmac.key";
    if (const char* home = std::getenv("HOME")) {
        return std::string(home) + "/.local/share/irhello/hmac.key";
    }
    return "/etc/irhello/hmac.key";
}

}  // namespace irhello
