#include "config.hpp"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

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
    return low == "1" || low == "true" || low == "yes" || low == "on";
}

void parse_config_stream(std::istream& in, Config& cfg, bool allow_path_overrides) {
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
            else if (key == "width") cfg.width = static_cast<uint32_t>(std::stoul(val));
            else if (key == "height") cfg.height = static_cast<uint32_t>(std::stoul(val));
            else if (key == "ir_only") cfg.ir_only = parse_bool(val);
            else if (key == "verify_hardware") cfg.verify_hardware = parse_bool(val);
            else if (key == "pinned_usb_vid") cfg.pinned_usb_vid = val;
            else if (key == "pinned_usb_pid") cfg.pinned_usb_pid = val;
            else if (key == "ir_xu_enabled") cfg.ir_xu_enabled = parse_bool(val);
            else if (key == "ir_xu_unit") cfg.ir_xu_unit = static_cast<uint8_t>(std::stoul(val, nullptr, 0));
            else if (key == "ir_xu_selector") cfg.ir_xu_selector = static_cast<uint8_t>(std::stoul(val, nullptr, 0));
            else if (key == "ir_xu_control") {
                auto parsed = parse_hex_bytes(val);
                if (!parsed.empty()) cfg.ir_xu_control = std::move(parsed);
            }
            else if (key == "min_frame_mean") cfg.min_frame_mean = std::stod(val);
            else if (key == "max_frame_mean") cfg.max_frame_mean = std::stod(val);
            else if (key == "min_frame_stdev") cfg.min_frame_stdev = std::stod(val);
            else if (key == "dark_frame_max_mean") cfg.dark_frame_max_mean = std::stod(val);
            else if (key == "warmup_frames") cfg.warmup_frames = std::stoi(val);
            else if (key == "cover_closed_frames") cfg.cover_closed_frames = std::stoi(val);
            else if (key == "cover_closed_max_mean") cfg.cover_closed_max_mean = std::stod(val);
            else if (key == "cover_closed_max_pixel") cfg.cover_closed_max_pixel = static_cast<uint8_t>(std::stoul(val));
            else if (key == "cover_wait_ms") cfg.cover_wait_ms = std::stoi(val);
            else if (key == "require_ir_pulse") cfg.require_ir_pulse = parse_bool(val);
            else if (key == "use_ambient_subtraction") cfg.use_ambient_subtraction = parse_bool(val);
            else if (key == "min_ir_pulse_delta") cfg.min_ir_pulse_delta = std::stod(val);
            else if (key == "min_face_size") cfg.min_face_size = std::stod(val);
            else if (key == "min_eye_distance") cfg.min_eye_distance = std::stod(val);
            else if (key == "min_sharpness") cfg.min_sharpness = std::stod(val);
            else if (key == "min_temporal_mad") cfg.min_temporal_mad = std::stod(val);
            else if (key == "detect_threshold") cfg.detect_threshold = std::stod(val);
            else if (key == "match_threshold") cfg.match_threshold = std::stod(val);
            else if (key == "required_matches") cfg.required_matches = std::stoi(val);
            else if (key == "timeout_ms") cfg.timeout_ms = std::stoi(val);
            else if (key == "num_threads") cfg.num_threads = std::stoi(val);
            else if (key == "max_failures") cfg.max_failures = std::stoi(val);
            else if (key == "lockout_seconds") cfg.lockout_seconds = std::stoi(val);
            else if (key == "check_privacy_shutter") cfg.check_privacy_shutter = parse_bool(val);
            else if (key == "check_lid_state") cfg.check_lid_state = parse_bool(val);
            else if (key == "skip_ssh") cfg.skip_ssh = parse_bool(val);
            else if (allow_path_overrides && key == "models_dir") cfg.models_dir = val;
            else if (allow_path_overrides && key == "store_dir") cfg.store_dir = val;
            else if (allow_path_overrides && key == "hmac_key_path") cfg.hmac_key_path = val;
        } catch (...) {
            // Ignore malformed numeric values and keep defaults.
        }
    }
}

}  // namespace

std::vector<uint8_t> parse_hex_bytes(const std::string& hex) {
    std::string clean;
    for (char c : hex) {
        if (std::isxdigit(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < clean.size(); i += 2) {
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
    if (!explicit_path.empty()) {
        candidates.push_back(explicit_path);
    } else {
        if (const char* env_cfg = std::getenv("IRHELLO_CONFIG")) {
            candidates.emplace_back(env_cfg);
        }
        if (geteuid() != 0) {
            if (const char* home = std::getenv("HOME")) {
                candidates.emplace_back(std::string(home) + "/.config/irhello/config.ini");
            }
        }
        candidates.emplace_back("/etc/irhello/config.ini");
        if (geteuid() != 0) {
            candidates.emplace_back("./config.ini");
        }
    }

    for (const auto& p : candidates) {
        if (fs::exists(p)) {
            std::ifstream in(p);
            if (in.is_open()) {
                parse_config_stream(in, cfg, true);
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
    parse_config_stream(in, out, false);

    // Enforce hard security floors for PAM regardless of config
    out.ir_only = true;
    out.verify_hardware = true;
    out.models_dir = "/usr/share/irhello/models";
    out.store_dir = "/etc/irhello/users";
    out.hmac_key_path = "/etc/irhello/hmac.key";
    if (out.match_threshold < 0.42) out.match_threshold = 0.42;
    if (out.required_matches < 2) out.required_matches = 2;
    return true;
}

std::string Config::resolve_device_path() const {
    if (!device_path.empty() && fs::exists(device_path)) {
        return device_path;
    }
    for (int i = 0; i < 16; ++i) {
        std::string sys_name = "/sys/class/video4linux/video" + std::to_string(i) + "/name";
        std::ifstream f(sys_name);
        if (!f.is_open()) continue;
        std::string name;
        std::getline(f, name);
        if (name.find("IR") != std::string::npos || name.find("ir") != std::string::npos) {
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
