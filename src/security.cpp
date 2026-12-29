#include "security.hpp"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace fs = std::filesystem;

namespace irhello {

namespace {

std::string bytes_to_hex(const unsigned char* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

std::string trim_lower(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    s = s.substr(i);
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string sanitize_user(const std::string& u) {
    std::string out;
    for (char c : u) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.') {
            out.push_back(c);
        }
    }
    return out.empty() ? "unknown" : out;
}

std::string read_sysfs_attr(const fs::path& p) {
    std::ifstream f(p);
    std::string s;
    std::getline(f, s);
    return trim_lower(s);
}

}  // namespace

bool verify_root_owned_secure(const std::string& path, bool require_private,
                              bool allow_symlink, std::string& err) {
    struct stat st{};
    int r = allow_symlink ? ::stat(path.c_str(), &st) : ::lstat(path.c_str(), &st);
    if (r != 0) {
        err = "Cannot stat " + path;
        return false;
    }
    if (!allow_symlink && S_ISLNK(st.st_mode)) {
        err = "Refusing symlink: " + path;
        return false;
    }
    if (st.st_uid != 0) {
        err = "Security violation: " + path + " is not owned by root";
        return false;
    }
    if (require_private) {
        if ((st.st_mode & 0077) != 0) {
            err = "Security violation: " + path + " must not be group/world accessible (need 0600/0700)";
            return false;
        }
    } else {
        if ((st.st_mode & 0022) != 0) {
            err = "Security violation: " + path + " must not be group/world writable";
            return false;
        }
    }
    return true;
}

bool write_file_atomic(const std::string& path, const std::string& content, unsigned mode,
                       std::string& err) {
    const std::string tmp = path + ".tmp." + std::to_string(getpid());
    ::unlink(tmp.c_str());
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        err = "Cannot create " + tmp + ": " + std::strerror(errno);
        return false;
    }
    size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd, content.data() + off, content.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    bool ok = off == content.size() && ::fchmod(fd, mode) == 0 && ::fsync(fd) == 0;
    ok = (::close(fd) == 0) && ok;
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
        err = "Cannot write " + path + ": " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool verify_file_sha256(const std::string& path, const std::string& expected_hex,
                        std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        err = "Failed to open file for SHA-256 verification: " + path;
        return false;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        err = "EVP_MD_CTX_new failed";
        return false;
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        err = "EVP_DigestInit_ex failed";
        return false;
    }

    char buf[65536];
    while (in.good()) {
        in.read(buf, sizeof(buf));
        std::streamsize n = in.gcount();
        if (n > 0 && EVP_DigestUpdate(ctx, buf, static_cast<size_t>(n)) != 1) {
            EVP_MD_CTX_free(ctx);
            err = "EVP_DigestUpdate failed";
            return false;
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    bool ok = EVP_DigestFinal_ex(ctx, digest, &dlen) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || dlen != 32) {
        err = "EVP_DigestFinal_ex failed";
        return false;
    }

    std::string actual = bytes_to_hex(digest, dlen);
    if (!constant_time_hex_eq(actual, trim_lower(expected_hex))) {
        err = "SHA-256 mismatch for " + path + " (got " + actual + ")";
        return false;
    }
    return true;
}

bool ensure_hmac_key(const std::string& key_path, std::vector<uint8_t>& out_key,
                     std::string& err) {
    if (fs::exists(key_path)) {
        return load_hmac_key(key_path, geteuid() == 0, out_key, err);
    }

    std::error_code ec;
    fs::create_directories(fs::path(key_path).parent_path(), ec);
    if (ec) {
        err = "Failed to create key directory: " + ec.message();
        return false;
    }

    out_key.resize(32);
    if (RAND_bytes(out_key.data(), static_cast<int>(out_key.size())) != 1) {
        err = "RAND_bytes failed generating HMAC key";
        return false;
    }

    const std::string bytes(out_key.begin(), out_key.end());
    return write_file_atomic(key_path, bytes, 0600, err);
}

bool load_hmac_key(const std::string& key_path, bool require_root_owned,
                   std::vector<uint8_t>& out_key, std::string& err) {
    if (require_root_owned) {
        if (!verify_root_owned_secure(key_path, true, false, err)) {
            return false;
        }
    }
    std::ifstream in(key_path, std::ios::binary);
    if (!in.is_open()) {
        err = "Missing HMAC key: " + key_path;
        return false;
    }
    out_key.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (out_key.size() < 32) {
        err = "Invalid HMAC key length in " + key_path;
        return false;
    }
    return true;
}

std::string compute_hmac_sha256_hex(const std::vector<uint8_t>& key,
                                    const std::string& data) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mlen = 0;
    unsigned char* res = HMAC(EVP_sha256(),
                              key.data(), static_cast<int>(key.size()),
                              reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                              mac, &mlen);
    if (!res || mlen != 32) return "";
    return bytes_to_hex(mac, mlen);
}

bool constant_time_hex_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size() || a.empty()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

bool usb_device_is_fixed(const std::string& usb_dev_dir, std::string& err) {
    const std::string removable = read_sysfs_attr(fs::path(usb_dev_dir) / "removable");
    if (removable == "fixed") return true;
    err = "Security violation: USB camera is not reported as built-in (removable=" +
          (removable.empty() ? "<missing>" : removable) + ")";
    return false;
}

bool verify_uvc_hardware_fd(int fd, const std::string& expected_vid,
                            const std::string& expected_pid, bool require_fixed_usb,
                            std::string& err) {
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
        err = "Camera fd is not a character device";
        return false;
    }
    unsigned int maj = major(st.st_rdev);
    unsigned int min = minor(st.st_rdev);
    if (maj != 81) {
        err = "Refusing non-V4L2 character device (major=" + std::to_string(maj) + ")";
        return false;
    }

    fs::path sys_char = fs::path("/sys/dev/char") / (std::to_string(maj) + ":" + std::to_string(min));
    std::error_code ec;
    fs::path v4l_dir = fs::canonical(sys_char, ec);
    if (ec) {
        err = "Cannot resolve sysfs node for camera device";
        return false;
    }

    // Verify real kernel driver is uvcvideo (blocks v4l2loopback / virtual cameras)
    fs::path driver_link = v4l_dir / "device" / "driver";
    fs::path driver_target = fs::canonical(driver_link, ec);
    if (ec || driver_target.filename() != "uvcvideo") {
        err = "Security violation: camera driver is not uvcvideo (virtual/loopback cameras are blocked)";
        return false;
    }

    fs::path usb_dev = v4l_dir / "device" / "..";
    if (require_fixed_usb && !usb_device_is_fixed(usb_dev.string(), err)) return false;

    if (!expected_vid.empty() && !expected_pid.empty()) {
        std::string vid = read_sysfs_attr(usb_dev / "idVendor");
        std::string pid = read_sysfs_attr(usb_dev / "idProduct");
        if (vid != trim_lower(expected_vid) || pid != trim_lower(expected_pid)) {
            err = "Security violation: camera USB ID " + vid + ":" + pid +
                  " does not match pinned hardware " + expected_vid + ":" + expected_pid;
            return false;
        }
    }
    return true;
}

bool detect_uvc_usb_ids(const std::string& dev_path, std::string& out_vid,
                        std::string& out_pid, std::string& out_bypath,
                        std::string& err) {
    struct stat st{};
    if (::stat(dev_path.c_str(), &st) != 0 || !S_ISCHR(st.st_mode)) {
        err = "Cannot stat video device: " + dev_path;
        return false;
    }
    unsigned int maj = major(st.st_rdev);
    unsigned int min = minor(st.st_rdev);
    if (maj != 81) {
        err = "Not a V4L2 character device";
        return false;
    }

    fs::path sys_char = fs::path("/sys/dev/char") / (std::to_string(maj) + ":" + std::to_string(min));
    std::error_code ec;
    fs::path v4l_dir = fs::canonical(sys_char, ec);
    if (ec) {
        err = "Cannot resolve sysfs node";
        return false;
    }
    fs::path driver_target = fs::canonical(v4l_dir / "device" / "driver", ec);
    if (ec || driver_target.filename() != "uvcvideo") {
        err = "Camera driver is not uvcvideo";
        return false;
    }

    fs::path usb_dev = v4l_dir / "device" / "..";
    out_vid = read_sysfs_attr(usb_dev / "idVendor");
    out_pid = read_sysfs_attr(usb_dev / "idProduct");
    if (out_vid.empty() || out_pid.empty()) {
        err = "Could not read USB idVendor/idProduct from sysfs";
        return false;
    }

    // Find stable /dev/v4l/by-path symlink pointing to the same real /dev/videoN
    out_bypath.clear();
    fs::path real_dev = fs::canonical(dev_path, ec);
    if (!ec && fs::exists("/dev/v4l/by-path")) {
        for (const auto& entry : fs::directory_iterator("/dev/v4l/by-path", ec)) {
            if (entry.path().filename().string().find("usbv2") != std::string::npos) continue;
            fs::path target = fs::canonical(entry.path(), ec);
            if (!ec && target == real_dev) {
                out_bypath = entry.path().string();
                break;
            }
        }
    }
    return true;
}

LockoutStatus check_lockout(const std::string& username, int max_failures,
                            int lockout_seconds) {
    LockoutStatus st;
    if (max_failures <= 0 || lockout_seconds <= 0) return st;

    fs::path p = fs::path("/run/irhello/lockout") / ("lockout_" + sanitize_user(username));
    std::ifstream in(p);
    if (!in.is_open()) return st;

    int fails = 0;
    long long last_ts = 0;
    if (!(in >> fails >> last_ts)) return st;

    long long now = static_cast<long long>(std::time(nullptr));
    long long elapsed = now - last_ts;
    if (elapsed < 0 || elapsed >= lockout_seconds) {
        return st;
    }
    st.failures = fails;
    if (fails >= max_failures) {
        st.locked = true;
        st.retry_after_sec = static_cast<int>(lockout_seconds - elapsed);
    }
    return st;
}

void record_auth_failure(const std::string& username, int max_failures,
                         int lockout_seconds) {
    if (geteuid() != 0 || max_failures <= 0 || lockout_seconds <= 0) return;

    std::error_code ec;
    fs::create_directories("/run/irhello/lockout", ec);
    ::chmod("/run/irhello", 0755);
    ::chmod("/run/irhello/lockout", 0700);

    fs::path p = fs::path("/run/irhello/lockout") / ("lockout_" + sanitize_user(username));
    int fails = 0;
    long long last_ts = 0;
    long long now = static_cast<long long>(std::time(nullptr));

    {
        std::ifstream in(p);
        if (in.is_open() && (in >> fails >> last_ts)) {
            if (now - last_ts >= lockout_seconds) fails = 0;
        }
    }
    ++fails;

    std::string tmp = p.string() + ".tmp";
    std::ofstream out(tmp, std::ios::trunc);
    if (out.is_open()) {
        out << fails << " " << now << "\n";
        out.close();
        ::chmod(tmp.c_str(), 0600);
        fs::rename(tmp, p, ec);
    }
}

void clear_lockout(const std::string& username) {
    if (geteuid() != 0) return;
    std::error_code ec;
    fs::remove(fs::path("/run/irhello/lockout") / ("lockout_" + sanitize_user(username)), ec);
}

void audit_log(int priority, const std::string& message) {
    openlog("irhello", LOG_PID | LOG_NDELAY, LOG_AUTHPRIV);
    syslog(priority, "%s", message.c_str());
    closelog();
}

}  // namespace irhello
