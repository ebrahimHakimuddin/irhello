#include "security.hpp"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <syslog.h>
#include <systemd/sd-login.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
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

    std::string tmp = key_path + ".tmp." + std::to_string(getpid());
    ::unlink(tmp.c_str());
    int kfd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (kfd < 0) {
        err = "Failed to securely create HMAC key: " + tmp;
        return false;
    }
    ssize_t written = ::write(kfd, out_key.data(), out_key.size());
    int close_rc = ::close(kfd);
    if (written != static_cast<ssize_t>(out_key.size()) || close_rc != 0) {
        ::unlink(tmp.c_str());
        err = "Failed writing HMAC key bytes";
        return false;
    }
    fs::rename(tmp, key_path, ec);
    if (ec) {
        ::unlink(tmp.c_str());
        err = "Failed committing HMAC key: " + ec.message();
        return false;
    }
    return true;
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
    auto read_trimmed = [](const fs::path& p) -> std::string {
        std::ifstream f(p);
        std::string s;
        std::getline(f, s);
        return trim_lower(s);
    };

    if (require_fixed_usb) {
        std::string rem = read_trimmed(usb_dev / "removable");
        if (!rem.empty() && rem != "fixed") {
            err = "Security violation: refusing non-fixed/removable USB camera (removable=" + rem + ")";
            return false;
        }
    }

    if (!expected_vid.empty() && !expected_pid.empty()) {
        std::string vid = read_trimmed(usb_dev / "idVendor");
        std::string pid = read_trimmed(usb_dev / "idProduct");
        if (vid != trim_lower(expected_vid) || pid != trim_lower(expected_pid)) {
            err = "Security violation: camera USB ID " + vid + ":" + pid +
                  " does not match pinned hardware " + expected_vid + ":" + expected_pid;
            return false;
        }
    }
    return true;
}

bool verify_active_local_seat_user(uint32_t target_uid, bool allow_greeter_pid,
                                   int caller_pid, std::string& err) {
    // 1. Check whether target_uid owns the active local seat0 session right now
    char* active_sess = nullptr;
    uid_t active_uid = static_cast<uid_t>(-1);
    if (sd_seat_get_active("seat0", &active_sess, &active_uid) >= 0 && active_sess) {
        bool is_remote = (sd_session_is_remote(active_sess) > 0);
        char* sclass = nullptr;
        bool is_greeter = false;
        if (sd_session_get_class(active_sess, &sclass) >= 0 && sclass) {
            is_greeter = (std::string(sclass) == "greeter");
            std::free(sclass);
        }
        std::free(active_sess);

        if (!is_remote && active_uid == static_cast<uid_t>(target_uid)) {
            // Also verify caller itself via kernel cgroup (blocks remote/SSH or cross-user callers)
            if (caller_pid > 0) {
                char* csess = nullptr;
                if (sd_pid_get_session(static_cast<pid_t>(caller_pid), &csess) >= 0 && csess) {
                    bool caller_remote = (sd_session_is_remote(csess) > 0);
                    char* cseat = nullptr;
                    bool on_seat0 = (sd_session_get_seat(csess, &cseat) >= 0 && cseat &&
                                     std::string(cseat) == "seat0");
                    if (cseat) std::free(cseat);
                    uid_t csess_uid = static_cast<uid_t>(-1);
                    bool got_cuid = (sd_session_get_uid(csess, &csess_uid) >= 0);
                    std::free(csess);
                    if (caller_remote || !on_seat0 ||
                        (got_cuid && csess_uid != static_cast<uid_t>(target_uid))) {
                        err = "caller session is remote, not on seat0, or belongs to another user";
                        return false;
                    }
                } else {
                    uid_t cowner = static_cast<uid_t>(-1);
                    if (sd_pid_get_owner_uid(static_cast<pid_t>(caller_pid), &cowner) >= 0 &&
                        cowner != static_cast<uid_t>(target_uid)) {
                        err = "caller user-slice belongs to another user";
                        return false;
                    }
                }
            }
            return true;
        }

        if (allow_greeter_pid && !is_remote && is_greeter) {
            return true;
        }

        err = "target user does not hold the active local seat0 session";
        return false;
    }

    err = "no active local seat0 logind session";
    return false;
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

    auto read_trimmed = [](const fs::path& p) -> std::string {
        std::ifstream f(p);
        std::string s;
        std::getline(f, s);
        return trim_lower(s);
    };
    fs::path usb_dev = v4l_dir / "device" / "..";
    out_vid = read_trimmed(usb_dev / "idVendor");
    out_pid = read_trimmed(usb_dev / "idProduct");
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
