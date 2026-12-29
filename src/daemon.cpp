#include <errno.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>

#include "camera.hpp"
#include "config.hpp"
#include "conn_limiter.hpp"
#include "face_engine.hpp"
#include "security.hpp"
#include "session_policy.h"
#include "store.hpp"
#include "verifier.hpp"

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

constexpr const char* kDefaultSocketPath = "/run/irhello/auth.sock";
constexpr int kIdleExitSeconds = 300;
constexpr int kTotalReqTimeoutMs = 500;

std::atomic<bool> g_stop{false};
irhello::ConnectionLimiter g_connections;
std::atomic<bool> g_verify_busy{false};
bool g_has_tpm2 = false;
std::mutex g_rate_mutex;
std::unordered_map<uid_t, Clock::time_point> g_last_verify_by_uid;

void handle_signal(int) {
    g_stop.store(true);
}

bool is_valid_token(const std::string& u) {
    if (u.empty() || u.size() > 64 || u == "." || u == "..") return false;
    for (char c : u) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

void write_all(int fd, const std::string& s) {
    size_t off = 0;
    while (off < s.size()) {
        ssize_t n = ::send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
}

// Single total deadline for the entire request line (immune to slow-drip DoS)
bool read_line_total_timeout(int fd, std::string& out, int total_timeout_ms) {
    out.clear();
    const auto deadline = Clock::now() + std::chrono::milliseconds(total_timeout_ms);
    char ch = 0;
    while (out.size() < 256) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (rem <= 0) return false;
        pollfd pfd{fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, static_cast<int>(rem));
        if (pr <= 0) return false;
        ssize_t n = ::recv(fd, &ch, 1, 0);
        if (n <= 0) return !out.empty();
        if (ch == '\n') return true;
        if (ch != '\r') out.push_back(ch);
    }
    return false;  // Reject oversized lines
}

bool is_client_disconnected(int fd) {
    pollfd pfd{fd, POLLRDHUP | POLLHUP | POLLERR, 0};
    if (::poll(&pfd, 1, 0) > 0) {
        if (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) {
            return true;
        }
    }
    return false;
}

int get_systemd_listen_fd() {
    const char* lpid = std::getenv("LISTEN_PID");
    const char* lfds = std::getenv("LISTEN_FDS");
    if (!lpid || !lfds) return -1;
    if (std::atol(lpid) != static_cast<long>(getpid())) return -1;
    if (std::atoi(lfds) != 1) return -1;
    struct stat st{};
    if (::fstat(3, &st) != 0 || !S_ISSOCK(st.st_mode)) return -1;
    return 3;  // SD_LISTEN_FDS_START
}

int bind_standalone_socket(const std::string& path, std::string& err) {
    std::error_code ec;
    fs::create_directories(fs::path(path).parent_path(), ec);
    ::chmod(fs::path(path).parent_path().c_str(), 0755);
    ::unlink(path.c_str());

    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = std::string("socket() failed: ") + std::strerror(errno);
        return -1;
    }

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        err = "Socket path too long";
        return -1;
    }
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        err = std::string("bind() failed: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    ::chmod(path.c_str(), 0666);

    if (::listen(fd, 16) < 0) {
        err = std::string("listen() failed: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    return fd;
}

void handle_client(int cfd, uid_t peer_uid, irhello::FaceEngine* warm_engine) {
    std::string line;
    if (!read_line_total_timeout(cfd, line, kTotalReqTimeoutMs)) {
        write_all(cfd, "SKIP\n");
        return;
    }

    if (line == "PING") {
        write_all(cfd, "PONG\n");
        return;
    }

    if (line == "STATUS") {
        auto meta = irhello::read_master_key_meta();
        std::string backend = meta.backend.empty() ? "unknown" : meta.backend;
        irhello::Config cfg;
        std::string err;
        bool cfg_ok = irhello::Config::load_strict_pam(cfg, err);
        write_all(cfd, "STORE_FORMAT=v4-aes256gcm\n");
        write_all(cfd, "KEY_BACKEND=" + backend + "\n");
        write_all(cfd, std::string("TPM2_AVAILABLE=") + (g_has_tpm2 ? "yes\n" : "no\n"));
        write_all(cfd, std::string("RGB_ANTISPOOF=") +
                           (cfg_ok && cfg.require_rgb_antispoof ? "yes\n" : "no\n"));
        write_all(cfd, std::string("OPEN_EYES=") +
                           (cfg_ok && cfg.require_open_eyes ? "yes\n" : "no\n"));
        write_all(cfd, "END\n");
        return;
    }

    if (line.rfind("LIST ", 0) == 0) {
        std::string user = line.substr(5);
        if (!is_valid_token(user)) {
            write_all(cfd, "END\n");
            return;
        }
        passwd pwd{};
        passwd* pw = nullptr;
        char pbuf[1024];
        if (getpwnam_r(user.c_str(), &pwd, pbuf, sizeof(pbuf), &pw) != 0 || !pw ||
            (peer_uid != 0 && peer_uid != pw->pw_uid)) {
            write_all(cfd, "END\n");
            return;
        }
        irhello::Config cfg;
        std::string err;
        if (irhello::Config::load_strict_pam(cfg, err)) {
            irhello::FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
            std::vector<irhello::StoredFace> enrolled;
            if (store.load_user_checked(user, true, enrolled, err)) {
                for (const auto& f : enrolled) {
                    write_all(cfd, "MODEL " + std::to_string(f.id) + "|" + f.created_at + "|" +
                                       f.label + "\n");
                }
            }
        }
        write_all(cfd, "END\n");
        return;
    }

    if (line.rfind("VERIFY ", 0) != 0) {
        write_all(cfd, "SKIP\n");
        return;
    }

    // "VERIFY <user> <service>"
    std::istringstream iss(line.substr(7));
    std::string user, service, extra;
    iss >> user >> service >> extra;
    if (!is_valid_token(user) || !is_valid_token(service) || !extra.empty()) {
        write_all(cfd, "SKIP\n");
        return;
    }

    // Per-UID rate limit for non-root callers to prevent camera-monopoly DoS
    if (peer_uid != 0) {
        std::lock_guard<std::mutex> lk(g_rate_mutex);
        auto now = Clock::now();
        auto it = g_last_verify_by_uid.find(peer_uid);
        if (it != g_last_verify_by_uid.end() &&
            now - it->second < std::chrono::milliseconds(750)) {
            write_all(cfd, "BUSY\n");
            return;
        }
        g_last_verify_by_uid[peer_uid] = now;
    }

    passwd pwd{};
    passwd* pw = nullptr;
    char pbuf[1024];
    if (getpwnam_r(user.c_str(), &pwd, pbuf, sizeof(pbuf), &pw) != 0 || !pw ||
        (peer_uid != 0 && peer_uid != pw->pw_uid)) {
        irhello::audit_log(LOG_WARNING,
                           "Rejected cross-user auth request from uid=" +
                               std::to_string(peer_uid) + " for user='" + user + "'");
        write_all(cfd, "SKIP\n");
        return;
    }

    // Same rules as pam_irhello.so, applied to the kernel-verified peer of this socket
    auto request_is_local = [&]() {
        const char* why = "";
        if (irhello_session_allowed(service.c_str(), pw->pw_uid, cfd, &why)) return true;
        irhello::audit_log(LOG_WARNING, "Rejected auth for user='" + user + "' svc='" + service +
                                            "': " + why);
        return false;
    };
    if (!request_is_local()) {
        write_all(cfd, "SKIP\n");
        return;
    }

    // Only one hardware IR scan at a time — reject concurrent callers immediately with BUSY
    bool expected = false;
    if (!g_verify_busy.compare_exchange_strong(expected, true)) {
        write_all(cfd, "BUSY\n");
        return;
    }
    struct BusyGuard {
        ~BusyGuard() { g_verify_busy.store(false); }
    } busy_guard;

    irhello::Config cfg;
    std::string err;
    if (!irhello::Config::load_strict_pam(cfg, err)) {
        irhello::audit_log(LOG_CRIT, "irhellod strict config load failed: " + err);
        write_all(cfd, "SKIP\n");
        return;
    }

    if (cfg.check_lid_state && irhello::IrCamera::is_lid_closed()) {
        write_all(cfd, "SKIP\n");
        return;
    }
    auto lo = irhello::check_lockout(user, cfg.max_failures, cfg.lockout_seconds);
    if (lo.locked) {
        irhello::audit_log(LOG_WARNING,
                           "Biometric auth blocked by lockout for user '" + user +
                               "' (" + std::to_string(lo.retry_after_sec) + "s left)");
        write_all(cfd, "LOCKED " + std::to_string(lo.retry_after_sec) + "\n");
        return;
    }

    irhello::FaceStore store(cfg.resolve_store_dir(), cfg.resolve_hmac_key_path());
    std::vector<irhello::StoredFace> enrolled;
    if (!store.load_user_checked(user, true, enrolled, err)) {
        irhello::audit_log(LOG_CRIT, "irhellod face store error for '" + user + "': " + err);
        write_all(cfd, "SKIP\n");
        return;
    }
    if (enrolled.empty()) {
        write_all(cfd, "SKIP\n");
        return;
    }

    write_all(cfd, "SCANNING\n");

    auto res = irhello::run_ir_verification(
        cfg, "", user, false, true, "", warm_engine,
        [cfd]() { write_all(cfd, "COVER_WAIT\n"); },
        [cfd]() { return is_client_disconnected(cfd); },
        []() { return g_stop.load(); });

    if (is_client_disconnected(cfd)) return;

    switch (res.status) {
        case irhello::VerifyStatus::Success:
            // The scan took seconds: the screen may have been locked or the seat switched since
            write_all(cfd, request_is_local() ? "OK\n" : "SKIP\n");
            break;
        case irhello::VerifyStatus::CoverClosed:
            write_all(cfd, "COVER_CLOSED\n");
            break;
        case irhello::VerifyStatus::LockedOut:
            write_all(cfd, "LOCKED " + std::to_string(res.retry_after_sec) + "\n");
            break;
        case irhello::VerifyStatus::NoMatch:
            write_all(cfd, "NO_MATCH\n");
            break;
        case irhello::VerifyStatus::Skip:
            write_all(cfd, "SKIP\n");
            break;
    }
}

// Thread entry point: whatever a request does, the slot is freed and the daemon stays up
void serve_client(int cfd, uid_t peer_uid, irhello::FaceEngine* warm_engine) noexcept {
    try {
        handle_client(cfd, peer_uid, warm_engine);
    } catch (const std::exception& e) {
        syslog(LOG_AUTHPRIV | LOG_ERR, "irhellod: request failed: %s", e.what());
    } catch (...) {
        syslog(LOG_AUTHPRIV | LOG_ERR, "irhellod: request failed: unknown exception");
    }
    ::close(cfd);
    g_connections.release(peer_uid);
}

}  // namespace

int main(int argc, char** argv) {
    if (geteuid() != 0) {
        std::cerr << "irhellod must run as root.\n";
        return 1;
    }

    std::string sock_path = kDefaultSocketPath;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--socket" && i + 1 < argc) {
            sock_path = argv[++i];
        }
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGPIPE, SIG_IGN);

    g_has_tpm2 = irhello::has_tpm2_hardware();

    irhello::Config init_cfg = irhello::Config::load();
    std::string err;
    irhello::FaceEngine warm_engine;
    if (!warm_engine.init(init_cfg.resolve_models_dir(argv[0]), init_cfg.num_threads, err, true)) {
        irhello::audit_log(LOG_CRIT, "irhellod startup failed (models): " + err);
        std::cerr << "irhellod model error: " << err << "\n";
        return 1;
    }

    bool socket_activated = false;
    int listen_fd = get_systemd_listen_fd();
    if (listen_fd >= 0) {
        socket_activated = true;
    } else {
        listen_fd = bind_standalone_socket(sock_path, err);
        if (listen_fd < 0) {
            irhello::audit_log(LOG_CRIT, "irhellod bind failed: " + err);
            std::cerr << "irhellod bind error: " << err << "\n";
            return 1;
        }
    }

    irhello::audit_log(LOG_INFO, "irhellod started (socket_activated=" +
                                     std::string(socket_activated ? "yes" : "no") + ")");

    while (!g_stop.load()) {
        pollfd pfd{listen_fd, POLLIN, 0};
        int timeout_ms = socket_activated ? (kIdleExitSeconds * 1000) : 5000;
        int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr == 0) {
            if (socket_activated && g_connections.active() == 0) break;
            continue;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) continue;

        ucred cred{};
        socklen_t clen = sizeof(cred);
        if (::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            !g_connections.try_acquire(cred.uid)) {
            write_all(cfd, "BUSY\n");
            ::close(cfd);
            continue;
        }
        try {
            std::thread(serve_client, cfd, cred.uid, &warm_engine).detach();
        } catch (const std::system_error&) {  // out of threads
            ::close(cfd);
            g_connections.release(cred.uid);
        }
    }

    // Wait briefly for in-flight client handlers before tearing down warm_engine
    for (int i = 0; i < 60 && g_connections.active() > 0; ++i) {
        usleep(100000);
    }

    ::close(listen_fd);
    if (!socket_activated) {
        ::unlink(sock_path.c_str());
    }
    return 0;
}
