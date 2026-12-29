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
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>

#include "camera.hpp"
#include "config.hpp"
#include "face_engine.hpp"
#include "security.hpp"
#include "store.hpp"
#include "verifier.hpp"

namespace fs = std::filesystem;

namespace {

constexpr const char* kDefaultSocketPath = "/run/irhello/auth.sock";
constexpr int kIdleExitSeconds = 300;

std::atomic<bool> g_stop{false};

void handle_signal(int) {
    g_stop.store(true);
}

bool is_valid_username(const std::string& u) {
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

bool read_line(int fd, std::string& out, int timeout_ms) {
    out.clear();
    pollfd pfd{fd, POLLIN, 0};
    char ch = 0;
    while (out.size() < 256) {
        int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr <= 0) return false;
        ssize_t n = ::recv(fd, &ch, 1, 0);
        if (n <= 0) return !out.empty();
        if (ch == '\n') return true;
        if (ch != '\r') out.push_back(ch);
    }
    return true;
}

int get_systemd_listen_fd() {
    const char* lpid = std::getenv("LISTEN_PID");
    const char* lfds = std::getenv("LISTEN_FDS");
    if (!lpid || !lfds) return -1;
    if (std::atol(lpid) != static_cast<long>(getpid())) return -1;
    if (std::atoi(lfds) < 1) return -1;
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

    if (::listen(fd, 8) < 0) {
        err = std::string("listen() failed: ") + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    return fd;
}

void handle_client(int cfd, irhello::FaceEngine& warm_engine) {
    ucred cred{};
    socklen_t clen = sizeof(cred);
    if (::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        write_all(cfd, "SKIP\n");
        return;
    }

    std::string line;
    if (!read_line(cfd, line, 1000)) {
        write_all(cfd, "SKIP\n");
        return;
    }

    if (line == "PING") {
        write_all(cfd, "PONG\n");
        return;
    }

    if (line.rfind("LIST ", 0) == 0) {
        std::string user = line.substr(5);
        if (!is_valid_username(user)) {
            write_all(cfd, "END\n");
            return;
        }
        passwd* pw = getpwnam(user.c_str());
        if (!pw || (cred.uid != 0 && cred.uid != pw->pw_uid)) {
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
                    // Metadata only — NEVER expose biometric embeddings over the socket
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

    std::string user = line.substr(7);
    if (!is_valid_username(user)) {
        write_all(cfd, "SKIP\n");
        return;
    }

    // Peer authorization: only root (sudo, polkit, plasmalogin) OR the target user
    // themselves (kscreenlocker) may request verification for 'user'.
    passwd* pw = getpwnam(user.c_str());
    if (!pw || (cred.uid != 0 && cred.uid != pw->pw_uid)) {
        irhello::audit_log(LOG_WARNING,
                           "Rejected cross-user auth request from uid=" +
                               std::to_string(cred.uid) + " for user='" + user + "'");
        write_all(cfd, "SKIP\n");
        return;
    }

    irhello::Config cfg;
    std::string err;
    if (!irhello::Config::load_strict_pam(cfg, err)) {
        irhello::audit_log(LOG_CRIT, "irhellod strict config load failed: " + err);
        write_all(cfd, "SKIP\n");
        return;
    }

    // Fast pre-check before emitting SCANNING so un-enrolled users feel 0ms delay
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

    // Notify PAM client that active IR verification is starting
    write_all(cfd, "SCANNING\n");

    auto res = irhello::run_ir_verification(
        cfg, "", user, false, true, "", &warm_engine,
        [cfd]() { write_all(cfd, "COVER_WAIT\n"); });
    switch (res.status) {
        case irhello::VerifyStatus::Success:
            write_all(cfd, "OK\n");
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

    irhello::Config init_cfg;
    std::string err;
    if (!irhello::Config::load_strict_pam(init_cfg, err)) {
        irhello::audit_log(LOG_CRIT, "irhellod startup failed (config): " + err);
        std::cerr << "irhellod config error: " << err << "\n";
        return 1;
    }

    // Verify SHA-256 and load ONNX models once at startup for fast subsequent unlocks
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
            if (socket_activated) break;  // Exit cleanly when idle; systemd restarts on next connect
            continue;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        handle_client(cfd, warm_engine);
        ::close(cfd);
    }

    ::close(listen_fd);
    if (!socket_activated) {
        ::unlink(sock_path.c_str());
    }
    return 0;
}
