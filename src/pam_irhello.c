#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <systemd/sd-login.h>
#include <time.h>
#include <unistd.h>

#ifndef IRHELLO_SOCKET_PATH
#define IRHELLO_SOCKET_PATH "/run/irhello/auth.sock"
#endif

#define CONNECT_TIMEOUT_MS 1200
#define HARD_TIMEOUT_MS    6000

static int is_valid_token(const char* s) {
    if (!s || !*s) return 0;
    size_t len = strlen(s);
    if (len > 64) return 0;
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return 0;
    }
    return 1;
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static int verify_local_logind_session(pam_handle_t* pamh, const char* user, const char* service) {
    struct passwd pwd;
    struct passwd* res = NULL;
    char pbuf[1024];
    if (getpwnam_r(user, &pwd, pbuf, sizeof(pbuf), &res) != 0 || !res) {
        return 0;
    }
    const uid_t target_uid = pwd.pw_uid;

    // 1. Caller is inside a logind session-*.scope (SSH logins, local VTs, display greeters).
    //    SSH sessions ALWAYS land here and are strictly rejected because is_remote != 0 / no seat0.
    char* sess = NULL;
    if (sd_pid_get_session(getpid(), &sess) >= 0 && sess) {
        int is_remote = sd_session_is_remote(sess);
        int is_active = sd_session_is_active(sess);
        char* seat = NULL;
        int on_seat0 = (sd_session_get_seat(sess, &seat) >= 0 && seat && strcmp(seat, "seat0") == 0);
        if (seat) free(seat);

        uid_t sess_uid = (uid_t)-1;
        int got_uid = (sd_session_get_uid(sess, &sess_uid) >= 0);

        char* sclass = NULL;
        int is_greeter = (sd_session_get_class(sess, &sclass) >= 0 && sclass &&
                          strcmp(sclass, "greeter") == 0);
        if (sclass) free(sclass);
        free(sess);

        if (is_remote != 0 || !on_seat0 || is_active <= 0) {
            return 0;
        }
        if (got_uid && sess_uid == target_uid) {
            return 1;
        }
        // Allow login screen greeter on local seat0 only for plasmalogin/sddm
        if (is_greeter && service &&
            (strcmp(service, "plasmalogin") == 0 || strcmp(service, "sddm") == 0)) {
            return 1;
        }
        return 0;
    }

    // 2. Caller is inside systemd's per-user manager (user@<uid>.service), where modern
    //    Wayland desktop sessions (KDE Plasma 6 kscreenlocker_greet, Konsole, etc.) run.
    //    Enforce kernel cgroup owner_uid == target_uid AND that target_uid holds active local seat0.
    uid_t owner_uid = (uid_t)-1;
    if (sd_pid_get_owner_uid(getpid(), &owner_uid) >= 0) {
        if (owner_uid != target_uid) {
            return 0;
        }
        // For sudo from user@<uid>.service, also require an interactive TTY
        if (service && strcmp(service, "sudo") == 0) {
            const char* tty = NULL;
            if (pam_get_item(pamh, PAM_TTY, (const void**)&tty) != PAM_SUCCESS ||
                !tty || tty[0] == '\0') {
                return 0;
            }
        }
        char* active_sess = NULL;
        uid_t active_uid = (uid_t)-1;
        if (sd_seat_get_active("seat0", &active_sess, &active_uid) >= 0 && active_sess) {
            int ok = (sd_session_is_remote(active_sess) == 0 && active_uid == target_uid);
            free(active_sess);
            return ok;
        }
        return 0;
    }

    // 3. System-service helper (e.g. polkit-agent-helper-1 in system.slice):
    //    Only permit for polkit-1 when target_uid holds the active local seat0 session.
    if (service && strcmp(service, "polkit-1") == 0) {
        char* active_sess = NULL;
        uid_t active_uid = (uid_t)-1;
        if (sd_seat_get_active("seat0", &active_sess, &active_uid) >= 0 && active_sess) {
            int ok = (sd_session_is_remote(active_sess) == 0 && active_uid == target_uid);
            free(active_sess);
            return ok;
        }
    }

    return 0;
}

static int connect_nonblocking(const char* path, long long deadline_ms) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    int rc = connect(fd, (struct sockaddr*)&addr, sizeof(addr));
    if (rc == 0) return fd;
    if (errno != EINPROGRESS && errno != EAGAIN) {
        close(fd);
        return -1;
    }

    long long rem = deadline_ms - now_ms();
    if (rem > CONNECT_TIMEOUT_MS) rem = CONNECT_TIMEOUT_MS;
    if (rem <= 0) {
        close(fd);
        return -1;
    }

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (poll(&pfd, 1, (int)rem) <= 0) {
        close(fd);
        return -1;
    }

    int so_err = 0;
    socklen_t slen = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all_timeout(int fd, const char* data, size_t len, long long deadline_ms) {
    size_t off = 0;
    while (off < len) {
        long long rem = deadline_ms - now_ms();
        if (rem <= 0) return -1;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        if (poll(&pfd, 1, (int)rem) <= 0) return -1;
        ssize_t n = send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_line_timeout(int fd, char* buf, size_t cap, long long deadline_ms) {
    size_t idx = 0;
    while (idx + 1 < cap) {
        long long rem = deadline_ms - now_ms();
        if (rem <= 0) return -1;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, (int)rem);
        if (pr <= 0) return -1;
        char c = 0;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        if (n == 0) break;
        if (c == '\n') {
            buf[idx] = '\0';
            return (int)idx;
        }
        if (c != '\r') buf[idx++] = c;
    }
    buf[idx] = '\0';
    return idx > 0 ? (int)idx : -1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    int quiet = (flags & PAM_SILENT) != 0;
    int no_consent = 0;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "quiet") == 0) quiet = 1;
        else if (strcmp(argv[i], "no_consent") == 0) no_consent = 1;
    }

    // Refuse remote hosts explicitly
    const char* rhost = NULL;
    if (pam_get_item(pamh, PAM_RHOST, (const void**)&rhost) == PAM_SUCCESS &&
        rhost && rhost[0] != '\0') {
        return PAM_IGNORE;
    }

    const char* user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !is_valid_token(user)) {
        return PAM_IGNORE;
    }

    const char* service = NULL;
    if (pam_get_item(pamh, PAM_SERVICE, (const void**)&service) != PAM_SUCCESS ||
        !is_valid_token(service)) {
        service = "unknown";
    }

    // Kernel-verified logind session binding (immune to `env -u SSH_*` bypasses)
    if (!verify_local_logind_session(pamh, user, service)) {
        return PAM_IGNORE;
    }

    // Explicit interactive consent for sudo to block silent background malware harvesting
    if (!no_consent && strcmp(service, "sudo") == 0) {
        char* resp = NULL;
        int prc = pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &resp,
                             "irhello: Press Enter to scan IR face (or 'p' + Enter for password): ");
        if (prc != PAM_SUCCESS) {
            if (resp) free(resp);
            return PAM_IGNORE;
        }
        int non_empty = (resp && resp[0] != '\0');
        if (resp) free(resp);
        if (non_empty) {
            return PAM_IGNORE;
        }
    }

    // Overall deadline starts BEFORE connect() so a flooded daemon can never hang PAM
    long long deadline = now_ms() + HARD_TIMEOUT_MS;
    int fd = connect_nonblocking(IRHELLO_SOCKET_PATH, deadline);
    if (fd < 0) {
        return PAM_IGNORE;
    }

    char req[160];
    int rn = snprintf(req, sizeof(req), "VERIFY %s %s\n", user, service);
    if (rn <= 0 || (size_t)rn >= sizeof(req) ||
        send_all_timeout(fd, req, (size_t)rn, deadline) != 0) {
        close(fd);
        return PAM_IGNORE;
    }

    char resp[128];
    while (read_line_timeout(fd, resp, sizeof(resp), deadline) > 0) {
        if (strcmp(resp, "SCANNING") == 0) {
            if (!quiet) {
                pam_info(pamh, "irhello: Verifying live IR face...");
            }
            continue;
        }
        if (strcmp(resp, "COVER_WAIT") == 0) {
            deadline = now_ms() + 10000;
            if (!quiet) {
                pam_info(pamh, "irhello: Camera cover is closed — slide it open now to unlock...");
            }
            continue;
        }
        if (strcmp(resp, "OK") == 0) {
            close(fd);
            if (!quiet) {
                pam_info(pamh, "irhello: Identity verified.");
            }
            return PAM_SUCCESS;
        }
        if (strcmp(resp, "COVER_CLOSED") == 0) {
            close(fd);
            if (!quiet) {
                pam_info(pamh, "irhello: Camera cover still closed — enter password.");
            }
            return PAM_IGNORE;
        }
        if (strncmp(resp, "LOCKED", 6) == 0) {
            close(fd);
            if (!quiet) {
                pam_error(pamh, "irhello: Biometric auth temporarily locked — enter password.");
            }
            return PAM_IGNORE;
        }
        // BUSY, NO_MATCH, or SKIP
        break;
    }

    close(fd);
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
