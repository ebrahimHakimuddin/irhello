#define _GNU_SOURCE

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
#include <time.h>
#include <unistd.h>

#include "auth_limits.h"
#include "session_policy.h"

#ifndef IRHELLO_SOCKET_PATH
#define IRHELLO_SOCKET_PATH "/run/irhello/auth.sock"
#endif

#define CONNECT_TIMEOUT_MS 1200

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

static int request_is_local(const char* user, const char* service) {
    struct passwd pwd;
    struct passwd* res = NULL;
    char pbuf[4096];
    if (getpwnam_r(user, &pwd, pbuf, sizeof(pbuf), &res) != 0 || !res) return 0;
    const char* why = NULL;
    return irhello_session_allowed(service, res->pw_uid, -1, &why);
}

/* Ask before scanning for sudo. An empty answer means "scan my face". Anything else is the user's
 * password and is handed on to pam_unix (try_first_pass), so typing it straight away or piping it
 * into `sudo -S` keeps working. This is a convenience for the person at the keyboard. Software
 * running as the same user can answer it too, so it is not a security boundary. */
static int user_wants_scan(pam_handle_t* pamh) {
    char* resp = NULL;
    int rc = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &resp,
                        "irhello: Press Enter to scan IR face, or type password: ");
    if (!resp) return 0;
    int scan = rc == PAM_SUCCESS && resp[0] == '\0';
    if (rc == PAM_SUCCESS && !scan) pam_set_item(pamh, PAM_AUTHTOK, resp);
    explicit_bzero(resp, strlen(resp));
    free(resp);
    return scan;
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

    if (!request_is_local(user, service)) return PAM_IGNORE;

    if (strcmp(service, "sudo") == 0) {
        const char* tty = NULL;
        if (pam_get_item(pamh, PAM_TTY, (const void**)&tty) != PAM_SUCCESS || !tty || !tty[0]) {
            return PAM_IGNORE;
        }
        if (!no_consent && !user_wants_scan(pamh)) return PAM_IGNORE;
    }

    // The deadline starts before connect(), so a flooded or stuck daemon can never hang PAM
    long long deadline = now_ms() + IRHELLO_START_TIMEOUT_MS;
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
            deadline = now_ms() + IRHELLO_PAM_SCAN_WAIT_MS;
            if (!quiet) {
                pam_info(pamh, "irhello: Verifying live IR face...");
            }
            continue;
        }
        if (strcmp(resp, "COVER_WAIT") == 0) {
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
