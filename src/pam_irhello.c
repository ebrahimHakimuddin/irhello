#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <poll.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef IRHELLO_SOCKET_PATH
#define IRHELLO_SOCKET_PATH "/run/irhello/auth.sock"
#endif

#define HARD_TIMEOUT_MS 6000

static int is_valid_username(const char* u) {
    if (!u || !*u) return 0;
    size_t len = strlen(u);
    if (len > 64) return 0;
    if (strcmp(u, ".") == 0 || strcmp(u, "..") == 0) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)u[i];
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
        if (n <= 0) break;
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
    (void)flags;

    int quiet = 0;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "quiet") == 0) quiet = 1;
    }

    // Never attempt IR face unlock over SSH / remote hosts
    const char* rhost = NULL;
    if (pam_get_item(pamh, PAM_RHOST, (const void**)&rhost) == PAM_SUCCESS &&
        rhost && rhost[0] != '\0') {
        return PAM_IGNORE;
    }
    if (getenv("SSH_CONNECTION") || getenv("SSH_CLIENT") || getenv("SSH_TTY")) {
        return PAM_IGNORE;
    }

    const char* user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !is_valid_username(user)) {
        return PAM_IGNORE;
    }

    // Connect to root irhellod over AF_UNIX (works inside polkit sandbox & non-root kscreenlocker)
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return PAM_IGNORE;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, IRHELLO_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(fd);
        return PAM_IGNORE;
    }

    char req[128];
    int rn = snprintf(req, sizeof(req), "VERIFY %s\n", user);
    if (rn <= 0 || (size_t)rn >= sizeof(req)) {
        close(fd);
        return PAM_IGNORE;
    }
    if (send(fd, req, (size_t)rn, MSG_NOSIGNAL) != rn) {
        close(fd);
        return PAM_IGNORE;
    }

    long long deadline = now_ms() + HARD_TIMEOUT_MS;
    char resp[128];
    while (read_line_timeout(fd, resp, sizeof(resp), deadline) > 0) {
        if (strcmp(resp, "SCANNING") == 0) {
            if (!quiet) {
                pam_info(pamh, "irhello: Verifying live IR face...");
            }
            continue;
        }
        if (strcmp(resp, "COVER_WAIT") == 0) {
            // Extend watchdog while user slides open the physical camera cover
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
        // NO_MATCH or SKIP
        break;
    }

    close(fd);
    // Always return PAM_IGNORE on miss/timeout/cover-closed so faillock never trips
    // and PAM cleanly falls through to password authentication.
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
