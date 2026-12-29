#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef IRHELLO_BIN
#define IRHELLO_BIN "/usr/bin/irhello"
#endif

#ifndef IRHELLO_BIN_FALLBACK
#define IRHELLO_BIN_FALLBACK "/usr/local/bin/irhello"
#endif

#ifndef IRHELLO_USERS_DIR
#define IRHELLO_USERS_DIR "/etc/irhello/users"
#endif

#define HARD_TIMEOUT_MS 5000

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

static int verify_root_file(const char* path, int require_private) {
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (!S_ISREG(st.st_mode)) return 0;
    if (st.st_uid != 0) return 0;
    if (require_private) {
        if ((st.st_mode & 0077) != 0) return 0;
    } else {
        if ((st.st_mode & 0022) != 0) return 0;
    }
    return 1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    (void)flags;

    int quiet = 0;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "quiet") == 0) quiet = 1;
    }

    // Never attempt IR face unlock over SSH / remote sessions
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

    // Verify helper binary and enrolled user store are root-owned and tamper-safe
    const char* helper_bin = NULL;
    if (verify_root_file(IRHELLO_BIN, 0) && access(IRHELLO_BIN, X_OK) == 0) {
        helper_bin = IRHELLO_BIN;
    } else if (verify_root_file(IRHELLO_BIN_FALLBACK, 0) &&
               access(IRHELLO_BIN_FALLBACK, X_OK) == 0) {
        helper_bin = IRHELLO_BIN_FALLBACK;
    } else {
        return PAM_IGNORE;
    }
    char faces_path[256];
    int n = snprintf(faces_path, sizeof(faces_path), "%s/%s.faces", IRHELLO_USERS_DIR, user);
    if (n <= 0 || (size_t)n >= sizeof(faces_path) || !verify_root_file(faces_path, 1)) {
        return PAM_IGNORE;
    }

    if (!quiet) {
        pam_info(pamh, "irhello: Verifying live IR face...");
    }

    pid_t pid = fork();
    if (pid < 0) {
        return PAM_IGNORE;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }

        // Execute verify-pam with a strictly sanitized environment (no LD_PRELOAD, IRHELLO_*, HOME)
        char* const args[] = {
            (char*)helper_bin,
            (char*)"verify-pam",
            (char*)"--user",
            (char*)user,
            NULL,
        };
        char* const clean_env[] = {
            (char*)"PATH=/usr/local/bin:/usr/bin:/bin",
            (char*)"LC_ALL=C",
            NULL,
        };
        execve(helper_bin, args, clean_env);
        _exit(2);
    }

    // Hard watchdog wait loop so a hardware/driver hiccup can never hang login or sudo
    const long long deadline = now_ms() + HARD_TIMEOUT_MS;
    int status = 0;
    int reaped = 0;
    while (now_ms() < deadline) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            reaped = 1;
            break;
        }
        if (r < 0 && errno != EINTR) {
            break;
        }
        struct timespec sl = {0, 20 * 1000 * 1000};  // 20 ms
        nanosleep(&sl, NULL);
    }

    if (!reaped) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        return PAM_IGNORE;
    }

    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        if (code == 0) {
            if (!quiet) {
                pam_info(pamh, "irhello: Identity verified.");
            }
            return PAM_SUCCESS;
        }
        if (code == 3 && !quiet) {
            pam_error(pamh, "irhello: Camera cover is closed — open the cover and try again.");
        }
    }

    // Always return PAM_IGNORE on failure/cover-closed/lockout/timeout so faillock isn't tripped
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
