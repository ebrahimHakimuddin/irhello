/* Drives the real pam_irhello.c through libpam with a fake daemon and a private PAM config. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static const char* answer;  /* what the user types; NULL = Ctrl-C */
static int prompts, last_style;
static const char* script;  /* daemon reply; "~" sleeps 6.5 s, NULL = say nothing */
static char request[256];
static int requests;

static int conv(int n, const struct pam_message** m, struct pam_response** r, void* d) {
    (void)d;
    *r = calloc((size_t)n, sizeof(**r));
    for (int i = 0; i < n; ++i) {
        if (m[i]->msg_style != PAM_PROMPT_ECHO_OFF && m[i]->msg_style != PAM_PROMPT_ECHO_ON) continue;
        ++prompts;
        last_style = m[i]->msg_style;
        if (!answer) { free(*r); *r = NULL; return PAM_CONV_ERR; }
        (*r)[i].resp = strdup(answer);
    }
    return PAM_SUCCESS;
}

static void* daemon_main(void* p) {
    int l = *(int*)p;
    for (;;) {
        int c = accept(l, NULL, NULL);
        ssize_t n = read(c, request, sizeof(request) - 1);
        request[n > 0 ? n : 0] = 0;
        ++requests;
        if (!script) { char b; while (read(c, &b, 1) > 0) {} }
        for (const char* s = script; s && *s; ++s) {
            if (*s == '~') usleep(6500000);
            else if (write(c, s, 1) != 1) break;
        }
        close(c);
    }
    return NULL;
}

static int failures;
static void check(int ok, const char* what) { if (!ok) { printf("FAIL %s\n", what); ++failures; } }

static int run(const char* confdir, const char* so, const char* service, const char* tty, int* wiped) {
    pam_handle_t* h = NULL;
    struct pam_conv c = {conv, NULL};
    prompts = requests = 0;
    request[0] = 0;
    if (pam_start_confdir(service, getpwuid(getuid())->pw_name, &c, confdir, &h) != PAM_SUCCESS) exit(2);
    if (tty) pam_set_item(h, PAM_TTY, tty);
    int rc = pam_authenticate(h, 0);
    if (wiped) {
        void* mod = dlopen(so, RTLD_NOLOAD | RTLD_NOW);
        int* w = mod ? dlsym(mod, "test_wiped_bytes") : NULL;
        *wiped = w ? *w : -1;
    }
    pam_end(h, rc);
    return rc;
}

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    const char *dir = argv[1], *so = argv[2];
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", argv[3]);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(l, (void*)&a, sizeof(a)) || listen(l, 4)) return 2;
    pthread_t t;
    pthread_create(&t, NULL, daemon_main, &l);
    int wiped = 0;
    char want[256];

    /* the stack behind pam_irhello only accepts PAM_AUTHTOK == "s3cret" */
    script = "SCANNING\nOK\n";
    answer = "s3cret";
    check(run(dir, so, "sudo", "/dev/pts/9", &wiped) == PAM_SUCCESS, "typed password reaches the next module");
    check(prompts == 1 && requests == 0, "typed password: one prompt, no scan");
    check(last_style == PAM_PROMPT_ECHO_OFF, "prompt does not echo");
    check(wiped == 6, "typed password is wiped before free");
    answer = "wrong";
    check(run(dir, so, "sudo", "/dev/pts/9", NULL) != PAM_SUCCESS && requests == 0, "wrong password is refused");

    answer = "";
    check(run(dir, so, "sudo", "/dev/pts/9", NULL) == PAM_SUCCESS, "Enter scans and OK succeeds");
    snprintf(want, sizeof(want), "VERIFY %s sudo\n", getpwuid(getuid())->pw_name);
    check(strcmp(request, want) == 0, "request line");
    answer = NULL;
    check(run(dir, so, "sudo", "/dev/pts/9", NULL) != PAM_SUCCESS && requests == 0, "Ctrl-C never scans");
    answer = "";
    check(run(dir, so, "sudo", "", NULL) != PAM_SUCCESS && requests == 0, "sudo without a tty never scans");
    check(run(dir, so, "kde", NULL, NULL) == PAM_SUCCESS && prompts == 0, "lock screen scans without a prompt");

    const char* refusals[] = {"NO_MATCH\n", "BUSY\n", "SKIP\n", "LOCKED 5\n", "SCANNING\nCOVER_WAIT\nCOVER_CLOSED\n", "", "OKAY\n"};
    for (size_t i = 0; i < sizeof(refusals) / sizeof(*refusals); ++i) {
        script = refusals[i];
        check(run(dir, so, "kde", NULL, NULL) != PAM_SUCCESS, refusals[i]);
    }
    setenv("TEST_POLICY_REFUSE", "1", 1);
    script = "OK\n";
    check(run(dir, so, "sudo", "/dev/pts/9", NULL) != PAM_SUCCESS && requests == 0, "refused session never scans");
    unsetenv("TEST_POLICY_REFUSE");

    script = "SCANNING\nCOVER_WAIT\n~OK\n";
    check(run(dir, so, "kde", NULL, NULL) == PAM_SUCCESS, "PAM outwaits a 6.5 s cover wait");
    script = NULL;
    time_t t0 = time(NULL);
    check(run(dir, so, "kde", NULL, NULL) != PAM_SUCCESS && time(NULL) - t0 <= 5, "a stuck daemon costs at most 5 s");

    unlink(argv[3]);
    if (!failures) puts("ok");
    return failures != 0;
}
