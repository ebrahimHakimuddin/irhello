/* Exercises src/session_policy.c against a scripted logind (linked with -Wl,--wrap=...). */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <systemd/sd-bus.h>

#include "session_policy.h"

enum { USER = 1000, OTHER = 1001, PEER_FD = 7 };

struct proc { /* one process as logind sees it */
    int session_err; const char* session;
    int owner_err; uid_t owner;
    const char* unit;
    uid_t uid;
};
struct session { const char* id; uid_t uid; int remote, active; const char* seat; const char* cls; };

static const struct session kSessions[] = {
    {"desk", USER, 0, 1, "seat0", "user"},  {"ssh", USER, 1, 1, NULL, "user"},
    {"tty-bg", USER, 0, 0, "seat0", "user"}, {"other", OTHER, 0, 1, "seat0", "user"},
    {"greet", 959, 0, 1, "seat0", "greeter"}, {"broken", USER, -EIO, 1, "seat0", "user"},
    {"rdp", USER, 1, 1, "seat0", "user"},
};

static struct proc self, stdin_peer, peer;
static const char* active;       /* session shown on seat0 */
static const char* user_sessions[4];
static int sessions_err, locked, bus_err, euid;

static const struct session* find(const char* id) {
    for (size_t i = 0; i < sizeof(kSessions) / sizeof(*kSessions); ++i)
        if (strcmp(kSessions[i].id, id) == 0) return &kSessions[i];
    abort();
}
static struct proc* of(int fd) { return fd == 0 ? &stdin_peer : &peer; }
static int get_session(struct proc* p, char** s) {
    if (p->session) { *s = strdup(p->session); return 0; }
    return p->session_err;
}
static int get_owner(struct proc* p, uid_t* u) { *u = p->owner; return p->owner_err; }
static int get_unit(struct proc* p, char** u) { if (!p->unit) return -ENODATA; *u = strdup(p->unit); return 0; }

int __wrap_sd_pid_get_session(pid_t p, char** s) { (void)p; return get_session(&self, s); }
int __wrap_sd_peer_get_session(int fd, char** s) { return get_session(of(fd), s); }
int __wrap_sd_pid_get_owner_uid(pid_t p, uid_t* u) { (void)p; return get_owner(&self, u); }
int __wrap_sd_peer_get_owner_uid(int fd, uid_t* u) { return get_owner(of(fd), u); }
int __wrap_sd_pid_get_unit(pid_t p, char** u) { (void)p; return get_unit(&self, u); }
int __wrap_sd_peer_get_unit(int fd, char** u) { return get_unit(of(fd), u); }
int __wrap_sd_seat_get_active(const char* seat, char** s, uid_t* u) {
    if (strcmp(seat, "seat0") != 0 || !active) return -ENODATA;
    *s = strdup(active); *u = find(active)->uid; return 0;
}
int __wrap_sd_session_is_remote(const char* s) { return find(s)->remote; }
int __wrap_sd_session_is_active(const char* s) { return find(s)->active; }
int __wrap_sd_session_get_uid(const char* s, uid_t* u) { *u = find(s)->uid; return 0; }
int __wrap_sd_session_get_seat(const char* s, char** o) {
    if (!find(s)->seat) return -ENODATA;
    *o = strdup(find(s)->seat); return 0;
}
int __wrap_sd_session_get_class(const char* s, char** o) { *o = strdup(find(s)->cls); return 0; }
int __wrap_sd_uid_get_sessions(uid_t u, int req, char*** out) {
    (void)u; (void)req;
    if (sessions_err) return sessions_err;
    int n = 0;
    *out = calloc(5, sizeof(char*));
    for (; n < 4 && user_sessions[n]; ++n) (*out)[n] = strdup(user_sessions[n]);
    return n;
}
int __wrap_sd_bus_new(sd_bus** b) { *b = NULL; return bus_err; }
int __wrap_sd_bus_set_address(sd_bus* b, const char* a) { (void)b; (void)a; return 0; }
int __wrap_sd_bus_set_bus_client(sd_bus* b, int v) { (void)b; (void)v; return 0; }
int __wrap_sd_bus_start(sd_bus* b) { (void)b; return 0; }
int __wrap_sd_bus_is_ready(sd_bus* b) { (void)b; return 1; }
int __wrap_sd_bus_process(sd_bus* b, sd_bus_message** r) { (void)b; (void)r; return 0; }
int __wrap_sd_bus_wait(sd_bus* b, uint64_t t) { (void)b; (void)t; return 0; }
int __wrap_sd_bus_set_method_call_timeout(sd_bus* b, uint64_t t) { (void)b; (void)t; return 0; }
sd_bus* __wrap_sd_bus_close_unref(sd_bus* b) { (void)b; return NULL; }
int __wrap_sd_bus_get_property_trivial(sd_bus* b, const char* d, const char* path, const char* i,
                                       const char* m, sd_bus_error* e, char t, void* ret) {
    (void)b; (void)d; (void)i; (void)e;
    if (strcmp(m, "LockedHint") != 0 || t != 'b' ||
        strcmp(path, "/org/freedesktop/login1/session/desk") != 0) return -EINVAL;
    *(int*)ret = locked; return 0;
}
uid_t __wrap_geteuid(void) { return (uid_t)euid; }
int __wrap_getsockopt(int fd, int lvl, int opt, void* val, socklen_t* len) {
    (void)lvl; (void)len;
    if (opt != SO_PEERCRED || of(fd)->uid == (uid_t)-1) { errno = ENOTSOCK; return -1; }
    ((struct ucred*)val)->uid = of(fd)->uid; return 0;
}

static struct proc user_manager(uid_t uid) { return (struct proc){-ENODATA, NULL, 0, uid, "user@.service", uid}; }
static struct proc in_session(const char* s) { return (struct proc){0, s, 0, find(s)->uid, NULL, find(s)->uid}; }
static struct proc service(const char* unit) { return (struct proc){-ENODATA, NULL, -ENODATA, 0, unit, 0}; }

static void reset(void) {
    self = peer = user_manager(USER);
    stdin_peer = (struct proc){-ENOTSOCK, NULL, -ENOTSOCK, 0, NULL, (uid_t)-1};
    active = "desk";
    memset(user_sessions, 0, sizeof(user_sessions));
    user_sessions[0] = "desk";
    sessions_err = locked = bus_err = 0;
    euid = 0;
}

static int failures;
static void expect(int want, const char* svc, int fd, const char* what) {
    const char* why = NULL;
    int got = irhello_session_allowed(svc, USER, fd, &why);
    if (got != want || (!got && !*why)) {
        printf("FAIL %-11s %-6s %s (got %d, why=%s)\n", svc, fd < 0 ? "pam" : "daemon", what, got, why);
        ++failures;
    }
}
/* same expectation for the PAM module looking at itself and the daemon looking at its peer */
static void both(int want, const char* svc, const char* what) {
    expect(want, svc, -1, what);
    expect(want, svc, PEER_FD, what);
}

int main(void) {
    reset();
    both(1, "kde", "Plasma Wayland, user@1000.service");
    both(1, "sudo", "Konsole in user@1000.service");
    self = peer = in_session("desk");
    both(1, "sudo", "local session scope");

    self = peer = in_session("ssh");
    both(0, "kde", "SSH session"); both(0, "sudo", "SSH session");
    self = peer = in_session("tty-bg");
    both(0, "sudo", "inactive local console");
    self = peer = in_session("other");
    both(0, "sudo", "other user's session");
    self = peer = in_session("broken");
    both(0, "kde", "session remote state unknown");
    self = peer = user_manager(OTHER);
    both(0, "kde", "other user's manager"); both(0, "sudo", "other user's manager");

    /* N1 + M2: remote login blocks both PAM & daemon; LockedHint runs in the daemon only
     * so a stalled D-Bus can never hang sudo in PAM before the password prompt. */
    reset(); user_sessions[1] = "ssh";
    both(0, "sudo", "systemd-run --user from SSH"); both(1, "kde", "lock screen with SSH open");
    reset(); locked = 1;
    expect(1, "sudo", -1, "PAM skips D-Bus LockedHint (daemon enforces it)");
    expect(0, "sudo", PEER_FD, "daemon refuses sudo when screen is locked");
    both(1, "kde", "screen locked");
    expect(0, "su", PEER_FD, "unknown service is treated as privileged");
    reset(); sessions_err = -EIO; both(0, "sudo", "session list unavailable");
    reset(); user_sessions[1] = "broken"; both(0, "sudo", "one session's remote state unknown");
    reset(); bus_err = -ECONNREFUSED;
    expect(1, "sudo", -1, "PAM unaffected when bus is down");
    expect(0, "sudo", PEER_FD, "daemon refuses sudo when LockedHint unavailable");
    both(1, "kde", "bus down");
    reset(); active = NULL; both(0, "kde", "nothing on seat0"); both(0, "sudo", "nothing on seat0");
    reset(); active = "other"; both(0, "kde", "seat0 switched to another user");
    reset(); active = "rdp"; both(0, "kde", "seat0 session is remote");

    /* N3: lookup errors refuse, also for root peers */
    reset(); self = peer = (struct proc){-ESRCH, NULL, -ESRCH, 0, NULL, 0};
    both(0, "kde", "caller invisible"); both(0, "sudo", "caller invisible"); both(0, "polkit-1", "caller invisible");
    self = peer = (struct proc){-ENODATA, NULL, -EIO, 0, NULL, 0};
    both(0, "polkit-1", "owner lookup error");
    self = peer = service("cron.service");
    both(0, "sudo", "system service"); both(0, "kde", "system service");

    /* N2: polkit helper in system.slice; the requester is the peer of stdin */
    reset(); self = peer = service("polkit-agent-helper@1.service");
    expect(0, "polkit-1", -1, "stdin is not a socket");
    stdin_peer = user_manager(USER);  expect(1, "polkit-1", -1, "own desktop agent");
    stdin_peer = in_session("desk");  expect(1, "polkit-1", -1, "own local session");
    stdin_peer = user_manager(OTHER); expect(0, "polkit-1", -1, "other user's agent");
    stdin_peer = in_session("ssh");   expect(0, "polkit-1", -1, "own SSH shell");
    stdin_peer = user_manager(USER); stdin_peer.uid = OTHER; expect(0, "polkit-1", -1, "peer uid differs");
    stdin_peer = service("x.service"); stdin_peer.uid = USER; expect(0, "polkit-1", -1, "requester is a service");
    stdin_peer = user_manager(USER); locked = 1;
    expect(1, "polkit-1", -1, "PAM polkit skips D-Bus LockedHint (daemon enforces it)");
    expect(0, "polkit-1", PEER_FD, "daemon refuses polkit when screen locked");
    locked = 0; user_sessions[1] = "ssh";         expect(0, "polkit-1", -1, "remote session open");
    user_sessions[1] = NULL;
    expect(1, "polkit-1", PEER_FD, "helper is root");
    peer.uid = USER; expect(0, "polkit-1", PEER_FD, "system service that is not root");
    peer.uid = 0; active = "other"; expect(0, "polkit-1", PEER_FD, "target not on seat0");

    /* N13: login manager */
    reset(); self = peer = service("plasmalogin.service"); active = "greet"; user_sessions[0] = NULL;
    both(1, "plasmalogin", "greeter on seat0");
    both(0, "sudo", "plasmalogin unit, other service");
    self = peer = service("evil.service"); both(0, "plasmalogin", "other unit");
    self = peer = service("plasmalogin.service"); active = "desk"; both(0, "plasmalogin", "no greeter");
    active = "greet"; euid = 1000; peer.uid = 1000; both(0, "plasmalogin", "not root");
    reset(); active = "greet"; both(0, "plasmalogin", "user process while greeter shows");

    if (!failures) puts("ok");
    return failures != 0;
}
