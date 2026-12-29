#define _GNU_SOURCE

#include "session_policy.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>
#include <time.h>
#include <unistd.h>

#define LOGIND_BUS_TIMEOUT_USEC (1000ULL * 1000ULL)
#ifndef IRHELLO_SYSTEM_BUS_ADDRESS
#define IRHELLO_SYSTEM_BUS_ADDRESS "unix:path=/run/dbus/system_bus_socket"
#endif

static uint64_t monotonic_usec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

enum requester {
    REQ_REFUSED = 0,
    REQ_LOCAL = 1,          /* target_uid's own process, belonging to the active local seat0 */
    REQ_SYSTEM_SERVICE = 2, /* not in any user's session or user manager */
};

/* sd-login reports "this process has no session / no owning user" with these two errors */
static int means_absent(int r) {
    return r == -ENODATA || r == -ENXIO;
}

static int peer_uid_is(int fd, uid_t uid) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 && cred.uid == uid;
}

static int session_class_is(const char* session, const char* wanted) {
    char* cls = NULL;
    int ok = sd_session_get_class(session, &cls) >= 0 && cls && strcmp(cls, wanted) == 0;
    free(cls);
    return ok;
}

/* Session currently shown on seat0, or NULL if there is none or it is remote. Caller frees. */
static char* active_seat0_session(uid_t* uid) {
    char* session = NULL;
    if (sd_seat_get_active("seat0", &session, uid) < 0 || !session ||
        sd_session_is_remote(session) != 0) {
        free(session);
        return NULL;
    }
    return session;
}

static int uid_holds_seat0(uid_t uid) {
    uid_t active_uid = (uid_t)-1;
    char* session = active_seat0_session(&active_uid);
    int ok = session && active_uid == uid;
    free(session);
    return ok;
}

static int greeter_holds_seat0(void) {
    uid_t uid = (uid_t)-1;
    char* session = active_seat0_session(&uid);
    int ok = session && session_class_is(session, "greeter");
    free(session);
    return ok;
}

/* Is the session itself local, active, on seat0 and owned by uid? */
static int session_is_local(const char* session, uid_t uid) {
    char* seat = NULL;
    uid_t owner = (uid_t)-1;
    int ok = sd_session_is_remote(session) == 0 && sd_session_is_active(session) > 0 &&
             sd_session_get_seat(session, &seat) >= 0 && seat && strcmp(seat, "seat0") == 0 &&
             sd_session_get_uid(session, &owner) >= 0 && owner == uid;
    free(seat);
    return ok;
}

/* Classify a requester from its kernel cgroup: this process (fd < 0) or the peer of fd. */
static enum requester classify(int fd, uid_t target_uid, const char** why) {
    char* session = NULL;
    int r = fd < 0 ? sd_pid_get_session(0, &session) : sd_peer_get_session(fd, &session);
    if (r >= 0 && session) {
        /* session-N.scope: SSH logins, text consoles */
        int ok = session_is_local(session, target_uid);
        free(session);
        if (!ok) *why = "requester session is not the user's active local seat0 session";
        return ok ? REQ_LOCAL : REQ_REFUSED;
    }
    if (!means_absent(r)) {
        *why = "cannot determine the requester's login session";
        return REQ_REFUSED;
    }

    uid_t owner = (uid_t)-1;
    r = fd < 0 ? sd_pid_get_owner_uid(0, &owner) : sd_peer_get_owner_uid(fd, &owner);
    if (means_absent(r)) return REQ_SYSTEM_SERVICE;
    if (r < 0) {
        *why = "cannot determine the requester's owning user";
        return REQ_REFUSED;
    }
    /* user@UID.service: where Plasma Wayland runs kscreenlocker, Konsole and polkit-kde-agent */
    if (owner != target_uid) {
        *why = "requester belongs to another user";
        return REQ_REFUSED;
    }
    if (!uid_holds_seat0(target_uid)) {
        *why = "user does not hold the active local seat0 session";
        return REQ_REFUSED;
    }
    return REQ_LOCAL;
}

/* polkit runs its helper as polkit-agent-helper@.service with the requesting agent's connection
 * as stdin, so inside PAM the real requester is the peer of fd 0. The daemon cannot see that
 * socket. It only accepts the request from root, whose PAM module has already checked it. */
static int polkit_helper_allowed(uid_t target_uid, int peer_fd, const char** why) {
    if (peer_fd < 0) {
        if (!peer_uid_is(STDIN_FILENO, target_uid) ||
            classify(STDIN_FILENO, target_uid, why) != REQ_LOCAL) {
            *why = "polkit request does not come from the user's own local session";
            return 0;
        }
        return 1;
    }
    if (!peer_uid_is(peer_fd, 0)) {
        *why = "polkit request does not come from root";
        return 0;
    }
    if (!uid_holds_seat0(target_uid)) {
        *why = "user does not hold the active local seat0 session";
        return 0;
    }
    return 1;
}

/* plasmalogin authenticates as root inside plasmalogin.service, before the user has a session.
 * Accept exactly that unit, and only while the login greeter is what seat0 is showing. */
static int login_manager_allowed(int peer_fd, const char** why) {
    char* unit = NULL;
    int r = peer_fd < 0 ? sd_pid_get_unit(0, &unit) : sd_peer_get_unit(peer_fd, &unit);
    int ok = r >= 0 && unit && strcmp(unit, "plasmalogin.service") == 0 &&
             (peer_fd < 0 ? geteuid() == 0 : peer_uid_is(peer_fd, 0)) && greeter_holds_seat0();
    free(unit);
    if (!ok) *why = "login request does not come from plasmalogin.service with its greeter on seat0";
    return ok;
}

/* 1 = locked, 0 = unlocked, negative = unknown.
 * Uses sd_bus_new/start + sd_bus_process/wait under one overall monotonic deadline so a stalled
 * D-Bus daemon or handshake can never block longer than LOGIND_BUS_TIMEOUT_USEC. */
static int session_is_locked(const char* session) {
    sd_bus* bus = NULL;
    char* path = NULL;
    int locked = 0;
    const uint64_t deadline = monotonic_usec() + LOGIND_BUS_TIMEOUT_USEC;

    int r = sd_bus_new(&bus);
    if (r >= 0) r = sd_bus_set_address(bus, IRHELLO_SYSTEM_BUS_ADDRESS);
    if (r >= 0) r = sd_bus_set_bus_client(bus, 1);
    if (r >= 0) r = sd_bus_start(bus);

    while (r >= 0) {
        int ready = sd_bus_is_ready(bus);
        if (ready < 0) {
            r = ready;
            break;
        }
        if (ready > 0) break;
        uint64_t now = monotonic_usec();
        if (now >= deadline) {
            r = -ETIMEDOUT;
            break;
        }
        r = sd_bus_process(bus, NULL);
        if (r != 0) continue;
        r = sd_bus_wait(bus, deadline - now);
    }

    if (r >= 0) {
        uint64_t now = monotonic_usec();
        if (now >= deadline) {
            r = -ETIMEDOUT;
        } else {
            r = sd_bus_set_method_call_timeout(bus, deadline - now);
        }
    }
    if (r >= 0) r = sd_bus_path_encode("/org/freedesktop/login1/session", session, &path);
    if (r >= 0) {
        r = sd_bus_get_property_trivial(bus, "org.freedesktop.login1", path,
                                        "org.freedesktop.login1.Session", "LockedHint", NULL, 'b',
                                        &locked);
    }
    free(path);
    /* Close without flushing so a stalled D-Bus socket cannot block teardown */
    sd_bus_close_unref(bus);
    return r < 0 ? r : locked;
}

/* Extra conditions for anything that can hand out privileges (everything except the lock screen
 * and the login screen): nobody may be logged in remotely as this user, and the desktop must be
 * unlocked, so a background request cannot use the glance meant for the lock screen.
 * The D-Bus LockedHint query runs only in the daemon (peer_fd >= 0), where PAM's start timeout
 * caps the wait even if D-Bus is hung — so a broken D-Bus can never hang sudo before password. */
static int privileged_context_ok(uid_t uid, int peer_fd, const char** why) {
    char** sessions = NULL;
    int n = sd_uid_get_sessions(uid, 0, &sessions);
    int remote = n < 0;
    for (int i = 0; i < n; ++i) {
        if (sd_session_is_remote(sessions[i]) != 0) remote = 1; /* unknown counts as remote */
        free(sessions[i]);
    }
    free(sessions);
    if (remote) {
        *why = "user has a remote login session";
        return 0;
    }

    if (peer_fd < 0) return 1;

    uid_t active_uid = (uid_t)-1;
    char* session = active_seat0_session(&active_uid);
    int locked = session && active_uid == uid ? session_is_locked(session) : -1;
    free(session);
    if (locked != 0) {
        *why = locked > 0 ? "screen is locked" : "cannot determine whether the screen is locked";
        return 0;
    }
    return 1;
}

int irhello_session_allowed(const char* service, uid_t target_uid, int peer_fd, const char** why) {
    *why = "";
    switch (classify(peer_fd, target_uid, why)) {
        case REQ_LOCAL:
            break;
        case REQ_SYSTEM_SERVICE:
            if (strcmp(service, "plasmalogin") == 0) return login_manager_allowed(peer_fd, why);
            if (strcmp(service, "polkit-1") == 0) {
                if (!polkit_helper_allowed(target_uid, peer_fd, why)) return 0;
                break;
            }
            *why = "requester is a system service";
            return 0;
        case REQ_REFUSED:
        default:
            return 0;
    }
    return strcmp(service, "kde") == 0 || privileged_context_ok(target_uid, peer_fd, why);
}
