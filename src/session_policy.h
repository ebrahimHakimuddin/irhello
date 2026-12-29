#pragma once

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The one place that decides whether an authentication request comes from the person sitting at
 * this machine. Compiled into both pam_irhello.so and irhellod.
 *
 * service     PAM service name ("kde", "sudo", "polkit-1", "plasmalogin", ...)
 * target_uid  user whose face would be scanned
 * peer_fd     connected AF_UNIX socket whose peer made the request, or -1 for this process
 * why         set to a static string when the request is refused
 *
 * Returns 1 only if every check passed. Any lookup error refuses. */
__attribute__((visibility("hidden")))
int irhello_session_allowed(const char* service, uid_t target_uid, int peer_fd, const char** why);

#ifdef __cplusplus
}
#endif
