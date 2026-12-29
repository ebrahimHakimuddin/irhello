/* Linked into the pam_irhello.so under test instead of session_policy.o */
#include <stdlib.h>
#include <string.h>

#include "session_policy.h"

int test_wiped_bytes;

int irhello_session_allowed(const char* service, uid_t uid, int fd, const char** why) {
    (void)service; (void)uid; (void)fd;
    *why = "test";
    return getenv("TEST_POLICY_REFUSE") == NULL;
}
void __real_explicit_bzero(void* p, size_t n);
void __wrap_explicit_bzero(void* p, size_t n) {
    test_wiped_bytes += (int)n;
    __real_explicit_bzero(p, n);
}
