/* Asks the real logind about this process, once directly and once as the peer of a real socket.
 * Prints the answers; fails only if the two views disagree. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "session_policy.h"

int main(int argc, char** argv) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (argc != 2 || strlen(argv[1]) >= sizeof(a.sun_path)) return 2;
    strcpy(a.sun_path, argv[1]);
    int l = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(l, (void*)&a, sizeof(a)) || listen(l, 1) || connect(c, (void*)&a, sizeof(a))) return 2;
    int s = accept(l, NULL, NULL), bad = 0;
    unlink(argv[1]);
    const char* svc[] = {"kde", "sudo", "polkit-1", "plasmalogin"};
    for (int i = 0; i < 4; ++i) {
        const char *w1, *w2;
        int self = irhello_session_allowed(svc[i], getuid(), -1, &w1);
        int peer = irhello_session_allowed(svc[i], getuid(), s, &w2);
        printf("     live %-11s pam=%d daemon=%d %s\n", svc[i], self, peer, self ? "" : w1);
        bad |= self != peer;
    }
    return bad;
}
