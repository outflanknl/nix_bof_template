#include <sys/types.h>
#include "../../beacon.h"

#ifdef __APPLE__
#define LIBC "libSystem$"
#else
#define LIBC "libc$"
#endif

extern uid_t host_getuid(void) __asm__(LIBC "getuid");
extern uid_t host_geteuid(void) __asm__(LIBC "geteuid");

void go(char* args, int alen) {
    uid_t uid = host_getuid();
    uid_t euid = host_geteuid();

    BeaconPrintf(CALLBACK_OUTPUT, "UID: %d EUID: %d\n", uid, euid);
}
