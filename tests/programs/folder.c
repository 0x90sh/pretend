/* A folder that has to exist and be writable, as for the data of a service. */
#include <stdio.h>
#include <sys/statvfs.h>
#include <unistd.h>

int main(void) {
    const char *path = "/var/lib/post/spool";
    struct statvfs s;
    if (access(path, R_OK | W_OK | X_OK)) {
        perror(path);
        return 1;
    }
    if (statvfs(path, &s) || s.f_bavail * s.f_frsize < 200 << 20) return 2;
    FILE *f = fopen("/var/lib/post/spool/one", "w");
    puts(f ? "ready" : "no new file");
    return !f;
}
