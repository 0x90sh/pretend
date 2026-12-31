#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "code.h"

#define T(e)                                                                                       \
    do {                                                                                           \
        errno = 0;                                                                                 \
        long r_ = (long)(e);                                                                       \
        int e_ = errno;                                                                            \
        printf("%s = %ld%s%s\n", #e, r_, r_ == -1 ? " " : "", r_ == -1 ? strerror(e_) : "");       \
    } while (0)
#define OK(e)                                                                                      \
    do {                                                                                           \
        errno = 0;                                                                                 \
        long r_ = (long)(e);                                                                       \
        int e_ = errno;                                                                            \
        printf("%s %s\n", #e, r_ == -1 ? strerror(e_) : "ok");                                     \
    } while (0)
#define SAY(...) (printf(__VA_ARGS__), putchar('\n'))

// some tests try what a normal user may not do, so root must never run them
__attribute__((constructor)) static void not_as_root(void) {
    if (!getuid() || !geteuid())
        _exit(77);
    setvbuf(stdout, NULL, _IOLBF, 1 << 16);
}

static inline long ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static inline void nap(long m) {
    struct timespec t = {m / 1000, m % 1000 * 1000000};
    while (nanosleep(&t, &t) && errno == EINTR)
        ;
}
static inline void status(const char *what, int s) {
    if (WIFEXITED(s))
        SAY("%s: exit %d", what, WEXITSTATUS(s));
    else if (WIFSIGNALED(s))
        SAY("%s: signal %d", what, num(WTERMSIG(s)));
    else if (WIFSTOPPED(s))
        SAY("%s: stopped %d %x", what, num(WSTOPSIG(s)), s >> 16);
    else if (WIFCONTINUED(s))
        SAY("%s: goes on", what);
    else
        SAY("%s: status %x", what, s);
}
