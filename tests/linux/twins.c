// Processes that change each other's code while the other has it cached: through a shared page, at
// the same address after a fork, with ptrace, and by giving pages back.
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#include "code.h"

typedef int (*F)(void);
static void say(int fd) { if (write(fd, "x", 1) != 1) _exit(9); }
static void hear(int fd) { char c; if (read(fd, &c, 1) != 1) _exit(8); }

int main(void) {
    int to[2], back[2], sum = 0;
    if (pipe(to) || pipe(back)) return 1;
    unsigned char *both = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    unsigned char *own = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (both == MAP_FAILED || own == MAP_FAILED) return 2;
    returns(both, 1);
    returns(own, 1000);
    for (int i = 0; i < 5000; i++) sum += ((F)both)() + ((F)own)();
    printf("before %d\n", sum);
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        returns(own, 7);
        long s = 0;
        for (int i = 0; i < 300; i++) {
            hear(to[0]);
            s += ((F)both)() * 3 + ((F)own)();
            returns(both, i * 2 + 1);
            returns(own, i);
            s += ((F)both)() + ((F)own)();
            if (i == 299) {
                printf("child %ld\n", s);
                fflush(stdout);
            }
            say(back[1]);
        }
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        int t = 0;
        for (int i = 0; i < 20; i++) {
            raise(SIGSTOP);
            for (int k = 0; k < 100; k++) t += ((F)own)();
        }
        printf("traced %d\n", t);
        fflush(stdout);
        _exit(t % 200);
    }
    long s = 0;
    for (int i = 0; i < 300; i++) {
        returns(both, i * 5);
        s += ((F)both)();
        say(to[1]);
        hear(back[0]);
        for (int k = 0; k < 20; k++) s += ((F)both)() * 7 + ((F)own)();
    }
    printf("parent %ld\n", s);
    fflush(stdout);
    int st;
    for (int i = 0; i < 20; i++) {
        waitpid(p, &st, 0);
        unsigned char b[8] = {0};
        returns(b, i * i);
        for (size_t k = 0; k < 8; k += sizeof(long)) {
            long v;
            memcpy(&v, b + k, sizeof v);
            if (ptrace(PTRACE_POKEDATA, p, own + k, v)) return 3;
        }
        ptrace(PTRACE_CONT, p, 0, 0);
    }
    waitpid(p, &st, 0);
    printf("ended %d\n", WEXITSTATUS(st));
    // released pages read as zeros, and `add [rax], al` with rax = 0 faults
    for (int i = 0; i < 6; i++) {
        fflush(stdout);
        pid_t q = fork();
        if (!q) {
            if (i & 1) madvise(own, 4096, MADV_DONTNEED);
#ifdef ANY
            _exit(*(int *)own ? ((F)own)() % 200 : 1);
#else
            _exit(((F)own)() % 200);
#endif
        }
        waitpid(q, &st, 0);
        printf("%s%d ", WIFSIGNALED(st) ? "signal " : "", WIFSIGNALED(st) ? num(WTERMSIG(st)) : WEXITSTATUS(st));
    }
    printf("\nstill %d\n", ((F)own)());
    return 0;
}
