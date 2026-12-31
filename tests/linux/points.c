// A tracer that sets breakpoints in the debug registers of its child.
// not: m
#include "t.h"
#include <stddef.h>
#include <sys/ptrace.h>
#include <sys/user.h>

#ifdef __x86_64__
#define PC rip
#else
#define PC eip
#endif
#define DR(i) (offsetof(struct user, u_debugreg) + (i) * sizeof(long))

static int s, p;
static volatile __attribute__((aligned(16))) char mem[32];
__attribute__((noinline)) static int called(int x) {
    __asm__ volatile("nop");
    return x + 1;
}
static void child(void) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    called(1);
    called(2);
    mem[8] = 1;
    mem[4] = mem[8];
    mem[12] = 3;
    int f[2];
    pipe(f);
    write(f[1], "abcd", 4);
    read(f[0], (char *)mem + 8, 4);
    if (!fork()) {
        mem[8] = 7;
        called(3);
        _exit(0);
    }
    wait(0);
    raise(SIGSTOP);
    mem[8] = 2;
    called(4);
    _exit(5);
}
static long poke(int i, long v) {
    errno = 0;
    long r = ptrace(PTRACE_POKEUSER, p, DR(i), v);
    printf("dr%d: %ld %d\n", i, r, r ? errno : 0);
    return r;
}
static void show(const char *when) {
    printf("%s:", when);
    for (int i = 0; i < 8; i++) {
        errno = 0;
        long v = ptrace(PTRACE_PEEKUSER, p, DR(i), 0);
        printf(" %s%lx", errno ? "error " : v == (long)mem + 8 ? "mem " : v == (long)called ? "code " : "", errno ? errno : i < 4 && v > 99 ? 0ul : (unsigned long)v);
    }
    puts("");
}
static int go(int how) {
    ptrace(how, p, 0, 0);
    waitpid(p, &s, 0);
    if (!WIFSTOPPED(s)) {
        status("end", s);
        return 0;
    }
    siginfo_t i;
    struct user_regs_struct r;
    ptrace(PTRACE_GETSIGINFO, p, 0, &i);
    ptrace(PTRACE_GETREGS, p, 0, &r);
    printf("stop %d code %d addr is pc %d, at the function %d, dr6 %lx RF %d\n", WSTOPSIG(s), i.si_code, (long)i.si_addr == (long)r.PC,
           (long)r.PC == (long)called, ptrace(PTRACE_PEEKUSER, p, DR(6), 0), !!(r.eflags & 0x10000));
    return 1;
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    p = fork();
    if (!p)
        child();
    waitpid(p, &s, 0);
    status("start", s);
    show("nothing set");
    poke(0, (long)mem + 8);
    poke(1, (long)called);
    show("only addresses");
    // DR7: slot 0 watches 4 bytes for reads and writes, slot 1 stops code
    poke(7, 1 | 4 | 0xf0000);
    show("both on");
    while (go(PTRACE_CONT) && WSTOPSIG(s) != SIGSTOP);
    show("in front of the end");
    poke(7, 1 | 1 << 16);
    poke(6, 0);
    show("without the function");
    go(PTRACE_CONT);
    show("after a write");
    go(PTRACE_SINGLESTEP);
    show("after a step");
    poke(7, 0);
    show("off");
    puts("what is refused");
    poke(4, 0);
    poke(5, 1);
    poke(7, 1 | 2 << 16);
    poke(7, 1 | 1 << 18);
    poke(7, 0x2000);
    poke(2, -4096);
    poke(3, 3);
    poke(7, 1 << 6 | 3 << 28 | 3 << 30);
    poke(3, 4);
    poke(7, 1 << 6 | 3 << 28 | 3 << 30);
    show("at the end");
    while (go(PTRACE_CONT));
    return 0;
}
