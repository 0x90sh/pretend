// not: m
#include "t.h"
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/user.h>

#ifdef __x86_64__
#define PC rip
#define AX rax
#define NR orig_rax
#define SP rsp
#else
#define PC eip
#define AX eax
#define NR orig_eax
#define SP esp
#endif

static int s;
static int start(void (*f)(void)) {
    int p = fork();
    if (!p) {
        f();
        _exit(9);
    }
    return p;
}
static volatile long value = 11;

static void asks(void) {
    T(ptrace(PTRACE_TRACEME, 0, 0, 0));
    T(ptrace(PTRACE_TRACEME, 0, 0, 0));
    raise(SIGSTOP);
    nap(30);
    printf("value is %ld\n", value);
    raise(SIGUSR1);
    nap(30);
    puts("the signal was taken away");
    __asm__ volatile("int3");
    nap(30);
    puts("after the trap");
    _exit(value);
}
__attribute__((noinline)) static int called(int x) {
    __asm__ volatile("nop; nop");
    return x + 1;
}
static void basics(void) {
    int p = start(asks);
    T(waitpid(p, &s, 0) == p);
    status("stop", s);
    T(ptrace(PTRACE_PEEKDATA, p, &value, 0));
    T(ptrace(PTRACE_POKEDATA, p, &value, 42));
    T(ptrace(PTRACE_PEEKDATA, p, 8, 0));
    T(ptrace(PTRACE_CONT, p, 0, 0));
    T(waitpid(p, &s, 0) == p);
    status("signal", s);
    siginfo_t i;
    T(ptrace(PTRACE_GETSIGINFO, p, 0, &i));
    printf("%d %d %d\n", i.si_signo, i.si_code, i.si_pid == p);
    T(ptrace(PTRACE_CONT, p, 0, 0));
    T(waitpid(p, &s, 0) == p);
    status("trap", s);
    struct user_regs_struct r;
    T(ptrace(PTRACE_GETREGS, p, 0, &r));
    T((ptrace(PTRACE_PEEKTEXT, p, r.PC - 1, 0) & 0xff) == 0xcc);
    T(ptrace(PTRACE_CONT, p, 0, 0));
    T(waitpid(p, &s, 0) == p);
    status("end", s);
    T(ptrace(PTRACE_CONT, p, 0, 0));
    T(ptrace(PTRACE_ATTACH, 1, 0, 0));
    T(ptrace(PTRACE_ATTACH, getpid(), 0, 0));
    T(ptrace(9999, p, 0, 0));
}

static void counts(void) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    int n = 5;
#ifdef __x86_64__
    __asm__ volatile("mov $20, %%ecx; 1: dec %%ecx; jnz 1b" ::: "ecx");
#else
    __asm__ volatile("mov $20, %%ecx; 1: dec %%ecx; jnz 1b" ::: "ecx");
#endif
    __asm__ volatile("ud2");
}
static void stepping(void) {
    int p = start(counts), n = 0;
    waitpid(p, &s, 0);
    while (n < 100000) {
        if (ptrace(PTRACE_SINGLESTEP, p, 0, 0))
            break;
        waitpid(p, &s, 0);
        if (!WIFSTOPPED(s) || WSTOPSIG(s) != SIGTRAP)
            break;
        n++;
    }
    status("stepped until", s);
    T(n > 40 && n < 5000);
    struct user_regs_struct r;
    ptrace(PTRACE_GETREGS, p, 0, &r);
    r.PC += 2;
    T(ptrace(PTRACE_SETREGS, p, 0, &r));
    T(ptrace(PTRACE_CONT, p, 0, 0));
    waitpid(p, &s, 0);
    status("end", s);
}

static void calls(void) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    long r = syscall(SYS_getppid);
    printf("changed to %ld\n", r);
    r = syscall(SYS_getppid);
    printf("not made %ld %s\n", r, strerror(errno));
    _exit(3);
}
static void system_calls(void) {
    int p = start(calls), n = 0;
    waitpid(p, &s, 0);
    T(ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXIT));
    int seen = 0;
    for (int in = 1;; in = !in) {
        ptrace(PTRACE_SYSCALL, p, 0, 0);
        waitpid(p, &s, 0);
        if (!WIFSTOPPED(s) || WSTOPSIG(s) != (SIGTRAP | 0x80))
            break;
        struct user_regs_struct r;
        ptrace(PTRACE_GETREGS, p, 0, &r);
        if (r.NR != SYS_getppid)
            continue;
        if (in)
            seen++;
        if (in && seen == 1) {
            T(r.AX == -ENOSYS);
        } else if (seen == 1) {
            T(r.AX == getpid());
            r.AX = 777;
            ptrace(PTRACE_SETREGS, p, 0, &r);
        } else if (in) {
            r.NR = -1;
            ptrace(PTRACE_SETREGS, p, 0, &r);
            ptrace(PTRACE_SYSCALL, p, 0, 0);
            waitpid(p, &s, 0);
            status("way out", s);
            in = 0;
        }
    }
    status("last stop", s);
    T(s >> 8 == (SIGTRAP | PTRACE_EVENT_EXIT << 8));
    long m;
    T(ptrace(PTRACE_GETEVENTMSG, p, 0, &m));
    T(m);
    ptrace(PTRACE_CONT, p, 0, 0);
    waitpid(p, &s, 0);
    status("end", s);
}

static void sleeps(void) {
    nap(200);
    _exit(5);
}
static void forks(void) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    int p = fork();
    if (!p)
        _exit(1);
    waitpid(p, NULL, 0);
    execl("/bin/true", "true", NULL);
}
static void attaching(void) {
    prctl(PR_SET_PTRACER, -1L);
    int p = start(sleeps);
    nap(10);
    T(ptrace(PTRACE_ATTACH, p, 0, 0));
    T(waitpid(p, &s, 0) == p);
    status("attached", s);
    char l[100], n[60];
    snprintf(n, 60, "/proc/%d/status", p);
    FILE *f = fopen(n, "r");
    while (fgets(l, 100, f)) {
        if (!strncmp(l, "State", 5))
            fputs(l, stdout);
        if (!strncmp(l, "TracerPid", 9))
            printf("traced by me %d\n", atoi(l + 10) == getpid());
    }
    fclose(f);
    T(ptrace(PTRACE_ATTACH, p, 0, 0));
    T(ptrace(PTRACE_DETACH, p, 0, 0));
    T(waitpid(p, &s, 0) == p);
    status("goes on by itself", s);
    p = start(sleeps);
    nap(10);
    T(ptrace(PTRACE_SEIZE, p, 0, 0));
    T(ptrace(PTRACE_INTERRUPT, p, 0, 0));
    waitpid(p, &s, 0);
    status("interrupted", s);
    T(ptrace(PTRACE_CONT, p, 0, 0));
    T(ptrace(PTRACE_CONT, p, 0, 0));
    waitpid(p, &s, 0);
    status("end", s);
    p = start(forks);
    waitpid(p, &s, 0);
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL);
    ptrace(PTRACE_CONT, p, 0, 0);
    int events = 0, ends = 0, others = 0;
    for (int k, i = 0; i < 20 && (k = waitpid(-1, &s, __WALL)) > 0; i++) {
        if (!WIFSTOPPED(s)) {
            ends++;
            continue;
        }
        if (s >> 16)
            events |= 1 << (s >> 16);
        others += k != p;
        int g = WSTOPSIG(s);
        ptrace(PTRACE_CONT, k, 0, g == SIGTRAP || g == SIGSTOP ? 0 : g);
    }
    printf("events %x ends %d others %d\n", events, ends, others);
}

#ifdef __x86_64__
#define ARCH AUDIT_ARCH_X86_64
#else
#define ARCH AUDIT_ARCH_I386
#endif
static void on_sys(int g, siginfo_t *i, void *u) {
    printf("SIGSYS code %d nr ok %d arch ok %d error %d\n", i->si_code, i->si_syscall == SYS_getppid, i->si_arch == ARCH, i->si_errno);
}
static int filter(int what, int flags) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, what),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f / sizeof *f, f};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &p);
}
static void filtered(int what) {
    int p = fork();
    if (!p) {
        T(filter(what, 0));
        T(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        T(filter(what, 0));
        T(prctl(PR_GET_SECCOMP, 0, 0, 0, 0));
        struct sigaction a = {.sa_sigaction = on_sys, .sa_flags = SA_SIGINFO};
        sigaction(SIGSYS, &a, NULL);
        T(syscall(SYS_getppid) > 0);
        T(filter(SECCOMP_RET_ERRNO | 5, 0));
        T(syscall(SYS_getppid));
        _exit(2);
    }
    waitpid(p, &s, 0);
    status("filtered", s);
}
static void strict(void) {
    printf("strict %d\n", prctl(PR_SET_SECCOMP, 1));
    write(1, "still allowed\n", 14);
    syscall(SYS_getppid);
}

static void group(void) {
    int p = fork();
    if (!p) {
        raise(SIGSTOP);
        syscall(SYS_getppid);
        raise(SIGSTOP);
        _exit(5);
    }
    waitpid(p, &s, WUNTRACED);
    status("own stop", s);
    T(ptrace(PTRACE_SEIZE, p, 0, PTRACE_O_TRACESYSGOOD));
    T(ptrace(PTRACE_INTERRUPT, p, 0, 0));
    T(kill(p, SIGCONT));
    for (int i = 0; i < 30; i++) {
        if (waitpid(p, &s, __WALL) != p) break;
        siginfo_t info;
        int code = ptrace(PTRACE_GETSIGINFO, p, 0, &info) ? -errno : info.si_code;
        printf("%d: %06x code %d", i, s, code);
        if (!WIFSTOPPED(s)) break;
        int sig = WSTOPSIG(s), event = s >> 16;
        if (event == PTRACE_EVENT_STOP && sig != SIGTRAP) {
            printf(" listen %ld\n", ptrace(PTRACE_LISTEN, p, 0, 0));
            if (i) kill(p, SIGCONT);
            continue;
        }
        if (sig == (SIGTRAP | 0x80) || event || sig == SIGCONT) sig = sig == SIGCONT ? sig : 0;
        printf(" on %ld\n", ptrace(PTRACE_SYSCALL, p, 0, sig));
    }
    puts("");
    p = start(sleeps);
    nap(20);
    T(ptrace(PTRACE_SEIZE, p, 0, 0));
    T(ptrace(PTRACE_LISTEN, p, 0, 0));
    T(ptrace(PTRACE_INTERRUPT, p, 0, 0));
    waitpid(p, &s, 0);
    status("interrupted", s);
    T(ptrace(PTRACE_INTERRUPT, p, 0, 0));
    T(ptrace(PTRACE_CONT, p, 0, 0));
    waitpid(p, &s, 0);
    status("once more", s);
    T(ptrace(PTRACE_CONT, p, 0, 0));
    kill(p, SIGKILL);
    waitpid(p, &s, 0);
    status("killed", s);
}

int main(void) {
    struct rlimit none = {0, 0};
    setrlimit(RLIMIT_CORE, &none);
    basics();
    stepping();
    system_calls();
    attaching();
    group();
    filtered(SECCOMP_RET_ERRNO | EPERM);
    filtered(SECCOMP_RET_TRAP | 77);
    filtered(SECCOMP_RET_KILL_PROCESS);
    filtered(SECCOMP_RET_LOG);
    filtered(SECCOMP_RET_TRACE);
    int p = start(strict);
    waitpid(p, &s, 0);
    status("strict", s);
    T(syscall(SYS_seccomp, 77, 0, 0));
    T(filter(SECCOMP_RET_ALLOW, 1 << 20));
    return 0;
}
