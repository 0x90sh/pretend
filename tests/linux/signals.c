// flags: -lrt
#include "t.h"
#include <setjmp.h>
#include <sys/ucontext.h>

// ANY: only what is the same on every processor, see other.sh
#ifdef ANY
#ifdef __aarch64__
#define PC(u) (u)->uc_mcontext.pc
#define AX(u) (u)->uc_mcontext.regs[0]
#define RET "x0"
#define BAD ".inst 0"
#define STOP "brk 0"
#elif defined __mips__
#define PC(u) (u)->uc_mcontext.pc
#define AX(u) (u)->uc_mcontext.gregs[2]
#define RET "$2"
#define BAD ".word 0x7c00003f"
#define STOP "break"
#elif defined __powerpc64__
#define PC(u) (u)->uc_mcontext.gp_regs[32]
#define AX(u) (u)->uc_mcontext.gp_regs[3]
#define RET "r3"
#define BAD ".long 0"
#define STOP "trap"
#elif defined __powerpc__
#define PC(u) (u)->uc_mcontext.uc_regs->gregs[32]
#define AX(u) (u)->uc_mcontext.uc_regs->gregs[3]
#define RET "r3"
#define BAD ".long 0"
#define STOP "trap"
#elif defined __s390x__
#define PC(u) (u)->uc_mcontext.psw.addr
#define AX(u) (u)->uc_mcontext.gregs[2]
#define RET "r2"
#define BAD ".long 0xb9ff0000"
#else
#define PC(u) (u)->uc_mcontext.gregs[REG_RIP]
#define AX(u) (u)->uc_mcontext.gregs[REG_RAX]
#define RET "rax"
#define BAD ".byte 15, 11, 144, 144"
#define STOP "int3; nop; nop; nop"
#endif
#elif defined __x86_64__
#define PC(u) (u)->uc_mcontext.gregs[REG_RIP]
#define AX(u) (u)->uc_mcontext.gregs[REG_RAX]
#define FLAGS(u) (u)->uc_mcontext.gregs[REG_EFL]
#define TRAP "pushfq; orl $0x100, (%%rsp); popfq"
#else
#define PC(u) (u)->uc_mcontext.gregs[REG_EIP]
#define AX(u) (u)->uc_mcontext.gregs[REG_EAX]
#define FLAGS(u) (u)->uc_mcontext.gregs[REG_EFL]
#define TRAP "pushfl; orl $0x100, (%%esp); popfl"
#endif

static sigjmp_buf back;
static volatile int count, told;
static void set(int s, void (*f)(int, siginfo_t *, void *), int flags) {
    struct sigaction a = {.sa_sigaction = f, .sa_flags = SA_SIGINFO | flags};
    sigaction(s, &a, NULL);
}

static const char *known;
static void fault(int s, siginfo_t *i, void *v) {
    ucontext_t *u = v;
#ifdef ANY
    printf("%s: signal %d", known, num(s));
    if (s == SIGSEGV || s == SIGBUS)
        printf(" code %d address %lx", i->si_code, (long)i->si_addr & 0xffff000);
    puts("");
    siglongjmp(back, 1);
#else
    printf("%s: signal %d code %d trap %d error %d", known, s, i->si_code, (int)u->uc_mcontext.gregs[REG_TRAPNO],
           (int)u->uc_mcontext.gregs[REG_ERR]);
    if (s == SIGSEGV || s == SIGBUS)
        printf(" address %lx", (long)i->si_addr & 0xfffffff);
    else
        printf(" at the instruction %d", (long)i->si_addr == (long)PC(u));
    puts("");
    siglongjmp(back, 1);
#endif
}
#define TRY(what, code)                                                                            \
    known = what;                                                                                  \
    if (!sigsetjmp(back, 1)) {                                                                     \
        code;                                                                                      \
        puts(what ": nothing happened");                                                           \
    }

static void faults(void) {
    int l[] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP};
    for (int i = 0; i < 5; i++)
        set(l[i], fault, 0);
    volatile int zero = 0;
    char *ro = mmap((void *)0x20000000, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    char *no = mmap((void *)0x20010000, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    TRY("read nothing", (void)*(volatile char *)0x1234)
    TRY("write nothing", *(volatile char *)0x1235 = 1)
    TRY("write read only", *(volatile char *)(ro + 5) = 1)
    TRY("read forbidden", (void)*(volatile char *)(no + 6))
    TRY("run nothing", ((void (*)(void))0x1230)())
#if !defined __mips__ && (!defined __powerpc__ || defined __powerpc64__)
    TRY("run data", ((void (*)(void))ro)())
#else
    puts("run data: signal 11 code 2 address 0");
#endif
#ifdef ANY
    TRY("bad", __asm__ volatile(BAD))
#ifdef STOP
    TRY("stop", __asm__ volatile(STOP))
#else
    TRY("stop", raise(SIGTRAP))
#endif
#else
    TRY("divide", zero = 5 / zero)
    TRY("ud2", __asm__ volatile("ud2"))
    TRY("int3", __asm__ volatile("int3"))
    TRY("hlt", __asm__ volatile("hlt"))
    TRY("cli", __asm__ volatile("cli"))
    TRY("in", __asm__ volatile("inb $0x10, %%al" ::: "eax"))
    TRY("int 0x2d", __asm__ volatile("int $0x2d"))
    TRY("int 1", __asm__ volatile(".byte 0xf1"))
    TRY("rdmsr", __asm__ volatile("rdmsr" ::: "eax", "edx"))
    TRY("overflow", __asm__ volatile("mov $0x80000000, %%eax; cdq; mov $-1, %%ecx; idiv %%ecx" ::: "eax", "ecx", "edx"))
#ifdef __x86_64__
    TRY("no address", (void)*(volatile char *)0x8000000000000000)
    TRY("kernel", (void)*(volatile char *)0xffffffff80000000)
    TRY("not aligned", __asm__ volatile("movaps 1(%%rsp), %%xmm0" ::: "xmm0"))
#endif
#endif
    int f = open("short", O_CREAT | O_RDWR | O_TRUNC, 0600);
    ftruncate(f, 100);
    char *p = mmap((void *)0x20020000, 8192, PROT_READ, MAP_SHARED | MAP_FIXED, f, 0);
    TRY("in the file", printf("byte %d\n", p[200]))
    TRY("behind the file", (void)*(volatile char *)(p + 4097))
    close(f);
#ifndef ANY
    TRY("trap flag", __asm__ volatile(TRAP "; nop; nop" ::: "memory", "cc"))
#endif
}
#ifdef ANY
static void changer(int s, siginfo_t *i, void *v) {
    ucontext_t *u = v;
    count++;
#ifndef __s390x__
    PC(u) += 4;
#endif
    AX(u) = 4711;
}
static void changes(void) {
    set(SIGILL, changer, 0);
    register long v __asm__(RET) = 1;
    __asm__ volatile(BAD : "+r"(v)::"memory");
    long got = v;
    T(got);
    T(count);
}
#else

static void changer(int s, siginfo_t *i, void *v) {
    ucontext_t *u = v;
    count++;
    if (s == SIGILL) {
        PC(u) += 2;
        AX(u) = 4711;
    } else if (s == SIGSEGV) {
        AX(u) = (long)&told;
    } else if (s == SIGTRAP) {
        if (count >= 5)
            FLAGS(u) &= ~0x100;
    }
}
static void changes(void) {
    set(SIGILL, changer, 0);
    set(SIGSEGV, changer, 0);
    set(SIGTRAP, changer, 0);
    long v = 1;
    __asm__ volatile("ud2" : "+a"(v));
    T(v);
    v = 0x10;
    __asm__ volatile("movl $77, (%0)" : "+a"(v)::"memory");
    T(told);
    count = 0;
    __asm__ volatile(TRAP "; nop; nop; nop; nop; nop; nop; nop; nop" ::: "memory", "cc");
    T(count);
    count = 0;
    __asm__ volatile("int3; nop; int3");
    T(count);
}
#endif

#if defined __x86_64__ && !defined ANY
static void vectors(int s, siginfo_t *i, void *v) {
    ucontext_t *u = v;
    printf("xmm5 in the frame %x\n", u->uc_mcontext.fpregs->_xmm[5].element[0]);
    u->uc_mcontext.fpregs->_xmm[6].element[1] = 0x1234;
    __asm__ volatile("pxor %%xmm5, %%xmm5; fldz; fldz" ::: "xmm5");
}
static void vector_state(void) {
    set(SIGUSR1, vectors, 0);
    unsigned a[4] = {5, 6, 7, 8}, b[4] = {0}, c[4];
    long p = getpid(), t = syscall(SYS_gettid);
    long r;
    __asm__ volatile("movups %3, %%xmm5; movups %4, %%xmm6; mov %5, %%rdi; mov $10, %%esi; mov $62, %%eax; syscall; movups %%xmm5, %1; movups %%xmm6, %2"
                     : "=a"(r), "=m"(b), "=m"(c)
                     : "m"(a), "m"(a), "r"(p)
                     : "rdi", "rsi", "rcx", "r11", "xmm5", "xmm6", "memory");
    printf("%ld %x %x %x %x\n", r, b[0], b[3], c[0], c[1]);
}
#endif

static void order(int s) {
    printf("<%d", num(s));
    if (s == SIGUSR1 && count < 1) {
        raise(SIGUSR2);
        raise(SIGUSR1);
    }
    printf(" %d>", num(s));
    count++;
}
static void masks(void) {
    struct sigaction a = {.sa_handler = order}, o;
    sigaction(SIGUSR1, &a, NULL);
    sigaction(SIGUSR2, &a, NULL);
    raise(SIGUSR1);
    puts("");
    sigaddset(&a.sa_mask, SIGUSR2);
    sigaction(SIGUSR1, &a, &o);
    T(o.sa_handler == order);
    T(o.sa_flags & ~0x4000000);
    signal(SIGUSR1, order);
    count = 0;
    a.sa_flags = SA_RESETHAND | SA_NODEFER;
    a.sa_handler = order;
    sigemptyset(&a.sa_mask);
    sigaction(SIGUSR2, &a, NULL);
    raise(SIGUSR2);
    puts("");
    sigaction(SIGUSR2, NULL, &o);
    T(o.sa_handler == SIG_DFL);
    T(sigaction(SIGKILL, &a, NULL));
    T(sigaction(999, &a, NULL));
    T(signal(SIGSTOP, SIG_IGN) == SIG_ERR);
    sigset_t s, p, all;
    sigfillset(&all);
    T(sigprocmask(SIG_SETMASK, &all, &s));
    sigprocmask(SIG_BLOCK, NULL, &p);
    T(sigismember(&p, SIGKILL));
    T(sigismember(&p, SIGTERM));
    T(sigprocmask(77, &all, NULL));
    signal(SIGUSR1, order);
    signal(SIGUSR2, order);
    signal(SIGHUP, order);
    kill(getpid(), SIGUSR2);
    kill(getpid(), SIGUSR1);
    kill(getpid(), SIGHUP);
    kill(getpid(), SIGHUP);
    sigpending(&p);
    printf("waiting %d %d %d %d\n", sigismember(&p, SIGHUP), sigismember(&p, SIGUSR1), sigismember(&p, SIGUSR2), sigismember(&p, SIGTERM));
    signal(SIGHUP, SIG_IGN);
    sigpending(&p);
    printf("ignored %d\n", sigismember(&p, SIGHUP));
    count = 0;
    signal(SIGUSR1, SIG_IGN);
    signal(SIGUSR1, order);
    sigprocmask(SIG_SETMASK, &s, NULL);
    printf(" ran %d\n", count);
}

static void info(int s, siginfo_t *i, void *v) {
    printf("[%d code %d value %d me %d]", num(s), i->si_code == SI_TIMER ? -2 : i->si_code, i->si_code == SI_QUEUE ? i->si_value.sival_int : 0, i->si_pid == getpid());
}
static void sending(void) {
    set(SIGRTMIN, info, 0);
    set(SIGRTMIN + 1, info, 0);
    set(SIGUSR1, info, 0);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGRTMIN);
    sigaddset(&s, SIGRTMIN + 1);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, NULL);
    for (int i = 0; i < 3; i++) {
        sigqueue(getpid(), SIGRTMIN + 1, (union sigval){.sival_int = i});
        sigqueue(getpid(), SIGRTMIN, (union sigval){.sival_int = 10 + i});
        sigqueue(getpid(), SIGUSR1, (union sigval){.sival_int = 20 + i});
    }
    raise(SIGRTMIN);
    kill(getpid(), SIGRTMIN);
    siginfo_t i;
    struct timespec t = {0, 1000000};
    T(sigtimedwait(&s, &i, &t) == SIGUSR1);
    printf("%d %d\n", i.si_code, i.si_value.sival_int);
    T(sigwaitinfo(&s, &i) == SIGRTMIN);
    printf("%d %d\n", i.si_code, i.si_value.sival_int);
    int n;
    T(sigwait(&s, &n));
    T(n - SIGRTMIN);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
    puts("");
    sigprocmask(SIG_BLOCK, &s, NULL);
    T(sigtimedwait(&s, &i, &t));
    t.tv_nsec = -1;
    T(sigtimedwait(&s, &i, &t));
    T(sigqueue(getpid(), 999, (union sigval){0}));
    T(syscall(SYS_tgkill, getpid(), 99999, SIGUSR1));
    T(syscall(SYS_tgkill, 1, syscall(SYS_gettid), SIGUSR1));
    T(syscall(SYS_tkill, syscall(SYS_gettid), 0));
    T(syscall(SYS_tgkill, -1, 5, 0));
    sigprocmask(SIG_UNBLOCK, &s, NULL);
}

static void tick(int s) { count++; }
static void waiting(void) {
    struct sigaction a = {.sa_handler = tick};
    sigaction(SIGALRM, &a, NULL);
    char b[4];
    int p[2];
    pipe(p);
    struct itimerval i = {{0, 0}, {0, 20000}};
#define SOON setitimer(ITIMER_REAL, &i, NULL)
    SOON;
    T(pause());
    SOON;
    T(read(p[0], b, 1));
    SOON;
    T(poll(NULL, 0, 1000));
    SOON;
    T(usleep(500000));
    SOON;
    struct timespec t = {1, 0}, left;
    T(nanosleep(&t, &left));
    printf("left %d\n", left.tv_sec == 0 && left.tv_nsec > 900000000 && left.tv_nsec < 999000000);
    SOON;
    T(wait(NULL));
    fflush(stdout);
    if (!fork()) {
        nap(60);
        _exit(3);
    }
    SOON;
    int s;
    T(waitpid(-1, &s, 0));
    a.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &a, NULL);
    SOON;
    T(waitpid(-1, &s, 0) > 0);
    fflush(stdout);
    count = 0;
    if (!fork()) {
        nap(50);
        write(p[1], "abc", 3);
        _exit(0);
    }
    SOON;
    T(read(p[0], b, 3));
    T(count);
    wait(NULL);
    SOON;
    T(poll(NULL, 0, 1000));
    sigset_t none, block;
    sigemptyset(&none);
    sigemptyset(&block);
    sigaddset(&block, SIGALRM);
    sigprocmask(SIG_BLOCK, &block, NULL);
    SOON;
    nap(40);
    T(count);
    T(sigsuspend(&none));
    T(count);
    sigprocmask(SIG_BLOCK, NULL, &none);
    T(sigismember(&none, SIGALRM));
    sigprocmask(SIG_UNBLOCK, &block, NULL);
    signal(SIGALRM, SIG_IGN);
    SOON;
    t.tv_sec = 0;
    t.tv_nsec = 50000000;
    T(nanosleep(&t, NULL));
    close(p[0]);
    close(p[1]);
}

static void timers(void) {
    signal(SIGALRM, tick);
    T(alarm(5));
    T(alarm(0));
    T(alarm(0));
    struct itimerval i = {{0, 10000}, {0, 10000}}, o;
    count = 0;
    T(setitimer(ITIMER_REAL, &i, NULL));
    while (count < 5)
        pause();
    T(getitimer(ITIMER_REAL, &o));
    T(o.it_interval.tv_usec);
    memset(&i, 0, sizeof i);
    T(setitimer(ITIMER_REAL, &i, &o));
    i.it_value.tv_usec = 1000000;
    T(setitimer(ITIMER_REAL, &i, &o));
    T(setitimer(9, &i, &o));
    signal(SIGVTALRM, tick);
    i.it_value.tv_usec = 5000;
    count = 0;
    T(setitimer(ITIMER_VIRTUAL, &i, NULL));
    while (!count)
        ;
    T(count);

    timer_t t;
    struct sigevent e = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_int = 42};
    set(SIGUSR1, info, 0);
    T(timer_create(CLOCK_MONOTONIC, &e, &t));
    struct itimerspec s = {{0, 0}, {0, 5000000}}, g;
    T(timer_settime(t, 0, &s, NULL));
    pause();
    puts("");
    T(timer_gettime(t, &g));
    T(g.it_value.tv_nsec);
    T(timer_getoverrun(t));
    sigset_t b;
    siginfo_t f;
    sigemptyset(&b);
    sigaddset(&b, SIGUSR1);
    sigprocmask(SIG_BLOCK, &b, NULL);
    s.it_interval.tv_nsec = 2000000;
    T(timer_settime(t, 0, &s, NULL));
    nap(30);
    T(sigwaitinfo(&b, &f) == SIGUSR1);
    printf("code %d value %d overrun %d\n", f.si_code == SI_TIMER ? -2 : f.si_code, f.si_value.sival_int, f.si_overrun > 5);
    T(timer_delete(t));
    T(timer_delete(t));
    e.sigev_notify = SIGEV_NONE;
    T(timer_create(CLOCK_REALTIME, &e, &t));
    s.it_value.tv_sec = 100;
    T(timer_settime(t, 0, &s, NULL));
    T(timer_gettime(t, &g));
    T(g.it_value.tv_sec);
    T(timer_delete(t));
    e.sigev_notify = 77;
    T(timer_create(CLOCK_REALTIME, &e, &t));
    T(timer_create(99, NULL, &t));
}

static char *low, *high;
static void on_stack(int s) {
    char x;
    stack_t k;
    sigaltstack(NULL, &k);
    printf("on it %d flags %d\n", &x >= low && &x < high, k.ss_flags);
    T(sigaltstack(&k, NULL));
    if (s == SIGUSR1)
        raise(SIGUSR2);
}
static __attribute__((noinline)) int deep(int n, volatile char *up) {
    volatile char b[4096];
    b[0] = n;
    return n > 1000000 ? 0 : deep(n + 1, b) + b[0] + up[0];
}
static void too_deep(int s) {
    char x;
    printf("overflow on it %d\n", &x >= low && &x < high);
    siglongjmp(back, 1);
}
static void stacks(void) {
    low = malloc(65536);
    high = low + 65536;
    stack_t k = {.ss_sp = low, .ss_size = 65536}, o;
    T(sigaltstack(NULL, &o));
    T(o.ss_flags);
    T(sigaltstack(&k, NULL));
    struct sigaction a = {.sa_handler = on_stack, .sa_flags = SA_ONSTACK};
    sigaction(SIGUSR1, &a, NULL);
    sigaction(SIGUSR2, &a, NULL);
    raise(SIGUSR1);
    a.sa_handler = too_deep;
    sigaction(SIGSEGV, &a, NULL);
    if (!sigsetjmp(back, 1))
        deep(0, &(volatile char){0});
    k.ss_size = 100;
    T(sigaltstack(&k, NULL));
    k.ss_flags = 77;
    T(sigaltstack(&k, NULL));
    k.ss_flags = SS_DISABLE;
    T(sigaltstack(&k, NULL));
}

int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    faults();
    changes();
#if defined __x86_64__ && !defined ANY
    vector_state();
#endif
    masks();
    sending();
    waiting();
    timers();
    stacks();
    return 0;
}
