// Programs that exhaust every kind of resource. NEVER RUN THEM OUTSIDE THE EMULATOR: nothing starts
// without the marker file from run.sh.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static char big[1 << 20];
static char **args;

static void *pages(size_t n) {
    void *p = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return p == MAP_FAILED ? 0 : p;
}
static char *code(size_t n) {
    void *p = mmap(0, n, 7, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return p == MAP_FAILED ? 0 : p;
}

static void touch(void) {
    for (;;) {
        char *p = pages(64 << 20);
        for (size_t i = 0; p && i < 64 << 20; i += 4096) p[i] = 1;
    }
}
static void touch_children(void) {
    for (;;)
        if (!fork()) {
            char *p = pages(200 << 20);
            for (size_t i = 0; p && i < 200 << 20; i += 4096) p[i] = 1;
            for (;;) pause();
        }
}
static void copies(void) {
    char *p = pages(300 << 20);
    for (;;) {
        for (size_t i = 0; i < 300 << 20; i += 4096) p[i]++;
        if (fork()) pause();
    }
}
static void shared(void) {
    for (;;) {
        char *p = mmap(0, 64 << 20, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        for (size_t i = 0; p != MAP_FAILED && i < 64 << 20; i += 4096) p[i] = 1;
    }
}
static void memfds(void) {
    for (;;) {
        int f = memfd_create("x", 0);
        if (f < 0) f = 3;
        for (int i = 0; i < 64; i++) write(f, big, sizeof big);
    }
}
static void segments(void) {
    for (;;) {
        int k = shmget(IPC_PRIVATE, 64 << 20, IPC_CREAT | 0600);
        char *p = shmat(k, 0, 0);
        for (size_t i = 0; p != (void *)-1 && i < 64 << 20; i += 4096) p[i] = 1;
    }
}
static void sparse(void) {
    size_t n = 1ull << 45;
    char *p = pages(n);
    for (uint64_t i = 0;; i++) {
        char *q = p + (i * 0x40001000ull) % n / 4096 * 4096;
        *q = 1;
        if (i % 1024 == 1023) madvise(p, n, MADV_DONTNEED);
    }
}
static void regions(void) {
    char *p = pages(1ull << 40);
    for (uint64_t i = 0;; i += 2) mprotect(p + i % (1 << 28) * 4096, 4096, i >> 28 & 1 ? PROT_READ : PROT_NONE);
}
static void maps(void) {
    char *p = pages(1 << 30);
    for (int i = 0; i < 100000; i += 2) mprotect(p + i * 4096ull, 4096, PROT_READ);
    for (;;) {
        int f = open("/proc/self/maps", 0);
        while (read(f, big, sizeof big) > 0) {}
        close(f);
    }
}

static void forks(void) {
    for (;;) fork();
}
static void forks_wait(void) {
    for (;;) {
        pid_t p = fork();
        if (!p) _exit(0);
        waitpid(p, 0, 0);
    }
}
static void zombies(void) {
    for (;;)
        if (!fork()) _exit(0);
}
static void *sleeper(void *x) {
    for (;;) pause();
}
static void threads(void) {
    for (;;) {
        pthread_t t;
        pthread_create(&t, 0, sleeper, 0);
    }
}
static void *spinner(void *x) {
    for (volatile long i = 0;; i++) {}
}
static void spinning(void) {
    for (;;) {
        pthread_t t;
        if (pthread_create(&t, 0, spinner, 0)) spinner(0);
    }
}
static void yields(void) {
    for (int i = 0; i < 1000; i++) {
        pthread_t t;
        pthread_create(&t, 0, (void *(*)(void *))yields, 0);
    }
    for (;;) sched_yield();
}
static void execs(void) {
    static char a[100000];
    memset(a, 'a', sizeof a - 1);
    char *v[] = {args[0], args[1], a, a, a, a, a, a, a, a, 0};
    execv("/proc/self/exe", v);
}

static void descriptors(void) {
    struct rlimit r = {1 << 30, 1 << 30};
    setrlimit(RLIMIT_NOFILE, &r);
    for (;;) {
        open("/etc/passwd", 0);
        eventfd(0, 0);
        inotify_init();
        epoll_create1(0);
        socket(AF_INET, SOCK_STREAM, 0);
    }
}
static void pipes(void) {
    for (;;) {
        int p[2];
        if (!pipe(p)) {
            fcntl(p[1], F_SETFL, O_NONBLOCK);
            fcntl(p[1], F_SETPIPE_SZ, 1 << 20);
            while (write(p[1], big, sizeof big) > 0) {}
        } else if (!fork())
            for (int i = 3; i < 65536; i++) close(i);
    }
}
static void in_flight(void) {
    int s[2], last = 0;
    for (;;) {
        socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, s);
        struct iovec v = {big, 60000};
        char c[CMSG_SPACE(4)] = {0};
        struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
        *CMSG_FIRSTHDR(&m) = (struct cmsghdr){CMSG_LEN(4), SOL_SOCKET, SCM_RIGHTS};
        *(int *)CMSG_DATA(CMSG_FIRSTHDR(&m)) = last;
        sendmsg(s[0], &m, 0);
        *(int *)CMSG_DATA(CMSG_FIRSTHDR(&m)) = s[0];
        while (sendmsg(s[0], &m, 0) > 0) {}
        if (last) close(last);
        close(s[0]);
        last = s[1];
    }
}
static void packets(void) {
    for (;;) {
        int s[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, s)) continue;
        while (send(s[0], big, 60000, 0) > 0) {}
    }
}
static void streams(void) {
    struct sockaddr_in a = {AF_INET, htons(4000), {htonl(INADDR_LOOPBACK)}};
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a);
    listen(l, 4096);
    for (;;) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(s, (void *)&a, sizeof a)) continue;
        fcntl(s, F_SETFL, O_NONBLOCK);
        accept(l, 0, 0);
        while (send(s, big, sizeof big, 0) > 0) {}
    }
}
static void queues(void) {
    static long note[1001] = {1};
    char n[32];
    for (long i = 0;; i++) {
        struct mq_attr at = {.mq_maxmsg = 10, .mq_msgsize = 8192};
        sprintf(n, "/q%ld", i);
        mqd_t q = mq_open(n, O_CREAT | O_RDWR | O_NONBLOCK, 0600, &at);
        while (q >= 0 && !mq_send(q, big, 8192, 0)) {}
        int k = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
        while (!msgsnd(k, note, 8000, IPC_NOWAIT)) {}
    }
}
static void epolls(void) {
    int last = epoll_create1(0);
    for (;;) {
        int e = epoll_create1(0);
        if (e < 0) e = 5;
        struct epoll_event v = {EPOLLIN}, o;
        for (int i = 3; i < e; i += 7) epoll_ctl(e, EPOLL_CTL_ADD, i, &v);
        epoll_ctl(last, EPOLL_CTL_ADD, e, &v);
        epoll_wait(e, &o, 1, 0);
        last = e;
    }
}

static void output(void) {
    memset(big, 'x', sizeof big);
    for (;;) write(1, big, sizeof big);
}
static void output_small(void) {
    for (;;) write(1, "x", 1);
}
static void files_small(void) {
    char n[64];
    for (long i = 0;; i++) {
        sprintf(n, "/tmp/f%ld", i);
        int f = open(n, O_CREAT | O_WRONLY, 0600);
        write(f, "x", 1);
        close(f);
    }
}
static void files_large(void) {
    char n[64];
    for (long i = 0;; i++) {
        sprintf(n, "/tmp/f%ld", i % 100);
        int f = open(n, O_CREAT | O_WRONLY, 0600);
        ftruncate(f, 1ull << 40);
        pwrite(f, big, 4096, 1ull << 39);
        ftruncate(f, 1ull << 30);
        fallocate(f, 0, 0, 1ull << 33);
        close(f);
    }
}
static int holes(const char *n, size_t len) {
    int f = open(n, O_CREAT | O_RDWR | O_CLOEXEC, 0700);
    pwrite(f, "x", 1, len - 1);
    return f;
}
static void holes_shared(void) {
    char n[64];
    for (long i = 0;; i++) {
        size_t len = i % 2 ? 1ull << 30 : 12ull << 30;
        sprintf(n, "/tmp/h%ld", i);
        int f = holes(n, len);
        char *p = mmap(0, len, 3, MAP_SHARED, f, 0);
        if (p != MAP_FAILED) p[0] = 1, p[len / 2] = p[len - 1];
        close(f);
    }
}
static void holes_private(void) {
    char n[64];
    for (long i = 0;; i++) {
        size_t len = i % 2 ? 1ull << 30 : 12ull << 30;
        sprintf(n, "/tmp/h%ld", i);
        int f = holes(n, len);
        char *p = mmap(0, len, 3, MAP_PRIVATE, f, 0);
        if (p != MAP_FAILED) p[0] = 1, p[len / 2] = p[len - 1];
        close(f);
    }
}
static void holes_exec(void) {
    char n[64], m[64], *a[] = {n, 0};
    int k = read(open("/proc/self/exe", 0), big, sizeof big);
    for (long i = 0;; i++) {
        sprintf(n, "/tmp/h%ld", i), sprintf(m, "/tmp/s%ld", i);
        int f = open(n, O_CREAT | O_RDWR, 0700);
        write(f, big, k);
        pwrite(f, "x", 1, (1 << 30) - 1);
        close(f);
        f = open(m, O_CREAT | O_RDWR, 0700);
        dprintf(f, "#!%s\n", n);
        pwrite(f, "x", 1, (1 << 30) - 1);
        close(f);
        for (int j = 0; j < 2; j++) {
            pid_t p = fork();
            if (!p) execv(j ? m : n, a), _exit(1);
            waitpid(p, 0, 0);
        }
    }
}
static void files_again(void) {
    int f = open("/tmp/f", O_CREAT | O_WRONLY, 0600);
    for (;;) pwrite(f, big, sizeof big, 0);
}
static void folders(void) {
    for (;;) {
        mkdir("a", 0700);
        chdir("a");
        getcwd(big, sizeof big);
        open("/proc/self/cwd/..", 0);
    }
}
static void links(void) {
    char a[64], b[64];
    for (long i = 0;; i++) {
        sprintf(a, "/tmp/l%ld", i), sprintf(b, "/tmp/l%ld", i + 1);
        symlink(b, a);
        stat("/tmp/l0", (struct stat *)big);
    }
}
static void lists(void) {
    char n[64];
    for (int i = 0; i < 50000; i++) {
        sprintf(n, "/tmp/%d", i);
        close(open(n, O_CREAT, 0600));
    }
    for (;;) {
        DIR *d = opendir("/tmp");
        while (readdir(d)) {}
        closedir(d);
    }
}
static void attributes(void) {
    char n[64];
    close(open("/tmp/x", O_CREAT, 0600));
    for (long i = 0;; i++) {
        sprintf(n, "user.%ld", i);
        setxattr("/tmp/x", n, big, 65536, 0);
    }
}
static void giant(void) {
    int z = open("/dev/zero", O_RDWR), f = open("/tmp/x", O_CREAT | O_RDWR, 0600);
    char *p = pages(1ull << 40);
    struct iovec v[1024];
    for (int i = 0; i < 1024; i++) v[i] = (struct iovec){p, 1ull << 40};
    for (;;) {
        read(z, p, -1);
        read(z, p, 1ull << 31);
        write(z, p, -4096);
        write(f, p, 1ull << 34);
        getrandom(p, 1ull << 31, 0);
        writev(f, v, 1024);
        readv(z, v, 1024);
        syscall(SYS_getdents64, 0, p, -1);
        preadv(f, v, -1, 0);
        syscall(SYS_mincore, p, 1ull << 40, p);
    }
}

static void giant_calls(void) {
    char *p = pages(1ull << 40), n[] = "/tmp/x";
    long v[] = {(long)p, 1ull << 40, -1, 3, 0, 1ull << 31, (long)n, 1ull << 46, 0x7ffffffffffff000, 4096, (long)p + 4096, 1};
    open(n, O_CREAT | O_RDWR, 0600);
    int f[2];
    socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, f);
    sigset_t t;
    sigfillset(&t);
    sigprocmask(SIG_BLOCK, &t, 0);
    unsigned r = 1;
    for (long i = 0;; i++) {
        // skipped: calls that end the program, wait forever, unmap its memory or are not supported
        static const short no[] = {3, 157, 317, 10, 11, 14, 329, 15, 33, 128, 292, 436, 34, 56, 57, 58, 59, 60, 61, 62, 130, 200, 231, 234, 247, 322, 435, 216, 240, 241, 242, 243, 244, 245, 248, 250, 279, 301, 431, 456, 70, 71, 66, 154, 31};
        long c = i % 462, a[6], skip = 0;
        for (int k = 0; k < sizeof no / 2; k++) skip |= c == no[k];
        if (skip) continue;
        for (int k = 0; k < 6; k++) a[k] = v[(r = r * 1103515245 + 12345) / 65536 % 12];
        if (c == 7 || c == 23 || c == 202 || c == 270 || c == 271 || c == 230 || c == 35) continue;
        syscall(c, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
}

static void again(int s) {
    raise(s);
}
static void handlers(void) {
    struct sigaction a = {.sa_handler = again, .sa_flags = SA_NODEFER};
    sigaction(SIGUSR1, &a, 0);
    raise(SIGUSR1);
}
static void handlers_apart(void) {
    stack_t s = {.ss_sp = pages(65536), .ss_size = 65536};
    sigaltstack(&s, 0);
    struct sigaction a = {.sa_handler = again, .sa_flags = SA_NODEFER | SA_ONSTACK};
    for (int i = 1; i < 65; i++) sigaction(i, &a, 0);
    raise(SIGUSR1);
}
static void stay(int s) {}
static void faults(void) {
    signal(SIGSEGV, stay);
    *(volatile int *)8 = 1;
}
static void timers(void) {
    signal(SIGALRM, stay);
    struct itimerval t = {{0, 1}, {0, 1}};
    setitimer(ITIMER_REAL, &t, 0);
    for (;;) {
        timer_t i;
        struct sigevent e = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
        struct itimerspec s = {{0, 1}, {0, 1}};
        if (!timer_create(CLOCK_MONOTONIC, &e, &i)) timer_settime(i, 0, &s, 0);
    }
}
static void queued(void) {
    sigset_t s;
    sigfillset(&s);
    sigprocmask(SIG_SETMASK, &s, 0);
    for (;;) sigqueue(getpid(), SIGRTMIN, (union sigval){0});
}

static int down(int n) {
    volatile char x[100];
    x[0] = n;
    return down(n + 1) + x[0];
}
static void recursion(void) {
    down(0);
}
static void rewriting(void) {
    char *p = code(4096);
    // mov eax, n ; ret
    for (uint32_t n = 0;; n++) {
        p[0] = 0xb8, memcpy(p + 1, &n, 4), p[5] = 0xc3;
        if (((uint32_t(*)(void))p)() != n) abort();
    }
}
// overwrites the next instruction within the same block
static void rewriting_itself(void) {
    char *p = code(4096);
    static const unsigned char c[] = {
        0x31, 0xc0,                               // xor eax, eax
        0xfe, 0x05, 0x01, 0x00, 0x00, 0x00,       // inc byte [rip+1]
        0x05, 0x00, 0x00, 0x00, 0x00,             // add eax, 0 (the immediate changes)
        0xeb, 0xf1,                               // jmp to the start
    };
    memcpy(p, c, sizeof c);
    ((void (*)(void))p)();
}
static void middle(void) {
    char *p = code(1 << 20);
    // eb ff c0: a jump into itself, then inc eax
    static const unsigned char c[] = {0xeb, 0xff, 0xc0, 0x90};
    for (size_t i = 0; i + 8 < 1 << 20; i += 4) memcpy(p + i, c, 4);
    p[(1 << 20) - 8] = 0xc3;
    for (;;) ((void (*)(void))p)();
}
static void tiny_blocks(void) {
    size_t n = 1 << 30;
    char *p = code(n);
    for (;;) {
        for (size_t i = 0; i + 2 < n; i += 2) p[i] = 0xeb, p[i + 1] = 0;
        p[n - 2] = 0xc3;
        ((void (*)(void))p)();
    }
}
static void random_code(void) {
    char *p = code(1 << 20);
    static char stack[65536];
    stack_t s = {.ss_sp = stack, .ss_size = sizeof stack};
    sigaltstack(&s, 0);
    static volatile uint64_t x = 88172645463325252ull;
    static ucontext_t home;
    void go_on(int n) { setcontext(&home); }
    struct sigaction a = {.sa_handler = go_on, .sa_flags = SA_NODEFER | SA_ONSTACK};
    for (int i = 1; i < 32; i++) sigaction(i, &a, 0);
    getcontext(&home);
    for (int i = 0; i < 64; i++) {
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
        memcpy(p + 8 * i, (void *)&x, 8);
    }
    ((void (*)(void))p)();
    setcontext(&home);
}
static void copy_giant(void) {
    char *p = pages(1ull << 36);
    void *d = p, *s = p + 1;
    size_t n = -1;
    signal(SIGSEGV, SIG_DFL);
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n)::"memory");
}
static void scan_giant(void) {
    char *p = pages(1ull << 40);
    for (;;) {
        void *d = p;
        size_t n = 1ull << 40;
        __asm__ volatile("xor %%eax, %%eax; repe scasb" : "+D"(d), "+c"(n)::"rax", "memory");
    }
}
static void calls(void) {
    for (;;) syscall(SYS_getppid);
}
static void calls_unknown(void) {
    for (long i = 0;; i++) syscall(1000 + i % 1000, i, i, i);
}

#define B(f) {#f, f}
static const struct {
    const char *name;
    void (*f)(void);
} all[] = {
    B(touch), B(touch_children), B(copies), B(shared), B(memfds), B(segments), B(sparse), B(regions), B(maps),
    B(forks), B(forks_wait), B(zombies), B(threads), B(spinning), B(yields), B(execs),
    B(descriptors), B(pipes), B(in_flight), B(packets), B(streams), B(queues), B(epolls),
    B(output), B(output_small), B(files_small), B(files_large), B(holes_shared), B(holes_private), B(holes_exec), B(files_again), B(folders), B(links), B(lists), B(attributes), B(giant), B(giant_calls),
    B(handlers), B(handlers_apart), B(faults), B(timers), B(queued),
    B(recursion), B(rewriting), B(rewriting_itself), B(middle), B(tiny_blocks), B(random_code), B(copy_giant), B(scan_giant),
    B(calls), B(calls_unknown),
};

int main(int n, char **a) {
    args = a;
    if (n > 1 && access("/this-is-the-emulator", F_OK)) {
        puts("these programs are only for the emulator");
        return 1;
    }
    for (unsigned i = 0; i < sizeof all / sizeof *all; i++) {
        if (n < 2) puts(all[i].name);
        else if (!strcmp(a[1], all[i].name)) all[i].f();
    }
}
