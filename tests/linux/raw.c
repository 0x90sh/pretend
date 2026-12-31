// System calls that the C library hides or rarely makes, issued without it.
#include "t.h"
#include <linux/futex.h>
#include <poll.h>
#include <sched.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/uio.h>

#define KEEP(e) ({ long r_ = (e); r_ < 0 ? -errno : r_; })
static int word, word2;
static int futex(void *at, int op, int v, void *t, void *at2, int v3) { return syscall(SYS_futex, at, op, v, t, at2, v3); }

#if defined __x86_64__ && !defined ANY
static long old(int nr, unsigned a, unsigned b, unsigned c) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory", "r8", "r9", "r10", "r11");
    return r;
}
// `int 0x80` uses the 32-bit call numbers and sees only 32 bits of each argument, also from 64-bit
// code.
static void old_gate(void) {
    char *low = mmap((void *)0x10000000, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    strcpy(low, "through the old gate\n");
    T(old(4, 1, (long)low, 21));
    T(old(20, 0, 0, 0) == getpid());
    T(old(6, 99, 0, 0));
    T(old(3, 0, 0xfffffff0, 4));
    strcpy(low, "/nothing");
    T(old(5, (long)low, 0, 0));
    T(old(9999, 0, 0, 0));
    long r;
    strcpy(low, "x\n");
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(0x500000004L), "b"(0x700000001L), "c"(0x900000000L | (long)low), "d"(0x100000002L) : "memory", "r8", "r9", "r10", "r11");
    T(r);
    register long r10 __asm__("r10") = 0x1010, r9 __asm__("r9") = 0x99, r8 __asm__("r8") = 0x88;
    long cx = 1, dx = 0x22;
    __asm__ volatile("mov $5, %%r11; syscall; mov %%r11, %%rsi" : "=a"(r), "+c"(cx), "+d"(dx), "+r"(r10), "+r"(r9), "+r"(r8) : "a"(39) : "rsi", "r11", "memory");
    long x10 = r10, x9 = r9, x8 = r8;
    T(r == getpid());
    T(cx != 1);
    printf("%lx %lx %lx %lx\n", dx, x10, x9, x8);
}
#else
static void old_gate(void) {}
#endif

static int stack[65536] __attribute__((aligned(16)));
static int child_tid, parent_tid;
static int in_thread(void *p) {
    word2 = getpid() == *(int *)p;
    return 7;
}
static void clones(void) {
    int me = getpid(), s;
    int f = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    child_tid = 1;
    int t = clone(in_thread, stack + 65536, f, &me, &parent_tid, NULL, &child_tid);
    T(t > 0);
    while (*(volatile int *)&child_tid)
        futex(&child_tid, FUTEX_WAIT, 1, NULL, NULL, 0);
    T(word2);
    T(parent_tid == t);
    int p = clone(in_thread, stack + 65536, CLONE_VM | SIGCHLD, &me);
    T(waitpid(p, &s, 0) == p);
    status("shared memory", s);
    T(word2);
    signal(SIGUSR2, SIG_IGN);
    p = clone(in_thread, stack + 65536, CLONE_VM | SIGUSR2, &me);
    nap(20);
    T(waitpid(p, &s, WNOHANG));
    T(waitpid(p, &s, __WCLONE) == p);
    T(clone(in_thread, stack + 65536, CLONE_THREAD, &me));
    T(clone(in_thread, stack + 65536, CLONE_SIGHAND, &me));
    struct { unsigned long long flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup; } a = {.exit_signal = SIGCHLD};
    int fd = -1;
    a.flags = CLONE_PIDFD;
    a.pidfd = (unsigned long)&fd;
    p = syscall(SYS_clone3, &a, 64);
    if (!p)
        _exit(9);
    T(p > 0);
    struct pollfd w = {fd, POLLIN};
    T(poll(&w, 1, 2000));
    siginfo_t i = {};
    T(waitid(P_PIDFD, -1, &i, WEXITED));
    T(waitid(P_PIDFD, 77, &i, WEXITED));
    T(waitid(P_PIDFD, 1, &i, WEXITED));
    T(waitid(P_PIDFD, fd, &i, WEXITED));
    printf("%d %d %d\n", i.si_pid == p, i.si_status, i.si_code);
    close(fd);
    T(syscall(SYS_clone3, &a, 20));
    T(syscall(SYS_clone3, &a, 5000));
    a.flags = 0xff;
    T(syscall(SYS_clone3, &a, 88));
    a.flags = CLONE_DETACHED;
    T(syscall(SYS_clone3, &a, 88));
    a = (typeof(a)){.exit_signal = 100};
    T(syscall(SYS_clone3, &a, 88));
}

static int waits(void *p) {
    long r = futex(&word, FUTEX_WAIT_BITSET, 5, NULL, NULL, (long)p);
    __atomic_add_fetch(&word2, r == 0, __ATOMIC_SEQ_CST);
    return 0;
}
static void start(int n, long bits) {
    static int own[8][4096] __attribute__((aligned(16)));
    clone(waits, own[n] + 4096, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD, (void *)bits);
}
static void futexes(void) {
    struct timespec t = {0, 1000000};
    word = 5, word2 = 0;
    T(futex(&word, FUTEX_WAIT, 4, NULL, NULL, 0));
    T(futex(&word, FUTEX_WAIT, 5, &t, NULL, 0));
    T(futex((char *)&word + 1, FUTEX_WAIT, 5, &t, NULL, 0));
    T(futex(&word, FUTEX_WAIT_BITSET, 5, &t, NULL, 0));
    T(futex(&word, FUTEX_WAIT_BITSET, 5, &t, NULL, 1));
    T(futex(&word, 77, 5, &t, NULL, 1));
    T(futex(&word, FUTEX_WAKE, 9, NULL, NULL, 0));
    for (int i = 0; i < 6; i++)
        start(i, 1 << i % 3);
    nap(50);
    T(futex(&word, FUTEX_WAKE_BITSET, 9, NULL, NULL, 2));
    int other = 3;
    T(futex(&word, FUTEX_CMP_REQUEUE, 1, (void *)2L, &other, 4));
    T(futex(&word, FUTEX_CMP_REQUEUE, 1, (void *)2L, &other, 5));
    T(futex(&other, FUTEX_WAKE, 1, NULL, NULL, 0));
    T(futex(&word, FUTEX_WAKE_OP, 9, (void *)9L, &other, FUTEX_OP(FUTEX_OP_ADD, 4, FUTEX_OP_CMP_LT, 5)));
    T(other);
    nap(20);
    T(word2);
    word = 0;
    T(futex(&word, FUTEX_LOCK_PI, 0, NULL, NULL, 0));
    T(word == syscall(SYS_gettid));
    T(futex(&word, FUTEX_LOCK_PI, 0, NULL, NULL, 0));
    T(futex(&word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0));
    T(word);
    T(futex(&word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0));
    T(futex(&word, FUTEX_TRYLOCK_PI, 0, NULL, NULL, 0));
    long *head, size;
    T(syscall(SYS_get_robust_list, 0, &head, &size));
    T(size == 3 * sizeof(long));
    T(syscall(SYS_set_robust_list, head, 5));
}

static void old_ipc(void) {
    int s = shmget(IPC_PRIVATE, 5000, IPC_CREAT | 0600);
    char *a = shmat(s, NULL, 0), *b = shmat(s, NULL, SHM_RDONLY);
    T(a != b);
    strcpy(a, "shared");
    puts(b);
    struct shmid_ds d;
    T(shmctl(s, IPC_STAT, &d));
    printf("%ld %ld %o\n", (long)d.shm_segsz, (long)d.shm_nattch, d.shm_perm.mode);
    T(shmdt(a));
    T(shmdt(a));
    T(shmctl(s, IPC_RMID, NULL));
    puts(b);
    T(shmdt(b));
    T(shmctl(s, IPC_STAT, &d));
    T(shmget(1234, 100, 0600));
    int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    struct { long type; char text[20]; } m = {3, "three"}, n = {1, "one"};
    T(msgsnd(q, &m, 6, 0));
    T(msgsnd(q, &n, 4, 0));
    T(msgrcv(q, &m, 20, 1, 0));
    puts(m.text);
    T(msgrcv(q, &m, 2, 0, IPC_NOWAIT));
    T(msgrcv(q, &m, 2, 0, MSG_NOERROR));
    T(msgrcv(q, &m, 20, 0, IPC_NOWAIT));
    m.type = 0;
    T(msgsnd(q, &m, 1, 0));
    T(msgctl(q, IPC_RMID, NULL));
    union { int number; void *all; } two = {2};
    int e = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
    T(semctl(e, 0, SETVAL, two));
    T(semctl(e, 0, GETVAL));
    struct sembuf o[2] = {{0, -2, 0}, {1, 1, 0}};
    T(semop(e, o, 2));
    T(semctl(e, 1, GETVAL));
    o[0].sem_flg = IPC_NOWAIT;
    T(semop(e, o, 1));
    int p = fork(), st;
    if (!p) {
        struct sembuf w = {0, -1, 0};
        _exit(semop(e, &w, 1) == 0 ? 11 : 12);
    }
    nap(10);
    struct sembuf up = {0, 1, 0};
    T(semop(e, &up, 1));
    waitpid(p, &st, 0);
    status("woken", st);
    T(semctl(e, 0, IPC_RMID));
    T(semop(e, &up, 1));
}

static void event(int f) {
    char b[1000];
    long n = read(f, b, sizeof b);
    for (long i = 0; i < n;) {
        struct inotify_event *e = (void *)(b + i);
        printf("  %x %d %s\n", e->mask, e->cookie != 0, e->len ? e->name : "");
        i += sizeof *e + e->len;
    }
}
static void watching(void) {
    int f = inotify_init1(IN_NONBLOCK);
    mkdir("w", 0755);
    int w = inotify_add_watch(f, "w", IN_ALL_EVENTS);
    T(w);
    int d = open("w/a", O_CREAT | O_RDWR, 0644);
    write(d, "x", 1);
    close(d);
    rename("w/a", "w/b");
    chmod("w/b", 0600);
    unlink("w/b");
    event(f);
    T(inotify_rm_watch(f, w));
    event(f);
    T(inotify_rm_watch(f, w));
    T(inotify_add_watch(f, "none", IN_CREATE));
    T(inotify_add_watch(f, "w", 0));
    T(read(f, &w, 4));
    close(f);
    rmdir("w");
}

static void counters(void) {
    int e = eventfd(3, EFD_NONBLOCK);
    uint64_t v = 5;
    T(write(e, &v, 8));
    T(read(e, &v, 8));
    T(v == 8);
    T(read(e, &v, 8));
    T(read(e, &v, 4));
    v = -1;
    T(write(e, &v, 8));
    v = -2;
    T(write(e, &v, 8));
    T(write(e, &v, 8));
    e = eventfd(2, EFD_SEMAPHORE);
    T(read(e, &v, 8));
    T(v == 1);
    int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    struct itimerspec i = {{0, 5000000}, {0, 5000000}}, o;
    T(read(t, &v, 8));
    T(timerfd_settime(t, 0, &i, NULL));
    nap(28);
    T(read(t, &v, 8));
    T(v >= 5 && v < 20);
    T(timerfd_gettime(t, &o));
    T(o.it_interval.tv_nsec);
    i.it_value.tv_nsec = i.it_interval.tv_nsec = 0;
    T(timerfd_settime(t, 0, &i, &o));
    T(timerfd_create(77, 0));
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1);
    sigprocmask(SIG_BLOCK, &m, NULL);
    int s = signalfd(-1, &m, SFD_NONBLOCK);
    struct signalfd_siginfo g;
    T(read(s, &g, sizeof g));
    kill(getpid(), SIGUSR1);
    T(read(s, &g, sizeof g));
    printf("%d %d\n", num(g.ssi_signo), g.ssi_pid == getpid());
    T(read(s, &g, 10));
    char a[4] = "abc", b[4];
    struct iovec from[2] = {{a, 1}, {a + 1, 3}}, to = {b, 4};
    T(process_vm_readv(getpid(), &to, 1, from, 2, 0));
    puts(b);
    from[1].iov_base = (void *)8;
    T(process_vm_readv(getpid(), &to, 1, from, 2, 0));
    T(process_vm_readv(1, &to, 1, from, 1, 0));
}

int main(void) {
    old_gate();
    clones();
    futexes();
    old_ipc();
    watching();
    counters();
    return 0;
}
