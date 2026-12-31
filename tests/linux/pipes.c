#include "t.h"
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>

static char big[200000];

static int look(int fd, int ev) {
    struct pollfd p = {fd, ev, 0};
    int r = poll(&p, 1, 0);
    return r < 0 ? r : p.revents;
}

static void pipes(void) {
    int p[2], left;
    T(pipe(p));
    T(pipe((int *)8));
    T(fcntl(p[0], F_GETPIPE_SZ));
    T(look(p[0], POLLIN));
    T(look(p[1], POLLOUT));
    T(look(p[1], POLLIN | POLLOUT));
    T(write(p[1], "hello", 5));
    T(ioctl(p[0], FIONREAD, &left));
    T(left);
    T(look(p[0], POLLIN | POLLRDNORM | POLLOUT));
    char b[100];
    T(read(p[0], b, 3));
    T(read(p[0], b, 100));
    T(read(p[1], b, 1));
    T(write(p[0], b, 1));
    T(lseek(p[0], 0, SEEK_CUR));
    T(pread(p[0], b, 1, 0));
    T(fcntl(p[0], F_SETFL, O_NONBLOCK));
    T(fcntl(p[1], F_SETFL, O_NONBLOCK));
    T(read(p[0], b, 1));
    T(write(p[1], big, sizeof big));
    T(write(p[1], big, 1));
    T(look(p[1], POLLOUT));
    T(read(p[0], big, 4095));
    T(look(p[1], POLLOUT));
    T(write(p[1], big, 4096));
    T(read(p[0], big, 1));
    T(look(p[1], POLLOUT));
    T(write(p[1], big, 4096));
    T(write(p[1], big, 5000));
    while (read(p[0], big, sizeof big) > 0)
        ;
    T(fcntl(p[1], F_SETPIPE_SZ, 5000));
    T(fcntl(p[1], F_GETPIPE_SZ));
    T(fcntl(p[1], F_SETPIPE_SZ, 1 << 21));
    T(write(p[1], big, 100));
    close(p[1]);
    T(look(p[0], POLLIN));
    T(read(p[0], big, 1000));
    T(look(p[0], POLLIN));
    T(read(p[0], big, 1000));
    close(p[0]);
    pipe(p);
    close(p[0]);
    signal(SIGPIPE, SIG_IGN);
    T(look(p[1], POLLOUT));
    T(write(p[1], "x", 1));
    close(p[1]);
    T(pipe2(p, O_DIRECT));
    T(write(p[1], "abc", 3));
    T(write(p[1], "defgh", 5));
    T(read(p[0], b, 2));
    T(read(p[0], b, 100));
    close(p[0]);
    close(p[1]);
    T(pipe2(p, 077));
    pipe(p);
    fflush(stdout);
    if (!fork()) {
        close(p[0]);
        for (int i = 0; i < 200000; i++)
            big[i] = i * 7;
        long r = write(p[1], big, sizeof big);
        printf("wrote %ld\n", r);
        fflush(stdout);
        _exit(0);
    }
    close(p[1]);
    long n = 0, k, sum = 0;
    static char got[200000];
    while ((k = read(p[0], got, 70000)) > 0) {
        for (int i = 0; i < k; i++)
            sum += (got[i] == (char)((n + i) * 7));
        n += k;
    }
    wait(NULL);
    printf("read %ld same %ld\n", n, sum);
    close(p[0]);
}

static void fifos(void) {
    T(mkfifo("f", 0600));
    T(mkfifo("f", 0600));
    T(open("f", O_WRONLY | O_NONBLOCK));
    int r = open("f", O_RDONLY | O_NONBLOCK);
    char b[10];
    T(look(r, POLLIN));
    T(read(r, b, 10));
    int w = open("f", O_WRONLY);
    T(read(r, b, 10));
    T(write(w, "1234", 4));
    T(read(r, b, 10));
    close(w);
    T(look(r, POLLIN));
    T(read(r, b, 10));
    close(r);
    fflush(stdout);
    if (!fork()) {
        int w = open("f", O_WRONLY);
        write(w, "from the child", 14);
        _exit(0);
    }
    r = open("f", O_RDONLY);
    char c[20] = {0};
    T(read(r, c, 20));
    puts(c);
    T(read(r, c, 20));
    wait(NULL);
    close(r);
}

static void selects(void) {
    int p[2];
    pipe(p);
    fd_set r, w, x;
#define SETS { FD_ZERO(&r); FD_ZERO(&w); FD_ZERO(&x); FD_SET(p[0], &r); FD_SET(p[1], &w); FD_SET(p[0], &x); }
    struct timeval t = {0, 20000};
    SETS;
    T(select(20, &r, &w, &x, NULL));
    printf("%d %d %d\n", !!FD_ISSET(p[0], &r), !!FD_ISSET(p[1], &w), !!FD_ISSET(p[0], &x));
    SETS;
    T(select(20, &r, NULL, &x, &t));
    printf("left %ld %ld\n", (long)t.tv_sec, (long)t.tv_usec);
    write(p[1], "x", 1);
    SETS;
    struct timespec s = {5, 0};
    T(pselect(20, &r, &w, NULL, &s, NULL));
    printf("%d %d\n", !!FD_ISSET(p[0], &r), !!FD_ISSET(p[1], &w));
    T(select(-1, &r, &w, NULL, NULL));
    t.tv_usec = -5;
    T(select(20, &r, NULL, NULL, &t));
    close(p[0]);
    FD_ZERO(&r);
    FD_SET(p[0], &r);
    T(select(20, &r, NULL, NULL, NULL));
    struct pollfd l[3] = {{p[0], POLLIN, 0}, {-1, POLLIN, 77}, {p[1], POLLOUT, 0}};
    T(poll(l, 3, -1));
    printf("%x %x %x\n", l[0].revents, l[1].revents, l[2].revents);
    long a = ms();
    T(poll(NULL, 0, 30));
    printf("waited %d\n", ms() - a >= 29 && ms() - a < 200);
    T(ppoll(l + 1, 1, &(struct timespec){0, 1000}, NULL));
    T(poll(l, 1u << 30, 0));
    int f = open("f", O_RDWR);
    T(look(f, POLLIN | POLLOUT));
    close(f);
    f = open("/etc/passwd", O_RDONLY);
    T(look(f, POLLIN | POLLOUT | POLLPRI));
    close(f);
    close(p[1]);
}

static int wait_for(int e, const char *what, int time) {
    struct epoll_event v[10];
    int n = epoll_wait(e, v, 10, time);
    printf("%s: %d", what, n);
    for (int i = 0; i < n; i++)
        printf(" %x/%d", v[i].events, (int)v[i].data.u64);
    puts("");
    return n;
}
static void add(int e, int fd, int ev, int id) {
    struct epoll_event v = {ev, {.u64 = id}};
    int r = epoll_ctl(e, EPOLL_CTL_ADD, fd, &v);
    printf("add %d: %s\n", id, r ? strerror(errno) : "ok");
}
static void epolls(void) {
    int p[2], q[2], e = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event v = {0};
    T(epoll_create(0));
    T(epoll_create1(77));
    pipe(p);
    pipe(q);
    add(e, p[0], EPOLLIN, 1);
    add(e, p[0], EPOLLIN, 1);
    add(e, q[0], EPOLLIN | EPOLLET, 2);
    add(e, 99, EPOLLIN, 3);
    add(e, e, EPOLLIN, 3);
    int f = open("/etc/passwd", O_RDONLY);
    add(e, f, EPOLLIN, 3);
    close(f);
    T(epoll_ctl(e, EPOLL_CTL_MOD, 1, &v));
    T(epoll_ctl(e, EPOLL_CTL_DEL, 1, NULL));
    T(epoll_ctl(e, 9, p[0], &v));
    T(epoll_ctl(p[0], EPOLL_CTL_ADD, q[0], &v));
    T(epoll_wait(e, &v, 0, 0));
    T(epoll_wait(e, (void *)8, 1, 0));
    wait_for(e, "nothing", 0);
    write(p[1], "abc", 3);
    write(q[1], "abc", 3);
    wait_for(e, "both", -1);
    wait_for(e, "level only", -1);
    char b[10];
    read(q[0], b, 1);
    wait_for(e, "reading is no edge", 0);
    write(q[1], "d", 1);
    wait_for(e, "writing is", 0);
    read(p[0], b, 10);
    wait_for(e, "empty", 0);
    v = (struct epoll_event){EPOLLIN | EPOLLONESHOT, {.u64 = 7}};
    T(epoll_ctl(e, EPOLL_CTL_MOD, p[0], &v));
    write(p[1], "x", 1);
    wait_for(e, "one shot", 0);
    write(p[1], "x", 1);
    wait_for(e, "only once", 0);
    T(epoll_ctl(e, EPOLL_CTL_MOD, p[0], &v));
    wait_for(e, "again", 0);
    int o = epoll_create1(0);
    add(o, e, EPOLLIN, 9);
    wait_for(o, "outer quiet", 0);
    write(q[1], "x", 1);
    wait_for(o, "outer", 0);
    T(look(e, POLLIN));
    wait_for(e, "inner", 0);
    wait_for(o, "outer quiet again", 0);
    add(e, o, EPOLLIN, 10);
    close(q[1]);
    wait_for(e, "hang up", 0);
    close(q[0]);
    wait_for(e, "closed ones are gone", 0);
    int w[2];
    pipe(w);
    add(e, w[1], EPOLLOUT | EPOLLET, 20);
    wait_for(e, "room", 0);
    wait_for(e, "no news", 0);
    long a = ms();
    wait_for(e, "time", 30);
    printf("waited %d\n", ms() - a >= 29);
    fflush(stdout);
    int c = eventfd(0, 0);
    add(e, c, EPOLLIN, 30);
    if (!fork()) {
        nap(20);
        uint64_t one = 5;
        write(c, &one, 8);
        _exit(0);
    }
    wait_for(e, "from a child", 5000);
    wait(NULL);
    close(e);
    close(o);
    for (int i = 3; i < 20; i++)
        close(i);
}

static void events(void) {
    uint64_t n = 0;
    int e = eventfd(3, EFD_NONBLOCK);
    T(read(e, &n, 8));
    T(n);
    T(read(e, &n, 8));
    T(read(e, &n, 4));
    T(look(e, POLLIN | POLLOUT));
    n = -2;
    T(write(e, &n, 8));
    T(look(e, POLLIN | POLLOUT));
    n = 1;
    T(write(e, &n, 8));
    n = -1;
    T(write(e, &n, 8));
    T(read(e, &n, 8));
    close(e);
    e = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
    T(read(e, &n, 8));
    T(n);
    T(read(e, &n, 8));
    T(read(e, &n, 8));
    T(eventfd(0, 77));
    close(e);

    int t = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec i = {{0, 10000000}, {0, 20000000}}, g;
    T(timerfd_settime(t, 0, &i, &g));
    T(g.it_value.tv_nsec);
    T(look(t, POLLIN));
    long a = ms();
    T(read(t, &n, 8));
    T(n >= 1);
    nap(35);
    T(read(t, &n, 8));
    T(n >= 3);
    printf("time %d\n", ms() - a >= 50 && ms() - a < 150);
    T(timerfd_gettime(t, &g));
    T(g.it_interval.tv_nsec);
    memset(&i, 0, sizeof i);
    T(timerfd_settime(t, 0, &i, NULL));
    fcntl(t, F_SETFL, O_NONBLOCK);
    T(read(t, &n, 8));
    clock_gettime(CLOCK_MONOTONIC, &i.it_value);
    T(timerfd_settime(t, TFD_TIMER_ABSTIME, &i, NULL));
    T(read(t, &n, 8));
    T(timerfd_create(77, 0));
    i.it_value.tv_nsec = 1000000000;
    T(timerfd_settime(t, 0, &i, NULL));
    T(timerfd_settime(1, 0, &i, NULL));
    close(t);

    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigaddset(&s, SIGUSR2);
    sigprocmask(SIG_BLOCK, &s, NULL);
    int f = signalfd(-1, &s, SFD_NONBLOCK);
    struct signalfd_siginfo q[3];
    T(read(f, q, sizeof q));
    raise(SIGUSR2);
    kill(getpid(), SIGUSR1);
    sigqueue(getpid(), SIGUSR1, (union sigval){.sival_int = 5});
    T(look(f, POLLIN));
    T(read(f, q, sizeof q));
    printf("%d %d %d %d\n", num(q[0].ssi_signo), q[0].ssi_code, num(q[1].ssi_signo), q[1].ssi_code);
    T(read(f, q, 10));
    T(q[0].ssi_pid == (unsigned)getpid());
    T(signalfd(1, &s, 0));
    close(f);
}

static void watching(void) {
    mkdir("w", 0755);
    int f = inotify_init1(IN_NONBLOCK);
    T(inotify_add_watch(f, "w", IN_ALL_EVENTS));
    T(inotify_add_watch(f, "none", IN_ALL_EVENTS));
    T(inotify_add_watch(f, "w", 0));
    char b[4096] __attribute__((aligned(8)));
    T(read(f, b, 4096));
    int g = open("w/a", O_CREAT | O_RDWR, 0600);
    write(g, "abc", 3);
    lseek(g, 0, 0);
    read(g, b, 3);
    close(g);
    rename("w/a", "w/b");
    chmod("w/b", 0644);
    unlink("w/b");
    mkdir("w/d", 0755);
    rmdir("w/d");
    rmdir("w");
    T(look(f, POLLIN));
    long n = read(f, b, 4096);
    for (char *p = b; p < b + n;) {
        struct inotify_event *e = (void *)p;
        printf("%d %x %s %d\n", e->wd, e->mask, e->len ? e->name : "-", !!e->cookie);
        p += sizeof *e + e->len;
    }
    T(inotify_rm_watch(f, 1));
    close(f);
}

int main(void) {
    pipes();
    fifos();
    selects();
    epolls();
    events();
    watching();
    return 0;
}
