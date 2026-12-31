#include "t.h"
#include <mqueue.h>
#include <sys/epoll.h>

static char name[40], buf[9000];
static void show(mqd_t q) {
    struct mq_attr a;
    if (mq_getattr(q, &a))
        SAY("no attributes: %s", strerror(errno));
    else
        SAY("flags %d most %ld size %ld now %ld", a.mq_flags == O_NONBLOCK, (long)a.mq_maxmsg, (long)a.mq_msgsize, (long)a.mq_curmsgs);
}
static void take(mqd_t q) {
    unsigned prio = 99;
    errno = 0;
    memset(buf, 0, 40);
    long n = mq_receive(q, buf, sizeof buf, &prio);
    SAY("got %ld '%s' prio %u %s", n, buf, prio, n < 0 ? strerror(errno) : "");
}
static struct timespec in(long m) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    t.tv_nsec += m * 1000000;
    t.tv_sec += t.tv_nsec / 1000000000;
    t.tv_nsec %= 1000000000;
    return t;
}
static mqd_t make(int flags, long most, long size) {
    struct mq_attr a = {.mq_maxmsg = most, .mq_msgsize = size};
    return mq_open(name, flags, 0640, &a);
}

static void names(void) {
    T(syscall(SYS_mq_open, "no such queue here", O_RDWR, 0, NULL));
    T(syscall(SYS_mq_open, "", O_RDWR, 0, NULL));
    T(syscall(SYS_mq_open, "/x", O_RDWR, 0, NULL));
    T(syscall(SYS_mq_open, "a/b", O_RDWR | O_CREAT, 0, NULL));
    T(syscall(SYS_mq_open, "..", O_RDWR, 0, NULL));
    T(syscall(SYS_mq_open, 8, O_RDWR, 0, NULL));
    T(syscall(SYS_mq_open, name + 1, O_RDWR | O_CREAT, 0600, 8));
    char l[300];
    memset(l, 'n', 299);
    l[299] = 0;
    T(syscall(SYS_mq_open, l, O_RDWR, 0, NULL));
    T(syscall(SYS_mq_unlink, l));
    T(mq_unlink("/no such queue here"));
    T(make(O_RDWR | O_CREAT, 0, 10));
    T(make(O_RDWR | O_CREAT, 10, 0));
    T(make(O_RDWR | O_CREAT, 11, 10));
    T(make(O_RDWR | O_CREAT, 10, 8193));
    T(make(O_RDWR | O_CREAT, -1, 10));
    mqd_t q = mq_open(name, O_RDWR | O_CREAT, 0640, NULL);
    show(q);
    T(make(O_RDWR | O_CREAT | O_EXCL, 2, 10));
    T(syscall(SYS_mq_open, name + 1, 3, 0, NULL));
    mqd_t r = make(O_RDONLY | O_CREAT, -5, 10);
    show(r);
    T(mq_send(r, "x", 1, 1));
    mqd_t w = mq_open(name, O_WRONLY);
    T(mq_receive(w, buf, sizeof buf, NULL));
    T(fcntl(w, F_GETFD));
    T((fcntl(w, F_GETFL) & 0xfff) == (O_WRONLY | O_NONBLOCK));
    struct stat s;
    T(fstat(q, &s));
    SAY("mode %o size %ld links %ld own %d", s.st_mode, (long)s.st_size, (long)s.st_nlink, s.st_uid == getuid());
    T(lseek(q, 5, SEEK_SET));
    T(lseek(q, 0, SEEK_SET));
    T(write(q, "x", 1));
    T(ftruncate(q, 5));
    T(mmap(0, 10, PROT_READ, MAP_SHARED, q, 0) == MAP_FAILED);
    char p[60], at[60] = {0};
    sprintf(p, "/proc/self/fd/%d", q);
    readlink(p, at, 59);
    SAY("link right %d", !strcmp(at, name));
    T(fchmod(q, 0400));
    T(mq_open(name, O_WRONLY));
    OK(mq_close(mq_open(name, O_RDONLY)));
    T(fchmod(q, 0600));
    T(mq_unlink(name));
    T(mq_unlink(name));
    T(fstat(q, &s));
    SAY("links %ld", (long)s.st_nlink);
    T(mq_send(w, "still", 6, 1));
    take(r);
    mq_close(r), mq_close(w), mq_close(q);
    T(mq_close(q));
    T(mq_send(q, "x", 1, 1));
    T(mq_send(1, "x", 1, 1));
    T(mq_receive(1, buf, 9000, NULL));
}

static void messages(void) {
    mqd_t q = make(O_RDWR | O_CREAT | O_NONBLOCK, 4, 32);
    show(q);
    T(mq_send(q, "one", 4, 1));
    T(mq_send(q, "five", 5, 5));
    T(mq_send(q, "one b", 6, 1));
    T(mq_send(q, "", 0, 32767));
    show(q);
    struct pollfd p = {q, POLLIN | POLLOUT};
    T(poll(&p, 1, 0));
    SAY("poll %x", p.revents);
    T(mq_send(q, "more", 5, 0));
    T(mq_send(q, "more", 5, 32768));
    T(mq_send(q, buf, 33, 0));
    T(mq_receive(q, buf, 31, NULL));
    T(mq_receive(q, (void *)8, 32, NULL));
    show(q);
    take(q), take(q), take(q), take(q), take(q);
    T(mq_send(q, (void *)8, 5, 0));
    T(poll(&p, 1, 0));
    SAY("poll %x", p.revents);
    int ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN | EPOLLET, {.u32 = 7}}, got;
    T(epoll_ctl(ep, EPOLL_CTL_ADD, q, &ev));
    T(epoll_wait(ep, &got, 1, 0));
    mq_send(q, "e", 2, 0);
    T(epoll_wait(ep, &got, 1, 0));
    T(epoll_wait(ep, &got, 1, 0));
    mq_send(q, "e", 2, 0);
    T(epoll_wait(ep, &got, 1, 0));
    take(q), take(q);
    T(epoll_wait(ep, &got, 1, 0));
    close(ep);
    char path[80];
    snprintf(path, 80, "/dev/mqueue%s", name);
    struct stat s1;
    T(stat(path, &s1));
    SAY("mode %o size %ld", s1.st_mode, (long)s1.st_size);
    int f = open(path, O_RDWR);
    T(mq_send(f, "by file", 8, 3));
    take(q);
    close(f);
    struct mq_attr a = {.mq_flags = 0}, old;
    T(mq_setattr(q, &a, &old));
    SAY("old %d", old.mq_flags == O_NONBLOCK);
    show(q);
    struct timespec t = in(30), bad = {0, 1000000000}, past = {1, 0};
    long s = ms();
    T(mq_timedreceive(q, buf, 32, NULL, &t));
    SAY("waited %d", ms() - s >= 29);
    T(mq_timedreceive(q, buf, 32, NULL, &past));
    T(mq_timedreceive(q, buf, 32, NULL, &bad));
    for (int i = 0; i < 4; i++)
        mq_send(q, "full", 5, i);
    t = in(30);
    T(mq_timedsend(q, "z", 2, 0, &t));
    T(mq_timedsend(q, "z", 2, 0, &bad));
    T(mq_timedsend(-1, "z", 2, 0, &bad));
    T(mq_timedsend(q, "z", 2, 32768, &bad));
    a.mq_flags = 4;
    T(mq_setattr(q, &a, NULL));
    a.mq_flags = O_NONBLOCK;
    T(mq_setattr(q, &a, NULL));
    T(mq_getattr(0, &a));
    char b[200] = {0};
    T(read(q, b, 100));
    printf("%s", b);
    T(read(q, b, 100));
    mq_unlink(name), mq_close(q);
}

static int calls;
static void on(int s, siginfo_t *i, void *u) {
    printf("signal %d code %d own %d uid %d value %d\n", num(s), i->si_code == SI_MESGQ ? -3 : i->si_code, i->si_pid == getpid(), i->si_uid == getuid(), i->si_value.sival_int);
    calls++;
}
static void told(void) {
    mqd_t q = make(O_RDWR | O_CREAT, 4, 32);
    struct sigaction a = {.sa_sigaction = on, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(SIGUSR1, &a, 0);
    struct sigevent e = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_int = 77};
    T(mq_notify(q, NULL));
    T(mq_notify(q, &e));
    T(mq_notify(q, &e));
    char b[200] = {0};
    pread(q, b, 100, 0);
    char *pid = strstr(b, "NOTIFY_PID:");
    SAY("own pid %d", pid && atoi(pid + 11) == getpid());
    if (pid) *pid = 0;
    puts(b);
    T(mq_send(q, "a", 2, 1));
    T(mq_send(q, "b", 2, 1));
    T(mq_notify(q, &e));
    T(mq_send(q, "c", 2, 1));
    SAY("calls %d", calls);
    take(q), take(q), take(q);
    T(mq_send(q, "d", 2, 1));
    SAY("calls %d", calls);
    take(q);
    T(mq_notify(q, &e));
    fflush(stdout);
    int k = fork();
    if (!k) {
        take(q);
        T(mq_notify(q, &e));
        T(mq_notify(q, NULL));
        exit(0);
    }
    nap(100);
    mq_send(q, "e", 2, 1);
    waitpid(k, 0, 0);
    SAY("calls %d", calls);
    mqd_t r = mq_open(name, O_RDONLY);
    mq_close(r);
    mq_send(q, "f", 2, 1);
    SAY("calls %d", calls);
    take(q);
    e.sigev_signo = 65;
    T(mq_notify(q, &e));
    e.sigev_notify = 9;
    T(mq_notify(q, &e));
    e.sigev_notify = SIGEV_NONE;
    T(mq_notify(q, &e));
    T(mq_notify(q, &e));
    mq_send(q, "g", 2, 1);
    T(mq_notify(q, &e));
    T(mq_notify(q, NULL));
    T(mq_notify(0, &e));
    take(q);
    for (int again = 0; again < 2; again++) {
        a.sa_flags = SA_SIGINFO | (again ? SA_RESTART : 0);
        sigaction(SIGUSR1, &a, 0);
        fflush(stdout);
        if (!(k = fork())) {
            take(q);
            exit(0);
        }
        nap(100);
        sigqueue(k, SIGUSR1, (union sigval){.sival_int = 5});
        nap(50);
        if (again) mq_send(q, "h", 2, 1);
        waitpid(k, 0, 0);
    }
    mq_unlink(name), mq_close(q);
}

static void *sender(void *p) {
    mqd_t q = *(mqd_t *)p;
    char b[8];
    for (int i = 0; i < 200; i++)
        sprintf(b, "%d", i), mq_send(q, b, 8, 0);
    return 0;
}
static void many(void) {
    mqd_t q = make(O_RDWR | O_CREAT, 3, 8);
    pthread_t t[2];
    pthread_create(&t[0], 0, sender, &q), pthread_create(&t[1], 0, sender, &q);
    long sum = 0;
    for (int i = 0; i < 400; i++) {
        char b[8];
        mq_receive(q, b, 8, NULL);
        sum += atoi(b);
    }
    pthread_join(t[0], 0), pthread_join(t[1], 0);
    SAY("sum %ld", sum);
    mq_unlink(name), mq_close(q);
    char n[60];
    int k = 0;
    errno = 0;
    for (; k < 30; k++) {
        sprintf(n, "%s.%d", name, k);
        if (mq_open(n, O_RDWR | O_CREAT, 0600, NULL) < 0)
            break;
    }
    SAY("queues, then %s", strerror(errno));
    while (k--)
        sprintf(n, "%s.%d", name, k), mq_unlink(n);
}

int main(void) {
    sprintf(name, "/pd.%d", getpid());
    umask(022);
    names();
    messages();
    told();
    many();
    return 0;
}
