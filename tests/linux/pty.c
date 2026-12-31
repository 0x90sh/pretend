// flags: -lutil
#include "t.h"
#include <poll.h>
#include <pty.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <termios.h>

static int s, master, slave;
static struct termios first;
static void modes(struct termios *t) {
#define I(n) printf("%s", t->c_iflag & n ? #n " " : "");
#define O(n) printf("%s", t->c_oflag & n ? #n " " : "");
#define C(n) printf("%s", t->c_cflag & n ? #n " " : "");
#define L(n) printf("%s", t->c_lflag & n ? #n " " : "");
    I(IGNBRK) I(BRKINT) I(IGNPAR) I(PARMRK) I(INPCK) I(ISTRIP) I(INLCR) I(IGNCR) I(ICRNL) I(IXON) I(IXANY) I(IXOFF) I(IMAXBEL) I(IUTF8)
    O(OPOST) O(OLCUC) O(ONLCR) O(OCRNL) O(ONOCR) O(ONLRET) O(OFILL) O(OFDEL)
    C(CSTOPB) C(CREAD) C(PARENB) C(PARODD) C(HUPCL) C(CLOCAL)
    L(ISIG) L(ICANON) L(ECHO) L(ECHOE) L(ECHOK) L(ECHONL) L(NOFLSH) L(TOSTOP) L(ECHOCTL) L(ECHOKE) L(IEXTEN)
    printf("8 bits %d speed %d line %d\n", (t->c_cflag & CSIZE) == CS8, cfgetospeed(t) == B38400, t->c_line);
    static const int all[] = {VINTR, VQUIT, VERASE, VKILL, VEOF, VTIME, VMIN, VSTART, VSTOP, VSUSP, VEOL, VREPRINT, VDISCARD, VWERASE, VLNEXT, VEOL2};
    for (int i = 0; i < 16; i++)
        printf("%d ", t->c_cc[all[i]]);
    puts("");
}

static void show(const char *what, int fd) {
    char b[600];
    int n = read(fd, b, sizeof b);
    printf("%s %d ", what, n < 0 ? -errno : n);
    for (int i = 0; i < n; i++)
        if (b[i] < 32 || b[i] > 126) printf("\\%02x", b[i] & 255);
        else putchar(b[i]);
    puts("");
}
static void type(const char *t) {
    write(master, t, strlen(t));
    nap(2);
}
static void ready(const char *what) {
    struct pollfd p[2] = {{master, POLLIN | POLLOUT}, {slave, POLLIN | POLLOUT}};
    int n = poll(p, 2, 0);
    printf("%s: poll %d master %x slave %x\n", what, n, p[0].revents, p[1].revents);
}
static void waiting(const char *what) {
    int a = -1, b = -1, c = -1;
    ioctl(slave, FIONREAD, &a);
    ioctl(master, FIONREAD, &b);
    ioctl(slave, TIOCOUTQ, &c);
    printf("%s: slave has %d, master has %d, %d on the way\n", what, a, b, c);
}
static void both(void) {
    struct termios t = first;
    tcsetattr(slave, TCSANOW, &t);
    tcflush(slave, TCIOFLUSH);
    fcntl(master, F_SETFL, O_NONBLOCK);
    fcntl(slave, F_SETFL, O_NONBLOCK);
}

static void opening(void) {
    master = slave = -1;
    master = posix_openpt(O_RDWR | O_NOCTTY);
    T(master >= 0);
    char name[64];
    T(ptsname_r(master, name, sizeof name));
    T(strncmp(name, "/dev/pts/", 9));
    T(open(name, O_RDWR | O_NOCTTY));
    int lock = -1;
    T(ioctl(master, TIOCGPTLCK, &lock));
    T(lock);
    ready("no slave");
    T(grantpt(master));
    T(unlockpt(master));
    T((slave = open(name, O_RDWR | O_NOCTTY)) >= 0);
    struct stat st, other;
    fstat(slave, &st);
    printf("slave %o major %u uid %d gid %u\n", st.st_mode, major(st.st_rdev), st.st_uid == getuid(), st.st_gid);
    stat(name, &other);
    T(st.st_ino == other.st_ino && st.st_rdev == other.st_rdev);
    fstat(master, &st);
    printf("master %o %x\n", st.st_mode, (int)st.st_rdev);
    T(isatty(master) + isatty(slave));
    T(strcmp(ttyname(slave), name));
    T(ptsname(slave) == NULL);
    tcgetattr(slave, &first);
    modes(&first);
    struct winsize w = {1, 2, 3, 4};
    T(ioctl(slave, TIOCGWINSZ, &w));
    printf("%d x %d\n", w.ws_row, w.ws_col);
    w.ws_row = 25;
    w.ws_col = 80;
    T(ioctl(master, TIOCSWINSZ, &w));
    memset(&w, 0, sizeof w);
    T(ioctl(slave, TIOCGWINSZ, &w));
    printf("%d x %d\n", w.ws_row, w.ws_col);
    T(lseek(slave, 0, SEEK_CUR));
    T(ioctl(slave, TIOCGPTN, &lock));
    T(ioctl(slave, TCSBRK, 1));
    int k = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    T(isatty(k));
    close(k);
    T(ioctl(slave, 0x54fe, 0));
}
static void lines(void) {
    both();
    ready("empty");
    show("nothing", slave);
    type("abc");
    waiting("half a line");
    show("half a line", slave);
    type("d\nsecond\n");
    waiting("two lines");
    ready("two lines");
    char b[8] = "";
    T(read(slave, b, 2));
    show("rest", slave);
    show("second", slave);
    show("echo", master);
    show("echo", master);
    type("wrong\x7f\x7fXY\n");
    show("erased", slave);
    show("echo", master);
    type("a bc def \x17xx\n");
    show("word", slave);
    show("echo", master);
    type("all gone\x15" "new\x01\tz\n");
    show("killed", slave);
    show("echo", master);
    type("q\x16\x03\x12r\r");
    show("quoted", slave);
    show("echo", master);
    type("part\x04more\x04\x04next\n");
    show("part", slave);
    show("more", slave);
    show("end", slave);
    show("next", slave);
    show("echo", master);
    type("\xc3\xa4\x7f|\n");
    show("one letter of two bytes", slave);
    show("echo", master);
    T(write(slave, "one\ntwo\n", 8));
    show("out", master);
    type("lost\n");
    T(tcflush(slave, TCIFLUSH));
    show("flushed", slave);
    show("echo", master);
}
static void settings(void) {
    both();
    struct termios t = first;
    t.c_lflag &= ~(ECHO | ICANON);
    t.c_cc[VMIN] = 0;
    T(tcsetattr(slave, TCSANOW, &t));
    show("no byte", slave);
    type("ab\r\x7f\x04");
    show("bytes", slave);
    show("no echo", master);
    fcntl(slave, F_SETFL, 0);
    t.c_cc[VMIN] = 3;
    tcsetattr(slave, TCSANOW, &t);
    fflush(stdout);
    if (!fork()) {
        nap(10);
        type("x");
        nap(10);
        type("yz1");
        _exit(0);
    }
    show("three", slave);
    wait(NULL);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 1;
    tcsetattr(slave, TCSANOW, &t);
    show("time is up", slave);
    t.c_cc[VMIN] = 9;
    tcsetattr(slave, TCSANOW, &t);
    type("12");
    show("no more came", slave);
    t = first;
    t.c_oflag = 0;
    t.c_lflag = ICANON | ECHONL;
    t.c_iflag = INLCR | IGNCR;
    tcsetattr(slave, TCSANOW, &t);
    T(write(slave, "a\nb", 3));
    show("as it is", master);
    cfmakeraw(&t);
    tcsetattr(slave, TCSAFLUSH, &t);
    printf("%x %x %x\n", t.c_iflag, t.c_oflag, t.c_lflag);
    modes(&t);
    type("\x03\x1a\n\r");
    show("raw", slave);
    t.c_iflag = IUCLC | ISTRIP;
    t.c_lflag = IEXTEN | ECHO;
    t.c_oflag = OPOST | OCRNL | OLCUC | TAB3;
    tcsetattr(slave, TCSANOW, &t);
    type("AbC\xc1\t|\r");
    show("small", slave);
    show("large", master);
    T(cfsetspeed(&t, B9600));
    tcsetattr(slave, TCSANOW, &t);
    tcgetattr(master, &t);
    T(cfgetospeed(&t) == B9600);
    int on = 1;
    tcsetattr(slave, TCSANOW, &first);
    T(ioctl(master, TIOCPKT, &on));
    T(write(slave, "packet\n", 7));
    show("packet", master);
    on = 0;
    ioctl(master, TIOCPKT, &on);
    fcntl(slave, F_SETFL, O_NONBLOCK);
    char big[5000];
    memset(big, 'z', sizeof big);
    int n = write(slave, big, sizeof big);
    T(n);
    nap(5);
    for (n = 0; n < 5000;) n += read(master, big, sizeof big);
    T(n);
    tcflush(master, TCIOFLUSH);
}

static void on(int sig) {
    printf("signal %d\n", num(sig));
}
static void session(void) {
    close(master);
    if (setsid() < 0) puts("no session");
    T(open("/dev/tty", O_RDWR));
    T(ioctl(slave, TIOCGPGRP, &s));
    T(ioctl(slave, TIOCSCTTY, 0));
    T(tcgetpgrp(slave) == getpid());
    T(tcgetsid(slave) == getpid());
    int t = open("/dev/tty", O_RDWR);
    T(isatty(t));
    T(strcmp(ttyname(t), "/dev/tty"));
    T(tcgetpgrp(t) == getpid());
    struct sigaction a = {.sa_handler = on};
    for (int i = 1; i < 32; i++)
        if (i != SIGCHLD) sigaction(i, &a, NULL);
    fcntl(slave, F_SETFL, 0);
    tcsetattr(slave, TCSANOW, &first);
    puts("child is ready");
    show("interrupted", slave);
    show("quit", slave);
    show("stop", slave);
    show("size", slave);
    show("line", slave);
    fflush(stdout);
    int p = fork();
    if (!p) {
        setpgid(0, 0);
        signal(SIGTTIN, SIG_DFL);
        signal(SIGTTOU, SIG_DFL);
        nap(5);
        show("in the back", slave);
        T(write(slave, "allowed\n", 8));
        T(tcgetpgrp(slave) == getpid());
        fflush(stdout);
        _exit(3);
    }
    T(waitpid(p, &s, WUNTRACED) == p);
    printf("%s by %d\n", WIFSTOPPED(s) ? "stopped" : "ended", num(WSTOPSIG(s)));
    fflush(stdout);
    signal(SIGTTOU, SIG_IGN);
    T(tcsetpgrp(slave, p));
    fflush(stdout);
    kill(p, SIGCONT);
    waitpid(p, &s, WUNTRACED);
    status("reader", s);
    T(tcsetpgrp(slave, getpid()));
    T(tcsetpgrp(slave, 1));
    signal(SIGTTOU, SIG_DFL);
    puts("wait for the end");
    show("late", slave);
    sigset_t two;
    sigemptyset(&two);
    sigaddset(&two, SIGHUP);
    sigaddset(&two, SIGCONT);
    sigprocmask(SIG_BLOCK, &two, NULL);
    show("hung up", slave);
    nap(5);
    sigprocmask(SIG_UNBLOCK, &two, NULL);
    T(write(slave, "x", 1));
    T(tcgetattr(slave, &first));
    T(open("/dev/tty", O_RDWR));
    ready("hung up");
    fflush(stdout);
    _exit(4);
}
static void sessions(void) {
    both();
    fflush(stdout);
    int p = fork();
    if (!p) session();
    close(slave);
    fcntl(master, F_SETFL, 0);
    nap(20);
    type("lost\x03");
    nap(20);
    type("\x1c");
    nap(20);
    type("\x1a");
    nap(20);
    struct winsize w = {30, 90};
    ioctl(master, TIOCSWINSZ, &w);
    nap(20);
    type("for the child\n");
    nap(20);
    int front = tcgetpgrp(master);
    type("late\n");
    nap(60);
    char all[600];
    int n = read(master, all, sizeof all);
    close(master);
    waitpid(p, &s, 0);
    T(front > 0);
    status("session", s);
    printf("%d: %.*s", n, n, all);
}
static void ends(void) {
    openpty(&master, &slave, NULL, NULL, NULL);
    T(write(slave, "last words", 10));
    close(slave);
    slave = -1;
    ready("alone");
    show("rest", master);
    show("nobody", master);
    char name[64];
    ptsname_r(master, name, sizeof name);
    slave = open(name, O_RDWR | O_NOCTTY);
    T(write(slave, "back", 4));
    show("again", master);
    close(master);
    master = -1;
    ready("no master");
    show("no master", slave);
    T(write(slave, "x", 1));
    T(access(name, F_OK));
    close(slave);
    fflush(stdout);
    int p = forkpty(&master, NULL, NULL, NULL);
    if (!p) {
        execl("/bin/sh", "sh", "-c", "stty size; test -t 0 && echo yes; read a b; echo $b $a; exit 6", NULL);
        _exit(1);
    }
    type("two words\n");
    char all[500];
    int n = 0, k;
    while ((k = read(master, all + n, sizeof all - n - 1)) > 0) n += k;
    printf("%d\n", errno);
    waitpid(p, &s, 0);
    status("shell", s);
    all[n] = 0;
    printf("%d %d %d %d\n", !!strstr(all, "0 0\r\n"), !!strstr(all, "yes\r\n"), !!strstr(all, "two words\r\n"), !!strstr(all, "words two\r\n"));
}

int main(void) {
    opening();
    lines();
    settings();
    sessions();
    ends();
    return 0;
}
