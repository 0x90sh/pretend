#include "t.h"
#include <spawn.h>
#include <sys/prctl.h>
#include <sys/resource.h>

extern char **environ;
static const char *self;

static int child(int (*f)(void)) {
    fflush(stdout);
    int p = fork();
    if (!p) {
        int r = f();
        fflush(stdout);
        _exit(r);
    }
    return p;
}
static int seven(void) { return 7; }
static int killed(void) {
    raise(SIGTERM);
    return 0;
}
static int crash(void) {
    struct rlimit l = {0, 0};
    setrlimit(RLIMIT_CORE, &l);
    *(volatile int *)16 = 1;
    return 0;
}
static int stopped(void) {
    raise(SIGSTOP);
    nap(30);
    return 5;
}
static int slow(void) {
    nap(30);
    return 1;
}

static void waiting(void) {
    int s, p = child(seven);
    T(waitpid(p, &s, 0) == p);
    status("seven", s);
    p = child(killed);
    T(waitpid(p, &s, 0) == p);
    status("killed", s);
    p = child(crash);
    T(waitpid(p, &s, 0) == p);
    printf("crash %d\n", num(WTERMSIG(s)));
    T(waitpid(p, &s, 0));
    T(waitpid(-1, &s, 0));
    T(waitpid(-1, &s, 77));
    p = child(slow);
    T(waitpid(p, &s, WNOHANG));
    T(waitpid(-1, &s, 0) == p);
    status("slow", s);
    p = child(stopped);
    T(waitpid(p, &s, WUNTRACED) == p);
    status("stopped", s);
    T(kill(p, SIGCONT));
    T(waitpid(p, &s, WCONTINUED) == p);
    status("continued", s);
    T(waitpid(p, &s, 0) == p);
    status("then", s);
    siginfo_t i;
    p = child(seven);
    T(waitid(P_PID, p, &i, WEXITED | WNOWAIT));
    printf("%d %d %d %d %d\n", num(i.si_signo), i.si_code, num(i.si_status), i.si_pid == p, i.si_uid == getuid());
    T(waitid(P_ALL, 0, &i, WEXITED));
    T(waitid(P_ALL, 0, &i, WEXITED));
    p = child(killed);
    T(waitid(P_PID, p, &i, WEXITED));
    printf("%d %d %d\n", num(i.si_signo), i.si_code, num(i.si_status));
    T(waitid(P_PID, p, &i, 0));
    p = child(slow);
    memset(&i, 1, sizeof i);
    T(waitid(P_PID, p, &i, WEXITED | WNOHANG));
    printf("%d %d\n", num(i.si_signo), i.si_pid);
    nap(60);
    T(kill(p, 0));
    T(kill(p, SIGKILL));
    struct rusage u;
    T(wait4(p, &s, 0, &u) == p);
    T(kill(p, 0));
    T(kill(999999, 0));
    T(kill(getpid(), 999));
    T(kill(1, SIGTERM));
    signal(SIGCHLD, SIG_IGN);
    p = child(seven);
    T(wait(&s));
    signal(SIGCHLD, SIG_DFL);
}

static int group_child(void) {
    T(setpgid(0, 0));
    T(getpgrp() == getpid());
    T(getpgid(0) == getpid());
    T(setsid());
    pause();
    return 0;
}
static int session_child(void) {
    T(setsid() == getpid());
    T(getsid(0) == getpid());
    T(getpgrp() == getpid());
    T(setsid());
    T(setpgid(0, 0));
    T(setpgid(getppid(), 0));
    T(open("/dev/tty", O_RDWR));
    return 0;
}
static int tree(void) {
    int p[2];
    pipe(p);
    if (!fork()) {
        if (!fork()) {
            nap(30);
            char c = getppid() == 1 ? '1' : 'o';
            write(p[1], &c, 1);
            _exit(0);
        }
        _exit(0);
    }
    wait(NULL);
    close(p[1]);
    char c = 0;
    read(p[0], &c, 1);
    return c != 0;
}
static int reaper(void) {
    T(prctl(PR_SET_CHILD_SUBREAPER, 1));
    if (!fork()) {
        if (!fork()) {
            nap(20);
            _exit(getppid() == 1);
        }
        _exit(3);
    }
    int s;
    wait(&s);
    status("child", s);
    T(wait(&s) > 0);
    status("grandchild", s);
    return 0;
}
static int orphaned(void) {
    prctl(PR_SET_PDEATHSIG, SIGUSR1);
    int s;
    T(prctl(PR_GET_PDEATHSIG, &s));
    T(num(s));
    return 0;
}
static void groups(void) {
    int s, p = child(group_child);
    nap(50);
    T(getpgid(p) == p);
    T(kill(-p, SIGTERM));
    T(waitpid(-p, &s, 0) == p);
    status("group", s);
    p = child(session_child);
    waitpid(p, &s, 0);
    status("session", s);
    p = child(tree);
    waitpid(p, &s, 0);
    status("tree", s);
    p = child(reaper);
    waitpid(p, &s, 0);
    p = child(orphaned);
    waitpid(p, &s, 0);
    T(getpgid(99999999));
    T(getsid(99999999));
    T(killpg(99999999, 0));
}

static void file(const char *n, const char *text, int mode) {
    int f = open(n, O_CREAT | O_TRUNC | O_WRONLY, 0700);
    write(f, text, strlen(text));
    fchmod(f, mode);
    close(f);
}
static void run(const char *what, const char *path, char **args, char **env) {
    fflush(stdout);
    int s, p = fork();
    if (!p) {
        execve(path, args, env);
        printf("%s: %s\n", what, strerror(errno));
        fflush(stdout);
        _exit(99);
    }
    waitpid(p, &s, 0);
    status(what, s);
}
static void starting(void) {
    char *no[] = {NULL};
    char *a[] = {"name", "shown", "one", "two words", "", NULL};
    char *e[] = {"X=1", "Y", "", NULL};
    run("self", self, a, e);
    run("no arguments", self, no, no);
    run("none", "none", a, e);
    run("empty", "", a, e);
    run("folder", ".", a, e);
    file("noexec", "#!/bin/sh\n", 0600);
    run("no right", "noexec", a, e);
    file("text", "hello\n", 0700);
    run("text", "text", a, e);
    file("nothing", "", 0700);
    run("nothing", "nothing", a, e);
    file("script", "#!/bin/sh -x\necho script $0 $1 $#\nexit 4\n", 0700);
    run("script", "./script", a, e);
    file("twice", "#! ./script  a b \n", 0700);
    run("twice", "./twice", a, e);
    file("bad", "#!/none/sh\n", 0700);
    run("bad script", "./bad", a, e);
    file("endless", "#!./endless\n", 0700);
    run("endless", "./endless", a, e);
    file("cut", "\x7f" "ELF\2\1\1", 0700);
    run("cut off", "./cut", a, e);
    file("notdir/x", "", 0700);
    run("not a folder", "script/x", a, e);
    char *huge = malloc(200000), *h[] = {"x", huge, NULL};
    memset(huge, 'a', 199999);
    huge[199999] = 0;
    run("too long", "/bin/true", h, e);
    run("bad arguments", "/bin/true", (char **)8, e);
    int f = open("text", O_RDONLY), g = open("text", O_RDONLY | O_CLOEXEC);
    char x[10], y[10], *fd[] = {"self", "open", x, y, NULL};
    snprintf(x, 10, "%d", f);
    snprintf(y, 10, "%d", g);
    run("open files", self, fd, e);
    close(f);
    close(g);
    pid_t p;
    int s;
    fflush(stdout);
    int spawned = posix_spawn(&p, "/bin/echo", NULL, NULL, (char *[]){"echo", "spawned", NULL}, environ);
    waitpid(p, &s, 0);
    T(spawned);
    status("spawn", s);
    T(posix_spawn(&p, "none", NULL, NULL, a, environ));
    fflush(stdout);
    T(system("exit 3") >> 8);
    T(system("kill -9 $$"));
    FILE *o = popen("cat; echo end", "w");
    fputs("through a pipe\n", o);
    T(pclose(o));
    f = open(self, O_RDONLY);
    if (!(p = fork())) {
        fexecve(f, a, e);
        _exit(98);
    }
    waitpid(p, &s, 0);
    status("fexecve", s);
    fflush(stdout);
    if (!(p = vfork())) {
        execl("/bin/echo", "echo", "after vfork", NULL);
        _exit(9);
    }
    waitpid(p, &s, 0);
    status("vfork", s);
    static int shared;
    if (!(p = vfork())) {
        shared = 5;
        _exit(0);
    }
    waitpid(p, &s, 0);
    T(shared);
}

static void *sleeper(void *x) {
    pause();
    return x;
}
static void *starter(void *x) {
    (void)x;
    char *a[] = {"self", "one", NULL};
    execve(self, a, environ);
    return NULL;
}
static int threads(void) {
    pthread_t a, b;
    pthread_create(&a, NULL, sleeper, NULL);
    pthread_create(&b, NULL, starter, NULL);
    pause();
    return 1;
}
static volatile int told;
static void on(int s) { told = s; }
static int inherits(void) {
    signal(SIGUSR1, SIG_IGN);
    signal(SIGUSR2, on);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGHUP);
    sigprocmask(SIG_BLOCK, &s, NULL);
    char *a[] = {"self", "signals", NULL};
    execve(self, a, environ);
    return 1;
}
static void others(void) {
    int s, p = child(threads);
    waitpid(p, &s, 0);
    status("exec from a thread", s);
    p = child(inherits);
    waitpid(p, &s, 0);
    signal(SIGCHLD, on);
    p = child(seven);
    nap(30);
    T(num(told));
    waitpid(p, &s, 0);
    signal(SIGCHLD, SIG_DFL);
}

int main(int n, char **a, char **e) {
    self = "/proc/self/exe";
    if (n > 1 && !strcmp(a[1], "shown") && strcmp(a[0], "name") == 0) {
        for (int i = 0; i < n; i++)
            printf("[%s]", a[i]);
        for (; *e; e++)
            printf("{%s}", *e);
        puts("");
        return n;
    }
    if (n <= 1 && !*e && getppid() != 1 && (n == 0 || !*a[0])) {
        printf("%d arguments\n", n);
        return 6;
    }
    if (n > 1 && !strcmp(a[1], "open")) {
        T(fcntl(atoi(a[2]), F_GETFD));
        T(fcntl(atoi(a[3]), F_GETFD));
        return 0;
    }
    if (n > 1 && !strcmp(a[1], "one")) {
        T(gettid() == getpid());
        return 8;
    }
    if (n > 1 && !strcmp(a[1], "signals")) {
        sigset_t s;
        T(signal(SIGUSR1, SIG_DFL) == SIG_IGN);
        T(signal(SIGUSR2, SIG_DFL) == SIG_DFL);
        sigprocmask(SIG_BLOCK, NULL, &s);
        T(sigismember(&s, SIGHUP));
        T(sigismember(&s, SIGINT));
        return 0;
    }
    char me[300] = {0};
    readlink("/proc/self/exe", me, 299);
    self = me;
    waiting();
    groups();
    starting();
    others();
    return 0;
}
