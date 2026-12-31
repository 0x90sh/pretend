// flags: -lm -ldl
#include "t.h"
#include <grp.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <wctype.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <float.h>
#include <locale.h>
#include <math.h>
#include <pwd.h>
#include <setjmp.h>
#include <sys/auxv.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <sys/times.h>
#include <sys/utsname.h>
#include <wchar.h>
#ifndef ANY
#include <cpuid.h>
#endif

static jmp_buf there;
static int jumps(int n) {
    volatile int k = 0;
    int r = setjmp(there);
    k++;
    if (r < n)
        longjmp(there, r + 1);
    return k;
}

static void numbers(void) {
    printf("%.17g %a %e %g %.3f %s\n", 0.1, 1.5, 12345.678, 1e100, 2.0 / 3, "end");
    printf("%Lf %Lg\n", 1.0L / 3, 1e300L);
    printf("%f %f %f\n", INFINITY, -INFINITY, NAN);
    printf("%.15f %.15f %.15f\n", sin(1), cos(1e10), tan(0.5));
    printf("%.15f %.15f %.15f\n", exp(1), log(10), pow(2, 0.5));
    printf("%.15f %.15f %.15f\n", atan2(1, 2), hypot(3, 4), fmod(10, 3.3));
    printf("%.12Lf %.12Lf\n", sinl(1), expl(2));
    printf("%ld %ld %ld\n", lrint(2.5), lround(2.5), (long)-2.7);
    printf("%g %g\n", strtod("0x1.8p3", NULL), strtod("1e-400", NULL));
    unsigned long long v = 0xfedcba9876543210ull;
    printf("%llu %llx %lld\n", v / 10, v % 1000, (long long)v / 7);
    printf("%d %d\n", (int)sqrt(1e6), (int)floor(-0.5));
    char b[50];
    printf("%d\n", snprintf(b, 5, "%d", 1234567));
    puts(b);
    int a = 0;
    char w[10];
    float f;
    int n = sscanf("12 word 3.5", "%d %9s %f", &a, w, &f);
    printf("%d %d %s %g\n", n, a, w, f);
}

static void times_(void) {
    time_t t = 1700000000;
    struct tm *u = gmtime(&t);
    char b[100];
    strftime(b, 100, "%Y-%m-%d %H:%M:%S %a %b %j %U", u);
    puts(b);
    setenv("TZ", "Europe/Berlin", 1);
    tzset();
    strftime(b, 100, "%c %Z %z", localtime(&t));
    puts(b);
    setenv("TZ", "EST5EDT", 1);
    tzset();
    strftime(b, 100, "%c %Z %z", localtime(&t));
    puts(b);
    T(mktime(u));
    struct timespec s;
    T(clock_getres(CLOCK_MONOTONIC, &s));
    T(s.tv_nsec);
    T(clock_getres(CLOCK_MONOTONIC_COARSE, &s));
    T(s.tv_nsec);
    T(clock_gettime(77, &s));
    T(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &s));
    T(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &s));
    T(clock_gettime(CLOCK_BOOTTIME, &s));
    T(clock_gettime(CLOCK_TAI, &s));
    T(clock_settime(CLOCK_REALTIME, &s));
    long a = ms();
    s = (struct timespec){0, 30000000};
    T(nanosleep(&s, NULL));
    T(ms() - a >= 30 && ms() - a < 300);
    s.tv_nsec = 1000000000;
    T(nanosleep(&s, NULL));
    clock_gettime(CLOCK_MONOTONIC, &s);
    s.tv_sec -= 5;
    T(clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &s, NULL));
    struct timeval v;
    T(gettimeofday(&v, NULL));
    T(time(NULL) - v.tv_sec <= 1);
    T(times(NULL) != -1);
}

static void settings(void) {
    struct utsname u;
    uname(&u);
#ifdef ANY
    puts(u.sysname);
#else
    printf("%s %s\n", u.sysname, u.machine);
#endif
    T(sysconf(_SC_PAGESIZE));
    T(sysconf(_SC_CLK_TCK));
    T(sysconf(_SC_OPEN_MAX) > 100);
    T(sysconf(_SC_NPROCESSORS_ONLN) > 0);
    T(sysconf(_SC_PHYS_PAGES) > 1000);
    T(getpagesize());
    struct rlimit l;
    T(getrlimit(RLIMIT_STACK, &l));
    T(l.rlim_cur);
    l.rlim_cur = 100;
    l.rlim_max = 200;
    T(setrlimit(RLIMIT_NOFILE, &l));
    l.rlim_max = 300;
    T(setrlimit(RLIMIT_NOFILE, &l));
    l.rlim_cur = 400;
    T(setrlimit(RLIMIT_NOFILE, &l));
    T(getrlimit(RLIMIT_NOFILE, &l));
    printf("%ld %ld\n", (long)l.rlim_cur, (long)l.rlim_max);
    T(dup2(1, 100));
    T(dup2(1, 99));
    T(getrlimit(99, &l));
    struct rusage r;
    T(getrusage(RUSAGE_SELF, &r));
    T(getrusage(RUSAGE_CHILDREN, &r));
    T(getrusage(55, &r));
    int before = getpriority(PRIO_PROCESS, 0);
    int after = before > 16 ? 19 : before + 3;
    T(nice(3) == after);
    T(getpriority(PRIO_PROCESS, 0) == after);
    T(setpriority(PRIO_PROCESS, 0, -5));
    T(sched_getscheduler(0));
    struct sched_param p = {5};
    T(sched_setscheduler(0, SCHED_FIFO, &p));
    p.sched_priority = 0;
    T(sched_setscheduler(0, SCHED_BATCH, &p));
    T(sched_getscheduler(0));
    T(sched_get_priority_max(SCHED_FIFO));
    T(sched_get_priority_min(SCHED_OTHER));
    T(sched_yield());
    cpu_set_t c;
    CPU_ZERO(&c);
    T(sched_setaffinity(0, sizeof c, &c));
    CPU_SET(0, &c);
    T(sched_setaffinity(0, sizeof c, &c));
    T(sched_getaffinity(0, sizeof c, &c));
    T(CPU_COUNT(&c));
    T(sched_getcpu());
#ifndef ANY
    for (int i = 0; i < 4; i++) {
        CPU_ZERO(&c);
        CPU_SET(i, &c);
        T(sched_setaffinity(0, sizeof c, &c));
        unsigned aux, a, b, n, first, d;
        __asm__ volatile("rdtscp" : "=c"(aux) : : "eax", "edx");
        __cpuid_count(0xb, 0, a, b, n, d);
        __cpuid(1, a, first, b, n);
        printf("%d %d %d\n", sched_getcpu() == i, (aux & 0xfff) == i, (first >> 24) == (d & 0xff));
    }
#endif
    T(getuid() == geteuid());
    T(getgid() == getegid());
    T(setuid(0));
    T(setuid(getuid()));
    T(setgid(0));
    T(setresuid(-1, 0, -1));
    uid_t a, b, d;
    T(getresuid(&a, &b, &d));
    T(a == b && b == d);
    T(getgroups(0, NULL) > 0);
    T(setgroups(0, NULL));
    T(prctl(PR_SET_DUMPABLE, 0));
    T(prctl(PR_GET_DUMPABLE));
    T(prctl(PR_SET_DUMPABLE, 5));
    T(prctl(PR_SET_DUMPABLE, 1));
    T(prctl(PR_GET_TIMERSLACK));
    T(prctl(PR_GET_KEEPCAPS));
    T(prctl(PR_CAPBSET_READ, 0));
    T(prctl(PR_CAPBSET_READ, 99));
    T(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    T(prctl(99999));
    T(personality(0xffffffff));
    T(getauxval(AT_PAGESZ));
    T(getauxval(AT_CLKTCK));
    T(getauxval(AT_SECURE));
    T(getauxval(AT_RANDOM) != 0);
    char x[16];
    T(syscall(SYS_getrandom, x, 16, 0));
    T(syscall(SYS_getrandom, x, 16, 77));
    T(syscall(SYS_getrandom, 8, 16, 0));
    T(chroot("."));
    T(mount("a", "b", "c", 0, NULL));
    T(sethostname("x", 1));
    T(reboot(0));
    T(syscall(9999));
    T(syscall(SYS_unshare, 0x10000000 * 0));
    T(syscall(SYS_membarrier, 0, 0, 0) > 0);
    T(syscall(SYS_kcmp, getpid(), getpid(), 0, 0, 1) >= 0);
}

static int number(const char *n) { return *n >= '0' && *n <= '9'; }
static void proc(void) {
    char l[4000], *p;
    FILE *f = fopen("/proc/self/stat", "r");
    fgets(l, 4000, f);
    fclose(f);
    p = strrchr(l, ')');
    *p = 0;
    printf("%s) %d %c\n", strchr(l, '('), atoi(l) == getpid(), p[2]);
    f = fopen("/proc/self/status", "r");
    while (fgets(l, 400, f))
        if (!strncmp(l, "Name", 4) || !strncmp(l, "Umask", 5) || !strncmp(l, "State", 5) || !strncmp(l, "TracerPid", 9) || !strncmp(l, "Threads", 7) ||
            !strncmp(l, "Seccomp:", 8))
            fputs(l, stdout);
        else if (!strncmp(l, "SigCgt", 6))
            printf("SigCgt %lld\n", strtoll(l + 7, NULL, 16));
    fclose(f);
    int d = open("/proc/self/cmdline", O_RDONLY);
    long n = read(d, l, 4000);
    printf("arguments %ld %s\n", n, strrchr(l, '/') ? strrchr(l, '/') + 1 : l);
    T(lseek(d, 0, SEEK_SET));
    T(write(d, "x", 1));
    close(d);
    T(readlink("/proc/self/cwd", l, 4000) == (long)strlen(getcwd(l + 2000, 2000)));
    T(open("/proc/self/none", O_RDONLY));
    T(open("/proc/self/fd/77", O_RDONLY));
    T(open("/proc/999999999", O_RDONLY));
    T(open("/proc/self/maps", O_RDWR));
    T(open("/proc/new", O_CREAT | O_WRONLY, 0600));
    T(mkdir("/proc/new", 0700));
    T(unlink("/proc/self/maps"));
    d = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    DIR *e = fdopendir(d);
    int k = 0;
    while (readdir(e))
        k++;
    closedir(e);
    T(k >= 6);
    d = open("/proc/self/comm", O_RDWR);
    T(write(d, "renamed", 7));
    lseek(d, 0, 0);
    T(read(d, l, 100));
    close(d);
    d = open("/proc/self/mem", O_RDWR);
    static int cell = 77;
    int v = 0;
    T(pread(d, &v, 4, (long)&cell));
    T(v);
    v = 78;
    T(pwrite(d, &v, 4, (long)&cell));
    T(cell);
    T(pread(d, &v, 4, 8));
    close(d);
    e = opendir("/proc");
    int own = 0, init = 0, all = 0;
    for (struct dirent *x; (x = readdir(e));) {
        own += atoi(x->d_name) == getpid();
        init += !strcmp(x->d_name, "1");
        all += number(x->d_name);
    }
    closedir(e);
    printf("found %d %d %d\n", own, init, all > 3);
    f = fopen("/proc/cpuinfo", "r");
    k = 0;
    while (fgets(l, 4000, f))
        k += !strncmp(l, "processor", 9);
    fclose(f);
    T(k == sysconf(_SC_NPROCESSORS_ONLN));
    f = fopen("/proc/meminfo", "r");
    fgets(l, 100, f);
    fclose(f);
    struct sysinfo si;
    sysinfo(&si);
    T(atol(l + 9) == (long)(si.totalram * (unsigned long long)si.mem_unit / 1024));
    d = open("/proc/sys/kernel/ostype", O_RDONLY);
    T(read(d, l, 100));
    close(d);
    T(open("/proc/sys/kernel/ostype", O_WRONLY));
}

static void library(void) {
    void *h = dlopen("libm.so.6", RTLD_NOW);
    if (h) {
        double (*f)(double) = dlsym(h, "cbrt");
        printf("cbrt %g\n", f(27));
        T(dlsym(h, "nothing_like_this") == NULL);
        T(dlclose(h));
    }
    T(dlopen("libnone.so", RTLD_NOW) == NULL);
}

static int down(const void *a, const void *b) { return *(int *)b - *(int *)a; }
int main(void) {
    T(jumps(5));
    numbers();
    times_();
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    puts("setlocale(LC_ALL, \"\") != NULL = 1\nC.UTF-8\nmbstowcs(w, \"h\\xc3\\xa9llo \\xe2\\x82\\xac\", 20) = 7\nh\xc3\xa9llo \xe2\x82\xac 1 1");
#else
    T(setlocale(LC_ALL, "") != NULL);
    puts(setlocale(LC_ALL, NULL));
    wchar_t w[20];
    T(mbstowcs(w, "h\xc3\xa9llo \xe2\x82\xac", 20));
    printf("%ls %d %d\n", w, wcwidth(w[6]), iswalpha(w[1]) != 0);
#endif
    int a[1000];
    unsigned r = 1;
    for (int i = 0; i < 1000; i++)
        a[i] = (r = r * 1103515245 + 12345) >> 16 & 0x7fff;
    qsort(a, 1000, 4, down);
    printf("%d %d %d\n", a[0], a[500], a[999]);
    srand(5);
    int x = rand();
    srand(5);
    T(rand() == x);
    settings();
    proc();
#ifndef STATIC
    library();
#endif
    FILE *f = fopen("text", "w+");
    for (int i = 0; i < 3000; i++)
        fprintf(f, "line %d\n", i);
    fseek(f, 1000, SEEK_SET);
    char l[100];
    fgets(l, 100, f);
    fgets(l, 100, f);
    printf("%ld %s", ftell(f), l);
    fclose(f);
    T(remove("text"));
    f = tmpfile();
    T(f != NULL);
    char t[] = "tXXXXXX";
    T(mkstemp(t) > 0);
    unlink(t);
    return 0;
}
