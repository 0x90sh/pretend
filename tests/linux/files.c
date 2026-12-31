#include "t.h"
#include <dirent.h>
#include <sys/file.h>
#include <sys/sendfile.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#include <asm/termbits.h>
#include <linux/stat.h>

static void show(const char *p) {
    struct stat s;
    if (lstat(p, &s)) {
        SAY("%s: %s", p, strerror(errno));
        return;
    }
    SAY("%s: mode %o links %d size %ld blocks %d mine %d", p, s.st_mode, S_ISDIR(s.st_mode) ? 0 : (int)s.st_nlink,
        S_ISDIR(s.st_mode) ? 0 : (long)s.st_size, S_ISREG(s.st_mode) && s.st_blocks > 0, s.st_uid == getuid());
}
static int by_name(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void list(const char *p) {
    char *n[100];
    int k = 0;
    DIR *d = opendir(p);
    if (!d) {
        SAY("list %s: %s", p, strerror(errno));
        return;
    }
    for (struct dirent *e; (e = readdir(d));) {
        char b[300];
        snprintf(b, sizeof b, "%s:%d", e->d_name, e->d_type);
        n[k++] = strdup(b);
    }
    closedir(d);
    qsort(n, k, sizeof *n, by_name);
    printf("list %s:", p);
    for (int i = 0; i < k; i++)
        printf(" %s", n[i]);
    puts("");
}
static void content(const char *p) {
    char b[100] = {0};
    int f = open(p, O_RDONLY);
    long n = read(f, b, 99);
    close(f);
    printf("%s has %ld:", p, n);
    for (int i = 0; i < n; i++)
        printf(b[i] >= 32 ? "%c" : "\\%02x", (unsigned char)b[i]);
    puts("");
}

static void opening(void) {
    umask(022);
    T(open("none", O_RDONLY));
    T(open("a", O_WRONLY | O_CREAT | O_EXCL, 0666));
    T(open("a", O_WRONLY | O_CREAT | O_EXCL, 0666));
    T(write(3, "hello world", 11));
    T(read(3, &errno, 1));
    T(open("a", O_RDONLY | O_DIRECTORY));
    T(open("a/b", O_RDONLY));
    T(open("a/", O_RDONLY));
    T(open("x/", O_WRONLY | O_CREAT, 0600));
    T(open(".", O_WRONLY));
    T(open(".", O_RDWR | O_CREAT, 0600));
    T(open("", O_RDONLY));
    T(open((char *)8, O_RDONLY));
    char n[300];
    memset(n, 'a', 299);
    n[299] = 0;
    T(open(n, O_RDONLY));
    int f = open(".", O_RDONLY);
    char b[4];
    T(read(f, b, 4));
    close(f);
    T(open("/etc/shadow", O_RDWR));
    T(open("/usr/new", O_WRONLY | O_CREAT, 0600));
    T(mkdir("/usr/new", 0700));
    T(unlink("/usr/bin/env"));
    T(chmod("/usr/bin/env", 0));
    show("a");
    close(3);
    close(4);
}
static void moving(void) {
    char b[64] = {0};
    int f = open("a", O_RDWR);
    T(lseek(f, 6, SEEK_SET));
    T(read(f, b, 3));
    T(lseek(f, 0, SEEK_CUR));
    T(lseek(f, -2, SEEK_END));
    T(lseek(f, -200, SEEK_END));
    T(lseek(f, 0, 77));
    T(lseek(f, 100, SEEK_SET));
    T(read(f, b, 3));
    T(write(f, "end", 3));
    T(lseek(f, 0, SEEK_END));
    T(pread(f, b, 5, 98));
    printf("%d %d %c\n", b[0], b[1], b[2]);
    T(pread(f, b, 5, -1));
    T(pwrite(f, "HE", 2, 0));
    T(pread(f, b, 64, 0));
    T(ftruncate(f, 5));
    T(lseek(f, 0, SEEK_CUR));
    T(ftruncate(f, 9));
    T(ftruncate(f, -1));
    content("a");
    struct iovec v[3] = {{"one", 3}, {NULL, 0}, {"three", 5}};
    T(lseek(f, 0, 0));
    T(writev(f, v, 3));
    T(writev(f, v, -1));
    T(writev(f, v, 2000));
    T(pwritev(f, v, 1, 10));
    char x[4], y[20];
    struct iovec w[2] = {{x, 4}, {y, 20}};
    T(preadv(f, w, 2, 0));
    printf("%.4s %.4s\n", x, y);
    T(syscall(SYS_preadv2, f, w, 2, -1L, -1L, 0));
    T(syscall(SYS_preadv2, f, w, 2, 0, 0, 1 << 20));
    T(read(f, (void *)8, 1));
    T(write(f, (void *)8, 1));
    T(read(99, b, 1));
    T(read(f, b, 0));
    close(f);
    f = open("a", O_WRONLY | O_APPEND);
    T(write(f, "+", 1));
    T(lseek(f, 0, SEEK_CUR));
    T(pwrite(f, "-", 1, 0));
    T((fcntl(f, F_GETFL) & (O_ACCMODE | O_APPEND)) == (O_WRONLY | O_APPEND));
    T(fcntl(f, F_SETFL, 0));
    T(pwrite(f, "O", 1, 0));
    close(f);
    content("a");
    T(truncate("a", 1 << 20));
    T(truncate("a", 3));
    T(truncate("none", 3));
    T(truncate(".", 3));
    T(truncate("a", -3));
    f = open("holes", O_RDWR | O_CREAT, 0600);
    ftruncate(f, 1 << 20);
    pwrite(f, "x", 1, 1 << 18);
    T(lseek(f, 0, SEEK_DATA));
    T(lseek(f, 1 << 18, SEEK_HOLE) >= (1 << 18) + 1);
    T(lseek(f, 2 << 20, SEEK_DATA));
    T(fallocate(f, 0, 0, 2 << 20));
    T(fallocate(f, 1, 0, 3 << 20));
    T(fallocate(f, 3, 1 << 18, 4096));
    pread(f, b, 1, 1 << 18);
    printf("after the hole %d\n", b[0]);
    T(fallocate(f, 0, -1, 5));
    T(fallocate(f, 0, 0, 0));
    T(fsync(f));
    T(fdatasync(f));
    T(syncfs(f));
    T(sync_file_range(f, 0, 0, 0));
    T(posix_fadvise(f, 0, 0, POSIX_FADV_DONTNEED));
    T(readahead(f, 0, 4096));
    close(f);
    show("holes");
}
static void names(void) {
    T(mkdir("d", 0777));
    T(mkdir("d", 0777));
    T(mkdir("d/e", 0));
    T(mkdir("none/e", 0777));
    T(mkdir("d/sticky", 01777));
    show("d");
    show("d/e");
    show("d/sticky");
    T(rmdir("d"));
    T(rmdir("a"));
    T(rmdir("d/."));
    T(unlink("d"));
    T(link("a", "d/a"));
    T(link("a", "d/a"));
    T(link("d", "d2"));
    show("a");
    T(symlink("a", "l"));
    T(symlink("a", "l"));
    T(symlink("nowhere", "dead"));
    T(symlink("loop", "loop"));
    T(symlink("", "empty"));
    show("l");
    char b[64] = {0};
    T(readlink("l", b, 64));
    T(readlink("dead", b, 3));
    T(readlink("a", b, 64));
    T(syscall(SYS_readlinkat, AT_FDCWD, "l", b, 0));
    T(open("loop", O_RDONLY));
    T(open("dead", O_RDONLY));
    T(open("l", O_RDONLY | O_NOFOLLOW));
    int f = open("dead", O_WRONLY | O_CREAT, 0644);
    close(f);
    show("nowhere");
    T(unlink("nowhere"));
    T(linkat(AT_FDCWD, "l", AT_FDCWD, "l2", 0));
    T(linkat(AT_FDCWD, "l", AT_FDCWD, "l3", AT_SYMLINK_FOLLOW));
    show("l2");
    show("l3");
    T(rename("a", "b"));
    T(rename("b", "d/b"));
    T(rename("d", "d/e/x"));
    T(rename("none", "x"));
    T(rename("d/b", "d/e"));
    T(rename("d/e", "d/b"));
    T(mkdir("full", 0755));
    T(mkdir("full/x", 0755));
    T(chmod("d/e", 0700));
    T(rename("d/e", "full"));
    T(rename("d/e", "full/x"));
    T(syscall(SYS_renameat2, AT_FDCWD, "d/b", AT_FDCWD, "l3", 1));
    T(syscall(SYS_renameat2, AT_FDCWD, "d/b", AT_FDCWD, "full", 2));
    T(syscall(SYS_renameat2, AT_FDCWD, "d/b", AT_FDCWD, "full", 3));
    T(rename("d/a", "full"));
    show("d/b");
    show("full");
    list(".");
    list("d");
    T(open("d", O_RDONLY | O_DIRECTORY));
    T(openat(3, "sticky", O_RDONLY));
    T(mkdirat(3, "deep", 0700));
    T(symlinkat("x", 3, "lx"));
    T(unlinkat(3, "lx", 0));
    T(unlinkat(3, "deep", 0));
    T(unlinkat(3, "deep", AT_REMOVEDIR));
    T(unlinkat(3, "deep", 77));
    T(openat(99, "x", O_RDONLY));
    T(openat(1, "x", O_RDONLY));
    char c[200];
    T(chdir("d"));
    T(strcmp(strrchr(getcwd(c, 200), '/'), "/d"));
    T(fchdir(4));
    T(strcmp(strrchr(getcwd(c, 200), '/'), "/sticky"));
    T(getcwd(c, 3) != NULL);
    T(chdir("../.."));
    T(chdir("a"));
    T(chdir("nowhere"));
    close(3);
    close(4);
    T(mknod("fifo", S_IFIFO | 0644, 0));
    show("fifo");
    T(mknod("dev", S_IFCHR | 0644, 0x103));
    T(mknod("plain", S_IFREG | 0644, 0));
    T(mkdir("gone", 0755));
    T(chdir("gone"));
    T(rmdir("../gone"));
    T(open("x", O_CREAT | O_WRONLY, 0644));
    T(syscall(SYS_getcwd, c, 200));
    T(chdir(".."));
}
static void rights(void) {
    int f = open("r", O_CREAT | O_RDWR, 0604);
    T(write(f, "abc", 3));
    show("r");
    T(chmod("r", 0));
    T(open("r", O_RDONLY));
    T(access("r", F_OK));
    T(access("r", R_OK));
    T(access("none", R_OK));
    T(access("r", 77));
    T(fchmod(f, 04755));
    show("r");
    T(write(f, "x", 1));
    show("r");
    T(chown("r", -1, -1));
    T(chown("r", getuid(), getgid()));
    T(chown("r", 0, 0));
    T(fchmodat(AT_FDCWD, "r", 0640, 0));
    T(access("r", X_OK));
    T(faccessat(AT_FDCWD, "r", R_OK | W_OK, AT_EACCESS));
    T(chmod("d", 0500));
    T(open("d/new", O_CREAT | O_WRONLY, 0600));
    T(chmod("d", 0));
    list("d");
    T(chdir("d"));
    T(access("d/b", F_OK));
    T(chmod("d", 0700));
    T(umask(0777));
    T(open("none777", O_CREAT | O_WRONLY, 0666));
    T(umask(022));
    show("none777");
    struct timespec t[2] = {{1000, 5}, {2000, 999999999}};
    struct stat s;
    T(utimensat(AT_FDCWD, "r", t, 0));
    T(stat("r", &s));
    printf("%ld.%09ld %ld.%09ld\n", (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
    t[0].tv_nsec = UTIME_OMIT;
    t[1].tv_nsec = 1;
    T(futimens(f, t));
    stat("r", &s);
    printf("%ld.%09ld %ld.%09ld\n", (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
    t[0].tv_nsec = 1000000000;
    T(futimens(f, t));
    T(utimensat(AT_FDCWD, "none", NULL, 0));
    T(utimensat(AT_FDCWD, "/usr/bin/env", NULL, 0));
    T(utimes("r", NULL));
    stat("r", &s);
    printf("now %d\n", s.st_mtim.tv_sec > 1000000);
    T(setxattr("r", "user.x", "12345", 5, 0));
    char b[100];
    T(getxattr("r", "user.x", b, 100));
    T(getxattr("r", "user.x", b, 2));
    T(getxattr("r", "user.x", b, 0));
    T(getxattr("r", "user.none", b, 100));
    T(setxattr("r", "user.x", "1", 1, XATTR_CREATE));
    T(setxattr("r", "user.y", "1", 1, XATTR_REPLACE));
    T(listxattr("r", b, 100));
    T(fremovexattr(f, "user.x"));
    T(removexattr("r", "user.x"));
    T(setxattr("r", "trusted.x", "1", 1, 0));
    T(setxattr("r", "strange", "1", 1, 0));
    T(getxattr("r", "security.selinux", b, 100));
    T(getxattr("r", "system.posix_acl_access", b, 100));
    close(f);
    T(chown("/etc/passwd", -1, -1));
    T(chown("/etc/passwd", 0, -1));
    T(chown("/etc/passwd", -1, 0));
    T(chown("/etc/passwd", getuid(), -1));
}
static void numbers(void) {
    int f = open("n", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    T(fcntl(f, F_GETFD));
    T(dup(f));
    T(fcntl(4, F_GETFD));
    T(dup2(f, 10));
    T(dup2(f, f));
    T(dup2(99, 5));
    T(dup2(f, -1));
    T(dup3(f, f, 0));
    T(dup3(f, 11, O_CLOEXEC));
    T(dup3(f, 11, 1));
    T(fcntl(11, F_GETFD));
    T(fcntl(f, F_DUPFD, 20));
    T(fcntl(f, F_DUPFD_CLOEXEC, 20));
    T(fcntl(f, F_DUPFD, -1));
    T(fcntl(f, 9999, 1));
    T(fcntl(99, F_GETFD));
    T(write(f, "0123456789", 10));
    T(lseek(10, 0, SEEK_CUR));
    T(syscall(SYS_close_range, 10, 21, 4));
    T(fcntl(10, F_GETFD));
    T(syscall(SYS_close_range, 10, ~0u, 0));
    T(fcntl(10, F_GETFD));
    T(syscall(SYS_close_range, 10, 3, 0));
    T(close(99));
    T(close(4));
    T(close(4));
    int g = open("n2", O_CREAT | O_RDWR, 0600);
    off_t o = 2;
    T(sendfile(g, f, &o, 5));
    T(o);
    T(sendfile(g, f, NULL, 5));
    lseek(f, 0, 0);
    T(sendfile(g, f, NULL, 100));
    loff_t a = 0, b = 3;
    T(copy_file_range(f, &a, g, &b, 4, 0));
    T(copy_file_range(f, &a, f, &b, 4, 0));
    T(copy_file_range(f, &a, g, &b, 4, 1));
    content("n2");
    int p[2];
    T(pipe(p));
    a = 1;
    T(splice(f, &a, p[1], NULL, 6, 0));
    T(tee(p[0], p[0], 3, 0));
    int q[2];
    T(pipe2(q, O_NONBLOCK));
    T(tee(p[0], q[1], 3, 0));
    T(splice(p[0], NULL, g, NULL, 100, SPLICE_F_NONBLOCK));
    T(splice(p[0], NULL, g, NULL, 100, SPLICE_F_NONBLOCK));
    T(splice(f, NULL, g, NULL, 100, 0));
    content("n2");
    struct iovec v = {"vm", 2};
    T(vmsplice(q[1], &v, 1, 0));
    char x[10] = {0};
    T(read(q[0], x, 10));
    SAY("%s", x);
    for (int i = 3; i < 12; i++)
        close(i);
    f = open(".", O_TMPFILE | O_RDWR, 0600);
    T(f);
    T(write(f, "secret", 6));
    struct stat s;
    fstat(f, &s);
    T(s.st_nlink);
    char l[64];
    snprintf(l, 64, "/proc/self/fd/%d", f);
    T(linkat(AT_FDCWD, l, AT_FDCWD, "tmp", AT_SYMLINK_FOLLOW));
    content("tmp");
    close(f);
    f = syscall(SYS_memfd_create, "some", 2);
    T(ftruncate(f, 100));
    T(fcntl(f, F_GET_SEALS));
    T(fcntl(f, F_ADD_SEALS, F_SEAL_GROW));
    T(ftruncate(f, 200));
    T(ftruncate(f, 50));
    T(fcntl(f, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SEAL));
    T(write(f, "x", 1));
    T(fcntl(f, F_ADD_SEALS, F_SEAL_SHRINK));
    T(mmap(0, 50, PROT_WRITE, MAP_SHARED, f, 0) == MAP_FAILED);
    char ln[200] = {0};
    snprintf(l, 64, "/proc/self/fd/%d", f);
    readlink(l, ln, 199);
    SAY("%s", ln);
    close(f);
    f = open("n", O_RDWR);
    T(unlink("n"));
    T(pread(f, x, 5, 3));
    fstat(f, &s);
    T(s.st_nlink);
    snprintf(l, 64, "/proc/self/fd/%d", f);
    memset(ln, 0, 200);
    readlink(l, ln, 199);
    SAY("%s", strrchr(ln, '/'));
    close(f);
}
static void locks(void) {
    int f = open("lock", O_CREAT | O_RDWR, 0600), g = open("lock", O_RDWR);
    T(flock(f, LOCK_SH));
    T(flock(g, LOCK_SH | LOCK_NB));
    T(flock(g, LOCK_EX | LOCK_NB));
    T(flock(f, LOCK_UN));
    T(flock(g, LOCK_EX | LOCK_NB));
    T(flock(f, LOCK_EX | LOCK_NB));
    T(flock(f, 77));
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 10, .l_len = 5};
    T(fcntl(f, F_SETLK, &l));
    fflush(stdout);
    if (!fork()) {
        struct flock l = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0};
        T(fcntl(f, F_SETLK, &l));
        T(fcntl(f, F_GETLK, &l));
        printf("type %d start %ld len %ld parent %d\n", l.l_type, (long)l.l_start, (long)l.l_len, l.l_pid == getppid());
        l = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
        T(fcntl(f, F_SETLK, &l));
        T(lockf(f, F_TEST, 0));
        l.l_start = 12;
        fflush(stdout);
        T(fcntl(f, F_SETLKW, &l));
        puts("child got it");
        fflush(stdout);
        _exit(0);
    }
    nap(50);
    l.l_type = F_UNLCK;
    int r = fcntl(f, F_SETLK, &l);
    wait(NULL);
    T(r);
    l = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET};
    T(fcntl(f, F_OFD_SETLK, &l));
    T(fcntl(g, F_OFD_SETLK, &l));
    l.l_pid = 5;
    T(fcntl(g, F_OFD_SETLK, &l));
    close(f);
    close(g);
}
static void systems(void) {
    struct statfs s;
    T(statfs(".", &s));
    printf("%lx %ld %ld\n", (long)s.f_type, (long)s.f_bsize, (long)s.f_namelen);
    T(statfs("/proc", &s));
    printf("%lx %ld\n", (long)s.f_type, (long)s.f_bsize);
    T(statfs("/dev/shm", &s));
    printf("%lx\n", (long)s.f_type);
    T(statfs("none", &s));
    struct statx x;
    T(syscall(SYS_statx, AT_FDCWD, "a", 0, 0x7ff, &x));
    T(syscall(SYS_statx, AT_FDCWD, "l3", 0, 0xfff, &x));
    printf("%o %d %d %lx\n", x.stx_mode, (int)x.stx_nlink, (int)x.stx_size, (long)x.stx_mask & 0xfff);
    T(syscall(SYS_statx, 1, "", AT_EMPTY_PATH, 0x7ff, &x));
    T(syscall(SYS_statx, 1, "", 0, 0x7ff, &x));
    struct stat st;
    T(fstatat(AT_FDCWD, "l", &st, AT_SYMLINK_NOFOLLOW));
    T(S_ISLNK(st.st_mode));
    T(stat("/dev/null", &st));
    printf("%o %lx\n", st.st_mode, (long)st.st_rdev);
    char b[10] = "xxxxxxxxx";
    int z = open("/dev/zero", O_RDWR), n = open("/dev/null", O_RDWR), f = open("/dev/full", O_RDWR), r = open("/dev/urandom", O_RDONLY);
    T(read(z, b, 5));
    T(b[4]);
    T(b[5]);
    T(write(z, b, 5));
    T(read(n, b, 5));
    T(write(n, b, 5));
    T(read(f, b, 5));
    T(write(f, b, 5));
    T(read(r, b, 9));
    T(lseek(n, 5, SEEK_SET));
    T(ftruncate(n, 5));
    T(ioctl(n, TCGETS, b));
    T(isatty(0));
    T(isatty(1));
    T(open("/dev/tty", O_RDWR));
    int left;
    T(ioctl(z, FIONREAD, &left));
}

static long limited(int d, const char *p, long flags, long how) {
    struct { unsigned long long flags, mode, resolve; } h = {flags, 0, how};
    long r;
    int more = 50;
    do r = syscall(SYS_openat2, d, p, &h, sizeof h);
    while (r < 0 && errno == EAGAIN && --more);
    if (r >= 0)
        close(r), r = 0;
    return r;
}
static void limits(void) {
    mkdir("in", 0755);
    mkdir("in/sub", 0755);
    close(open("in/sub/f", O_CREAT | O_WRONLY, 0644));
    symlink("sub/f", "in/near");
    symlink("/etc/passwd", "in/far");
    symlink("../in/sub", "in/out");
    int d = open("in", O_RDONLY | O_DIRECTORY);
    // Following a link may update its access time, which a lookup with RESOLVE_CACHED (32) refuses
    // to do.
    usleep(30000);
    const char *links[] = {"in/near", "in/far", "in/out/f"};
    for (int i = 0; i < 3; i++)
        close(open(links[i], O_RDONLY));
    const char *names[] = {"sub/f", "sub/../sub/f", "..", "near", "far", "out/f", "/etc/passwd", "/sub/f", "../../sub/f", "sub/../../x", "none", "sub/"};
    for (int how = 0; how < 64; how += how < 4 ? 1 : 4) {
        printf("limits %d:", how);
        for (int i = 0; i < 12; i++) {
            errno = 0;
            limited(d, names[i], O_RDONLY, how);
            printf(" %d", errno == ELOOP ? 40 : errno);
        }
        puts("");
    }
    T(limited(d, "near", O_RDONLY | O_NOFOLLOW, 4));
    T(limited(d, "near", O_PATH | O_NOFOLLOW, 4));
    T(limited(AT_FDCWD, "/proc/self/exe", O_RDONLY, 2));
    T(limited(AT_FDCWD, "/proc/self/exe", O_RDONLY, 1));
    T(limited(AT_FDCWD, "/proc/version", O_RDONLY, 1));
    T(limited(d, "sub/f", O_RDWR | O_TRUNC, 32));
    T(limited(d, "sub/f", O_RDONLY, 64));
    T(limited(-1, "sub/f", O_RDONLY, 8));
    close(d);
}

int main(void) {
    opening();
    moving();
    names();
    rights();
    numbers();
    locks();
    systems();
    limits();
    return 0;
}
