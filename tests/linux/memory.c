// flags: -lrt
#include "t.h"
#include <malloc.h>
#include <setjmp.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>

#define P 4096
#define FAR ((char *)0x70000000)
static sigjmp_buf back;
static void on(int s) { siglongjmp(back, s); }
static int can(volatile char *p, int write) {
    int s = sigsetjmp(back, 1);
    if (s)
        return -num(s);
    if (write)
        *p = *p;
    else
        (void)*p;
    return 1;
}
static char *map(void *at, long n, int prot, int flags, int f, long off) {
    char *p = mmap(at, n, prot, flags, f, off);
    return p == MAP_FAILED ? NULL : p;
}
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)

static void maps(const char *what) {
    FILE *f = fopen("/proc/self/maps", "r");
    char l[400];
    printf("%s:", what);
    while (fgets(l, 400, f)) {
        unsigned long a, b, off;
        char prot[5], name[300] = "";
        int ma, mi;
        long ino;
        sscanf(l, "%lx-%lx %4s %lx %x:%x %ld %299[^\n]", &a, &b, prot, &off, &ma, &mi, &ino, name);
        if (a >= (long)FAR && a < (long)FAR + 200 * P)
            printf(" %lx-%lx %s %lx%s%s", (a - (long)FAR) / P, (b - (long)FAR) / P, prot, off, *name ? " " : "", *name ? strrchr(name, '/') : "");
    }
    fclose(f);
    puts("");
}

static void mapping(void) {
    T(map(0, 0, 3, ANON, -1, 0) == NULL);
    T((mmap(0, 0, 3, ANON, -1, 0), errno));
    T((mmap(0, P, 3, MAP_ANONYMOUS, -1, 0), errno));
    T((mmap(0, P, 3, MAP_PRIVATE, -1, 0), errno));
    T((mmap((void *)5, P, 3, ANON | MAP_FIXED, -1, 0), errno));
    T((mmap(0, -1, 3, ANON, -1, 0), errno));
    T(map(FAR, 10 * P, 3, ANON | MAP_FIXED, -1, 0) == FAR);
    T(map(FAR + 5, P, 3, ANON, -1, 0) != FAR + 5);
    maps("ten");
    T(munmap(FAR + 3 * P, 2 * P));
    T(munmap(FAR + 3 * P, 2 * P));
    T(munmap(FAR + 1, P));
    T(munmap(FAR, 0));
    maps("a hole");
    T(can(FAR + 3 * P, 0));
    T(can(FAR + 2 * P, 1));
    T(mprotect(FAR, P, PROT_READ));
    T(mprotect(FAR + 6 * P, P, PROT_NONE));
    T(mprotect(FAR + 2 * P, 3 * P, PROT_READ));
    T(mprotect(FAR + 1, P, PROT_READ));
    T(can(FAR, 0));
    T(can(FAR, 1));
    T(can(FAR + 6 * P, 0));
    maps("rights");
    T(map(FAR + 5 * P, P, 3, ANON | MAP_FIXED_NOREPLACE, -1, 0) == NULL);
    T(map(FAR + 3 * P, P, 3, ANON | MAP_FIXED_NOREPLACE, -1, 0) == FAR + 3 * P);
    strcpy(FAR + 3 * P, "moves");
    char *n = mremap(FAR + 3 * P, P, 4 * P, 0);
    T(n == MAP_FAILED);
    T((mremap(FAR + 3 * P, P, 4 * P, 0), errno));
    n = mremap(FAR + 3 * P, P, 4 * P, MREMAP_MAYMOVE | MREMAP_FIXED, FAR + 20 * P);
    T(n == FAR + 20 * P);
    puts(n);
    T(can(FAR + 3 * P, 0));
    T(n[4 * P - 1]);
    T(mremap(n, 4 * P, P, 0) == n);
    T(can(n + P, 0));
    T((mremap(FAR + 40 * P, P, P, 0), errno));
    maps("moved");
    T(munmap(FAR, 100 * P));
    maps("nothing");
    int f = open("m", O_CREAT | O_RDWR, 0600);
    for (int i = 0; i < 3 * P; i++)
        write(f, &"0123456789abcdef"[i / 256 % 16], 1);
    char *a = map(FAR, 3 * P, 3, MAP_SHARED | MAP_FIXED, f, 0);
    T(a[0]);
    a[P] = 'S';
    char *b = map(FAR + 10 * P, 2 * P, 3, MAP_PRIVATE | MAP_FIXED, f, P);
    T(b[0]);
    b[0] = 'P';
    T(a[P]);
    char c = 0;
    pread(f, &c, 1, P);
    T(c);
    pwrite(f, "W", 1, P + 1);
    T(a[P + 1]);
    pwrite(f, "W", 1, 2 * P + 1);
    T(msync(a, P, MS_SYNC));
    T(msync(FAR + 50 * P, P, MS_SYNC));
    T(msync(a, P, 77));
    maps("files");
    T(ftruncate(f, P));
    T(can(a + P, 0));
    T((mmap(0, P, 3, MAP_SHARED, f, 5), errno));
    close(f);
    f = open("m", O_RDONLY);
    T((mmap(0, P, 3, MAP_SHARED, f, 0), errno));
    T(map(0, P, 3, MAP_PRIVATE, f, 0) != NULL);
    close(f);
    f = open("m", O_WRONLY);
    T((mmap(0, P, 1, MAP_PRIVATE, f, 0), errno));
    close(f);
    f = open(".", O_RDONLY);
    T((mmap(0, P, 1, MAP_PRIVATE, f, 0), errno));
    close(f);
    munmap(FAR, 100 * P);
    int *s = (int *)map(0, P, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0), *o = (int *)map(0, P, 3, ANON, -1, 0);
    fflush(stdout);
    if (!fork()) {
        s[0] = 5;
        o[0] = 5;
        _exit(0);
    }
    wait(NULL);
    printf("%d %d\n", s[0], o[0]);
}

static void advice(void) {
    char *a = map(FAR, 4 * P, 3, ANON | MAP_FIXED, -1, 0);
    memset(a, 7, 4 * P);
    T(madvise(a, P, MADV_DONTNEED));
    T(a[0]);
    T(a[P]);
    T(madvise(a, P, MADV_WILLNEED));
    T(madvise(a, P, 9999));
    T(madvise(a + 1, P, MADV_DONTNEED));
    T(madvise(FAR + 50 * P, P, MADV_DONTNEED));
    T(madvise(a, 3 * P, MADV_DONTFORK));
    T(madvise(a + 3 * P, P, MADV_WIPEONFORK));
    fflush(stdout);
    if (!fork()) {
        T(can(a + P, 0));
        T(a[3 * P]);
        fflush(stdout);
        _exit(0);
    }
    wait(NULL);
    unsigned char v[4];
    T(mincore(a, 4 * P, v));
    T(mincore(a + 1, 4 * P, v));
    T(mincore(FAR + 50 * P, P, v));
    T(mlock(a, P));
    T(munlock(a, P));
    T(mlock(FAR + 50 * P, P));
    munmap(a, 4 * P);
#ifdef __GLIBC__
    void *b = sbrk(0);
    T(sbrk(5 * P) == b);
    T(((char *)b)[4 * P]);
    T(sbrk(-5 * P) == (char *)b + 5 * P);
    T(sbrk(0) == b);
#endif
    struct rlimit l = {64 << 20, 64 << 20};
    fflush(stdout);
    if (!fork()) {
        T(setrlimit(RLIMIT_AS, &l));
        T(malloc(128 << 20) == NULL);
        T(malloc(1 << 20) != NULL);
        fflush(stdout);
        _exit(0);
    }
    wait(NULL);
}

static void code(void) {
    unsigned char *p = (void *)map(0, P, 7, ANON, -1, 0);
    int (*f)(void) = (void *)p;
    returns(p, 1);
    T(f());
    int n = 0;
    for (int i = 0; i < 1000; i++) {
        returns(p, i & 255);
        n += f();
    }
    T(n);
    unsigned char g[] = {0xc6, 0x05, 1, 0, 0, 0, 0x42, 0xb0, 0, 0x0f, 0xb6, 0xc0, 0xc3};
#if defined __x86_64__ && !defined ANY
    memcpy(p, g, sizeof g);
    T(f());
#endif
    returns(p, 1);
    T(mprotect(p, P, PROT_READ | PROT_EXEC));
    T(f());
    T(can((char *)p, 1));
    T(mprotect(p, P, PROT_READ));
    int s = sigsetjmp(back, 1);
    if (!s)
        f();
    T(s);
    int m = syscall(SYS_memfd_create, "code", 0);
    ftruncate(m, P);
    unsigned char *w = (void *)map(0, P, 3, MAP_SHARED, m, 0), *x = (void *)map(0, P, 5, MAP_SHARED, m, 0);
    f = (void *)x;
    for (int i = 0; i < 5; i++) {
        returns(w, 10 + i);
        __builtin___clear_cache((char *)x, (char *)x + 8);
        printf("%d ", f());
    }
    puts("");
    close(m);
}

static void heap(void) {
    unsigned long sum = 0;
    char *p[200] = {0};
    unsigned r = 1;
    for (int i = 0; i < 20000; i++) {
        r = r * 1103515245 + 12345;
        int k = r >> 16 & 127;
        long n = r >> 8 & 0x3fff;
        if (r % 3 == 0)
            n *= 20;
        if (p[k])
            sum += (signed char)p[k][0];
        p[k] = realloc(p[k], n + 1);
        p[k][0] = i;
        p[k][n] = i;
    }
    T(sum);
    void *a;
    T(posix_memalign(&a, 1 << 16, 100000));
    T((long)a & 0xffff);
    free(a);
}

static void sysv(void) {
    int id = shmget(IPC_PRIVATE, 5000, IPC_CREAT | 0600);
    T(id >= 0);
    char *a = shmat(id, NULL, 0), *b = shmat(id, FAR, SHM_RDONLY);
    T(b == FAR);
    strcpy(a, "shared");
    puts(b);
    T(can(b, 1));
    struct shmid_ds d;
    T(shmctl(id, IPC_STAT, &d));
    printf("%ld %ld %o\n", (long)d.shm_segsz, (long)d.shm_nattch, d.shm_perm.mode);
    T(shmctl(id, IPC_RMID, NULL));
    fflush(stdout);
    if (!fork()) {
        a[0] = 'S';
        _exit(0);
    }
    wait(NULL);
    puts(b);
    T(shmdt(a));
    T(shmdt(a));
    T(shmdt(b));
    T(shmctl(id, IPC_STAT, &d));
    T(shmget(0x7e57, 100, 0));
    union { int number; void *all; } two = {2};
    int s = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
    T(semctl(s, 0, SETVAL, two));
    struct sembuf o[2] = {{0, -2, 0}, {1, 1, 0}};
    T(semop(s, o, 2));
    T(semctl(s, 0, GETVAL));
    T(semctl(s, 1, GETVAL));
    o[0].sem_flg = IPC_NOWAIT;
    T(semop(s, o, 1));
    fflush(stdout);
    if (!fork()) {
        nap(10);
        struct sembuf u = {0, 5, 0};
        semop(s, &u, 1);
        _exit(0);
    }
    o[0].sem_flg = 0;
    T(semop(s, o, 1));
    wait(NULL);
    T(semctl(s, 0, GETVAL));
    T(semctl(s, 0, IPC_RMID));
    T(semop(s, o, 1));
    int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    struct {
        long type;
        char text[20];
    } m = {5, "five"}, r;
    T(msgsnd(q, &m, 5, 0));
    m.type = 3;
    strcpy(m.text, "three");
    T(msgsnd(q, &m, 6, 0));
    T(msgrcv(q, &r, 20, 3, 0));
    puts(r.text);
    T(msgrcv(q, &r, 2, 0, 0));
    T(msgrcv(q, &r, 2, 0, MSG_NOERROR));
    T(msgrcv(q, &r, 20, 0, IPC_NOWAIT));
    m.type = 0;
    T(msgsnd(q, &m, 5, 0));
    T(msgctl(q, IPC_RMID, NULL));
    T(shm_open("/none", O_RDWR, 0));
    int f = shm_open("/pretends-test", O_CREAT | O_RDWR, 0600);
    T(ftruncate(f, P));
    T(map(0, P, 3, MAP_SHARED, f, 0) != NULL);
    T(shm_unlink("/pretends-test"));
}

int main(void) {
    signal(SIGSEGV, on);
    signal(SIGBUS, on);
    mapping();
    advice();
    code();
    heap();
    sysv();
    return 0;
}
