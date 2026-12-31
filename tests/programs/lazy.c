/* Functions that are encrypted in the file. `lazy` decrypts each of them just before its call and encrypts it again
   afterwards, `lazy once` decrypts all of them at the start. The test encrypts the section. */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define HIDDEN __declspec(noinline)
#pragma section(".hid", read, execute)
#pragma code_seg(".hid")
#else
#include <stdint.h>
#include <sys/mman.h>
#define HIDDEN __attribute__((section(".hid"), noinline, used))
#endif

HIDDEN int begin(int n) { return n + 1; }

HIDDEN int area(int a, int b) {
    int i, s = 0;
    for (i = 0; i < b; i++) s += a;
    return s ^ 0x5A5A;
}

HIDDEN int letters(const char *s) {
    int n = 0;
    while (*s) n += (*s++ | 32) - 'a' < 26u;
    return n;
}

HIDDEN int check(int n) {
    if (n % 7 == 3) return 0x1234;
    if (n % 5 == 2) return 0x4321;
    return n * 3;
}

HIDDEN int last(void) { return 0; }

#ifdef _WIN32
#pragma code_seg()
#endif

int (*const all[])() = {(int (*)())begin, (int (*)())area, (int (*)())letters, (int (*)())check, (int (*)())last};

static void turn(unsigned char *from, unsigned char *to, unsigned char *start) {
#ifdef _WIN32
    DWORD old;
    VirtualProtect(from, to - from, PAGE_EXECUTE_READWRITE, &old);
#else
    uintptr_t a = (uintptr_t)from & ~4095ul;
    mprotect((void *)a, (uintptr_t)to - a, PROT_READ | PROT_WRITE | PROT_EXEC);
#endif
    for (; from < to; from++) *from ^= (unsigned char)((from - start) * 13 + 0xA7);
#ifdef _WIN32
    VirtualProtect(to - 1, 1, old, &old);
#endif
}

static int once;

int call(int i, long long a, int b) {
    unsigned char *start = (unsigned char *)all[0], *f = (unsigned char *)all[i], *end = (unsigned char *)all[i + 1];
    int r;
    if (!once) turn(f, end, start);
    r = i == 1 ? ((int (*)(int, int))f)((int)a, b) : i == 2 ? ((int (*)(const char *))f)((const char *)a) : ((int (*)(int))f)((int)a);
    if (!once) turn(f, end, start);
    return r;
}

int main(int n, char **v) {
    once = n > 1 && !strcmp(v[1], "once");
    if (once) turn((unsigned char *)all[0], (unsigned char *)all[4], (unsigned char *)all[0]);
    printf("%d %d %d %d\n", call(0, 41, 0), call(1, 6, 7), call(2, (long long)(size_t) "nine words", 0), call(3, 10, 0));
    printf("%d\n", call(1, 3, 3));
    return 0;
}
