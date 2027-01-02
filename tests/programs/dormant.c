/* Functions that never run. `hidden` decrypts a file name with a key that only exists once the program runs, and
   calls a function whose address it calculates. `endless` does not end, `cases` has a jump table, and `plain` is as
   ordinary as most code. */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define KEPT __declspec(dllexport) __declspec(noinline)
#define REMOVE DeleteFileA
#else
#include <unistd.h>
#define KEPT __attribute__((noinline, used))
#define REMOVE unlink
#endif

#define E(c, i) (unsigned char)((c) ^ (0x5A + 7 * (i)))
static const unsigned char name[] = {E('d', 0), E('o', 1), E('r', 2), E('m', 3), E('a', 4), E('n', 5), E('t', 6), E('.', 7), E('k', 8), E('e', 9), E('y', 10)};

static volatile unsigned key;
static volatile size_t place;
static volatile int count;

KEPT int hidden(int n, int m) {
    volatile char text[32];
    unsigned i;
    int r;
    if (n != 77 || m < 1000) return 0;
    for (i = 0; i < sizeof name; i++) text[i] = name[i] ^ (unsigned char)(key + 7 * i);
    text[i] = 0;
    r = ((int (*)(const char *))(place - key))((const char *)text);
    for (i = 0; i < sizeof text; i++) text[i] = 0;
    return r;
}

KEPT int endless(int n) {
    if (n == 5) return REMOVE("before the loop");
    for (;;) count = count * 3 + 1;
}

KEPT int cases(int n) {
    switch (n) {
    case 0: return REMOVE("case 0");
    case 1: return REMOVE("case 1") + 7;
    case 2: return count;
    case 3: return REMOVE("case 3") * 3;
    case 4: return count * 5;
    case 5: return REMOVE("case 5") - 9;
    case 6: return n + count;
    case 7: return REMOVE("case 7") ^ 2;
    }
    return -1;
}

static int twice(int n) { return 2 * n + count; }
static int less(int n) { return n - count; }
static int (*const both[])(int) = {twice, less};

struct list {
    struct list *next;
    int (*call)(int);
    int n;
};

KEPT int plain(struct list *l, unsigned k) {
    int s = k < 2 ? both[k](3) : 0;
    for (; l; l = l->next)
        if (l->call && l->n > 2) s += l->call(l->n);
    if (s > 100) printf("the sum is %d\n", s);
    return s;
}

int main(int n, char **v) {
    key = 0x5A * (unsigned)n;
    place = (size_t)REMOVE + key;
    count = (int)strlen(v[0]) > 0;
    printf("nothing happens %d\n", count);
    return 0;
}
