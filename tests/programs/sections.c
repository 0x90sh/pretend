/* An ordinary program with three code sections, whose functions call and jump to each other. */
#include <stdio.h>
#include <stdlib.h>
#ifdef _MSC_VER
#define APART __declspec(noinline)
#define IN(name) __declspec(code_seg(name))
#else
#define APART __attribute__((noinline))
#define IN(name) __attribute__((section(name)))
#endif

volatile int seen;

APART int letters(const char *s) {
    int n = 0;
    while (*s) n = n * 31 + *s++;
    return n;
}

APART int pick(int k, int n) {
    switch (k) {
    case 0: return n + 5;
    case 1: return n * 3;
    case 2: return n ^ 77;
    case 3: return n - 9;
    case 4: return ~n;
    default: return k;
    }
}

APART void note(int n) { seen += n; }

IN(".fast") APART int mix(int a, int b) {
    int i, n = a;
    for (i = 0; i < b; i++) n = n << 3 ^ n >> 5 ^ i;
    return n;
}

IN(".fast") APART int pick_first(int k, int n) { return pick(k, n); }
IN(".fast") APART int all(const char *s, int k) { return letters(s) + mix(k, 7) + pick(k & 7, k); }
IN(".fast") APART void note_twice(int n) { note(n * 2); }

APART int back(const char *s, int k) { return all(s, k) + mix(k, 3); }

IN(".start") APART int rounds(int argc, char **argv) { return argc > 1 ? atoi(argv[1]) : 6; }

IN(".start") APART void end(int n) {
    if (n == 12345) exit(3);
    note_twice(n);
}

IN(".start") int main(int argc, char **argv) {
    int i, k = rounds(argc, argv), n = 0;
    for (i = 0; i < k; i++) n = n * 7 + back("some text", i) + pick_first(i, n);
    end(n);
    printf("%d %d\n", n, seen);
    return 0;
}
