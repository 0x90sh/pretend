/* Mixes one byte of the input into a number, by default for so long that following the byte takes far
   longer than running. The argument is the number of rounds. */
#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#define APART __declspec(dllexport, noinline)
#else
#define APART __attribute__((noinline))
#endif

static unsigned result;

APART void done(unsigned *x) { printf("%08x\n", *x); }

int main(int argc, char **argv) {
    unsigned n = argc > 1 ? atoi(argv[1]) : 100000000, x = getchar();
    while (n--) x = x * 1103515245 + 12345 + (x >> 7);
    result = x;
    done(&result);
    return 0;
}
