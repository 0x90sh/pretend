#include <stdio.h>
#ifdef _MSC_VER
#define APART __declspec(dllexport, noinline)
#else
#define APART __attribute__((noinline))
#endif

unsigned total;

APART void add(unsigned n, unsigned odd) { total += n ^ odd; }

int main(void) {
    for (unsigned i = 1; i <= 3000000; i++)
        add(i, i & 1);
    printf("total %u\n", total);
    return 0;
}
