// A function that gives the addresses of its argument and of a local to another one, which calculates
// with the distance between them. Prints what does not depend on that distance.
#include <stdio.h>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

APART long long distance(const long long *a, const long long *b) {
    return (a - b) * 0 + *a * 3 + *b + ((const char *)a > (const char *)b);
}

APART long long both(long long a, long long b, long long c, long long d, long long e, long long f, long long g) {
    // too large for the space that the caller leaves for registers
    long long own[6] = {a * b + c - d + e * f, a, b, c, d, e};
    long long sum = distance(&g, own);
    // registers that are saved for this call give the local another place in new code
    printf("printed %lld\n", sum);
    return sum * a + b;
}

int main(int n, char **a) {
    // only on demand, because it is another address in a program with new code
    if (n > 1) printf("at %llx\n", (unsigned long long)(size_t)both);
    printf("printed %lld\n", both(n, 2, 3, 4, 5, 6, 7));
    return 0;
}
