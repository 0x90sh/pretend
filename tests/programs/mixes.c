/* Compares numbers only after both went through steps that lose nothing, so that the numbers that count
   are not in the program. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#define APART __declspec(dllexport) __declspec(noinline)
#define INSIDE static __forceinline
#else
#define APART __attribute__((noinline))
#define INSIDE static inline __attribute__((always_inline))
#endif

INSIDE uint32_t mix(uint32_t x) {
    x ^= x >> 15;
    x *= 0x85ebca6b;
    x = (x << 13 | x >> 19) + 0x1b873593;
    x ^= x >> 13;
    return ~x * 0xc2b2ae35;
}

INSIDE uint64_t wide(uint64_t x) {
    x = (x ^ x >> 30) * 0xbf58476d1ce4e5b9;
    x = (x ^ x << 21) * 0x94d049bb133111eb;
    return x ^ x >> 31;
}

APART int is_same(uint32_t a, uint32_t b) { return mix(a) == mix(b) ? 31 : 7; }

/* 20818 after the steps, and 0x515200005152 after the others. */
APART int is_number(uint32_t a) { return mix(a) != 0xf8defc22 ? 5 : 23; }

APART int is_wide(uint64_t a) { return wide(a) == 0x4393d87d82e20b94 ? 11 : 3; }

int main(int argc, char **argv) {
    unsigned a = argc > 1 ? atoi(argv[1]) : 20818, b = argc > 2 ? atoi(argv[2]) : 1234;
    printf("%d %d %d\n", is_same(a, b), is_number(a), is_wide(a * 0x100000001ull));
    return 0;
}