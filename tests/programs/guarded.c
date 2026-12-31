// Two functions of encoded byte code. The interpreter of the first one checks itself like protected programs
// do: the clock chooses a block of its memory, and the place where it goes on is calculated from the sum of
// that block. The sums are right, so it always goes on at the same place. In the second function the clock
// really decides where it goes on.
#include <stdio.h>
#ifdef _MSC_VER
#include <intrin.h>
#define APART __declspec(noinline)
#else
#include <x86intrin.h>
#define APART __attribute__((noinline))
#endif

enum { ARG, NUM, ADD, MUL, XOR, AND, CHECK, CLOCK, RET };

#define KEY(at) (unsigned char)((at) * 29 + 0x5a)
#define DO(i, op, arg) (op) ^ KEY(2 * (i)), (arg) ^ KEY(2 * (i) + 1)
#define HIDE 0x5ab1e

static const unsigned char code[] = {
    // mix(a, b) = ((a ^ b) * 7 + (a & 255)) ^ 90, with two checks on the way
    DO(0, ARG, 0), DO(1, ARG, 1), DO(2, XOR, 0), DO(3, CHECK, 0), DO(4, NUM, 7), DO(5, MUL, 0), DO(6, ARG, 0),
    DO(7, NUM, 255), DO(8, AND, 0), DO(9, CHECK, 0), DO(10, ADD, 0), DO(11, NUM, 90), DO(12, XOR, 0), DO(13, RET, 0),
    // either(a, b) = a + b, or a * b when the clock says so
    DO(14, ARG, 0), DO(15, ARG, 1), DO(16, CLOCK, 0), DO(17, ADD, 0), DO(18, RET, 0), DO(19, MUL, 0), DO(20, RET, 0),
};

// where a block of the code above begins, how long it is, and its sum plus one
static const struct { unsigned from, size, sum; } blocks[16] = {
    {0x5ab1e, 0x5ab13, 0x6978742c}, {0x5ab19, 0x5ab1b, 0x95842da8}, {0x5ab10, 0x5ab17, 0x7c57b024},
    {0x5ab0b, 0x5ab1e, 0x00000001}, {0x5ab02, 0x5ab15, 0x1babcbfe}, {0x5ab18, 0x5ab19, 0x36082e68},
    {0x5ab13, 0x5ab12, 0x63dd0d28}, {0x5ab0a, 0x5ab1d, 0x7271e5bc}, {0x5ab05, 0x5ab13, 0x7fc54c92},
    {0x5ab1b, 0x5ab1b, 0x83d6ea61}, {0x5ab12, 0x5ab17, 0x6535080f}, {0x5ab0d, 0x5ab1e, 0x00000001},
    {0x5ab04, 0x5ab15, 0xcc7b647b}, {0x5ab1a, 0x5ab19, 0xa1af6286}, {0x5ab15, 0x5ab12, 0x1596e2b6},
    {0x5ab0c, 0x5ab1d, 0xe13515d1},
};

static const unsigned char far_on[16] = {0, 0, 2, 0, 0, 0, 2, 0, 0, 2, 0, 0, 0, 0, 2, 0};

static unsigned any16(void) {
    unsigned long long t = __rdtsc();
    return ((unsigned)t + (unsigned)(t >> 32) + 0x4e8a30d1) % 1021 % 16;
}

APART unsigned run(int at, const unsigned *args) {
    unsigned s[16], i, k, n = 0, v;
    for (;;) {
        unsigned char op = code[2 * at] ^ KEY(2 * at), arg = code[2 * at + 1] ^ KEY(2 * at + 1);
        at++;
        switch (op) {
        case ARG: s[n++] = args[arg]; break;
        case NUM: s[n++] = arg; break;
        case ADD: n--; s[n - 1] += s[n]; break;
        case MUL: n--; s[n - 1] *= s[n]; break;
        case XOR: n--; s[n - 1] ^= s[n]; break;
        case AND: n--; s[n - 1] &= s[n]; break;
        case CHECK:
            i = any16();
            v = blocks[i].sum;
            if (blocks[i].size != HIDE) {
                const unsigned char *p = code + (blocks[i].from ^ HIDE);
                unsigned sum = 0x9dc5;
                for (k = blocks[i].size ^ HIDE; k; k--) sum = (sum ^ *p++) * 0x01000193;
                v -= sum;
            }
            at += (int)v - 1;
            break;
        case CLOCK: at += far_on[any16()]; break;
        default: return s[n - 1];
        }
    }
}

APART unsigned mix(unsigned a, unsigned b) {
    unsigned x[2];
    x[0] = a, x[1] = b;
    return run(0, x);
}

APART unsigned either(unsigned a, unsigned b) {
    unsigned x[2];
    x[0] = a, x[1] = b;
    return run(14, x);
}

int main(int n, char **v) {
    static const unsigned a[3] = {5, 1000, 123456}, b[3] = {900, 77, 7654321};
    int i;
    // with an argument nothing calls the first one
    for (i = 0; i < 3 && n < 2; i++) printf("printed %u\n", mix(a[i], b[i]));
    // twice two is the same either way
    for (i = 0; i < 3; i++) printf("either %u\n", either(2, 2));
    return 0;
}
