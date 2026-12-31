// A function whose code only exists as encoded byte code and that calculates with addresses of a table: it
// adds a number to one, subtracts one, and compares two with another highest bit. Prints what it returns.
#include <stdint.h>
#include <stdio.h>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

enum { ARG, NUM, PLACE, FAR_NUM, ADD, SUB, MUL, AND, READ, TOP, LESS, SET, GET, JZ, RET };

#define KEY(at) (unsigned char)((at) * 37 + 0x6b)
#define DO(i, op, arg) (op) ^ KEY(2 * (i)), (arg) ^ KEY(2 * (i) + 1)
#define DISTANCE 0x13570

static const unsigned table[8] = {3, 141, 59, 265, 35, 897, 93, 238};
static const char *const places[2] = {(const char *)table - DISTANCE, (const char *)(table + 8) + DISTANCE};

static const unsigned char code[] = {
    // at = places[0] + (a & 15) * 4 + DISTANCE
    DO(0, ARG, 0), DO(1, NUM, 15), DO(2, AND, 0), DO(3, NUM, 4), DO(4, MUL, 0), DO(5, PLACE, 0), DO(6, ADD, 0),
    DO(7, FAR_NUM, 0), DO(8, ADD, 0), DO(9, SET, 0),
    // if at < places[1] - DISTANCE, both with another highest bit
    DO(10, GET, 0), DO(11, TOP, 0), DO(12, PLACE, 1), DO(13, FAR_NUM, 0), DO(14, SUB, 0), DO(15, TOP, 0),
    DO(16, LESS, 0), DO(17, JZ, 27),
    // return *at * 10 + (at - places[0])
    DO(18, GET, 0), DO(19, READ, 0), DO(20, NUM, 10), DO(21, MUL, 0), DO(22, GET, 0), DO(23, PLACE, 0),
    DO(24, SUB, 0), DO(25, ADD, 0), DO(26, RET, 0),
    DO(27, NUM, 7), DO(28, RET, 0),
};

APART unsigned run(int at, unsigned arg0) {
    uintptr_t s[16], v = 0, b;
    int n = 0;
    for (;;) {
        unsigned char op = code[2 * at] ^ KEY(2 * at), arg = code[2 * at + 1] ^ KEY(2 * at + 1);
        at++;
        switch (op) {
        case ARG: s[n++] = arg0; break;
        case NUM: s[n++] = arg; break;
        case PLACE: s[n++] = (uintptr_t)places[arg & 1]; break;
        case FAR_NUM: s[n++] = DISTANCE; break;
        case ADD: b = s[--n]; s[n - 1] += b; break;
        case SUB: b = s[--n]; s[n - 1] -= b; break;
        case MUL: b = s[--n]; s[n - 1] *= b; break;
        case AND: b = s[--n]; s[n - 1] &= b; break;
        case READ: s[n - 1] = *(const unsigned *)s[n - 1]; break;
        case TOP: s[n - 1] += (uintptr_t)1 << (8 * sizeof(uintptr_t) - 1); break;
        case LESS: b = s[--n]; s[n - 1] = (intptr_t)s[n - 1] < (intptr_t)b; break;
        case SET: v = s[--n]; break;
        case GET: s[n++] = v; break;
        case JZ: if (!s[--n]) at = arg; break;
        default: return (unsigned)s[n - 1];
        }
    }
}

APART unsigned pick(unsigned a) {
    return run(0, a);
}

int main(void) {
    printf("printed %u %u %u\n", pick(2), pick(7), pick(12));
    return 0;
}
