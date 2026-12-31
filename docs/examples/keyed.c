/* Protected code that needs a rule of its own, see "Own rules and passes" in the guide.
   `price` is byte code for an interpreter whose table of operations is encrypted with another key before
   every call. So the table is no constant, and nothing in the interpreter limits where it goes on.
   `level` encodes a number with one table and decodes it with another one, and has a condition that never
   holds. The names are exported, so that they can be used in commands. */
#include <stdio.h>
#include <stdlib.h>

#ifdef _MSC_VER
#define NAMED __declspec(dllexport)
#define APART __declspec(noinline)
#define NEVER __assume(0)
#else
#define NAMED
#define APART __attribute__((noinline))
#define NEVER __builtin_unreachable()
#endif

enum { ARG, NUM, ADD, MUL, XOR, SHR, JNZ, DEC, SET, GET, RET, COUNT };

/* price(units, customer): a sum over all units, then a discount that depends on the customer */
static const unsigned char code[] = {
    NUM, 0, SET, 0, ARG, 0, SET, 1,                          /* sum = 0, n = units */
    GET, 0, GET, 1, NUM, 7, MUL, 0, ADD, 0, NUM, 13, XOR, 0, /* sum = (sum + n * 7) ^ 13 */
    SET, 0, DEC, 1, GET, 1, JNZ, 8,                          /* until --n is 0 */
    GET, 0, ARG, 1, NUM, 3, SHR, 0, ADD, 0, RET, 0,          /* sum + (customer >> 3) */
};

NAMED unsigned table[COUNT], key;

APART void encrypt(unsigned with) {
    unsigned i;
    for (key = with, i = 0; i < COUNT; i++) table[i] = i ^ with;
}

APART unsigned run(const unsigned char *at, unsigned first, unsigned second) {
    unsigned s[8], v[2], n = 0;
    for (;;) {
        unsigned char op = at[0], arg = at[1];
        at += 2;
        switch (table[op] ^ key) {
        case ARG: s[n++] = arg ? second : first; break;
        case NUM: s[n++] = arg; break;
        case ADD: n--, s[n - 1] += s[n]; break;
        case MUL: n--, s[n - 1] *= s[n]; break;
        case XOR: n--, s[n - 1] ^= s[n]; break;
        case SHR: n--, s[n - 1] >>= s[n] & 31; break;
        case JNZ:
            if (s[--n]) at = code + arg;
            break;
        case DEC: v[arg]--; break;
        case SET: v[arg] = s[--n]; break;
        case GET: s[n++] = v[arg]; break;
        case RET: return s[n - 1];
        default: NEVER;
        }
    }
}

NAMED APART unsigned price(unsigned units, unsigned customer) { return run(code, units, customer); }

static const unsigned char there[16] = {9, 4, 14, 1, 11, 6, 0, 13, 3, 15, 7, 10, 2, 12, 5, 8};
static const unsigned char back[16] = {6, 3, 12, 8, 1, 14, 5, 10, 15, 0, 11, 4, 13, 7, 2, 9};

NAMED APART unsigned level(unsigned customer) {
    unsigned x = customer % 1600;
    if ((x * x * x - x) % 3 == 2) return customer ^ 0x5bd1e995; /* it is always divisible by 3 */
    return back[there[customer & 15]] * 3 + 1;
}

int main(int argc, char **argv) {
    unsigned units = argc > 1 ? atoi(argv[1]) : 5, i;
    for (i = 1; i <= 3; i++) {
        encrypt(i * 0x9e3779b9);
        printf("price %u level %u\n", price(units, 640 * i), level(641 * i));
    }
    return 0;
}
