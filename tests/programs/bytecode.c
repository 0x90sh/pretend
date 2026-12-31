// Two functions whose code only exists as encoded bytecode for a small interpreter with a stack. Prints
// what they return for three pairs of numbers.
#include <stdio.h>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

enum { ARG, NUM, ADD, SUB, MUL, XOR, AND, SHR, SET, GET, LESS, JZ, JMP, CALL, RET };

#define KEY(at) (unsigned char)((at) * 29 + 0x5a)
#define DO(i, op, arg) (op) ^ KEY(2 * (i)), (arg) ^ KEY(2 * (i) + 1)

static const unsigned char code[] = {
    // mix(a, b) = (a ^ b) * 7 + helper(a & 255)
    DO(0, ARG, 0), DO(1, ARG, 1), DO(2, XOR, 0), DO(3, NUM, 7), DO(4, MUL, 0), DO(5, ARG, 0), DO(6, NUM, 255),
    DO(7, AND, 0), DO(8, CALL, 0), DO(9, ADD, 0), DO(10, RET, 0),
    // steps(a, b): for (n = 0; a < b; n++) a = a * 3 + 1; return n * 1000 + (a & 255)
    DO(11, ARG, 0), DO(12, SET, 0), DO(13, NUM, 0), DO(14, SET, 1),
    DO(15, GET, 0), DO(16, ARG, 1), DO(17, LESS, 0), DO(18, JZ, 30),
    DO(19, GET, 0), DO(20, NUM, 3), DO(21, MUL, 0), DO(22, NUM, 1), DO(23, ADD, 0), DO(24, SET, 0),
    DO(25, GET, 1), DO(26, NUM, 1), DO(27, ADD, 0), DO(28, SET, 1), DO(29, JMP, 15),
    DO(30, GET, 1), DO(31, NUM, 250), DO(32, MUL, 0), DO(33, NUM, 4), DO(34, MUL, 0),
    DO(35, GET, 0), DO(36, NUM, 255), DO(37, AND, 0), DO(38, ADD, 0), DO(39, RET, 0),
};

APART unsigned helper(unsigned x) {
    printf("helper(%u)\n", x);
    return x * 3 + 1;
}

APART unsigned run(int at, const unsigned *args) {
    unsigned s[16], v[4] = {0}, a, b;
    int n = 0;
    for (;;) {
        unsigned char op = code[2 * at] ^ KEY(2 * at), arg = code[2 * at + 1] ^ KEY(2 * at + 1);
        at++;
        switch (op) {
        case ARG: s[n++] = args[arg]; break;
        case NUM: s[n++] = arg; break;
        case ADD: b = s[--n]; a = s[--n]; s[n++] = a + b; break;
        case SUB: b = s[--n]; a = s[--n]; s[n++] = a - b; break;
        case MUL: b = s[--n]; a = s[--n]; s[n++] = a * b; break;
        case XOR: b = s[--n]; a = s[--n]; s[n++] = a ^ b; break;
        case AND: b = s[--n]; a = s[--n]; s[n++] = a & b; break;
        case SHR: b = s[--n]; a = s[--n]; s[n++] = a >> (b & 31); break;
        case SET: v[arg & 3] = s[--n]; break;
        case GET: s[n++] = v[arg & 3]; break;
        case LESS: b = s[--n]; a = s[--n]; s[n++] = a < b; break;
        case JZ: if (!s[--n]) at = arg; break;
        case JMP: at = arg; break;
        case CALL: s[n - 1] = helper(s[n - 1]); break;
        default: return s[n - 1];
        }
    }
}

APART unsigned mix(unsigned a, unsigned b) {
    unsigned x[2];
    x[0] = a, x[1] = b;
    return run(0, x);
}

APART unsigned steps(unsigned a, unsigned b) {
    unsigned x[2];
    x[0] = a, x[1] = b;
    return run(11, x);
}

int main(int argc, char **argv) {
    static const unsigned a[3] = {5, 1000, 123456}, b[3] = {900, 77, 7654321};
    int i;
    (void)argv;
    if (argc > 1) return printf("mix %u\n", mix(a[0], b[0])), 0;
    for (i = 0; i < 3; i++) printf("mix %u\nsteps %u\n", mix(a[i], b[i]), steps(a[i], b[i]));
    return 0;
}
