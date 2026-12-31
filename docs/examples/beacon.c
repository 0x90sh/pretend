/* A domain generator, as malware has them, that only exists as encoded byte code. It is harmless: it prints the names
   and uses no network. */
#include <stdio.h>
#include <stdlib.h>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

enum { ARG, NUM, ADD, MUL, SHR, MOD, LESS, SET, GET, PUT, JZ, JMP, RET };

#define KEY(at) (unsigned char)((at) * 37 + 0x6b)
#define DO(i, op, arg) (op) ^ KEY(2 * (i)), (arg) ^ KEY(2 * (i) + 1)

static const unsigned numbers[] = {1664525, 1013904223};
static const unsigned char code[] = {
    DO(0, ARG, 0), DO(1, SET, 0), DO(2, NUM, 0), DO(3, SET, 1),                       /* x = day; i = 0 */
    DO(4, GET, 1), DO(5, NUM, 12), DO(6, LESS, 0), DO(7, JZ, 26),                     /* while (i < 12) */
    DO(8, GET, 0), DO(9, NUM, 200), DO(10, MUL, 0), DO(11, NUM, 201), DO(12, ADD, 0), DO(13, SET, 0),
    DO(14, GET, 1), DO(15, GET, 0), DO(16, NUM, 24), DO(17, SHR, 0), DO(18, NUM, 26), DO(19, MOD, 0),
    DO(20, NUM, 'a'), DO(21, ADD, 0), DO(22, PUT, 0),                                 /* name[i] = 'a' + (x >> 24) % 26 */
    DO(23, GET, 1), DO(24, NUM, 1), DO(25, JMP, 27), DO(26, RET, 0),
    DO(27, ADD, 0), DO(28, SET, 1), DO(29, JMP, 4),                                   /* i = i + 1 */
};

APART void run(const unsigned char *code, unsigned arg, char *name) {
    unsigned s[8], v[2] = {0}, at = 0, n = 0;
    for (;;) {
        unsigned char op = code[2 * at] ^ KEY(2 * at), x = code[2 * at + 1] ^ KEY(2 * at + 1);
        at++;
        switch (op) {
        case ARG: s[n++] = arg; break;
        case NUM: s[n++] = x < 200 ? x : numbers[x - 200]; break;
        case ADD: n--, s[n - 1] += s[n]; break;
        case MUL: n--, s[n - 1] *= s[n]; break;
        case SHR: n--, s[n - 1] >>= s[n] & 31; break;
        case MOD: n--, s[n - 1] %= s[n]; break;
        case LESS: n--, s[n - 1] = s[n - 1] < s[n]; break;
        case SET: v[x] = s[--n]; break;
        case GET: s[n++] = v[x]; break;
        case PUT: n -= 2, name[s[n]] = (char)s[n + 1]; break;
        case JZ:
            if (!s[--n]) at = x;
            break;
        case JMP: at = x; break;
        default: return;
        }
    }
}

APART void domain(unsigned day, char *name) { run(code, day, name); }

int main(int argc, char **argv) {
    char name[13] = {0};
    int i;
    for (i = 1; i < argc; i++) domain((unsigned)atoi(argv[i]), name), printf("%s.example\n", name);
    return 0;
}
