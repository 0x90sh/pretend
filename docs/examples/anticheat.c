/* The example "See through protected code" of the README. The rules only exist as byte code, encoded with
   another number for every byte, for an interpreter of its own. */
#include <stdio.h>
#include <stdlib.h>
#include "player.h"

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

enum { MS, MOVED, SHOTS, HITS, HEADSHOTS };

enum { FIELD, NUM, MUL, MORE, AND, OR, SET, GET, JZ, RET };

#define KEY(at) (unsigned char)((at) * 37 + 0x6b)
#define DO(i, op, arg) (op) ^ KEY(2 * (i)), (arg) ^ KEY(2 * (i) + 1)

static const unsigned char rules[] = {
    DO(0, NUM, 0), DO(1, SET, 0),                                           /* flags = 0 */
    DO(2, FIELD, MOVED), DO(3, FIELD, MS), DO(4, MORE, 0), DO(5, JZ, 10),   /* faster than 10 m/s */
    DO(6, GET, 0), DO(7, NUM, 1), DO(8, OR, 0), DO(9, SET, 0),
    DO(10, FIELD, SHOTS), DO(11, NUM, 50), DO(12, MUL, 0), DO(13, FIELD, MS), DO(14, MORE, 0),
    DO(15, JZ, 20),                                                         /* less than 50 ms between two shots */
    DO(16, GET, 0), DO(17, NUM, 2), DO(18, OR, 0), DO(19, SET, 0),
    DO(20, FIELD, HITS), DO(21, NUM, 20), DO(22, MORE, 0),
    DO(23, FIELD, HEADSHOTS), DO(24, NUM, 100), DO(25, MUL, 0),
    DO(26, FIELD, HITS), DO(27, NUM, 85), DO(28, MUL, 0), DO(29, MORE, 0),
    DO(30, AND, 0), DO(31, JZ, 36),                                         /* more than 85 % of over 20 hits */
    DO(32, GET, 0), DO(33, NUM, 4), DO(34, OR, 0), DO(35, SET, 0),
    DO(36, GET, 0), DO(37, RET, 0),
};

APART unsigned run(const unsigned char *code, const unsigned *field) {
    unsigned s[8], v = 0, at = 0, n = 0;
    for (;;) {
        unsigned char op = code[2 * at] ^ KEY(2 * at), x = code[2 * at + 1] ^ KEY(2 * at + 1);
        at++;
        switch (op) {
        case FIELD: s[n++] = field[x]; break;
        case NUM: s[n++] = x; break;
        case MUL: n--, s[n - 1] *= s[n]; break;
        case MORE: n--, s[n - 1] = s[n - 1] > s[n]; break;
        case AND: n--, s[n - 1] &= s[n]; break;
        case OR: n--, s[n - 1] |= s[n]; break;
        case SET: v = s[--n]; break;
        case GET: s[n++] = v; break;
        case JZ:
            if (!s[--n]) at = x;
            break;
        default: return s[n - 1];
        }
    }
}

APART unsigned check(const struct player *p) { return run(rules, &p->ms); }

int main(int argc, char **argv) {
    struct player p = {0};
    unsigned i, *field = &p.ms;
    for (i = 1; i < (unsigned)argc && i <= 5; i++) field[i - 1] = (unsigned)atoi(argv[i]);
    i = check(&p);
    printf(i ? "kicked, reason %u\n" : "fine\n", i);
    return (int)i;
}
