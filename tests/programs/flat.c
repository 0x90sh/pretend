// A checksum with flattened control flow: every step sets the number of the next one, and a loop picks it.
// The arithmetic is mixed with logic, and one condition always holds. Prints the sums of three texts.
#include <stdio.h>
#include <string.h>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

volatile unsigned any = 7;

// a ^ b and a + b, written in a longer way
#define XOR(a, b) (((a) | (b)) - ((a) & (b)))
#define ADD(a, b) (((a) ^ (b)) + 2 * ((a) & (b)))

APART unsigned sum(const char *s, unsigned n) {
    unsigned state = 0x3b1f, i = 0, h = 0, x = 0, y = 0;
    for (;;) {
        switch (state) {
        case 0x3b1f: h = 0x811c9dc5; i = 0; state = 0x91c4; break;
        case 0x91c4: state = i < n ? 0x17e2 : 0x5d06; break;
        case 0x17e2: x = (unsigned char)s[i]; y = any; state = y * (y + 1) % 2 == 0 ? 0xa870 : 0x2c99; break;
        case 0x2c99: h = h * 31 + x; state = 0x5d06; break;
        case 0xa870: h = XOR(h, x); state = 0x6e3b; break;
        case 0x6e3b: h = ADD(h * 0x1000193, 0x55); state = 0x4417; break;
        case 0x4417: i = i - ~0u; state = 0x91c4; break;
        case 0x5d06: return h;
        }
    }
}

int main(void) {
    static const char *const t[3] = {"", "a", "flattened"};
    int i;
    for (i = 0; i < 3; i++) printf("%s: %08x\n", t[i], sum(t[i], (unsigned)strlen(t[i])));
    return 0;
}
