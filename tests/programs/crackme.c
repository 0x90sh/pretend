#include <stdio.h>
#include <string.h>
#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
static const unsigned char want[16] = {0x1a, 0x7f, 0x3e, 0x25, 0x2a, 0x2b, 0x3a, 0x20, 0x17, 0x28, 0x78, 0x7b, 0x33, 0x2f, 0x1c, 0x2a};
NOINLINE unsigned mix(unsigned c, unsigned i) { return (c ^ 0x48) + (i & 3) - (i >> 3); }
NOINLINE int check(const char *s, int n) {
    if (n != 16) return 0;
    for (int i = 0; i < 16; i++)
        if ((unsigned char)mix((unsigned char)s[i], i) != want[i]) return 0;
    return 1;
}
int main(void) {
    char b[64];
    if (!fgets(b, sizeof b, stdin)) return 2;
    b[strcspn(b, "\n")] = 0;
    if (check(b, strlen(b))) { puts("correct"); return 0; }
    puts("wrong");
    return 1;
}
