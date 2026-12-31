/* Accepts a file whose header follows a few rules, among them a checksum of the data behind it. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct Plan {
    uint32_t magic;
    uint16_t version, width, height, left, right, count;
    uint32_t sum;
};

#ifdef _MSC_VER
#define ALONE __declspec(noinline)
#else
#define ALONE __attribute__((noinline))
#endif

/* a round that hides its key: the rotated key exists only as two parts, but one bit of it does not */
ALONE uint32_t masked(uint32_t key, uint32_t mask) {
    uint32_t a = key ^ mask, b = (mask << 7 | mask >> 25) ^ 0x1badb002u;
    volatile uint32_t x, y, keep;
    a = (a << 7 | a >> 25) ^ 0x1badb002u;
    x = a & 1;
    y = b & 1;
    keep = x ^ y;
    return (a * 0x9e3779b1u ^ b) + keep;
}

ALONE uint32_t area(const struct Plan *p, uint32_t factor) {
    uint32_t a = (uint32_t)p->width * p->height * factor;
    return p->version > 2 ? a + 100 : a;
}

ALONE int check(const uint8_t *d, uint32_t n) {
    struct Plan p;
    uint32_t i, h = 0x2b7e1516u;
    memcpy(&p, d, sizeof p);
    if (p.magic != 0x324e4c50u) return 1;
    if (p.version < 1 || p.version > 4) return 2;
    if ((uint32_t)(p.right - p.left) > (uint32_t)p.width - 100) return 3;
    if (p.count > (p.version < 3 ? 16 : 64)) return 4;
    if (n != sizeof p + 3u * p.count) return 5;
    for (i = sizeof p; i < n; i++) h = (h ^ d[i]) * 0x01000193u;
    return h == p.sum ? 0 : 6;
}

int main(int argc, char **argv) {
    static uint8_t d[4096];
    FILE *f = argc > 1 ? fopen(argv[1], "rb") : 0;
    uint32_t n;
    int r;
    if (!f) { puts("no file"); return 9; }
    n = (uint32_t)fread(d, 1, sizeof d, f);
    fclose(f);
    r = n < sizeof(struct Plan) ? 8 : check(d, n);
    printf("rule %d, %u %u\n", r, masked(n, 0x5a5a5a5au), area((struct Plan *)d, 3));
    return r;
}
