#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define PLACE __declspec(dllexport) __declspec(noinline)
#else
#define PLACE __attribute__((noinline))
#endif

struct head {
    char magic[4];
    uint16_t version, size;
    uint32_t sum;
};

PLACE void admitted(int seat) { printf("welcome, seat %d\n", seat); }

static uint32_t adler(const unsigned char *p, int n) {
    uint32_t a = 1, b = 0;
    for (int i = 0; i < n; i++) {
        a = (a + p[i]) % 65521;
        b = (b + a) % 65521;
    }
    return b << 16 | a;
}

int main(int argc, char **argv) {
    unsigned char buf[256];
    struct head h;
    FILE *f = fopen(argc > 1 ? argv[1] : "ticket.dat", "rb");
    if (!f) {
        puts("no ticket");
        return 2;
    }
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (n < sizeof h) return puts("too short"), 1;
    memcpy(&h, buf, sizeof h);
    if (memcmp(h.magic, "TKT\x1a", 4)) return puts("not a ticket"), 1;
    if (h.version < 3 || h.version > 5) return puts("a version from another time"), 1;
    if (h.size + sizeof h > n) return puts("cut off"), 1;
    unsigned char *p = buf + sizeof h, *end = p + h.size;
    if (adler(p, h.size) != h.sum) return puts("damaged"), 1;
    int paid = 0, seat = -1;
    while (p + 2 <= end) {
        int kind = p[0], len = p[1];
        p += 2;
        if (p + len > end) return puts("a record that does not end"), 1;
        if (kind == 1 && len == 2) seat = p[0] << 8 | p[1];
        else if (kind == 2 && len == 4) {
            uint32_t v;
            memcpy(&v, p, 4);
            paid = (v ^ 0xc0ffee00) > 0xfffff000;
        } else if (kind > 2) return puts("a record nobody knows"), 1;
        p += len;
    }
    if (!paid) return puts("not paid"), 1;
    if (seat < 100 || seat % 7 != 5) return puts("no such seat"), 1;
    admitted(seat);
    return 0;
}
