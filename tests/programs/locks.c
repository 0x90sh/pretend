// Small input checks for `solve`. `locks NAME` reads a line, `locks NAME TEXT` takes the argument,
// `locks NAME - FILE` reads a file. Calls opened() on success.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _MSC_VER
#define PLACE __declspec(dllexport) __declspec(noinline)
#else
#define PLACE __attribute__((noinline))
#endif

PLACE void opened(int how) { printf("open %d\n", how); }
PLACE void alarm_on(void) { puts("alarm"); }

static int crc(const char *s, int n) {
    uint32_t t[256], c = ~0u;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i;
        for (int k = 0; k < 8; k++) v = v & 1 ? v >> 1 ^ 0xedb88320 : v >> 1;
        t[i] = v;
    }
    for (int i = 0; i < n; i++) c = c >> 8 ^ t[(c ^ (unsigned char)s[i]) & 255];
    return n == 8 && ~c == 0x5a17c0de;
}
static int digits(const char *s, int n) {
    int sum = 0;
    if (n != 10) return 0;
    for (int i = 0; i < 10; i++)
        if (s[i] < '0' || s[i] > '9') return 0;
    for (int i = 0; i < 8; i++) sum = (sum * 10 + (s[i] - '0') * (i + 3)) % 97;
    return sum == (s[8] - '0') * 10 + s[9] - '0' && s[0] + s[7] == 'a' && s[3] > s[4];
}
static int chain(const char *s, int n) {
    uint32_t k = 0x1d872b41;
    if (n != 8) return 0;
    for (int i = 0; i < n; i++) {
        k ^= (unsigned char)s[i];
        k = (k << 7 | k >> 25) * 0x01000193 + i;
    }
    return k == 0x9f3c21d8;
}
static int text(const char *s) {
    char want[16];
    for (int i = 0; i < 11; i++) want[i] = "\x2b\x3e\x64\x3d\x39\x2c\x67\x3c\x39\x2c\x7c"[i] ^ 0x49;
    want[11] = 0;
    return !strcmp(s, want);
}
static int memory(const char *s, int n) {
    static const unsigned char want[12] = {9, 200, 31, 77, 5, 128, 254, 1, 66, 12, 3, 90};
    unsigned char b[12];
    if (n != 12) return 0;
    for (int i = 0; i < 12; i++) b[i] = (unsigned char)(s[i] * 7 + i);
    return !memcmp(b, want, 12) || (b[0] == 9 && b[11] == 90 && !memcmp(b + 4, "wxyz", 4));
}
static int states(const char *s) {
    int state = 0, names = 0, number = 0;
    for (; *s; s++) {
        int letter = *s >= 'a' && *s <= 'z', digit = *s >= '0' && *s <= '9';
        if (state == 0 && letter) state = 1, names++;
        else if (state == 1 && letter) names++;
        else if (state == 1 && *s == '=') state = 2;
        else if (state == 2 && digit) number = *s - '0', state = 3;
        else if (state == 3 && digit) number = number * 10 + *s - '0';
        else if (state == 3 && *s == ';') state = 4;
        else return 0;
    }
    return state == 4 && names == 3 && number == 7351;
}
static int rooms(const char *s) {
    int at = 1;
    for (; *s; s++) {
        switch (*s) {
        case 'n': at = at * 2; break;
        case 'o': at = at + 7; break;
        case 'p': at = at ^ 21; break;
        case 'q': at = at - 3; break;
        case 'r': at = at * 5; break;
        case 's': at = at >> 1; break;
        case 't': alarm_on(); return 0;
        default: return 0;
        }
    }
    return at == 115;
}
static int nested(const char *s, int n) {
    const unsigned char *u = (const unsigned char *)s;
    if (n < 6) return 0;
    if ((u[0] ^ u[1]) == 0x17)
        if (u[2] * u[3] == 0x211b)
            if ((unsigned)(u[4] << 8 | u[5]) % 251 == 100) return 1;
    return 0;
}
static int machine(const char *s, int n) {
    static const unsigned char code[] = {1, 0, 1, 1, 2, 3, 0x2f, 4, 1, 2, 1, 3, 5, 3, 0x91, 4, 1, 4, 1, 0, 6, 3, 11, 4, 1, 5, 1, 4, 2, 1, 3, 6, 3, 0x4c, 4, 7};
    uint32_t st[8] = {0};
    int p = 0, ok = 1;
    if (n != 6) return 0;
    for (const unsigned char *c = code;;) {
        switch (*c++) {
        case 1: st[p++] = (unsigned char)s[*c++]; break;
        case 2: p--, st[p - 1] ^= st[p]; break;
        case 3: st[p++] = *c++; break;
        case 4: p -= 2, ok &= st[p] == st[p + 1]; break;
        case 5: p--, st[p - 1] = (st[p - 1] + st[p]) & 255; break;
        case 6: p--, st[p - 1] = (st[p - 1] - st[p]) & 255; break;
        default: return ok;
        }
    }
}

static int wide(const char *s) {
    static unsigned short t[70000];
    t['s' | 'd' << 8] = 1;
    return t[(unsigned char)s[0] | (unsigned char)s[1] << 8] ? 7 : (unsigned char)s[2] * 2;
}

static int hex(const char *s, int n) {
    uint64_t v = 0;
    if (n != 16) return 0;
    for (int i = 0; i < 16; i++) {
        int c = s[i];
        if (c >= '0' && c <= '9') c -= '0';
        else if (c >= 'a' && c <= 'f') c -= 'a' - 10;
        else return 0;
        v = v << 4 | c;
    }
    for (int i = 0; i < 24; i++) v ^= v << 13, v ^= v >> 7, v ^= v << 17;
    return v == 0x8c0cd8a02e3f9538;
}
static int square(const char *s, int n) {
    int had = 0, x = 0, d[9];
    if (n != 9) return 0;
    for (int i = 0; i < 9; i++) {
        d[i] = s[i] - '0';
        if (d[i] < 1 || d[i] > 9 || had >> d[i] & 1) return 0;
        had |= 1 << d[i];
        x = (x * 31 + d[i]) % 65521;
    }
    for (int i = 0; i < 3; i++)
        if (d[3 * i] + d[3 * i + 1] + d[3 * i + 2] != 15 || d[i] + d[i + 3] + d[i + 6] != 15) return 0;
    return d[0] + d[4] + d[8] == 15 && d[2] + d[4] + d[6] == 15 && x == 5905;
}
static int part(const char *s) {
    char *e;
    unsigned a = strtoul(s, &e, 10), b;
    if (*e != '-' || a < 10000 || a > 99999) return 0;
    b = strtoul(e + 1, &e, 10);
    if (*e || b < 1000 || b > 9999) return 0;
    if ((a ^ b * 3) != 52212) return 0;
    return a % 977 * (b % 1009) == 117936;
}

static int seal(const char *s, int n) {
    static const char abc[] = "23456789bcdfghjkmnpqrstvwxyzEFGH";
    uint64_t a = 0x243f6a8885a308d3, b = 0x13198a2e03707344;
    if (n != 20) return 0;
    for (int i = 0; i < n; i++) {
        const char *p = strchr(abc, s[i]);
        if (!p) return 0;
        a = (a << 11 | a >> 53) ^ (uint64_t)(p - abc);
        b ^= a ^ b >> 9 ^ b << 14;
    }
    return a == 0xead9334d485ffbb1 && b == 0x766139a848de2b9a;
}
static int rules(const char *s) {
    static const struct { uint32_t a, x, k, m, y; } r[] = {
        {7, 3, 31, 9973, 511}, {5, 2, 77, 8191, 4242}, {11, 9, 13, 65521, 1}, {13, 12, 5003, 65537, 20182}, {9, 1, 19, 7919, 27}};
    char *e;
    uint32_t a = strtoul(s, &e, 10), b = *e == ' ' ? strtoul(e + 1, &e, 10) : 0;
    if (*e || a < 1000 || a > 9999 || b < 1000 || b > 9999) return 0;
    for (int i = 0; i < 5; i++) {
        if (a % r[i].a != r[i].x) continue;
        if ((a * r[i].k + b) % r[i].m == r[i].y) return i == 3;
    }
    return 0;
}

int main(int argc, char **argv) {
    char b[64];
    const char *w = argc > 1 ? argv[1] : "";
    FILE *f = argc > 3 ? fopen(argv[3], "rb") : stdin;
    if (argc == 3) strncpy(b, argv[2], sizeof b - 1), b[sizeof b - 1] = 0;
    else if (!f || !fgets(b, sizeof b, f)) return 2;
    b[strcspn(b, "\r\n")] = 0;
    int n = (int)strlen(b), ok = 0;
    if (!strcmp(w, "crc")) ok = crc(b, n);
    if (!strcmp(w, "digits")) ok = digits(b, n);
    if (!strcmp(w, "chain")) ok = chain(b, n);
    if (!strcmp(w, "text")) ok = text(b);
    if (!strcmp(w, "memory")) ok = memory(b, n);
    if (!strcmp(w, "states")) ok = states(b);
    if (!strcmp(w, "rooms")) ok = rooms(b);
    if (!strcmp(w, "nested")) ok = nested(b, n);
    if (!strcmp(w, "machine")) ok = machine(b, n);
    if (!strcmp(w, "wide")) ok = wide(b);
    if (!strcmp(w, "hex")) ok = hex(b, n);
    if (!strcmp(w, "square")) ok = square(b, n);
    if (!strcmp(w, "part")) ok = part(b);
    if (!strcmp(w, "seal")) ok = seal(b, n);
    if (!strcmp(w, "rules")) ok = rules(b);
    if (ok) opened(ok);
    else puts("closed");
    return !ok;
}
