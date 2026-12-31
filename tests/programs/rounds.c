#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define PLACE __declspec(dllexport) __declspec(noinline)
#else
#define PLACE __attribute__((noinline))
#endif

PLACE void opened(void) { puts("open"); }

static void mix(uint32_t v[2], const uint32_t k[4]) {
    uint32_t sum = 0;
    for (int i = 0; i < 4; i++) {
        v[0] += ((v[1] << 4 ^ v[1] >> 5) + v[1]) ^ (sum + k[sum & 3]);
        sum += 0x9e3779b9;
        v[1] += ((v[0] << 4 ^ v[0] >> 5) + v[0]) ^ (sum + k[sum >> 11 & 3]);
    }
}

int main(void) {
    static const uint32_t k[4] = {0x1badb002, 0xfeedface, 0x0defaced, 0x5ca1ab1e};
    char s[64];
    uint32_t v[2];
    if (!fgets(s, sizeof s, stdin)) return 2;
    s[strcspn(s, "\r\n")] = 0;
    if (strlen(s) != 12) return puts("12 characters"), 1;
    memcpy(v, s, 8);
    mix(v, k);
    if ((v[0] & 0xffff) != 0x3713 || v[1] >> 20 != 0x5c1) return puts("wrong"), 1;
    unsigned h = 5381;
    for (int i = 0; i < 8; i++) h = h * 33 + (unsigned char)s[i];
    for (int i = 0; i < 4; i++)
        if (s[8 + i] != "0123456789abcdef"[h >> 4 * i & 15]) return puts("nearly"), 1;
    opened();
    return 0;
}
