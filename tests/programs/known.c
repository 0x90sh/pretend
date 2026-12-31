/* Functions that Pretend recognizes by what they do, next to changed versions of them. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#define APART __declspec(noinline)
#define same_text _stricmp
#else
#include <strings.h>
#define APART __attribute__((noinline))
#define same_text strcasecmp
#endif
#define RIGHT(x, n) ((x) >> (n) | (x) << (32 - (n)))
#define LEFT(x, n) ((x) << (n) | (x) >> (32 - (n)))

APART uint32_t check_crc(const uint8_t *d, size_t n, uint32_t poly) {
    uint32_t c = ~0u;
    while (n--) {
        c ^= *d++;
        for (int k = 0; k < 8; k++) c = c & 1 ? poly ^ c >> 1 : c >> 1;
    }
    return ~c;
}
APART uint32_t usual_crc(const uint8_t *d, size_t n) { return check_crc(d, n, 0xedb88320); }
APART uint32_t own_crc(const uint8_t *d, size_t n) { return check_crc(d, n, 0xedb88321); }

APART uint32_t usual_fnv(const char *s) {
    uint32_t h = 0x811c9dc5;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619;
    return h;
}
APART uint32_t own_fnv(const char *s) {
    uint32_t h = 0x12345678;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619;
    return h;
}

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

APART void mix_block(uint32_t *s, const uint8_t *p) {
    uint32_t w[64], v[8];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t a = w[i - 15], b = w[i - 2];
        w[i] = w[i - 16] + w[i - 7] + (RIGHT(a, 7) ^ RIGHT(a, 18) ^ a >> 3) + (RIGHT(b, 17) ^ RIGHT(b, 19) ^ b >> 10);
    }
    memcpy(v, s, 32);
    for (int i = 0; i < 64; i++) {
        uint32_t t = v[7] + (RIGHT(v[4], 6) ^ RIGHT(v[4], 11) ^ RIGHT(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
        uint32_t u = (RIGHT(v[0], 2) ^ RIGHT(v[0], 13) ^ RIGHT(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 28);
        v[4] += t;
        v[0] = t + u;
    }
    for (int i = 0; i < 8; i++) s[i] += v[i];
}

APART void digest(const uint8_t *d, size_t n, uint8_t *out) {
    uint32_t s[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint8_t b[128] = {0};
    size_t left = n, end;
    for (; left >= 64; left -= 64, d += 64) mix_block(s, d);
    memcpy(b, d, left);
    b[left] = 0x80;
    end = left < 56 ? 64 : 128;
    for (int i = 0; i < 8; i++) b[end - 1 - i] = (uint8_t)((uint64_t)n * 8 >> 8 * i);
    mix_block(s, b);
    if (end == 128) mix_block(s, b + 64);
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(s[i / 4] >> (24 - 8 * (i % 4)));
}

#define STEP(a, b, c, d, last) \
    a += b, d = LEFT(d ^ a, 16), c += d, b = LEFT(b ^ c, 12), a += b, d = LEFT(d ^ a, 8), c += d, b = LEFT(b ^ c, last)
#define ROUNDS(name, count, last)                                                      \
    APART void name(uint32_t *out, const uint32_t *in) {                                \
        uint32_t x[16];                                                                 \
        memcpy(x, in, 64);                                                              \
        for (int i = 0; i < count; i += 2) {                                            \
            STEP(x[0], x[4], x[8], x[12], last);                                        \
            STEP(x[1], x[5], x[9], x[13], last);                                        \
            STEP(x[2], x[6], x[10], x[14], last);                                       \
            STEP(x[3], x[7], x[11], x[15], last);                                       \
            STEP(x[0], x[5], x[10], x[15], last);                                       \
            STEP(x[1], x[6], x[11], x[12], last);                                       \
            STEP(x[2], x[7], x[8], x[13], last);                                        \
            STEP(x[3], x[4], x[9], x[14], last);                                        \
        }                                                                               \
        for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];                             \
    }
ROUNDS(usual_block, 20, 7)
ROUNDS(own_block, 20, 9)

APART void cipher(const uint8_t *key, const uint8_t *nonce, uint32_t count, uint8_t *data, size_t n) {
    uint32_t in[16], out[16];
    memcpy(in, "expand 32-byte k", 16);
    memcpy(in + 4, key, 32);
    memcpy(in + 13, nonce, 12);
    for (in[12] = count; n; in[12]++) {
        size_t k = n < 64 ? n : 64;
        usual_block(out, in);
        for (size_t i = 0; i < k; i++) data[i] ^= ((uint8_t *)out)[i];
        data += k;
        n -= k;
    }
}

#ifdef _MSC_VER
/* a function that only jumps into another section, as a protector leaves it */
#pragma code_seg(".apart")
APART uint32_t far_step(uint32_t h, uint8_t c) { return h * 131 + c; }
APART uint32_t far_sum(const char *s) {
    uint32_t h = 7;
    for (; *s; s++) h = far_step(h, *s);
    return h;
}
#pragma code_seg()
APART uint32_t moved_sum(const char *s) { return far_sum(s); }
#endif

int main(int argc, char **argv) {
    char text[64], *copy = malloc(64);
    uint8_t out[32], key[32] = {1, 2, 3}, nonce[12] = {4};
    uint32_t state[16] = {argc}, block[16];
    strcpy(text, argc > 1 ? argv[1] : "Forty-eight bytes are the length of this text...");
    strcpy(copy, text);
    printf("%d %d\n", (int)strlen(copy), same_text(copy, "other") != 0);
    printf("%08x %08x\n", usual_crc((uint8_t *)text, 48), own_crc((uint8_t *)text, 48));
    printf("%08x %08x\n", usual_fnv(text), own_fnv(text));
#ifdef _MSC_VER
    printf("%08x\n", moved_sum(text));
#endif
    digest((uint8_t *)text, 48, out);
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    cipher(key, nonce, 1, (uint8_t *)text, 48);
    own_block(block, state);
    printf("\n%02x %08x\n", (uint8_t)text[0], block[0]);
    free(copy);
    return 0;
}
