typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

u32 crc(const u8 *p, u32 n) {
    u32 c = ~0u;
    while (n--) {
        c ^= *p++;
        for (int i = 0; i < 8; i++)
            c = c >> 1 ^ (c & 1 ? 0xedb88320u : 0);
    }
    return ~c;
}
void scramble(u32 *v, const u32 *k) {
    u32 a = v[0], b = v[1], s = 0;
    for (int i = 0; i < 32; i++) {
        a += ((b << 4 ^ b >> 5) + b) ^ (s + k[s & 3]);
        s += 0x9e3779b9;
        b += ((a << 4 ^ a >> 5) + a) ^ (s + k[s >> 11 & 3]);
    }
    v[0] = a, v[1] = b;
}
int sort(int *a, int n) {
    int moves = 0;
    for (int i = 1; i < n; i++) {
        int x = a[i], j = i;
        for (; j > 0 && a[j - 1] > x; j--, moves++)
            *(volatile int *)&a[j] = a[j - 1];
        a[j] = x;
    }
    return moves;
}
void text(u8 *to, u32 v) {
    u8 b[12];
    int n = 0;
    do
        b[n++] = '0' + v % 10;
    while (v /= 10);
    while (n)
        *(volatile u8 *)to++ = b[--n];
    *to = 0;
}
#ifndef SMALL
void wide(u64 *r, const u64 *a) {
    r[0] = a[0] * a[1] + (a[0] >> 13 | a[0] << 51);
    r[1] = a[0] - a[1] + ((long long)a[0] >> 7);
    r[2] = (a[0] ^ a[1]) << (a[1] & 63);
}
#endif
