#include "base.h"

#define SAFE(T, v) ((T)((v) | 1) == (T)-1 ? (T)5 : (T)((v) | 1))
static NOINLINE u64 widths(void) {
  u64 h = 1;
  for (int k = 0; k < 400; k++) {
    u64 a = rnd(), b = rnd() >> (rnd() & 63);
    if (k % 7 == 0) a = -(a & 15);
    if (!b) b = 3;
    h = mix(h, (u8)a / (u8)((u8)b | 1)); h = mix(h, (i8)a / SAFE(i8, b)); h = mix(h, (u16)a % (u16)((u16)b | 1)); h = mix(h, (i16)a % SAFE(i16, b));
    h = mix(h, (u32)a / ((u32)b | 1)); h = mix(h, (i32)a / SAFE(i32, b)); h = mix(h, (u32)a % ((u32)b | 1)); h = mix(h, (i32)a % SAFE(i32, b));
    h = mix(h, a / b); h = mix(h, a % b); h = mix(h, (i64)a / SAFE(i64, b)); h = mix(h, (i64)a % SAFE(i64, b));
    h = mix(h, a + b); h = mix(h, a - b); h = mix(h, a * b); h = mix(h, (u64)(u32)a * (u32)b); h = mix(h, (i64)(i32)a * (i32)b);
    u32 n = b & 63, m = n & 31;
    h = mix(h, a << n); h = mix(h, a >> n); h = mix(h, (i64)a >> n); h = mix(h, (u32)a << m); h = mix(h, (u32)a >> m); h = mix(h, (i32)a >> m);
    h = mix(h, a << n | a >> (-n & 63)); h = mix(h, (u32)a << m | (u32)a >> (-m & 31));
    h = mix(h, (i8)a); h = mix(h, (i16)a); h = mix(h, (i32)a); h = mix(h, (u8)a); h = mix(h, (u16)a); h = mix(h, (u32)a);
    h = mix(h, a < b); h = mix(h, (i64)a < (i64)b); h = mix(h, (u32)a <= (u32)b); h = mix(h, (i32)a > (i32)b); h = mix(h, (i16)a >= (i16)b); h = mix(h, a == b);
    h = mix(h, a & ~b); h = mix(h, a | ~b); h = mix(h, a ^ ~b); h = mix(h, ~(a | b)); h = mix(h, -a);
    h = mix(h, (a >> 5 & 0x7ff) << 9 | (b & 31)); h = mix(h, (i32)((u32)a << 7) >> 20);
    h = mix(h, __builtin_bswap64(a)); h = mix(h, __builtin_bswap32(a)); h = mix(h, __builtin_bswap16(a));
    h = mix(h, __builtin_clz((u32)a | 1)); h = mix(h, __builtin_ctz((u32)a | 0x80000000)); h = mix(h, __builtin_popcount(a));
    i32 r; h = mix(h, __builtin_add_overflow((i32)a, (i32)b, &r)); h = mix(h, r); h = mix(h, __builtin_sub_overflow((i32)a, (i32)b, &r)); h = mix(h, r);
    u32 u; h = mix(h, __builtin_add_overflow((u32)a, (u32)b, &u)); h = mix(h, u); h = mix(h, __builtin_mul_overflow((u32)a, (u32)b >> 9, &u)); h = mix(h, u);
    u64 w; h = mix(h, __builtin_add_overflow(a, b, &w)); h = mix(h, w); h = mix(h, __builtin_sub_overflow(a, b, &w)); h = mix(h, w);
    h = mix(h, (i32)a < 0 ? -(u32)a : (u32)a); h = mix(h, (i32)a > (i32)b ? (i32)a : (i32)b); h = mix(h, (u8)a > (u8)b ? (u8)a : (u8)b);
  }
  return h;
}

static const u32 K[64] = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) ((x) >> (n) | (x) << (32 - (n)))
static NOINLINE void sha(u32 *s, const u8 *p) {
  u32 w[64], a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
  for (int i = 0; i < 16; i++) w[i] = (u32)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
  for (int i = 16; i < 64; i++) w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] + (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ w[i - 2] >> 10);
  for (int i = 0; i < 64; i++) {
    u32 t = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i], v = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = t + v;
  }
  s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

static int less(const void *a, const void *b) { return *(const i32 *)a < *(const i32 *)b; }
static NOINLINE void sort(i32 *v, int n, int (*f)(const void *, const void *)) {
  if (n < 2) return;
  i32 p = v[n / 2]; int i = 0, j = n - 1;
  while (i <= j) {
    while (f(&v[i], &p)) i++;
    while (f(&p, &v[j])) j--;
    if (i <= j) { i32 t = v[i]; v[i++] = v[j]; v[j--] = t; }
  }
  sort(v, j + 1, f); sort(v + i, n - i, f);
}

static NOINLINE int pick(int k, int v) {
  switch (k) {
    case 0: return v + 1; case 1: return v * 3; case 2: return v ^ 0x55; case 3: return v - 9; case 4: return v << 2;
    case 5: return -v; case 6: return v >> 1; case 7: return ~v; case 8: return v | 0x100; case 9: return v & 0xff0f;
    default: return 7;
  }
}
struct odd { u8 a; u16 b; u32 c; u64 d; i8 e; } __attribute__((packed));
struct bits { u32 a : 3, b : 11, c : 18; i32 d : 7, e : 25; };
struct big { u64 a[5]; i16 b; };
static NOINLINE struct big pass(struct big x, i8 b, i16 c, i32 d, i64 e, u8 f, u16 g, u32 h, u64 i, i32 j, i64 k) {
  x.a[0] += b; x.a[1] += c; x.a[2] += d; x.a[3] += e; x.a[4] += f + g + h; x.b = i + j + k;
  return x;
}
static NOINLINE u64 many(int n, ...) {
  __builtin_va_list l; u64 h = 5;
  __builtin_va_start(l, n);
  for (int i = 0; i < n; i++) h = i % 2 ? mix(h, __builtin_va_arg(l, i64)) : mix(h, __builtin_va_arg(l, i32));
  __builtin_va_end(l);
  return h;
}
static NOINLINE int ack(int m, int n) { return m == 0 ? n + 1 : n == 0 ? ack(m - 1, 1) : ack(m - 1, ack(m, n - 1)); }

int run(void) {
  static u8 text[1024]; static i32 v[600]; static u16 half[256]; static u64 wide[64]; static u32 crc[256];
  say("widths", widths());
  for (int i = 0; i < LEN(text); i++) text[i] = rnd();
  u32 s[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  for (int i = 0; i < LEN(text); i += 64) sha(s, text + i);
  for (int i = 0; i < 8; i += 2) say("sha", (u64)s[i] << 32 | s[i + 1]);
  for (int i = 0; i < LEN(v); i++) v[i] = rnd();
  sort(v, LEN(v), less);
  u64 h = 0;
  for (int i = 0; i < LEN(v); i++) h = mix(h, v[i]) + (i && v[i] < v[i - 1]);
  say("sort", h);
  for (u32 i = 0; i < 256; i++) { u32 c = i; for (int k = 0; k < 8; k++) c = c & 1 ? c >> 1 ^ 0xedb88320 : c >> 1; crc[i] = c; }
  u32 c = -1;
  for (int i = 0; i < LEN(text); i++) c = c >> 8 ^ crc[(u8)(c ^ text[i])];
  say("crc", (u32)~c);
  h = 3;
  for (int i = 0; i < 100; i++) h = mix(h, pick(rnd() % 12, i * 1000));
  say("switch", h);
  for (int i = 0; i < 256; i++) half[i] = text[i] * 257 + text[i + 256];
  u32 sum = 0; u16 top = 0; i32 low = 0x7fffffff; u64 all = 0;
  for (int i = 0; i < 256; i++) { sum += half[i]; if (half[i] > top) top = half[i]; if (v[i] < low) low = v[i]; all += (i64)v[i] * v[i + 300]; }
  say("sum", sum); say("top", top); say("low", low); say("dot", all);
  for (int i = 0; i < 1024; i++) text[i] = text[i] > 128 ? text[i] - 77 : (text[i] ^ 0x5a) + (text[1023 - i] >> 2);
  for (int i = 0; i < 64; i++) wide[i] = (wide[i] + text[i] * 0x100010001ull) << (i & 7) ^ v[i];
  h = 9;
  for (int i = 0; i < 1024; i++) h = mix(h, text[i]);
  for (int i = 0; i < 64; i++) h = mix(h, wide[i]);
  say("loops", h);
  struct odd o[7]; h = 1;
  for (int i = 0; i < 7; i++) { u64 r = rnd(); o[i] = (struct odd){r, r >> 8, r >> 16, r * 3, r >> 40}; }
  for (int i = 0; i < 7; i++) h = mix(mix(mix(mix(mix(h, o[i].a), o[i].b), o[i].c), o[i].d), o[i].e);
  say("packed", h);
  struct bits b = {5, 1234, 99999, -33, 1000000};
  for (int i = 0; i < 20; i++) { b.a += i; b.b ^= b.c; b.c -= b.d; b.d += 5; b.e += 1234567 * i; h = mix(mix(mix(mix(mix(h, b.a), b.b), b.c), b.d), b.e); }
  say("bits", h);
  struct big g = {{1, 2, 3, 4, 5}, 6};
  for (int i = 0; i < 9; i++) g = pass(g, -i, i * -300, i * 70000, -5ll * i * (1ll << 33), i, i * 9, i * 77, 1ull << i * 6, -i, i);
  say("pass", mix(mix(mix(mix(mix(g.a[0], g.a[1]), g.a[2]), g.a[3]), g.a[4]), g.b));
  say("many", many(9, 1, -2ll, 3, 4ll << 40, -5, 6ll, 7, 8ll, 9));
  say("ack", ack(2, 9));
#ifndef NOATOMIC
  static u32 cell = 5; static u8 small = 7;
  h = __atomic_fetch_add(&cell, 9, 5); h = mix(h, __atomic_exchange_n(&cell, 77, 5));
  u32 want = 77; h = mix(h, __atomic_compare_exchange_n(&cell, &want, 78, 0, 5, 5)); want = 1; h = mix(h, __atomic_compare_exchange_n(&cell, &want, 79, 0, 5, 5));
  h = mix(mix(h, want), cell); h = mix(h, __atomic_fetch_or(&small, 0x70, 5)); h = mix(h, small);
  say("atomic", h);
#endif
  return 0;
}
