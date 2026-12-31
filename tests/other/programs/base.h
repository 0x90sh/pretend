// What a program needs without a system: it writes text to a fixed address and ends with a trap. A
// native build prints the same text, which is the reference.
typedef signed char i8;
typedef unsigned char u8;
typedef short i16;
typedef unsigned short u16;
typedef int i32;
typedef unsigned u32;
typedef long long i64;
typedef unsigned long long u64;
typedef __SIZE_TYPE__ size;
#define NOINLINE __attribute__((noinline))
#define LEN(a) ((int)(sizeof(a) / sizeof *(a)))

#ifdef HOST
#include <stdio.h>
static void put(char c) { putchar(c); }
int run(void);
int main(void) { return run(); }
#else
#define OUT ((volatile char *)0x3000000)
static unsigned out_at;
static void put(char c) { OUT[out_at++] = c; }
int run(void);
__attribute__((used)) void _start(void) {
  run();
  put(0);
  for (;;) __builtin_trap();
}
void *memcpy(void *d, const void *s, size n) {
  volatile char *a = d; const char *b = s;
  while (n--) *a++ = *b++;
  return d;
}
void *memmove(void *d, const void *s, size n) {
  volatile char *a = d; const char *b = s;
  if (d < s) while (n--) *a++ = *b++;
  else while (n--) a[n] = b[n];
  return d;
}
void *memset(void *d, int c, size n) {
  volatile char *a = d;
  while (n--) *a++ = c;
  return d;
}
#if __SIZEOF_POINTER__ == 4
static u64 divide(u64 a, u64 b, u64 *rest) {
  u32 q[2] = {0, 0}; u64 r = 0;
  for (int i = 63; i >= 0; i--) {
    u32 h = i > 31 ? a >> 32 : a;
    r = r + r + (h >> (i & 31) & 1);
    if (r >= b) { r -= b; q[i >> 5] |= 1u << (i & 31); }
  }
  *rest = r;
  return (u64)q[1] << 32 | q[0];
}
u64 __udivdi3(u64 a, u64 b) { u64 r; return divide(a, b, &r); }
u64 __umoddi3(u64 a, u64 b) { u64 r; divide(a, b, &r); return r; }
i64 __divdi3(i64 a, i64 b) { u64 r, q = divide(a < 0 ? -(u64)a : a, b < 0 ? -(u64)b : b, &r); return (a < 0) != (b < 0) ? -q : q; }
i64 __moddi3(i64 a, i64 b) { u64 r; divide(a < 0 ? -(u64)a : a, b < 0 ? -(u64)b : b, &r); return a < 0 ? -r : r; }
#define HALF(h, l) ((u64)(u32)(h) << 32 | (u32)(l))
u64 __ashldi3(u64 a, i32 n) { u32 h = a >> 32, l = a; return n == 0 ? a : n > 31 ? HALF(l << (n - 32), 0) : HALF(h << n | l >> (32 - n), l << n); }
u64 __lshrdi3(u64 a, i32 n) { u32 h = a >> 32, l = a; return n == 0 ? a : n > 31 ? HALF(0, h >> (n - 32)) : HALF(h >> n, l >> n | h << (32 - n)); }
i64 __ashrdi3(i64 a, i32 n) { i32 h = a >> 32; u32 l = a; return n == 0 ? a : n > 31 ? HALF(h >> 31, h >> (n - 32)) : HALF(h >> n, l >> n | (u32)h << (32 - n)); }
u64 __muldi3(u64 a, u64 b) {
  u32 al = (u16)a, ah = (u32)a >> 16, bl = (u16)b, bh = (u32)b >> 16;
  u32 ll = al * bl, m = ah * bl + (ll >> 16), n = al * bh + (u16)m;
  return HALF(ah * bh + (m >> 16) + (n >> 16) + (u32)(a >> 32) * (u32)b + (u32)a * (u32)(b >> 32), n << 16 | (u16)ll);
}
#endif
#ifdef SOFTDIV
u32 __udivsi3(u32 a, u32 b) { u32 q = 0, r = 0; for (int i = 31; i >= 0; i--) { r = r << 1 | (a >> i & 1); if (r >= b) { r -= b; q |= 1u << i; } } return q; }
i32 __divsi3(i32 a, i32 b) { u32 q = __udivsi3(a < 0 ? -(u32)a : a, b < 0 ? -(u32)b : b); return (a < 0) != (b < 0) ? -q : q; }
u32 __mulsi3(u32 a, u32 b) { u32 r = 0; for (; b; b >>= 1, a <<= 1) if (b & 1) r += a; return r; }
u32 __umodsi3(u32 a, u32 b) { return a - __mulsi3(__udivsi3(a, b), b); }
i32 __modsi3(i32 a, i32 b) { return a - __mulsi3(__divsi3(a, b), b); }
#endif
i32 __clzsi2(u32 a) { i32 n = 0; while (!(a & 0x80000000)) a <<= 1, n++; return n; }
i32 __popcountsi2(u32 a) { i32 n = 0; for (; a; a &= a - 1) n++; return n; }
i32 __popcountdi2(u64 a) { return __popcountsi2(a) + __popcountsi2(a >> 32); }
#ifdef __ARM_EABI__
void __aeabi_memcpy(void *d, const void *s, size n) { memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size n) { memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size n) { memcpy(d, s, n); }
void __aeabi_memmove(void *d, const void *s, size n) { memmove(d, s, n); }
void __aeabi_memset(void *d, size n, int c) { memset(d, c, n); }
void __aeabi_memclr(void *d, size n) { memset(d, 0, n); }
void __aeabi_memclr4(void *d, size n) { memset(d, 0, n); }
void __aeabi_memclr8(void *d, size n) { memset(d, 0, n); }
u64 __aeabi_llsl(u64 a, i32 n) { return __ashldi3(a, n); }
u64 __aeabi_llsr(u64 a, i32 n) { return __lshrdi3(a, n); }
i64 __aeabi_lasr(i64 a, i32 n) { return __ashrdi3(a, n); }
u64 __aeabi_lmul(u64 a, u64 b) { return __muldi3(a, b); }
__attribute__((naked)) void __aeabi_uldivmod(void) { __asm__("push {r4,lr}\n sub sp,#16\n add r4,sp,#8\n str r4,[sp]\n bl divide64\n ldr r2,[sp,#8]\n ldr r3,[sp,#12]\n add sp,#16\n pop {r4,pc}"); }
__attribute__((used)) u64 divide64(u64 a, u64 b, u64 *r) { return divide(a, b, r); }
__attribute__((naked)) void __aeabi_ldivmod(void) { __asm__("push {r4,lr}\n sub sp,#16\n add r4,sp,#8\n str r4,[sp]\n bl sdivide64\n ldr r2,[sp,#8]\n ldr r3,[sp,#12]\n add sp,#16\n pop {r4,pc}"); }
__attribute__((used)) i64 sdivide64(i64 a, i64 b, i64 *r) { *r = __moddi3(a, b); return __divdi3(a, b); }
#ifdef SOFTDIV
u32 __aeabi_uidiv(u32 a, u32 b) { return __udivsi3(a, b); }
i32 __aeabi_idiv(i32 a, i32 b) { return __divsi3(a, b); }
u64 __aeabi_uidivmod(u32 a, u32 b) { return HALF(__umodsi3(a, b), __udivsi3(a, b)); }
u64 __aeabi_idivmod(i32 a, i32 b) { return HALF(__modsi3(a, b), __divsi3(a, b)); }
#endif
#endif
#endif

static NOINLINE void say(const char *name, u64 v) {
  while (*name) put(*name++);
  put('=');
  for (int i = 60; i >= 0; i -= 4) put("0123456789abcdef"[v >> i & 15]);
  put('\n');
}
static u64 seed = 0x1234567;
static NOINLINE u64 rnd(void) {
  u64 z = seed += 0x9e3779b97f4a7c15ull;
  z = (z ^ z >> 30) * 0xbf58476d1ce4e5b9ull;
  z = (z ^ z >> 27) * 0x94d049bb133111ebull;
  return z ^ z >> 31;
}
static NOINLINE u64 mix(u64 h, u64 v) { return (h ^ v) * 0x100000001b3ull + (h >> 29); }
