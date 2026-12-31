#include "base.h"

static u64 bd(double v) { union { double d; u64 u; } x = {v}; return v != v ? 0x7ff8 : x.u; }
static u32 bf(float v) { union { float d; u32 u; } x = {v}; return v != v ? 0x7fc0 : x.u; }
static double db(u64 v) { union { u64 u; double d; } x = {v}; return x.d; }
static float fb(u32 v) { union { u32 u; float d; } x = {v}; return x.d; }

static NOINLINE u64 each(double a, double b) {
  float f = a, g = b;
  u64 h = 7;
  h = mix(h, bd(a + b)); h = mix(h, bd(a - b)); h = mix(h, bd(a * b)); h = mix(h, bd(a / b)); h = mix(h, bd(-a));
  h = mix(h, bf(f + g)); h = mix(h, bf(f - g)); h = mix(h, bf(f * g)); h = mix(h, bf(f / g)); h = mix(h, bf(-f)); h = mix(h, bd(f));
  h = mix(h, a < b); h = mix(h, a <= b); h = mix(h, a > b); h = mix(h, a >= b); h = mix(h, a == b); h = mix(h, a != b); h = mix(h, !(a < b)); h = mix(h, !(f >= g));
  h = mix(h, __builtin_isunordered(a, b)); h = mix(h, bd(a < b ? a : b)); h = mix(h, bf(f > g ? f : g)); h = mix(h, bd(a < 0 ? -a : a));
  return h;
}
static NOINLINE u64 turn(i64 v) {
  u64 h = 1;
  h = mix(h, bd((i32)v)); h = mix(h, bf((i32)v)); h = mix(h, bd((i16)v)); h = mix(h, bd((u8)v)); h = mix(h, bd((u32)v));
  double d = (i32)v / 3.0; float f = (i16)v / 7.0f;
  h = mix(h, (i32)d); h = mix(h, (i32)f); h = mix(h, (i16)f); h = mix(h, (u32)(d < 0 ? -d : d));
#ifndef NOWIDE
  h = mix(h, bd(v)); h = mix(h, bf(v)); h = mix(h, bd((u64)v)); h = mix(h, (i64)(d * 1e6)); h = mix(h, (u64)(d < 0 ? 0 : d * 1e9));
#endif
  return h;
}
static NOINLINE double root(double v) {
  double x = v > 1 ? v / 2 : 1;
  for (int i = 0; i < 60; i++) x = (x + v / x) / 2;
  return x;
}
static NOINLINE void product(double *c, const double *a, const double *b, int n) {
  for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) { double s = 0; for (int k = 0; k < n; k++) s += a[i * n + k] * b[k * n + j]; c[i * n + j] = s; }
}
struct pair { float a; double b; };
static NOINLINE struct pair pass(struct pair p, float a, double b, int c, float d, double e, float f, double g, float h, double i, float j, double k) {
  p.a += a + c + d + f + h + j; p.b += b + e * g - i * k;
  return p;
}

int run(void) {
  static const double edge[] = {0, -0.0, 1, -1, 0.1, 1e300, -1e300, 1e-300, 5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, 3.4028234663852886e38, 1.4e-45, 1.1754943508222875e-38, 16777217, 4503599627370497.5, 0.5, 1.5, 2.5};
  u64 h = 1;
  for (int i = 0; i < LEN(edge); i++) for (int j = 0; j < LEN(edge); j++) h = mix(h, each(edge[i], edge[j]));
  say("edge", h);
  volatile double large = 1e300;
  double inf = large * large, nan = inf - inf;
  h = mix(mix(mix(mix(1, each(inf, 1)), each(nan, 1)), each(1, nan)), each(-inf, inf));
  say("inf", h);
  h = 2;
  for (int i = 0; i < 500; i++) {
    u64 r = rnd(), q = rnd();
    double a = db((r & 0x800fffffffffffffull) | (u64)(1023 - 20 + (r >> 52 & 31)) << 52), b = db((q & 0x800fffffffffffffull) | (u64)(1023 - 20 + (q >> 52 & 31)) << 52);
    h = mix(h, each(a, b));
    h = mix(h, bf(fb(((u32)r & 0x807fffff) | (100 + (u32)(q & 63)) << 23) * fb(((u32)q & 0x807fffff) | (100 + (u32)(r & 63)) << 23)));
  }
  say("random", h);
  h = 3;
  for (int i = 0; i < 300; i++) h = mix(h, turn(rnd()));
  say("convert", h);
  say("root", bd(root(2))); say("root", bd(root(1e10)));
  double a[64], b[64], c[64];
  for (int i = 0; i < 64; i++) a[i] = (i * 7 % 13) / 3.0, b[i] = (i * 5 % 11) - 4.5;
  for (int i = 0; i < 9; i++) { product(c, a, b, 8); for (int k = 0; k < 64; k++) a[k] = c[k] / 16; }
  for (int i = 0; i < 64; i++) h = mix(h, bd(c[i]));
  say("matrix", h);
  static float x[128], y[128];
  for (int i = 0; i < 128; i++) x[i] = i * 0.37f - 20, y[i] = 3 - i * 0.11f;
  for (int k = 0; k < 5; k++) for (int i = 0; i < 128; i++) { float t = x[i] * 1.5f + y[i]; y[i] = t > 50 ? t - 50 : t; x[i] = y[i] < 0 ? -y[i] : x[i] / 2; }
  for (int i = 0; i < 128; i++) h = mix(mix(h, bf(x[i])), bf(y[i]));
  say("loops", h);
  struct pair p = {1, 2};
  for (int i = 0; i < 9; i++) p = pass(p, i, i / 3.0, -i, .5f, 1.25, 2.5f, i, 7, 8.5, 9, .125);
  say("pass", mix(bf(p.a), bd(p.b)));
  int n = 0; double z = 0;
  for (int i = 0; i < 1000; i++) { z = z * z / 3 - 1.1 + i * 1e-4; n += z > 0.5; }
  say("chaos", mix(n, bd(z)));
  return 0;
}
