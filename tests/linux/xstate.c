// not: 32
// The vector state as xsave and xrstor see it: formats, missing components and bad headers.
#include <immintrin.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint8_t a[1024] __attribute__((aligned(64)));
static sigjmp_buf back;
static void on(int s) { siglongjmp(back, s); }

#define XSAVE(op, p, m) __asm__ volatile(op " %0" : "+m"(*(uint8_t(*)[1024])(p)) : "a"(m), "d"(0))
static unsigned csr(void) { return _mm_getcsr(); }

static void restore(const char *what, unsigned mask) {
    int s = sigsetjmp(back, 1);
    if (!s)
        XSAVE("xrstor64", a, mask);
    unsigned c = csr();
    _mm_setcsr(0x1f80);
    printf("%s: signal %d mxcsr %x\n", what, s, c);
}
static uint64_t head(int i) { return *(uint64_t *)(a + 512 + 8 * i); }

int main(void) {
    signal(SIGSEGV, on);
    signal(SIGBUS, on);
    memset(a, 0xff, 512);
    memset(a + 512, 0, 64);
    __asm__ volatile("vzeroall");
    XSAVE("xsavec64", a, 7);
    printf("compact %llx form %llx\n", (unsigned long long)(head(0) & ~3), (unsigned long long)head(1));
    restore("rubbish where nothing was saved", 7);
    _mm_setcsr(0x1fc0);
    __asm__ volatile("vpcmpeqd %%xmm3,%%xmm3,%%xmm3" ::: "xmm3");
    XSAVE("xsavec64", a, 7);
    _mm_setcsr(0x1f80);
    printf("sse in use %llx\n", (unsigned long long)(head(0) >> 1 & 1));
    restore("compact", 7);
    a[512] &= ~2;
    restore("compact without sse", 7);
    restore("compact, not asked", 5);
    a[512] |= 8;
    restore("a part that is not in the form", 7);
    a[512] &= ~8;
    a[540] = 1;
    restore("bad header", 7);
    memset(a, 0, sizeof a);
    XSAVE("xsave64", a, 7);
    a[512] = 0;
    restore("standard, nothing saved", 7);
    memset(a + 24, 0xff, 4);
    restore("standard, bad mxcsr", 2);
    restore("standard, bad mxcsr, only avx", 4);
    restore("standard, bad mxcsr, only x87", 1);
    memset(a + 24, 0, 4);
    a[520] = 1;
    restore("standard, bad header", 7);
    a[520] = 0;
    a[519] = 0x80;
    restore("unknown part", 7);
    int s = sigsetjmp(back, 1);
    if (!s)
        XSAVE("xrstor64", a + 16, 7);
    printf("not on a line: signal %d\n", s);
    return 0;
}
