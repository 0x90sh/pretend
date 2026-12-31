// Uses AVX-512 if the processor has it, or in any case with an argument. Compares it with plain
// loops and looks at the registers in the handler of an exception.
#define _GNU_SOURCE
#include <immintrin.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define WIDE
#define CALL
#else
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#define WIDE __attribute__((target("avx512f,avx512bw,avx512vl,avx512dq,avx512vnni,avx512vpopcntdq")))
#define CALL __attribute__((ms_abi))
#endif

#define N 1003
static uint8_t a[N];
static int8_t b[N];
static int32_t some[N], kept[N], want[N];
static double root[N];
// vmovdqu64 zmm17, [rcx]; kmovq k3, [rcx]; ud2; vmovdqu64 [rdx], zmm17; kmovq [rdx+64], k3; vzeroupper; ret
static const uint8_t CODE[] = {0x62, 0xe1, 0xfe, 0x48, 0x6f, 0x09, 0xc4, 0xe1, 0xf8, 0x90, 0x19, 0x0f, 0x0b, 0x62,
                               0xe1, 0xfe, 0x48, 0x7f, 0x0a, 0xc4, 0xe1, 0xf8, 0x91, 0x5a, 0x40, 0xc5, 0xf8, 0x77, 0xc3};

static void same(const char *what, int yes) { printf("%s: %s\n", what, yes ? "same" : "DIFFERENT"); }

WIDE static void compare(void) {
    __m512i sum = _mm512_setzero_si512(), bits = sum;
    int32_t plain = 0, count = 0, n = 0, most = 0;
    for (int i = 0; i < N; i += 64) {
        __mmask64 m = N - i >= 64 ? ~0ull : (1ull << (N - i)) - 1;
        __m512i x = _mm512_maskz_loadu_epi8(m, a + i), y = _mm512_maskz_loadu_epi8(m, b + i);
        sum = _mm512_dpbusd_epi32(sum, x, y);
        bits = _mm512_add_epi64(bits, _mm512_popcnt_epi64(x));
    }
    for (int i = 0; i < N; i++) {
        plain += a[i] * b[i];
        for (int v = a[i]; v; v &= v - 1) count++;
    }
    same("sum of products", _mm512_reduce_add_epi32(sum) == plain);
    same("bits", _mm512_reduce_add_epi64(bits) == count);

    for (int i = 0; i < N; i += 16) {
        __mmask16 m = (__mmask16)(N - i >= 16 ? 0xffff : (1 << (N - i)) - 1);
        __m512i x = _mm512_maskz_loadu_epi32(m, some + i);
        m = _mm512_mask_cmpgt_epi32_mask(m, x, _mm512_setzero_si512());
        _mm512_mask_compressstoreu_epi32(kept + n, m, x);
        n += _mm_popcnt_u32(m);
    }
    for (int i = 0; i < N; i++)
        if (some[i] > 0) want[most++] = some[i];
    same("kept", n == most && !memcmp(kept, want, sizeof kept));

    int good = 1;
    for (int i = 0; i + 8 <= N; i += 8) {
        __m512d x = _mm512_cvtepi32_pd(_mm256_loadu_si256((__m256i *)(some + i)));
        _mm512_storeu_pd(root + i, _mm512_sqrt_pd(_mm512_abs_pd(x)));
        for (int k = 0; k < 8; k++) good &= root[i + k] == sqrt(fabs((double)some[i + k]));
    }
    same("roots", good);

    __m512i at = _mm512_setr_epi32(900, 1, 77, 3, 512, 5, 6, 1002, 8, 9, 10, 11, 12, 13, 14, 0);
    int32_t got[16], from[16];
    _mm512_storeu_si512(got, _mm512_i32gather_epi32(at, some, 4));
    _mm512_storeu_si512(from, at);
    for (int i = 0; i < 16; i++) good &= got[i] == some[from[i]];
    same("gathered", good);
    _mm256_zeroupper();
}

static void change(uint8_t *zmm17, uint8_t *k3) {
    printf("in the handler: zmm17 %02x..%02x, k3 %02x\n", zmm17[0], zmm17[63], k3[0]);
    zmm17[63] = 0xee;
    k3[7] = 0xdd;
}

#ifdef _WIN32
static LONG WINAPI handler(EXCEPTION_POINTERS *e) {
    CONTEXT *c = e->ContextRecord;
    DWORD n = 0;
    DWORD64 parts = 0;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION || *(uint8_t *)c->Rip == 0x62) return EXCEPTION_CONTINUE_SEARCH;
    GetXStateFeaturesMask(c, &parts);
    printf("parts %llx\n", parts & 0xe0);
    change((uint8_t *)LocateXStateFeature(c, XSTATE_AVX512_ZMM, &n) + 64, (uint8_t *)LocateXStateFeature(c, XSTATE_AVX512_KMASK, &n) + 24);
    c->Rip += 2;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static int has(void) { return IsProcessorFeaturePresent(41); }
static void *ready(void) {
    AddVectoredExceptionHandler(1, handler);
    return VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
}
#else
static void handler(int s, siginfo_t *i, void *p) {
    ucontext_t *c = p;
    uint8_t *x = (uint8_t *)c->uc_mcontext.fpregs;
    printf("parts %llx\n", (unsigned long long)(*(uint64_t *)(x + 512) & 0xe0));
    change(x + 1664 + 64, x + 1088 + 24);
    c->uc_mcontext.gregs[REG_RIP] += 2;
}
static int has(void) { return __builtin_cpu_supports("avx512f") != 0; }
static void *ready(void) {
    struct sigaction s = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    sigaction(SIGILL, &s, NULL);
    return mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
#endif

int main(int argc, char **argv) {
    if (!has()) {
        printf("no AVX-512\n");
        if (argc < 2) return 2;
    }
    uint32_t r = 7;
    for (int i = 0; i < N; i++) {
        r = r * 1103515245 + 12345;
        a[i] = (uint8_t)(r >> 16), b[i] = (int8_t)(r >> 8), some[i] = (int32_t)r;
    }
    compare();
    void *code = ready();
    memcpy(code, CODE, sizeof CODE);
    uint8_t out[72] = {0};
    ((void(CALL *)(void *, void *))code)(a, out);
    same("after the handler", !memcmp(out, a, 63) && out[63] == 0xee && !memcmp(out + 64, a, 7) && out[71] == 0xdd);
    return 0;
}
