#include <windows.h>
#include <immintrin.h>
#include <stdio.h>
#include <string.h>

typedef LONG(WINAPI *CTX)(HANDLE, CONTEXT *);
#ifdef _WIN64
#define CPU 0x100000
#define PC Rip
// vmovdqa ymm0, [rcx] ; ud2 ; vmovdqa [rdx], ymm0 ; vzeroupper ; ret
static const unsigned char CODE[] = {0xc5, 0xfd, 0x6f, 0x01, 0x0f, 0x0b, 0xc5, 0xfd, 0x7f, 0x02, 0xc5, 0xf8, 0x77, 0xc3};
#else
#define CPU 0x10000
#define PC Eip
static const unsigned char CODE[] = {0x8b, 0x44, 0x24, 0x04, 0xc5, 0xfd, 0x6f, 0x00, 0x0f, 0x0b, 0x8b, 0x44,
                                     0x24, 0x08, 0xc5, 0xfd, 0x7f, 0x00, 0xc5, 0xf8, 0x77, 0xc3};
#endif
static CTX get, set;
static __declspec(align(32)) unsigned char in[32], out[32];
static __declspec(align(64)) char room[8000];
static volatile int go = 1, on;

static DWORD WINAPI nothing(void *p) { return 0; }
static DWORD WINAPI spin(void *p) {
    __m256i x = _mm256_load_si256((__m256i *)in);
    on = 1;
    while (go) _mm256_store_si256((__m256i *)out, x);
    _mm256_store_si256((__m256i *)out, x);
    return 0;
}
static CONTEXT *make(DWORD flags, DWORD64 parts) {
    DWORD len = sizeof room;
    CONTEXT *c = NULL;
    memset(room, 0, sizeof room);
    if (!InitializeContext(room, flags, &c, &len)) printf("no context %lu\n", GetLastError());
    SetXStateFeaturesMask(c, parts);
    return c;
}
static void show(const char *what, CONTEXT *c) {
    DWORD n = 0;
    DWORD64 parts = 0;
    unsigned sum = 0;
    GetXStateFeaturesMask(c, &parts);
    unsigned char *y = LocateXStateFeature(c, XSTATE_AVX, &n);
    for (DWORD i = 0; y && i < n; i++) sum = sum * 31 + y[i];
    printf("%s: flags %lx, parts %llx, %lu bytes, %x\n", what, c->ContextFlags, parts & 7, n, sum);
}

static void flags(HANDLE t) {
    static const DWORD f[] = {0, 1, 0x10001, 0x100001, 0x200001, 0x110001, 0x10000, 0x100000, 0x80000000, 0x40000001 | CPU, 0x48000001 | CPU, CPU | 0x3f, CPU | 0x7f, CPU | 0x40};
    for (int i = 0; i < 14; i++) {
        CONTEXT *c = (CONTEXT *)room;
        memset(room, 0, sizeof room);
        c->ContextFlags = f[i];
        LONG r = get(t, c);
        printf("%lx: %lx, flags now %lx\n", f[i], r, c->ContextFlags);
    }
}
static LONG WINAPI handler(EXCEPTION_POINTERS *e) {
    CONTEXT *c = e->ContextRecord;
    DWORD n;
    show("in the handler", c);
    c->PC += 2;
    unsigned char *y = LocateXStateFeature(c, XSTATE_AVX, &n);
    if (!y) return EXCEPTION_CONTINUE_SEARCH;
    memset(y, 0x33, 16);
    SetXStateFeaturesMask(c, XSTATE_MASK_AVX);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void print(const char *what) {
    printf("%s:", what);
    for (int i = 0; i < 32; i++) printf(" %02x", out[i]);
    printf("\n");
}

int main(void) {
    HMODULE nt = GetModuleHandleA("ntdll");
    get = (CTX)GetProcAddress(nt, "NtGetContextThread"), set = (CTX)GetProcAddress(nt, "NtSetContextThread");
    for (int i = 0; i < 32; i++) in[i] = (unsigned char)(i * 7 + 1);

    HANDLE t = CreateThread(0, 0, nothing, 0, CREATE_SUSPENDED, 0);
    flags(t);
    ResumeThread(t);
    WaitForSingleObject(t, INFINITE);
    CONTEXT *c = make(CPU | 0xf, 0);
    LONG a = get(t, c), b = set(t, c);
    printf("a thread that is gone: %lx %lx\n", a, b);

    t = CreateThread(0, 0, spin, 0, 0, 0);
    while (!on) Sleep(1);
    SuspendThread(t);
    static const DWORD f[] = {CPU | 0x40, CPU | 0x5f, CPU | 0x41};
    static const DWORD64 parts[] = {4, 7, 2, 0};
    for (int i = 0; i < 12; i++) {
        c = make(f[i / 4], parts[i % 4]);
        printf("ask %lx for %llx: %lx\n", f[i / 4], parts[i % 4], get(t, c));
        show("  it has", c);
    }
    c = make(CPU | 0x5f, XSTATE_MASK_AVX);
    get(t, c);
    DWORD n;
    memset(LocateXStateFeature(c, XSTATE_AVX, &n), 0xa5, 16);
    SetXStateFeaturesMask(c, XSTATE_MASK_AVX);
    printf("set %lx\n", set(t, c));
    go = 0;
    ResumeThread(t);
    WaitForSingleObject(t, INFINITE);
    print("changed from outside");

    void *h = AddVectoredExceptionHandler(1, handler);
    void *code = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(code, CODE, sizeof CODE);
    ((void(__cdecl *)(void *, void *))code)(in, out);
    print("changed by the handler");
    RemoveVectoredExceptionHandler(h);
    return 0;
}
