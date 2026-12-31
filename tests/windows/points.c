#include <windows.h>
#include <intrin.h>
#include <stdio.h>

typedef unsigned long long U;
static volatile __declspec(align(64)) unsigned char mem[256];
static volatile int hits, quiet;
static int resume = 1, off_after;

__declspec(noinline) static int turned_on(int a) {
    return a * 5 + mem[1];
}
static void say(EXCEPTION_POINTERS *x, const char *who) {
    CONTEXT *c = x->ContextRecord;
    EXCEPTION_RECORD *r = x->ExceptionRecord;
#ifdef _WIN64
    ULONG_PTR ip = c->Rip;
#else
    ULONG_PTR ip = c->Eip;
#endif
    if (!quiet)
        printf("  %s %08lx flags %lx here %d params %lu dr6 %llx dr7 %llx TF %d RF %d has %lx\n", who, r->ExceptionCode, r->ExceptionFlags,
               (ULONG_PTR)r->ExceptionAddress == ip, r->NumberParameters, (U)c->Dr6, (U)c->Dr7, !!(c->EFlags & 0x100), !!(c->EFlags & 0x10000), c->ContextFlags & 0x1f);
    hits++;
}
static LONG CALLBACK veh(EXCEPTION_POINTERS *x) {
    CONTEXT *c = x->ContextRecord;
    if (x->ExceptionRecord->ExceptionCode == STATUS_BREAKPOINT) {
        c->Dr0 = (ULONG_PTR)&mem[8], c->Dr1 = (ULONG_PTR)turned_on, c->Dr7 = 1 | 4 | 1 << 16;
#ifdef _WIN64
        c->Rip++;
#else
        c->Eip++;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (x->ExceptionRecord->ExceptionCode != STATUS_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;
    say(x, "handler");
    if (resume)
        c->EFlags |= 0x10000;
    if (off_after && hits >= off_after)
        c->Dr7 = 0;
    c->Dr6 = 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}
// kind: 0 run, 1 write, 3 read and write. len: 0 1 byte, 1 2 bytes, 3 4 bytes, 2 8 bytes
static DWORD on(int i, int kind, int len) {
    return 1u << (2 * i) | (DWORD)(kind | len << 2) << (16 + 4 * i);
}
static BOOL set(HANDLE t, ULONG_PTR a, ULONG_PTR b, ULONG_PTR c, ULONG_PTR d, DWORD dr7) {
    CONTEXT x = {0};
    x.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    x.Dr0 = a, x.Dr1 = b, x.Dr2 = c, x.Dr3 = d, x.Dr7 = dr7;
    return SetThreadContext(t, &x);
}
#define ME GetCurrentThread()
#define AT(i) ((ULONG_PTR)&mem[i])
static void get(const char *what) {
    CONTEXT x = {0};
    x.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    BOOL ok = GetThreadContext(ME, &x);
    printf("%s: %d dr0 %s dr1 %s%llx dr2 %llx dr3 %llx dr6 %llx dr7 %llx\n", what, ok, x.Dr0 == AT(0) ? "mem" : x.Dr0 ? "?" : "0", x.Dr1 > 99 ? "code " : "", (U)(x.Dr1 > 99 ? 0 : x.Dr1), (U)x.Dr2, (U)x.Dr3, (U)x.Dr6, (U)x.Dr7);
}
#define TRY(text, ...) do { hits = 0; printf("%s\n", text); __VA_ARGS__; printf("  %d hits\n", hits); } while (0)

__declspec(noinline) static int target(int a) {
    return a * 3 + mem[0];
}
#define RUN ((ULONG_PTR)target)
static DWORD WINAPI other(void *p) {
    get("new thread");
    mem[8] = 5;
    target(2);
    return 0;
}
static DWORD WINAPI waiting(void *p) {
    while (!*(volatile LONG *)p)
        Sleep(1);
    mem[8] = 5;
    return target(4);
}
static int filter(EXCEPTION_POINTERS *x) {
    say(x, "filter ");
    return EXCEPTION_EXECUTE_HANDLER;
}
static LONG CALLBACK steps(EXCEPTION_POINTERS *x) {
    CONTEXT *c = x->ContextRecord;
    if (x->ExceptionRecord->ExceptionCode != STATUS_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;
    if (c->Dr6 & 15 || !hits)
        say(x, "handler");
    c->Dr6 = 0;
    if (!quiet)
        c->EFlags |= 0x100;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void run_ones(void) {
    TRY("runs a function", set(ME, RUN, 0, 0, 0, on(0, 0, 0)); target(1); target(2));
    TRY("the same with a global bit", set(ME, RUN, 0, 0, 0, 2); target(1));
    resume = 0, off_after = 3;
    TRY("without the resume flag", set(ME, RUN, 0, 0, 0, on(0, 0, 0)); target(1));
    resume = 1, off_after = 0;
    get("after that");
    TRY("a length that code cannot have", set(ME, RUN, 0, 0, 0, on(0, 0, 3)); target(1));
}
static void data_ones(void) {
    volatile int x;
    TRY("writes", set(ME, AT(8), 0, 0, 0, on(0, 1, 0)); mem[8] = 1; mem[7] = 1; mem[9] = 1; mem[8] = 1);
    TRY("reads do not count as writes", x = mem[8]; mem[10] = (unsigned char)x);
    TRY("reads and writes", set(ME, AT(8), 0, 0, 0, on(0, 3, 0)); x = mem[8]; mem[8] = (unsigned char)x);
    TRY("4 bytes, used in parts", set(ME, AT(16), 0, 0, 0, on(0, 1, 3)); mem[15] = 1; mem[16] = 1; mem[19] = 1; mem[20] = 1; *(volatile long *)&mem[13] = 5);
    TRY("4 bytes at an odd address", set(ME, AT(18), 0, 0, 0, on(0, 1, 3)); mem[15] = 1; mem[16] = 1; mem[19] = 1; mem[20] = 1);
    TRY("8 bytes", set(ME, AT(24), 0, 0, 0, on(0, 1, 2)); mem[23] = 1; mem[24] = 1; mem[31] = 1; mem[32] = 1);
    TRY("two at the same place", set(ME, AT(40), AT(41), 0, 0, on(0, 1, 0) | on(1, 1, 0)); *(volatile short *)&mem[40] = 1; mem[41] = 1);
    TRY("one is off", set(ME, AT(40), AT(41), 0, 0, on(1, 1, 0) | 1 << 16); *(volatile short *)&mem[40] = 1);
    TRY("all four", set(ME, AT(40), AT(41), AT(42), AT(43), on(0, 1, 0) | on(1, 1, 0) | on(2, 3, 0) | on(3, 3, 0)); *(volatile long *)&mem[40] = 1; x = *(volatile long *)&mem[40]);
    TRY("inside of a system call", set(ME, AT(100), 0, 0, 0, on(0, 3, 0)); ReadProcessMemory(GetCurrentProcess(), (void *)&mem[96], (void *)&mem[128], 16, 0));
    TRY("a locked instruction", _InterlockedIncrement((volatile long *)&mem[100]));
    TRY("a counted store", set(ME, AT(100), 0, 0, 0, on(0, 1, 0)); __stosb((unsigned char *)&mem[96], 7, 16); printf("  %d\n", mem[111]));
}
static void threads(void) {
    set(ME, AT(8), RUN, 0, 0, on(0, 1, 0) | on(1, 0, 0));
    HANDLE t = CreateThread(0, 0, other, 0, 0, 0);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    set(ME, 0, 0, 0, 0, 0);
    static volatile LONG go;
    t = CreateThread(0, 0, waiting, (void *)&go, 0, 0);
    Sleep(5);
    hits = 0;
    SuspendThread(t);
    printf("set for another thread %d\n", set(t, AT(8), RUN, 0, 0, on(0, 1, 0) | on(1, 0, 0)));
    CONTEXT x = {0};
    x.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    GetThreadContext(t, &x);
    printf("it has %llx %llx\n", (U)x.Dr6, (U)x.Dr7);
    ResumeThread(t);
    mem[8] = 1;
    target(3);
    go = 1;
    WaitForSingleObject(t, INFINITE);
    DWORD code;
    GetExitCodeThread(t, &code);
    printf("another thread: %d hits, %lu\n", hits, code);
    CloseHandle(t);
}
static void odd_values(void) {
    CONTEXT y = {0};
    y.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    printf("set %d\n", set(ME, AT(0), 2, 3, 4, 0));
    get("nothing on");
    y.Dr0 = AT(0), y.Dr7 = 0xff00, y.Dr6 = 0xffffffff;
    printf("set %d\n", SetThreadContext(ME, &y));
    get("bits of the kernel");
    y.Dr0 = AT(200), y.Dr7 = 0xfffeffff & ~0x20000, y.Dr6 = 0xffffffff;
    printf("set %d\n", SetThreadContext(ME, &y));
    get("all bits");
#ifdef _WIN64
    y.Dr0 = 0xfffff80000001000, y.Dr7 = 1, y.Dr6 = 0;
    printf("set %d\n", SetThreadContext(ME, &y));
    y.Dr0 = 0x0100000000000000;
    printf("set %d\n", SetThreadContext(ME, &y));
    GetThreadContext(ME, &y);
    printf("dr0 %llx dr7 %llx\n", y.Dr0, y.Dr7);
#endif
    set(ME, 0, 0, 0, 0, 0);
    get("all off");
}

static unsigned char *code;
static int stop_at;
static LONG CALLBACK rounds(EXCEPTION_POINTERS *x) {
    CONTEXT *c = x->ContextRecord;
#ifdef _WIN64
    ULONG_PTR ip = c->Rip, left = c->Rcx;
#else
    ULONG_PTR ip = c->Eip, left = c->Ecx;
#endif
    if (x->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        printf("  fault RF %d dr6 %llx dr7 %llx\n", !!(c->EFlags & 0x10000), (U)c->Dr6, (U)c->Dr7);
        VirtualProtect(code, 4096, PAGE_EXECUTE_READWRITE, &(DWORD){0});
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (x->ExceptionRecord->ExceptionCode != STATUS_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ip - (ULONG_PTR)code < 4096) {
        printf("  at %d left %d dr6 %llx RF %d\n", (int)(ip - (ULONG_PTR)code), left < 9 ? (int)left : -1, (U)c->Dr6, !!(c->EFlags & 0x10000));
        hits++;
        if (hits < stop_at)
            c->EFlags |= 0x100;
    }
    if (c->Dr6 & 15)
        c->EFlags |= 0x10000;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void other_traps(void) {
    code = VirtualAlloc(0, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    code[0] = 0xf1, code[1] = 0xc3;
    TRY("int1", ((void (*)(void))code)());
    TRY("int1 with a breakpoint on", set(ME, AT(200), 0, 0, 0, on(0, 1, 0)); ((void (*)(void))code)());
    set(ME, 0, 0, 0, 0, 0);
    TRY("set by a handler", __debugbreak(); mem[8] = 3; turned_on(3));
    get("and then");
    set(ME, 0, 0, 0, 0, 0);
    // push di ; mov ecx, 3 ; lea di, [buffer] ; rep stosb ; pop di ; ret
#ifdef _WIN64
    static const unsigned char text[] = {0x57, 0xb9, 3, 0, 0, 0, 0x48, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, 0xf3, 0xaa, 0x5f, 0xc3};
    enum { place = 8, rep = 16 };
#else
    static const unsigned char text[] = {0x57, 0xb9, 3, 0, 0, 0, 0xbf, 0, 0, 0, 0, 0xf3, 0xaa, 0x5f, 0xc3};
    enum { place = 7, rep = 11 };
#endif
    memcpy(code, text, sizeof text);
    *(ULONG_PTR *)(code + place) = AT(150);
    void (*f)(void) = (void (*)(void))code;
    ULONG_PTR at = (ULONG_PTR)code;
    void *h = AddVectoredExceptionHandler(1, rounds);
    stop_at = 9;
    TRY("steps from the first instruction on", set(ME, at, 0, 0, 0, on(0, 0, 0)); f());
    stop_at = 0;
    TRY("at a repeated instruction", set(ME, at + rep, 0, 0, 0, on(0, 0, 0)); f());
    TRY("in the middle of it", set(ME, at + rep, AT(150), AT(151), AT(152), on(0, 0, 0) | on(1, 1, 0) | on(2, 1, 0) | on(3, 1, 0)); f());
    stop_at = 9;
    TRY("steps onto a breakpoint", set(ME, at, at + 1, at + rep, AT(151), on(0, 0, 0) | on(1, 0, 0) | on(2, 0, 0) | on(3, 1, 0)); f());
    stop_at = 0;
    TRY("code that cannot run", VirtualProtect(code, 4096, PAGE_NOACCESS, &(DWORD){0}); set(ME, at, 0, 0, 0, on(0, 0, 0)); f());
    set(ME, 0, 0, 0, 0, 0);
    RemoveVectoredExceptionHandler(h);
}

int main(void) {
    // efficiency cores report a breakpoint within a repeated instruction only at its end
    SetProcessAffinityMask(GetCurrentProcess(), 1);
    void *h = AddVectoredExceptionHandler(1, veh);
    get("at the start");
    run_ones();
    data_ones();
    RemoveVectoredExceptionHandler(h);
    set(ME, AT(8), 0, 0, 0, on(0, 1, 0));
    __try {
        mem[8] = 77;
        printf("goes on\n");
    } __except (filter(GetExceptionInformation())) {
        printf("caught, value %d\n", mem[8]);
    }
    get("after the filter");
    h = AddVectoredExceptionHandler(1, veh);
    threads();
    odd_values();
    other_traps();
    RemoveVectoredExceptionHandler(h);
    h = AddVectoredExceptionHandler(1, steps);
    TRY("steps alone", __writeeflags(__readeflags() | 0x100); mem[60] = 9; quiet = 1; __writeeflags(__readeflags() & ~0x100));
    quiet = 0;
    TRY("with the trap flag", set(ME, AT(60), 0, 0, 0, on(0, 1, 0)); __writeeflags(__readeflags() | 0x100); mem[60] = 9; quiet = 1; __writeeflags(__readeflags() & ~0x100));
    quiet = 0;
    set(ME, 0, 0, 0, 0, 0);
    RemoveVectoredExceptionHandler(h);
    return 0;
}
