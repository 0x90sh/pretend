// libs: user32
// quiet
// ProcessInstrumentationCallback, which runs on the way back from every system call.
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG(NTAPI *Set)(HANDLE, ULONG, void *, ULONG);
typedef LONG(NTAPI *Yield)(void);

static HMODULE nt;
#ifdef _WIN64
static struct {
    unsigned char code[64];
    volatile LONG64 count;
    ULONG64 from[64];
} *page;

static const char *who(ULONG64 at) {
    static const char *names[] = {"KiUserExceptionDispatcher", "KiUserApcDispatcher", "KiUserCallbackDispatcher", "LdrInitializeThunk", "RtlUserThreadStart", "NtYieldExecution", "NtClose", "NtContinue", "NtContinueEx", "NtTestAlert", "NtDelayExecution", "ZwCallbackReturn", "NtRaiseException"};
    static char text[80];
    for (int i = 0; i < sizeof names / sizeof *names; i++) {
        ULONG64 a = (ULONG64)GetProcAddress(nt, names[i]);
        if (a && at >= a && at < a + 32) {
            sprintf(text, "%s+%d", names[i], (int)(at - a));
            return text;
        }
    }
    return "another";
}
static void CALLBACK queued(ULONG_PTR p) { ((volatile int *)p)[0]++; }
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) { return DefWindowProcA(w, m, a, b); }
static DWORD WINAPI other(void *p) { return 5; }

static void seen(const char *what) {
    LONG64 n = page->count;
    ULONG64 from[64];
    memcpy(from, page->from, sizeof from);
    page->count = 0;
    char last[80] = "";
    printf("%s:", what);
    for (LONG64 i = 0; i < n && i < 64; i++) {
        const char *w = who(from[i]);
        if (strcmp(w, "another") && strcmp(w, last))
            printf(" %s", w);
        strcpy(last, w);
    }
    puts("");
    page->count = 0;
}
#endif

int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    nt = GetModuleHandleA("ntdll");
    Set set = (Set)GetProcAddress(nt, "NtSetInformationProcess");
    Yield yield = (Yield)GetProcAddress(nt, "NtYieldExecution");
    struct {
        ULONG version, zero;
        void *at;
    } info = {0, 0, NULL};
    printf("sizes:");
    for (ULONG n = 0; n <= 24; n += 4)
        printf(" %08lx", set((HANDLE)-1, 40, &info, n));
    puts("");
    info.version = 1;
    printf("version 1: %08lx\n", set((HANDLE)-1, 40, &info, sizeof info));
    info.version = 0;
    info.zero = 1;
    printf("reserved: %08lx\n", set((HANDLE)-1, 40, &info, sizeof info));
    info.zero = 0;
#ifdef _WIN64
    page = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    // preserves rax and rcx, stores r10 in a ring of 64 entries and continues at r10
    static const unsigned char code[] = {
        0x50, 0x51,
        0xb8, 1, 0, 0, 0,
        0xf0, 0x48, 0x0f, 0xc1, 0x05, 0, 0, 0, 0,
        0x83, 0xe0, 63,
        0x48, 0x8d, 0x0d, 0, 0, 0, 0,
        0x4c, 0x89, 0x14, 0xc1,
        0x59, 0x58,
        0x41, 0xff, 0xe2};
    memcpy(page->code, code, sizeof code);
    *(int *)(page->code + 12) = (int)((char *)&page->count - (char *)(page->code + 16));
    *(int *)(page->code + 22) = (int)((char *)page->from - (char *)(page->code + 26));
    info.at = page->code;
    LONG s = set((HANDLE)-1, 40, &info, sizeof info);
    LONG64 n = page->count;
    printf("set %08lx, seen %d\n", s, (int)n);
    page->count = 0;
    yield();
    seen("yield");
    CloseHandle((HANDLE)0x7777770);
    seen("close");
    __try {
        *(volatile int *)8 = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    seen("fault");
    __try {
        RaiseException(0x1234, 0, 0, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    seen("raise");
    int hits[2] = {0};
    QueueUserAPC(queued, GetCurrentThread(), (ULONG_PTR)hits);
    SleepEx(0, TRUE);
    seen("apc");
    printf("%d\n", hits[0]);
    HANDLE t = CreateThread(NULL, 0, other, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    DWORD end = 0;
    GetExitCodeThread(t, &end);
    printf("thread %lu\n", end);
    seen("thread");
    WNDCLASSA c = {0};
    c.lpfnWndProc = proc;
    c.lpszClassName = "PdInstrument";
    RegisterClassA(&c);
    HWND w = CreateWindowA("PdInstrument", "", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    page->count = 0;
    SendMessageA(w, WM_USER, 0, 0);
    seen("own window");
    DestroyWindow(w);
    seen("destroyed");
    info.at = NULL;
    page->count = 0;
    s = set((HANDLE)-1, 40, &info, sizeof info);
    n = page->count;
    yield();
    printf("off %08lx, seen %d, then %d\n", s, (int)n, (int)(page->count - n));
#endif
    return 0;
}
