// Windows programs that exhaust one kind of resource each. Only for the emulator: nothing starts
// without the file C:\this-is-the-emulator, see run.sh.

#define _WIN32_WINNT 0x0a00
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma comment(lib, "ws2_32")
#pragma comment(lib, "user32")
#pragma comment(lib, "advapi32")

static char big[1 << 20];
static char **args;

static char *pages(size_t n) {
    return VirtualAlloc(0, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void touch(void) {
    for (;;) {
        char *p = pages(1 << 24);
        for (size_t i = 0; p && i < 1 << 24; i += 4096) p[i] = 1;
    }
}
static void reserve(void) {
    for (;;) VirtualAlloc(0, 1 << 16, MEM_RESERVE, PAGE_READWRITE);
}
static void heap(void) {
    for (int n = 1;; n = n % 5000 + 1) {
        char *p = HeapAlloc(GetProcessHeap(), 0, n);
        if (p) *p = 1;
    }
}
static void regions(void) {
    size_t n = 1ull << 32;
    DWORD old;
    char *p = VirtualAlloc(0, n, MEM_RESERVE, PAGE_READWRITE);
    for (int k = 0;; k++)
        for (size_t i = 0; i < n; i += 8192) {
            VirtualAlloc(p + i, 4096, MEM_COMMIT, PAGE_READWRITE);
            VirtualProtect(p + i, 4096, k & 1 ? PAGE_READONLY : PAGE_EXECUTE_READ, &old);
        }
}
static void sections(void) {
    for (;;) {
        HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 1 << 20, 0);
        char *p = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        for (int i = 0; p && i < 1 << 20; i += 4096) p[i] = 1;
        CloseHandle(h);
    }
}
static void views(void) {
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 4096, 0);
    for (;;) MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 0);
}
static void ask(void) {
    MEMORY_BASIC_INFORMATION b;
    for (;;)
        for (char *p = 0; VirtualQuery(p, &b, sizeof b); p = (char *)b.BaseAddress + b.RegionSize) {}
}

static DWORD WINAPI sleeper(void *p) {
    Sleep(INFINITE);
    return 0;
}
static DWORD WINAPI spinner(void *p) {
    for (;;) ++*(volatile int *)big;
}
static void threads(void) {
    for (;;) CreateThread(0, 0, sleeper, 0, 0, 0);
}
static void spinning(void) {
    for (int i = 0; i < 500; i++) CreateThread(0, 0, spinner, 0, 0, 0);
    spinner(0);
}
static void short_threads(void) {
    for (;;) CloseHandle(CreateThread(0, 0, (void *)GetTickCount, 0, 0, 0));
}
static void processes(void) {
    for (;;) {
        STARTUPINFOA s = {sizeof s};
        PROCESS_INFORMATION p;
        char line[600];
        sprintf(line, "\"%s\" processes", args[0]);
        CreateProcessA(0, line, 0, 0, 0, 0, 0, 0, &s, &p);
    }
}
static void events(void) {
    for (;;) CreateEventA(0, 0, 0, 0);
}
static void named(void) {
    for (int i = 0;; i++) {
        char n[300];
        sprintf(n, "%0200d", i);
        CreateMutexA(0, 0, n);
    }
}
static void duplicates(void) {
    HANDLE h = CreateEventA(0, 0, 0, 0), g, me = GetCurrentProcess();
    for (;;) DuplicateHandle(me, h, me, &g, 0, 0, DUPLICATE_SAME_ACCESS);
}
static void CALLBACK called(ULONG_PTR p) {}
static void calls_later(void) {
    HANDLE t = CreateThread(0, 0, spinner, 0, 0, 0);
    for (;;) QueueUserAPC(called, t, 1);
}
static void posts(void) {
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0);
    for (;;) PostQueuedCompletionStatus(p, 1, 2, 0);
}
static void messages(void) {
    for (;;) PostThreadMessageA(GetCurrentThreadId(), WM_USER, 1, 2);
}
static void atoms(void) {
    for (int i = 0;; i++) {
        char n[300];
        sprintf(n, "%0200d", i);
        GlobalAddAtomA(n);
    }
}
static void timers(void) {
    for (;;) {
        HANDLE t = CreateWaitableTimerA(0, 0, 0);
        LARGE_INTEGER d = {.QuadPart = -1};
        SetWaitableTimer(t, &d, 1, 0, 0, 0);
    }
}

static void output(void) {
    DWORD n;
    for (;;) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), big, sizeof big, &n, 0);
}
static void files_small(void) {
    char p[MAX_PATH], n[MAX_PATH + 20];
    DWORD k;
    GetTempPathA(sizeof p, p);
    for (int i = 0;; i++) {
        sprintf(n, "%sf%d", p, i);
        HANDLE f = CreateFileA(n, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
        WriteFile(f, "x", 1, &k, 0);
        CloseHandle(f);
    }
}
static void files_large(void) {
    char p[MAX_PATH], n[MAX_PATH + 20];
    GetTempPathA(sizeof p, p);
    for (int i = 0;; i++) {
        sprintf(n, "%sg%d", p, i);
        HANDLE f = CreateFileA(n, GENERIC_WRITE | GENERIC_READ, 0, 0, CREATE_ALWAYS, 0, 0);
        LARGE_INTEGER at = {.QuadPart = 1ll << 40};
        SetFilePointerEx(f, at, 0, FILE_BEGIN);
        SetEndOfFile(f);
        DWORD k;
        WriteFile(f, "x", 1, &k, 0);
        HANDLE h = CreateFileMappingA(f, 0, PAGE_WRITECOPY, 0, 0, 0);
        MapViewOfFile(h, FILE_MAP_COPY, 0, 0, 1 << 20);
    }
}
static void holes(void) {
    char p[MAX_PATH], n[MAX_PATH + 20];
    GetTempPathA(sizeof p, p);
    for (int i = 0;; i++) {
        sprintf(n, "%sh%d", p, i);
        HANDLE f = CreateFileA(n, GENERIC_WRITE | GENERIC_READ, 0, 0, CREATE_ALWAYS, 0, 0);
        LARGE_INTEGER at = {.QuadPart = i % 2 ? 1ll << 30 : 100ll << 30};
        DWORD k;
        SetFilePointerEx(f, at, 0, FILE_BEGIN);
        WriteFile(f, "x", 1, &k, 0);
        HANDLE h = CreateFileMappingA(f, 0, i % 4 < 2 ? PAGE_READWRITE : PAGE_WRITECOPY, 0, 0, 0);
        char *q = MapViewOfFile(h, i % 4 < 2 ? FILE_MAP_WRITE : FILE_MAP_COPY, 0, 0, 0);
        if (q) q[0] = 1, q[at.QuadPart / 2] = q[at.QuadPart];
        CloseHandle(f);
    }
}
static void images(void) {
    char p[MAX_PATH], n[MAX_PATH + 20];
    static struct {
        IMAGE_DOS_HEADER dos;
        IMAGE_NT_HEADERS64 nt;
        IMAGE_SECTION_HEADER s[2];
        char room[1024 - sizeof(IMAGE_DOS_HEADER) - sizeof(IMAGE_NT_HEADERS64) - 2 * sizeof(IMAGE_SECTION_HEADER)];
        DWORD fix[128];
    } f;
    GetTempPathA(sizeof p, p);
    for (int i = 0;; i++) {
        DWORD size = i % 2 ? 0x1000000 : 0x70000000, k;
        f.dos.e_magic = 0x5a4d, f.dos.e_lfanew = sizeof f.dos;
        f.nt.Signature = 0x4550;
        f.nt.FileHeader = (IMAGE_FILE_HEADER){.Machine = 0x8664, .NumberOfSections = 2, .SizeOfOptionalHeader = sizeof f.nt.OptionalHeader, .Characteristics = 0x2022};
        f.nt.OptionalHeader = (IMAGE_OPTIONAL_HEADER64){.Magic = 0x20b, .ImageBase = 0x10000, .SectionAlignment = 4096, .FileAlignment = 512, .MajorOperatingSystemVersion = 6,
            .MajorSubsystemVersion = 6, .SizeOfImage = size + 0x3000, .SizeOfHeaders = 1024, .Subsystem = 3, .DllCharacteristics = 0x160, .NumberOfRvaAndSizes = 16};
        f.nt.OptionalHeader.DataDirectory[5] = (IMAGE_DATA_DIRECTORY){0x1000, 12};
        f.s[0] = (IMAGE_SECTION_HEADER){.Name = "a", .Misc.VirtualSize = 0x1000, .VirtualAddress = 0x1000, .SizeOfRawData = 512, .PointerToRawData = 1024, .Characteristics = 0x40000040};
        f.s[1] = (IMAGE_SECTION_HEADER){.Name = "b", .Misc.VirtualSize = size + 0x1000, .VirtualAddress = 0x2000, .Characteristics = 0xc0000080};
        f.fix[0] = size + 0x2000, f.fix[1] = 12, f.fix[2] = 0xa010;
        sprintf(n, "%si%d.dll", p, i);
        HANDLE h = CreateFileA(n, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
        WriteFile(h, &f, sizeof f, &k, 0);
        CloseHandle(h);
        char *m = (char *)LoadLibraryExA(n, 0, DONT_RESOLVE_DLL_REFERENCES);
        if (m) m[size + 0x2100] = 1, FreeLibrary((HMODULE)m);
    }
}
static void waiting_writes(void) {
    char *p = pages(1 << 30), n[64];
    DWORD k;
    for (int i = 0;; i++) {
        sprintf(n, "\\\\.\\pipe\\bomb%d", i);
        HANDLE a = CreateNamedPipeA(n, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, 0);
        CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
        for (int j = 0; j < 4; j++) WriteFile(a, p, 1 << 30, &k, calloc(1, sizeof(OVERLAPPED)));
    }
}
static void waiting_sends(void) {
    char *p = pages(1 << 30);
    WSADATA d;
    WSAStartup(0x202, &d);
    struct sockaddr_in a = {AF_INET, htons(4000)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a);
    listen(l, 0x7fffffff);
    for (;;) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        connect(s, (void *)&a, sizeof a);
        accept(l, 0, 0);
        for (int j = 0; j < 4; j++) {
            WSABUF b = {1 << 28, p};
            DWORD k;
            WSASend(s, &b, 1, &k, 0, calloc(1, sizeof(WSAOVERLAPPED)), 0);
        }
    }
}
static void folders(void) {
    char n[MAX_PATH];
    GetTempPathA(sizeof n, n);
    SetCurrentDirectoryA(n);
    for (int i = 0;; i++) {
        sprintf(n, "d%d", i);
        CreateDirectoryA(n, 0);
        if (i % 3 == 0) SetCurrentDirectoryA(n);
    }
}
static void pipes(void) {
    HANDLE r, w;
    DWORD k;
    for (;;)
        if (CreatePipe(&r, &w, 0, 1 << 20)) WriteFile(w, big, 1 << 20, &k, 0);
}
static void registry(void) {
    HKEY k;
    char n[40];
    RegCreateKeyA(HKEY_CURRENT_USER, "bomb", &k);
    for (int i = 0;; i++) {
        HKEY s;
        sprintf(n, "%d", i);
        RegSetValueExA(k, n, 0, REG_BINARY, (BYTE *)big, 1000);
        if (!RegCreateKeyA(k, n, &s) && i % 100 == 0) k = s;
    }
}
static void sockets(void) {
    WSADATA d;
    WSAStartup(0x202, &d);
    struct sockaddr_in a = {AF_INET, htons(4000)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a);
    listen(l, 0x7fffffff);
    for (;;) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0), t;
        u_long on = 1;
        connect(s, (void *)&a, sizeof a);
        ioctlsocket(s, FIONBIO, &on);
        t = accept(l, 0, 0);
        while (send(s, big, sizeof big, 0) > 0) {}
    }
}

static LONG CALLBACK again(EXCEPTION_POINTERS *e) {
    RaiseException(1, 0, 0, 0);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK stay(EXCEPTION_POINTERS *e) {
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void nested(void) {
    AddVectoredExceptionHandler(1, again);
    RaiseException(1, 0, 0, 0);
}
static void faults(void) {
    AddVectoredExceptionHandler(1, stay);
    *(volatile int *)8 = 1;
}
static void handlers(void) {
    for (;;) AddVectoredExceptionHandler(1, stay);
}
static int down(volatile int *p) {
    volatile int a[100] = {0};
    return down(a) + *p;
}
static void recursion(void) {
    down((int *)big);
}
static void recursion_caught(void) {
    AddVectoredExceptionHandler(1, stay);
    down((int *)big);
}
static void rewriting(void) {
    char *p = VirtualAlloc(0, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    for (int i = 0;; i++) {
        memcpy(p, "\xb8\0\0\0\0\xc3", 6);
        memcpy(p + 1, &i, 4);
        ((int (*)(void))p)();
    }
}
static void libraries(void) {
    for (;;) {
        HMODULE h = LoadLibraryA("version.dll");
        GetProcAddress(h, "VerQueryValueA");
        FreeLibrary(h);
    }
}

static void giant(void) {
    char *p = VirtualAlloc(0, 1ull << 40, MEM_RESERVE, PAGE_READWRITE), n[MAX_PATH];
    DWORD k;
    VirtualAlloc(p, 1ull << 30, MEM_COMMIT, PAGE_READWRITE);
    GetTempPathA(sizeof n, n);
    strcat(n, "giant");
    HANDLE f = CreateFileA(n, GENERIC_WRITE | GENERIC_READ, 0, 0, CREATE_ALWAYS, 0, 0);
    for (;;) {
        SetFilePointer(f, 0, 0, FILE_BEGIN);
        WriteFile(f, p, 0xffffffff, &k, 0);
        WriteFile(f, p, 1 << 30, &k, 0);
        SetFilePointer(f, 0, 0, FILE_BEGIN);
        ReadFile(f, p, 0xffffffff, &k, 0);
        ReadFile(f, p, 1 << 30, &k, 0);
        SIZE_T d;
        ReadProcessMemory(GetCurrentProcess(), p, p + (1 << 29), 1 << 29, &d);
        FlushInstructionCache(GetCurrentProcess(), p, 1ull << 40);
        VirtualLock(p, 1ull << 30);
        PrefetchVirtualMemory(GetCurrentProcess(), 1ull << 40, (void *)p, 0);
    }
}
/// `syscall` with the number in the first argument and twelve arguments from the second.
static const char code[] = "\x56\x57\x48\x81\xec\x88\x00\x00\x00\x49\x89\xd3\x89\xc8\xb9\x04\x00\x00\x00\x49\x8b\x14\xcb\x48\x89\x54\xcc\x08\xff\xc1\x83\xf9\x0c\x72\xf0\x4d\x8b\x13\x49\x8b\x53\x08\x4d\x8b\x43\x10\x4d\x8b\x4b\x18\x0f\x05\x48\x81\xc4\x88\x00\x00\x00\x5f\x5e\xc3";
static void giant_calls(void) {
    char *p = pages(1 << 28), *run = VirtualAlloc(0, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memcpy(run, code, sizeof code);
    long long (*kernel)(long long, long long *) = (void *)run;
    long long v[] = {(long long)p, 1ll << 40, -1, -2, 0, 1ll << 31, 1ll << 46, 0x7fffffffffff0000, 4096, (long long)p + 4096, 1, 0x3000};
    unsigned r = args[2] ? atoi(args[2]) : 1;
    for (int i = 0;; i++) {
        long long a[12];
        int c = i % 0x1f0, skip = 0;
        for (char **s = args + 3; args[2] && *s; s++) skip |= atoi(*s) == c;
        for (int k = 0; k < 12; k++) a[k] = v[(r = r * 1103515245 + 12345) / 65536 % 12];
        if (!skip) kernel(c, a);
    }
}

#define B(f) {#f, f}
static const struct {
    const char *name;
    void (*f)(void);
} all[] = {
    B(touch), B(reserve), B(heap), B(regions), B(sections), B(views), B(ask),
    B(threads), B(spinning), B(short_threads), B(processes), B(events), B(named), B(duplicates), B(calls_later), B(posts), B(messages), B(atoms), B(timers),
    B(output), B(files_small), B(files_large), B(holes), B(images), B(folders), B(pipes), B(registry), B(sockets), B(waiting_writes), B(waiting_sends),
    B(nested), B(faults), B(handlers), B(recursion), B(recursion_caught), B(rewriting), B(libraries),
    B(giant),
};

int main(int n, char **a) {
    args = a;
    if (GetFileAttributesA("C:\\this-is-the-emulator") == INVALID_FILE_ATTRIBUTES) {
        puts("these programs are only for the emulator");
        return 1;
    }
    if (n > 1 && !strcmp(a[1], "giant_calls")) giant_calls();
    for (unsigned i = 0; n > 1 && i < sizeof all / sizeof *all; i++)
        if (!strcmp(a[1], all[i].name)) all[i].f();
}
