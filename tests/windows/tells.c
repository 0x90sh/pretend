// The checks by which programs detect a debugger or a virtual machine. `show` also prints the
// values, which differ between machines.
// libs: user32 advapi32 iphlpapi
#include <winsock2.h>
#include <windows.h>
#include <intrin.h>
#include <iphlpapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <tlhelp32.h>

typedef unsigned long long U;
typedef LONG(NTAPI *One)(ULONG_PTR);
typedef LONG(NTAPI *Two)(ULONG_PTR, ULONG_PTR);
typedef LONG(NTAPI *Four)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef LONG(NTAPI *Five)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
static int show;
static void *nt(const char *n) {
    return (void *)GetProcAddress(GetModuleHandleA("ntdll"), n);
}
static void is(const char *what, int good) {
    printf("%-52s %s\n", what, good ? "ok" : "GIVES IT AWAY");
}
static void number(const char *f, ...) {
    va_list a;
    va_start(a, f);
    if (show) printf("    "), vprintf(f, a);
    va_end(a);
}
static int smaller(const void *a, const void *b) {
    U x = *(U *)a, y = *(U *)b;
    return x < y ? -1 : x > y;
}

static struct { DWORD code; ULONG_PTR ip, at, n, info0; DWORD dr6; int count; } seen;
static ULONG_PTR go_on;
static LONG CALLBACK veh(EXCEPTION_POINTERS *x) {
    CONTEXT *c = x->ContextRecord;
    if (!go_on) return EXCEPTION_CONTINUE_SEARCH;
    if (!seen.count++) {
        seen.code = x->ExceptionRecord->ExceptionCode;
        seen.at = (ULONG_PTR)x->ExceptionRecord->ExceptionAddress;
        seen.n = x->ExceptionRecord->NumberParameters;
        seen.info0 = seen.n ? x->ExceptionRecord->ExceptionInformation[0] : 0;
        seen.dr6 = (DWORD)c->Dr6;
#ifdef _WIN64
        seen.ip = c->Rip;
#else
        seen.ip = c->Eip;
#endif
    }
    c->EFlags &= ~0x100;
#ifdef _WIN64
    c->Rip = go_on;
#else
    c->Eip = go_on;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static unsigned char *room;
static void bytes(const char *name, const char *b, int n) {
    memset(room, 0x90, 64);
    memcpy(room, b, n);
    room[60] = 0xc3;
    memset(&seen, 0, sizeof seen);
    go_on = (ULONG_PTR)room + 60;
    ((void (*)(void))room)();
    go_on = 0;
    if (seen.count)
        printf("%-14s %08lx at %d, goes on at %d, %d values, first %lx\n", name, seen.code, (int)(seen.at - (ULONG_PTR)room), (int)(seen.ip - (ULONG_PTR)room), (int)seen.n,
               seen.code == STATUS_ACCESS_VIOLATION ? (long)seen.info0 : 0);
    else
        printf("%-14s nothing\n", name);
}
#define BYTES(name, b) bytes(name, b, sizeof(b) - 1)

static U cost[2001];
#define COST(...) do { \
    for (int i = 0; i < 2001; i++) { _mm_lfence(); U a = __rdtsc(); _mm_lfence(); __VA_ARGS__; _mm_lfence(); U b = __rdtsc(); cost[i] = b - a; } \
    qsort(cost, 2001, 8, smaller); } while (0)
static void times(void) {
    int r[4];
    COST((void)0);
    U nothing = cost[1000];
    number("nothing %llu to %llu cycles\n", cost[0], cost[1800]);
    is("time stamps have a price", nothing > 5 && nothing < 400);
    COST(__cpuid(r, 0));
    number("cpuid %llu, %llu, %llu cycles\n", cost[0], cost[1000], cost[1800]);
    is("cpuid costs more than nothing", cost[1000] > nothing + 30);
    is("cpuid is not very slow", cost[1000] < 5000);
    is("and does not always cost the same", cost[1800] != cost[0]);
    One close = nt("NtClose");
    COST(close(0));
    number("a system call %llu, %llu cycles\n", cost[0], cost[1000]);
    is("a system call costs more than a function", cost[1000] > nothing + 60 && cost[1000] < 40000);
    room[0] = 0xcc, room[60] = 0xc3;
    COST(go_on = (ULONG_PTR)room + 60; ((void (*)(void))room)());
    go_on = 0;
    number("an exception %llu, %llu cycles\n", cost[0], cost[1000]);
    is("an exception costs much more", cost[1000] > nothing + 1000 && cost[1000] < 1000000);

    LARGE_INTEGER f, q0, q1;
    QueryPerformanceFrequency(&f);
    for (int way = 0; way < 3; way++) {
        FILETIME s0, s1, no, u0, u1;
        Sleep(1);
        GetThreadTimes(GetCurrentThread(), &no, &no, &no, &u0);
        U k0 = GetTickCount64();
        GetSystemTimePreciseAsFileTime(&s0);
        QueryPerformanceCounter(&q0);
        U t0 = __rdtsc();
        if (way == 0) Sleep(300);
        if (way == 1) for (volatile int i = 0; i < 30000000; i++);
        if (way == 2) for (int i = 0; i < 300000; i++) __cpuid(r, 1);
        U t1 = __rdtsc();
        QueryPerformanceCounter(&q1);
        GetSystemTimePreciseAsFileTime(&s1);
        U k1 = GetTickCount64();
        GetThreadTimes(GetCurrentThread(), &no, &no, &no, &u1);
        double ms = (q1.QuadPart - q0.QuadPart) * 1000.0 / f.QuadPart;
        double sys = (*(U *)&s1 - *(U *)&s0) / 10000.0;
        double ghz = (t1 - t0) / ms / 1e6;
        number("%.2f ms, system time %.2f, ticks %llu, %.3f GHz\n", ms, sys, k1 - k0, ghz);
        const char *names[] = {"clocks agree over a sleep", "clocks agree over a loop", "clocks agree over many cpuid"};
        is(names[way], abs((int)(sys - ms)) <= 2 && abs((int)(k1 - k0) - (int)ms) <= 34 && ghz > 1 && ghz < 7);
        double ran = (*(U *)&u1 - *(U *)&u0) / 10000.0;
        if (way == 0) is("a sleep takes its time", ms > 295 && ms < 400), is("and nothing of the processor", ran < 50);
        else is("work takes some of it", ran > ms / 4 - 32 && ran < ms + 32);
    }
}

static int key_text(HKEY root, const char *key, const char *name, char *out, DWORD n) {
    DWORD kind;
    memset(out, 0, n--);
    return RegGetValueA(root, key, name, RRF_RT_ANY, &kind, out, &n) == 0;
}
static void processor(void) {
    int r[4], top[4], x[4];
    char brand[49] = {0}, text[256], id[256];
    __cpuid(r, 0);
    int highest = r[0];
    int intel = r[1] == 'uneG';
    __cpuidex(top, highest, 0);
    __cpuidex(x, 0x40000000, 0);
    __cpuid(r, 1);
    int sign = r[0], virt = r[2] < 0;
    char *v = (char *)&x[1];
    number("highest leaf %x, signature %x, hypervisor bit %d, leaf 40000000 %x %.12s\n", highest, sign, virt, x[0], v);
    is("hypervisor bit and leaf belong together", virt ? (unsigned)x[0] >= 0x40000000 : !intel ? !x[0] : !memcmp(x, top, 16));
    int far1[4];
    __cpuidex(far1, 0x3fffffff, 0);
    is("unknown leaves are like the highest", virt || !intel || !memcmp(far1, top, 16));
    for (int i = 0; i < 3; i++) __cpuid((int *)(brand + 16 * i), 0x80000002 + i);
    number("%s\n", brand);

    SYSTEM_INFO s;
    GetNativeSystemInfo(&s);
    DWORD n = s.dwNumberOfProcessors, keys = 0;
    HKEY k;
    RegOpenKeyA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor", &k);
    RegQueryInfoKeyA(k, 0, 0, 0, &keys, 0, 0, 0, 0, 0, 0, 0);
    RegCloseKey(k);
    const char *zero = "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
    key_text(HKEY_LOCAL_MACHINE, zero, "ProcessorNameString", text, sizeof text);
    is("the registry knows the same name", !strncmp(text, brand, strlen(text)) && strlen(text) > 10);
    int family = sign >> 8 & 15, model = (sign >> 4 & 15) | (sign >> 12 & 0xf0);
    if (family == 15) family += sign >> 20 & 255;
    char want[256];
    sprintf(want, "Family %d Model %d Stepping %d", family, model, sign & 15);
    key_text(HKEY_LOCAL_MACHINE, zero, "Identifier", text, sizeof text);
    GetEnvironmentVariableA("PROCESSOR_IDENTIFIER", id, sizeof id);
    number("%s | %s\n", text, id);
    is("family, model and stepping are the same everywhere", strstr(text, want) && strstr(id, want));
    is("so is its level and revision", s.wProcessorLevel == family && s.wProcessorRevision == (model << 8 | sign & 15));
    GetEnvironmentVariableA("NUMBER_OF_PROCESSORS", id, sizeof id);
    __cpuidex(x, 0xb, 1);
    int smt[4];
    __cpuidex(smt, 0xb, 0);
    number("processors: %lu, registry %lu, environment %s, cpuid %d with %d in each core\n", n, keys, id, x[1] & 0xffff, smt[1] & 0xffff);
    is("the count is the same everywhere", n == keys && n == (DWORD)atoi(id) && (!intel || n == (DWORD)(x[1] & 0xffff)));
    is("there are at least 2", n >= 2);

    DWORD len = 0, cores = 0, logical = 0, caches = 0, l3 = 0, wide = 0;
    GetLogicalProcessorInformation(0, &len);
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION *p = malloc(len);
    GetLogicalProcessorInformation(p, &len);
    for (DWORD i = 0; i < len / sizeof *p; i++) {
        int many = (int)__popcnt((unsigned)p[i].ProcessorMask) + (sizeof(ULONG_PTR) == 8 ? (int)__popcnt((unsigned)((U)p[i].ProcessorMask >> 32)) : 0);
        if (p[i].Relationship == RelationProcessorCore) cores++, logical += many, wide = many > (int)wide ? many : wide;
        if (p[i].Relationship == RelationCache) caches++, l3 = p[i].Cache.Level == 3 ? p[i].Cache.Size : l3;
    }
    number("%lu cores with %lu, %lu caches, the last %lu KB\n", cores, logical, caches, l3 >> 10);
    is("cores and their threads make the count", logical == n);
    is("threads in a core are the same in cpuid", !intel || wide == (DWORD)(smt[1] & 0xffff));
    struct { const char *name; int cores, threads; } known[] = {{"i9-12900K", 16, 24}, {"i7-12700K", 12, 20}, {"i5-12600K", 10, 16}, {"i5-12500", 6, 12}, {"i5-12400", 6, 12},
        {"i3-12100", 4, 8}, {"i5-10400", 6, 12}, {"i5-10500", 6, 12}, {"i3-10100", 4, 8}, {"i7-10700", 8, 16}, {"i5-9400", 6, 6}, {"i7-9700", 8, 8}, {"i5-8400", 6, 6},
        {"i7-8700", 6, 12}, {"i5-7500", 4, 4}, {"i5-6500", 4, 4}, {"i7-6700", 4, 8}, {"i5-4570", 4, 4}, {"G7400", 2, 4}};
    int fits = 1;
    for (int i = 0; i < sizeof known / sizeof *known; i++)
        if (strstr(brand, known[i].name)) fits = known[i].cores == (int)cores && known[i].threads == (int)n;
    is("the name fits the count", fits);
    int c3[4], ways, size = 0;
    for (int i = 0; i < 6; i++) {
        __cpuidex(c3, 4, i);
        if ((c3[0] >> 5 & 7) == 3) ways = c3[1] >> 22 & 1023, size = (ways + 1) * ((c3[1] >> 12 & 1023) + 1) * ((c3[1] & 4095) + 1) * (c3[2] + 1);
    }
    is("the last cache has the same size in cpuid", !intel || size == (int)l3);
    DWORD mhz = 0, four = 4;
    RegGetValueA(HKEY_LOCAL_MACHINE, zero, "~MHz", RRF_RT_DWORD, 0, &mhz, &four);
    LARGE_INTEGER f, q0, q1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&q0);
    U t0 = __rdtsc();
    Sleep(200);
    QueryPerformanceCounter(&q1);
    double real = (__rdtsc() - t0) / ((q1.QuadPart - q0.QuadPart) * 1e6 / f.QuadPart);
    __cpuid(x, 0x15);
    double says = highest >= 0x15 && x[0] && x[2] ? (double)x[2] * x[1] / x[0] / 1e6 : 0;
    __cpuid(x, 0x16);
    number("%lu MHz in the registry, measured %.0f, cpuid says %.0f and %d to %d\n", mhz, real, says, x[0], x[1]);
    is("the speed is that of the counter", abs((int)(real - mhz)) < 60 && (!says || abs((int)(says - real)) < 60));
    is("and near the base speed", !intel || highest < 0x16 || !x[0] || abs((int)(x[0] & 0xffff) - (int)mhz) < 60);
    __cpuid(r, 1);
    U on = r[2] & 1 << 27 ? _xgetbv(0) : 0;
    is("avx is on when it is told", !(r[2] & 1 << 28) || (on & 6) == 6);
    unsigned aux;
    __rdtscp(&aux);
    is("rdtscp names a processor that is there", (aux & 0xfff) < n && GetCurrentProcessorNumber() < n);
}

static LONG CALLBACK first(EXCEPTION_POINTERS *x) {
    CONTEXT *c = x->ContextRecord;
    if (x->ExceptionRecord->ExceptionCode == STATUS_SINGLE_STEP) {
        seen.count++, seen.dr6 = (DWORD)c->Dr6;
        c->Dr7 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void debugger(void) {
#ifdef _WIN64
    char *peb = (char *)__readgsqword(0x60), *heap = *(char **)(peb + 0x30);
    DWORD flag = *(DWORD *)(peb + 0xbc), hf = *(DWORD *)(heap + 0x70), hff = *(DWORD *)(heap + 0x74);
#else
    char *peb = (char *)__readfsdword(0x30), *heap = *(char **)(peb + 0x18);
    DWORD flag = *(DWORD *)(peb + 0x68), hf = *(DWORD *)(heap + 0x40), hff = *(DWORD *)(heap + 0x44);
#endif
    printf("peb: debugged %d, global flag %lx, heap flags %lx, forced %lx\n", peb[2], flag, hf, hff);
    unsigned char *shared = (unsigned char *)0x7ffe0000;
    printf("kernel debugger %d, safe mode %d\n", shared[0x2d4], shared[0x2ec]);
    Five process = nt("NtQueryInformationProcess"), thread = nt("NtQueryInformationThread");
    Four hide = nt("NtSetInformationThread");
    ULONG_PTR v = 77;
    ULONG len = 0;
    LONG s = process(-1, 7, (ULONG_PTR)&v, sizeof v, (ULONG_PTR)&len);
    printf("debug port %lx %Ix %lu\n", s, v, len);
    HANDLE h = (HANDLE)77;
    s = process(-1, 0x1e, (ULONG_PTR)&h, sizeof h, (ULONG_PTR)&len);
    printf("debug object %lx %p %lu\n", s, h, len);
    ULONG_PTR both = 0;
    s = process(-1, 0x1e, (ULONG_PTR)&both, sizeof both, (ULONG_PTR)&both);
    printf("the same with both in one place %lx %Ix\n", s, both);
    DWORD f = 77;
    s = process(-1, 0x1f, (ULONG_PTR)&f, 4, (ULONG_PTR)&len);
    printf("debug flags %lx %lx %lu\n", s, f, len);
    BOOL b = 7;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &b);
    printf("asked %d %d\n", IsDebuggerPresent(), b);
    printf("wrong size to hide %lx, right %lx", hide(-2, 17, (ULONG_PTR)&b, 1), hide(-2, 17, 0, 0));
    printf(", wrong thread %lx", hide(0xffff0, 17, 0, 0));
    char hidden = 7;
    s = thread(-2, 17, (ULONG_PTR)&hidden, 1, 0);
    printf(", asked %lx %d\n", s, hidden);
    char kd[8] = {7, 7, 7, 7};
    s = ((Four)nt("NtQuerySystemInformation"))(0x23, (ULONG_PTR)kd, 2, (ULONG_PTR)&len);
    printf("system says %lx %d %d %lu\n", s, kd[0], kd[1], len);
    SetLastError(4711);
    OutputDebugStringA("nobody hears this");
    printf("last error after a debug text %lu\n", GetLastError());
    __try {
        printf("closing nonsense %d", CloseHandle((HANDLE)0x12345678));
        printf(" %lu\n", GetLastError());
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf(" raised %lx\n", GetExceptionCode());
    }
    HANDLE e = CreateEventA(0, 0, 0, 0);
    SetHandleInformation(e, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    __try {
        printf("closing a protected handle %d", CloseHandle(e));
        printf(" %lu\n", GetLastError());
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf(" raised %lx\n", GetExceptionCode());
    }
    ULONG_PTR obj = 0;
    s = ((Four)nt("NtCreateDebugObject"))((ULONG_PTR)&obj, 0x1f000f, 0, 0);
    printf("a debug object of its own %lx, taking it off %lx\n", s, ((Two)nt("NtRemoveProcessDebug"))(-1, obj));
    printf("a window of a debugger: %d\n", FindWindowA("OLLYDBG", 0) || FindWindowA("WinDbgFrameClass", 0) || FindWindowA("ID", 0));

    CONTEXT c = {0};
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    GetThreadContext(GetCurrentThread(), &c);
    printf("debug registers %d %d %d %d\n", c.Dr0 != 0, c.Dr1 != 0, c.Dr2 != 0, c.Dr3 != 0);
    static volatile int place;
    void *v1 = AddVectoredExceptionHandler(1, first);
    c.Dr0 = (ULONG_PTR)&place, c.Dr7 = 1 | 0xd << 16;
    memset(&seen, 0, sizeof seen);
    SetThreadContext(GetCurrentThread(), &c);
    place = 5;
    place = 6;
    printf("a breakpoint on data stops %d times, dr6 %lx\n", seen.count, seen.dr6);
    RemoveVectoredExceptionHandler(v1);
}

static void names(void) {
    static const char *devices[] = {"VBoxGuest", "VBoxMiniRdrDN", "VBoxTrayIPC", "HGFS", "SICE", "NTICE", "SIWVID", "TRW2000", "prl_pv", "prl_tg", "qemu-ga", "PROCEXP152", "cuckoo", "SbieApi"};
    static const char *drivers[] = {"VBoxGuest", "VBoxMouse", "VBoxSF", "VBoxVideo", "vmhgfs", "vmmouse", "vm3dmp", "vioscsi", "viostor", "netkvm", "balloon", "prl_fs", "xenevtchn", "SbieDrv", "npf"};
    static const char *keys[] = {"SOFTWARE\\VMware, Inc.\\VMware Tools", "SOFTWARE\\Oracle\\VirtualBox Guest Additions", "SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters",
        "HARDWARE\\ACPI\\DSDT\\VBOX__", "HARDWARE\\ACPI\\DSDT\\BOCHS_", "HARDWARE\\ACPI\\FADT\\VBOX__", "HARDWARE\\ACPI\\RSDT\\VBOX__", "SOFTWARE\\Wine", "SOFTWARE\\Classes\\Folder\\shell\\sandbox"};
    static const char *libs[] = {"sbiedll", "dbghelp", "api_log", "dir_watch", "pstorec", "vmcheck", "wpespy", "cmdvrt32", "cuckoomon", "snxhk"};
    static const char *marks[] = {"VBOX", "VIRTUAL", "VMWARE", "QEMU", "BOCHS", "PARALLELS", "XEN", "KVM", "INNOTEK", "SEABIOS", "OVMF", "EDK II"};
    char p[300], text[512];
    int found = 0;
    for (int i = 0; i < sizeof devices / sizeof *devices; i++) {
        sprintf(p, "\\\\.\\%s", devices[i]);
        HANDLE h = CreateFileA(p, GENERIC_READ, 3, 0, OPEN_EXISTING, 0, 0);
        if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_NOT_FOUND) found++, number("%s %lu\n", devices[i], GetLastError());
    }
    is("no device of a machine or a debugger", !found);
    found = 0;
    for (int i = 0; i < sizeof drivers / sizeof *drivers; i++) {
        sprintf(p, "%s\\drivers\\%s.sys", getenv("SystemRoot"), drivers[i]);
        if (GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES) found++, number("%s\n", p);
    }
    is("no driver of one", !found);
    found = 0;
    for (int i = 0; i < sizeof keys / sizeof *keys; i++) {
        HKEY k;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, keys[i], 0, KEY_READ | KEY_WOW64_64KEY, &k)) found++, number("%s\n", keys[i]), RegCloseKey(k);
    }
    is("no key of one", !found);
    found = 0;
    for (int i = 0; i < sizeof libs / sizeof *libs; i++)
        if (GetModuleHandleA(libs[i])) found++, number("%s\n", libs[i]);
    is("no library of a sandbox", !found);
    static const char *places[][2] = {{"HARDWARE\\DESCRIPTION\\System", "SystemBiosVersion"}, {"HARDWARE\\DESCRIPTION\\System", "VideoBiosVersion"},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer"}, {"HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName"}, {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor"},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct"}, {"SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum", "0"}, {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", "SystemProductName"}};
    found = 0;
    for (int i = 0; i < sizeof places / sizeof *places; i++) {
        if (!key_text(HKEY_LOCAL_MACHINE, places[i][0], places[i][1], text, sizeof text)) continue;
        number("%s: %s\n", places[i][1], text);
        _strupr(text);
        for (int j = 0; j < sizeof marks / sizeof *marks; j++) found += strstr(text, marks[j]) != 0;
    }
    is("no such name in the firmware and the disk", !found);
    DWORD n = GetSystemFirmwareTable('RSMB', 0, 0, 0);
    char *t = calloc(n + 1, 1);
    GetSystemFirmwareTable('RSMB', 0, t, n);
    found = 0;
    for (DWORD i = 8; i + 9 < n; i++)
        for (int j = 0; j < sizeof marks / sizeof *marks; j++)
            if (j != 1 && !_strnicmp(t + i, marks[j], strlen(marks[j])) && strlen(marks[j]) > 3) found++, number("table: %s\n", t + i);
    is("no such name in its tables", n > 200 && !found);

    static const char *prefix[] = {"\x08\x00\x27", "\x00\x0c\x29", "\x00\x50\x56", "\x00\x05\x69", "\x00\x1c\x42", "\x52\x54\x00", "\x00\x16\x3e"};
    ULONG size = 0;
    GetAdaptersInfo(0, &size);
    IP_ADAPTER_INFO *a = calloc(size + 1, 1), *x;
    found = 0;
    int cards = 0;
    if (!GetAdaptersInfo(a, &size))
        for (x = a; x; x = x->Next) {
            cards++;
            for (int j = 0; j < 7; j++) found += !memcmp(x->Address, prefix[j], 3);
            number("%s, %02x-%02x-%02x\n", x->Description, x->Address[0], x->Address[1], x->Address[2]);
        }
    is("a network card that is not of a machine", cards > found);
}

static void person(void) {
    static const char *known[] = {"sandbox", "virus", "malware", "maltest", "test user", "currentuser", "sample", "cuckoo", "analysis", "honey", "john doe", "vmware", "tequilaboomboom", "wdagutilityaccount", "abby", "emily"};
    char user[256], pc[256], both[600];
    DWORD n = sizeof user;
    GetUserNameA(user, &n);
    n = sizeof pc;
    GetComputerNameA(pc, &n);
    sprintf(both, "%s %s", user, pc);
    number("%s\n", both);
    _strlwr(both);
    int bad = 0;
    for (int i = 0; i < sizeof known / sizeof *known; i++) bad += strstr(both, known[i]) != 0;
    is("user and computer have ordinary names", !bad);
    char e1[256], e2[256];
    GetEnvironmentVariableA("USERNAME", e1, 256);
    GetEnvironmentVariableA("COMPUTERNAME", e2, 256);
    is("the environment has the same names", !_stricmp(e1, user) && !_stricmp(e2, pc));
    MEMORYSTATUSEX m = {sizeof m};
    GlobalMemoryStatusEx(&m);
    ULARGE_INTEGER avail, total;
    GetDiskFreeSpaceExA("C:\\", &avail, &total, 0);
    number("%llu MB memory, %llu GB disk, on for %llu minutes\n", m.ullTotalPhys >> 20, total.QuadPart >> 30, GetTickCount64() / 60000);
    is("at least 4 GB of memory", m.ullTotalPhys >> 20 > 3500);
    is("at least 80 GB of disk", total.QuadPart >> 30 >= 80);
    is("on for more than ten minutes", GetTickCount64() > 600000);
    is("a screen of an ordinary size", GetSystemMetrics(SM_CXSCREEN) >= 1024);
    is("a mouse", GetSystemMetrics(SM_MOUSEPRESENT) != 0);
    char path[MAX_PATH];
    GetModuleFileNameA(0, path, MAX_PATH);
    _strlwr(path);
    is("the file has kept its name", strstr(path, "tells") && !strstr(path, "sample"));

    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 p = {sizeof p};
    DWORD me = GetCurrentProcessId(), parent = 0, count = 0, there = 0, watcher = 0;
    static const char *tools[] = {"vboxservice.exe", "vboxtray.exe", "vmtoolsd.exe", "vmwaretray.exe", "wireshark.exe", "procmon.exe", "procexp.exe", "ollydbg.exe", "x64dbg.exe", "x32dbg.exe", "fiddler.exe", "sandboxie", "qemu-ga.exe", "xenservice.exe"};
    for (BOOL b = Process32First(s, &p); b; b = Process32Next(s, &p))
        if (p.th32ProcessID == me) parent = p.th32ParentProcessID;
    for (BOOL b = Process32First(s, &p); b; b = Process32Next(s, &p)) {
        count++;
        if (p.th32ProcessID == parent) there = 1, number("started by %s\n", p.szExeFile);
        for (int i = 0; i < sizeof tools / sizeof *tools; i++) watcher += !_stricmp(p.szExeFile, tools[i]);
    }
    number("%lu processes\n", count);
    is("the parent is in the list", there);
    is("more than 30 processes", count > 30);
    is("no tool of an analyst", !watcher);
}

int main(int argc, char **argv) {
    show = argc > 1;
    room = VirtualAlloc(0, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    AddVectoredExceptionHandler(1, veh);
    BYTES("int3", "\xcc");
    BYTES("int 3, long", "\xcd\x03");
    BYTES("int 2d", "\xcd\x2d");
    BYTES("rep int 2d", "\xf3\xcd\x2d");
    BYTES("icebp", "\xf1");
    BYTES("int 1", "\xcd\x01");
    BYTES("int 41", "\xcd\x41");
    BYTES("ud2", "\x0f\x0b");
    BYTES("lock nop", "\xf0\x90");
    BYTES("hlt", "\xf4");
    BYTES("cli", "\xfa");
    BYTES("vmware port", "\xb8\x68\x58\x4d\x56\xba\x58\x56\x00\x00\xed");
    BYTES("vmcall", "\x0f\x01\xc1");
    BYTES("vmmcall", "\x0f\x01\xd9");
    BYTES("virtual pc", "\x0f\x3f\x07\x0b");
    BYTES("rdpmc", "\x31\xc9\x0f\x33");
    BYTES("rdmsr", "\x31\xc9\x0f\x32");
    // pushf ; or [sp+1], 1 ; popf: the trap comes after the next instruction
    BYTES("step", "\x53\x9c\x80\x4c\x24\x01\x01\x9d\x31\xc0\x5b");
    BYTES("step int 2d", "\x9c\x80\x4c\x24\x01\x01\x9d\xcd\x2d");
    BYTES("step int3", "\x9c\x80\x4c\x24\x01\x01\x9d\xcc");
    BYTES("16 bytes", "\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x90");
#ifndef _WIN64
    // a change of the stack segment delays the trap by one instruction
    BYTES("step pop ss", "\x9c\x80\x4c\x24\x01\x01\x16\x17\x9d\x90\x90");
    BYTES("push ss pop ss", "\x16\x9c\x80\x4c\x24\x01\x01\x9d\x17\x9c\x9d");
#endif
    times();
    processor();
    debugger();
    names();
    person();
    return 0;
}
