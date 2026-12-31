#include "base/files.h"

#define ON GetCurrentProcess()

T(VirtualAlloc) {
    char *p = VirtualAlloc(NULL, 10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say("%d, at a multiple of 64 KB %d, empty %d", p != NULL, ((ULONG_PTR)p & 0xffff) == 0, p[9999]);
    p[12287] = 1;
    say("only this place %d", VirtualAlloc(p, 4096, MEM_RESERVE, PAGE_READWRITE) == NULL);
    char *q = VirtualAlloc(p + 5000, 1, MEM_COMMIT, PAGE_READONLY);
    say("from the start of its page %d", q == p + 4096);
    VirtualFree(p, 0, MEM_RELEASE);
    say_e("nothing", VirtualAlloc(NULL, 0, MEM_COMMIT, PAGE_READWRITE));
    say_e("wrong rights", VirtualAlloc(NULL, 4096, MEM_COMMIT, 0x33));
    say_e("wrong kind", VirtualAlloc(NULL, 4096, 0, PAGE_READWRITE));
    say_e("not reserved", VirtualAlloc((void *)0x10000, 4096, MEM_COMMIT, PAGE_READWRITE));
    say_e("far too much", VirtualAlloc(NULL, (SIZE_T)-1 / 2, MEM_RESERVE, PAGE_READWRITE));
    p = VirtualAlloc(NULL, 1 << 20, MEM_RESERVE, PAGE_NOACCESS);
    __try {
        *p = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("only reserved: %lx", GetExceptionCode());
    }
    say("%d", VirtualAlloc(p + 0x5000, 0x2000, MEM_COMMIT, PAGE_READWRITE) == p + 0x5000);
    p[0x6fff] = 1;
    VirtualFree(p, 0, MEM_RELEASE);
    p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    say("from above %d", p != NULL);
    p[5] = 7;
    say("not needed %d", VirtualAlloc(p, 0x10000, MEM_RESET, PAGE_READWRITE) == p);
    VirtualFree(p, 0, MEM_RELEASE);
}
T(VirtualFree) {
    char *p = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say_e("size with release", VirtualFree(p, 0x4000, MEM_RELEASE));
    say_e("inside", VirtualFree(p + 0x1000, 0, MEM_RELEASE));
    say_e("a page", VirtualFree(p + 0x1000, 0x1000, MEM_DECOMMIT));
    __try {
        p[0x1000] = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("gone %lx", GetExceptionCode());
    }
    p[0x2000] = 1;
    say_e("all", VirtualFree(p, 0, MEM_RELEASE));
    say_e("again", VirtualFree(p, 0, MEM_RELEASE));
    say_e("nothing said", VirtualFree(p, 0, 0));
    say_e("NULL", VirtualFree(NULL, 0, MEM_RELEASE));
}
T(VirtualProtect) {
    DWORD old = 0;
    char *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    int ok = VirtualProtect(p + 0xfff, 2, PAGE_READONLY, &old);
    say("%d %lx", ok, old);
    __try {
        p[0x1fff] = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("%lx", GetExceptionCode());
    }
    p[0x2000] = 1;
    ok = VirtualProtect(p, 0x3000, PAGE_EXECUTE_READWRITE, &old);
    say("%d %lx", ok, old);
    ok = VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
    say("%d %lx", ok, old);
    __try {
        *p = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("%lx", GetExceptionCode());
    }
    *p = 2;
    say("only once %d", *p);
    say_e("no place for the old", VirtualProtect(p, 0x1000, PAGE_READONLY, NULL));
    say_e("wrong rights", VirtualProtect(p, 0x1000, 0, &old));
    say_e("too long", VirtualProtect(p, 0x100000, PAGE_READONLY, &old));
    VirtualFree(p, 0, MEM_RELEASE);
    say_e("free memory", VirtualProtect(p, 0x1000, PAGE_READONLY, &old));
}
static void about(const char *what, void *p) {
    MEMORY_BASIC_INFORMATION i;
    memset(&i, 0, sizeof i);
    SIZE_T n = VirtualQuery(p, &i, sizeof i);
    say("%s: %d, first rights %lx, size %lx, state %lx, rights %lx, kind %lx", what, n == sizeof i, i.AllocationProtect, i.RegionSize > 0x100000 ? 0 : (DWORD)i.RegionSize, i.State, i.Protect, i.Type);
}
T(VirtualQuery) {
    DWORD old;
    MEMORY_BASIC_INFORMATION i;
    char *p = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
    about("reserved", p);
    VirtualAlloc(p + 0x3000, 0x2000, MEM_COMMIT, PAGE_READWRITE);
    VirtualProtect(p + 0x4000, 0x1000, PAGE_READONLY, &old);
    about("before", p + 10);
    about("used", p + 0x3010);
    about("only to read", p + 0x4000);
    about("behind", p + 0x5000);
    VirtualQuery(p + 0x3010, &i, sizeof i);
    say("%d %d", i.AllocationBase == p, i.BaseAddress == p + 0x3000);
    VirtualFree(p, 0, MEM_RELEASE);
    VirtualQuery(NULL, &i, sizeof i);
    say("NULL: base %d, state %lx, rights %lx", i.BaseAddress == NULL, i.State, i.Protect);
    VirtualQuery((void *)about, &i, sizeof i);
    say("program: %lx %lx %d", i.Type, i.State, i.AllocationBase == GetModuleHandleA(NULL));
    say_e("too small", VirtualQuery(p, &i, 8));
    say_e("kernel", VirtualQuery((void *)~(ULONG_PTR)0xffff, &i, sizeof i));
}
T(VirtualQueryEx) {
    MEMORY_BASIC_INFORMATION i;
    char *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READ);
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    say("%d", VirtualQueryEx(h, p, &i, sizeof i) == sizeof i);
    say("%lx %lx", i.Protect, (DWORD)i.RegionSize);
    CloseHandle(h);
    int parts = 0, whole = 1;
    char *at = NULL, *end = NULL;
    while (VirtualQueryEx(ON, at, &i, sizeof i)) {
        whole &= end == NULL || i.BaseAddress == end;
        parts++;
        at = end = (char *)i.BaseAddress + i.RegionSize;
    }
    say("many parts %d, without a hole %d, up to the end %d", parts > 20, whole, (ULONG_PTR)at >= 0x7fff0000);
    say_e("none", VirtualQueryEx(NULL, p, &i, sizeof i));
    VirtualFree(p, 0, MEM_RELEASE);
}
T(VirtualAllocEx) {
    char *p = VirtualAllocEx(ON, NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say("%d", p != NULL);
    p[5] = 1;
    VirtualFreeEx(ON, p, 0, MEM_RELEASE);
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    say_e("no right", VirtualAllocEx(h, NULL, 4096, MEM_COMMIT, PAGE_READWRITE));
    CloseHandle(h);
}
T(VirtualFreeEx) {
    char *p = VirtualAllocEx(ON, NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say_e("both ways", VirtualFreeEx(ON, p, 0, MEM_RELEASE | MEM_DECOMMIT));
    say_e("right", VirtualFreeEx(ON, p, 0, MEM_RELEASE));
    say_e("again", VirtualFreeEx(ON, p, 0, MEM_RELEASE));
}
T(VirtualProtectEx) {
    DWORD old = 0;
    char *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    int ok = VirtualProtectEx(ON, p, 4096, PAGE_EXECUTE_READ, &old);
    say("%d %lx", ok, old);
    say_e("none", VirtualProtectEx(NULL, p, 4096, PAGE_READONLY, &old));
    VirtualFree(p, 0, MEM_RELEASE);
}
T(VirtualLock) {
    char *p = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say_e("two pages", VirtualLock(p, 0x2000));
    say_e("free them", VirtualUnlock(p, 0x2000));
    say_e("again", VirtualUnlock(p, 0x2000));
    VirtualFree(p, 0, MEM_RELEASE);
    say_e("free memory", VirtualLock(p, 0x1000));
}
T(FlushInstructionCache) {
    unsigned char *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memcpy(p, "\xb8\x05\x00\x00\x00\xc3", 6);
    say("%d", FlushInstructionCache(ON, p, 6));
    say("%d", ((int (*)(void))p)());
    p[1] = 9;
    say("%d", FlushInstructionCache(ON, NULL, 0));
    say("%d", ((int (*)(void))p)());
    say_e("none", FlushInstructionCache(NULL, p, 6));
    VirtualFree(p, 0, MEM_RELEASE);
}
T(ReadProcessMemory) {
    char b[8] = {0}, from[8] = "message";
    SIZE_T n = 9;
    int ok = ReadProcessMemory(ON, from, b, 8, &n);
    say("%d %lu %s", ok, (DWORD)n, b);
    char *p = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_READWRITE);
    VirtualAlloc(p, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    p[0xffc] = 'x';
    SetLastError(0);
    ok = ReadProcessMemory(ON, p + 0xffc, b, 8, &n);
    say("over the edge: %d, error %lu, %lu bytes", ok, GetLastError(), (DWORD)n);
    say_e("NULL", ReadProcessMemory(ON, NULL, b, 1, &n));
    VirtualFree(p, 0, MEM_RELEASE);
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    say_e("no right", ReadProcessMemory(h, from, b, 8, &n));
    CloseHandle(h);
}
T(WriteProcessMemory) {
    char to[8] = "xxxxxxx";
    SIZE_T n = 9;
    DWORD old;
    int ok = WriteProcessMemory(ON, to, "hello", 5, &n);
    say("%d %lu %s", ok, (DWORD)n, to);
    unsigned char *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    VirtualProtect(p, 4096, PAGE_EXECUTE_READ, &old);
    ok = WriteProcessMemory(ON, p, "\xc3", 1, &n);
    say("code: %d %lu %x", ok, (DWORD)n, *p);
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    say("rights as before %lx", old);
    say_e("only to read", WriteProcessMemory(ON, p, "x", 1, &n));
    say_e("NULL", WriteProcessMemory(ON, NULL, "x", 1, &n));
    VirtualFree(p, 0, MEM_RELEASE);
}

T(CreateFileMappingW) {
    put("m.txt", "0123456789");
    HANDLE f = open("m.txt", OPEN_EXISTING);
    HANDLE h = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 5000, NULL);
    say("%d, the file grows to %lu", h != NULL, GetFileSize(f, NULL));
    CloseHandle(h);
    CloseHandle(f);
    f = CreateFileA("m.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    say_e("to write without the right", CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL));
    say_e("larger, only to read", CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 9000, NULL));
    CloseHandle(f);
    put("m.txt", "");
    f = open("m.txt", OPEN_EXISTING);
    say_e("empty file", CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL));
    CloseHandle(f);
    drop("m.txt");
    say_e("no size", CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0, NULL));
    say_e("wrong rights", CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, 0x99, 0, 100, NULL));
    say_e("a closed file", CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 100, NULL));
    h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 100, L"Local\\pdtest-map");
    say("first: %d, error %lu", h != NULL, GetLastError());
    HANDLE again = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 100, L"Local\\pdtest-map");
    say("again: %d, error %lu", again != NULL, GetLastError());
    CloseHandle(again);
    CloseHandle(h);
}
T(CreateFileMappingA) {
    SetLastError(5);
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 100, "pdtest-map");
    say("%d, error %lu", h != NULL, GetLastError());
    HANDLE e = CreateEventA(NULL, 0, 0, "pdtest-event");
    say_e("name of an event", CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 100, "pdtest-event"));
    say_e("wrong folder", CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 100, "nowhere\\x"));
    CloseHandle(e);
    CloseHandle(h);
}
T(OpenFileMappingW) {
    say_e("not there", OpenFileMappingW(FILE_MAP_READ, FALSE, L"pdtest-map"));
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 100, "pdtest-map");
    HANDLE o = OpenFileMappingW(FILE_MAP_READ, FALSE, L"pdtest-map");
    char *a = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0), *b = MapViewOfFile(o, FILE_MAP_READ, 0, 0, 0);
    strcpy(a, "shared");
    say("%s, another place %d", b, a != b);
    say_e("to write", MapViewOfFile(o, FILE_MAP_WRITE, 0, 0, 0));
    UnmapViewOfFile(a);
    CloseHandle(h);
    CloseHandle(o);
    say("still there: %s", b);
    UnmapViewOfFile(b);
}
T(OpenFileMappingA) {
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 100, "Local\\pdtest-map");
    HANDLE o = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, "pdtest-map");
    say("%d", o != NULL);
    CloseHandle(o);
    CloseHandle(h);
    say_e("gone", OpenFileMappingA(FILE_MAP_READ, FALSE, "pdtest-map"));
}
T(MapViewOfFile) {
    put("m.txt", "0123456789");
    HANDLE f = open("m.txt", OPEN_EXISTING);
    HANDLE h = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    char *p = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    say("%.10s, behind it %d", p, p[10]);
    p[3] = 'x';
    say("read from the file: %s", get("m.txt"));
    char *c = MapViewOfFile(h, FILE_MAP_COPY, 0, 0, 0);
    c[4] = 'y';
    say("own copy %.6s, the file %s", c, get("m.txt"));
    UnmapViewOfFile(c);
    say_e("place in between", MapViewOfFile(h, FILE_MAP_READ, 0, 100, 0));
    say_e("too long", MapViewOfFile(h, FILE_MAP_READ, 0, 0, 100000));
    say_e("behind the end", MapViewOfFile(h, FILE_MAP_READ, 0, 0x10000, 0));
    say_e("file gets shorter", SetFilePointer(f, 2, NULL, FILE_BEGIN) == 2 && SetEndOfFile(f));
    say_e("delete it", DeleteFileA("m.txt"));
    UnmapViewOfFile(p);
    CloseHandle(h);
    CloseHandle(f);
    drop("m.txt");
    say_e("none", MapViewOfFile(NULL, FILE_MAP_READ, 0, 0, 0));
}
T(MapViewOfFileEx) {
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    char *p = MapViewOfFileEx(h, FILE_MAP_WRITE, 0, 0, 0, NULL);
    UnmapViewOfFile(p);
    char *q = MapViewOfFileEx(h, FILE_MAP_WRITE, 0, 0x10000, 0x1000, p);
    say("at the place I want %d", q == p);
    say_e("it is taken", MapViewOfFileEx(h, FILE_MAP_WRITE, 0, 0, 0, p));
    say_e("not at 64 KB", MapViewOfFileEx(h, FILE_MAP_WRITE, 0, 0, 0, p + 0x1000));
    about("view", q);
    UnmapViewOfFile(q);
    CloseHandle(h);
}
T(UnmapViewOfFile) {
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x2000, NULL);
    char *p = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    say_e("somewhere inside", UnmapViewOfFile(p + 0x1000));
    say_e("again", UnmapViewOfFile(p));
    say_e("NULL", UnmapViewOfFile(NULL));
    char *q = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say_e("other memory", UnmapViewOfFile(q));
    VirtualFree(q, 0, MEM_RELEASE);
    CloseHandle(h);
}
T(FlushViewOfFile) {
    put("m.txt", "0123456789");
    HANDLE f = open("m.txt", OPEN_EXISTING);
    HANDLE h = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    char *p = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    *p = 'x';
    say_e("all", FlushViewOfFile(p, 0));
    say_e("a part", FlushViewOfFile(p + 2, 3));
    say("%s", get("m.txt"));
    UnmapViewOfFile(p);
    say_e("gone", FlushViewOfFile(p, 0));
    CloseHandle(h);
    CloseHandle(f);
    drop("m.txt");
}
T(RtlPcToFileHeader) {
    void *base = NULL;
    void *got = RtlPcToFileHeader((void *)about, &base);
    say("%d %d", got == base, got == GetModuleHandleA(NULL));
    got = RtlPcToFileHeader((char *)GetModuleHandleA("ntdll") + 5000, &base);
    say("%d", got == GetModuleHandleA("ntdll"));
    say("nowhere: %d %d", RtlPcToFileHeader(&base, &base) == NULL, base == NULL);
}
#ifdef _WIN64
T(RtlAddFunctionTable) {
    static const unsigned char code[] = {0x48, 0x83, 0xec, 0x28, 0x31, 0xc0, 0x8b, 0x08, 0x48, 0x83, 0xc4, 0x28, 0xc3};
    static const unsigned char unwind[] = {1, 4, 1, 0, 4, 0x42, 0, 0};
    unsigned char *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memcpy(p, code, sizeof code);
    memcpy(p + 0x100, unwind, sizeof unwind);
    RUNTIME_FUNCTION *f = (void *)(p + 0x200);
    f->BeginAddress = 0;
    f->EndAddress = sizeof code;
    f->UnwindData = 0x100;
    DWORD64 base = 0;
    say("before %d", RtlLookupFunctionEntry((DWORD64)p + 6, &base, NULL) != NULL);
    say("%d", RtlAddFunctionTable(f, 1, (DWORD64)p));
    say("after %d %d", RtlLookupFunctionEntry((DWORD64)p + 6, &base, NULL) == f, base == (DWORD64)p);
    __try {
        ((void (*)(void))p)();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("an error in it finds its way out: %lx", GetExceptionCode());
    }
    say("%d", RtlDeleteFunctionTable(f));
    say("again %d", RtlDeleteFunctionTable(f));
    VirtualFree(p, 0, MEM_RELEASE);
}
#else
T(RtlAddFunctionTable) {
    say("%d", GetProcAddress(GetModuleHandleA("kernel32"), "RtlAddFunctionTable") != NULL);
}
#endif
