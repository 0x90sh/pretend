#include <windows.h>
#include <stdio.h>
#include <string.h>

static char *base;
static void show(const char *what, void *at) {
    MEMORY_BASIC_INFORMATION m;
    if (!VirtualQuery(at, &m, sizeof m)) {
        printf("%s: error %lu\n", what, GetLastError());
        return;
    }
    printf("%s: base %+lld alloc %+lld size %llx state %lx prot %lx aprot %lx type %lx\n", what, (long long)((char *)m.BaseAddress - base),
        m.AllocationBase ? (long long)((char *)m.AllocationBase - base) : -1, m.State == MEM_FREE ? 0ull : (unsigned long long)m.RegionSize, m.State, m.Protect,
        m.AllocationProtect, m.Type);
}
static void yes(const char *what, int ok) { printf("%s: %d error %lu\n", what, ok != 0, ok ? 0 : GetLastError()); }

static int touch(volatile char *p, int write) {
    __try {
        if (write) *p = 7;
        return *p;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("(%lx)", GetExceptionCode());
        return -1;
    }
}

static void pages(void) {
    base = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
    yes("aligned", ((size_t)base & 0xffff) == 0);
    show("reserved", base);
    printf("touch %d\n", touch(base, 0));
    yes("commit", VirtualAlloc(base + 0x3000, 0x2001, MEM_COMMIT, PAGE_READWRITE) == base + 0x3000);
    show("before", base);
    show("middle", base + 0x3000);
    show("after", base + 0x6000);
    printf("touch %d\n", touch(base + 0x3000, 1));
    DWORD old = 0;
    yes("protect", VirtualProtect(base + 0x4000, 1, PAGE_READONLY, &old));
    printf("old %lx touch %d %d\n", old, touch(base + 0x4000, 0), touch(base + 0x4000, 1));
    show("read only", base + 0x4000);
    yes("protect reserved", VirtualProtect(base, 0x1000, PAGE_READONLY, &old));
    yes("protect bad", VirtualProtect(base + 0x3000, 0x1000, 0x1234, &old));
    yes("guard", VirtualProtect(base + 0x3000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    show("guarded", base + 0x3000);
    printf("touch %d\n", touch(base + 0x3000, 0));
    printf("touch %d\n", touch(base + 0x3000, 0));
    show("after guard", base + 0x3000);
    yes("no access", VirtualProtect(base + 0x5000, 0x1000, PAGE_NOACCESS, &old));
    printf("touch %d\n", touch(base + 0x5000, 0));
    yes("execute", VirtualProtect(base + 0x5000, 0x1000, PAGE_EXECUTE_READWRITE, &old));
    show("execute", base + 0x5000);
    yes("decommit", VirtualFree(base + 0x4000, 0x1000, MEM_DECOMMIT));
    show("gone", base + 0x4000);
    yes("free wrong", VirtualFree(base + 0x3000, 0, MEM_RELEASE));
    yes("free size", VirtualFree(base, 0x1000, MEM_RELEASE));
    yes("free", VirtualFree(base, 0, MEM_RELEASE));
    show("free", base);
    yes("free again", VirtualFree(base, 0, MEM_RELEASE));
    yes("commit only", VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) != NULL);
    yes("place", VirtualAlloc((void *)0x10000000, 0x5000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (void *)0x10000000);
    yes("taken", VirtualAlloc((void *)0x10001000, 0x5000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) != NULL);
    yes("zero size", VirtualAlloc(NULL, 0, MEM_COMMIT, PAGE_READWRITE) != NULL);
    yes("kernel", VirtualAlloc((void *)~(size_t)0xffff, 0x1000, MEM_RESERVE, PAGE_READWRITE) != NULL);
    base = (char *)0x10000000;
    base[0x1234] = 5;
    yes("reset", VirtualAlloc(base, 0x5000, MEM_RESET, PAGE_READWRITE) != NULL);
    show("place", base);
    yes("write copy", VirtualProtect(base, 0x1000, PAGE_WRITECOPY, &old));
    VirtualFree(base, 0, MEM_RELEASE);
}

static void sections(void) {
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x12345, L"Local\\pd-test");
    printf("section %d %lu\n", s != NULL, GetLastError());
    HANDLE again = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x100, L"Local\\pd-test");
    printf("again %d %lu\n", again != NULL, GetLastError());
    HANDLE open = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\pd-test");
    HANDLE none = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\pd-none");
    printf("open %d none %d %lu\n", open != NULL, none != NULL, GetLastError());
    char *a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0), *b = MapViewOfFile(open, FILE_MAP_READ, 0, 0x10000, 0x1000);
    base = a;
    show("view", a);
    strcpy(a + 0x10010, "seen through both");
    printf("%s\n", b + 0x10);
    base = b;
    show("part", b);
    printf("touch %d\n", touch(b, 1));
    yes("too much", MapViewOfFile(open, FILE_MAP_WRITE, 0, 0, 0) != NULL);
    yes("bad offset", MapViewOfFile(s, FILE_MAP_READ, 0, 0x1000, 0) != NULL);
    char *c = MapViewOfFile(s, FILE_MAP_COPY, 0, 0x10000, 0x1000);
    c[0x10] = 'S';
    printf("copy %s, original %s\n", c + 0x10, b + 0x10);
    base = c;
    show("copy", c);
    yes("unmap", UnmapViewOfFile(a));
    yes("unmap again", UnmapViewOfFile(a));
    UnmapViewOfFile(b);
    UnmapViewOfFile(c);
    CloseHandle(s), CloseHandle(again), CloseHandle(open);
    printf("gone %d\n", OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\pd-test") == NULL);
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x40000, NULL);
    a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    base = a;
    show("reserved section", a);
    yes("commit", VirtualAlloc(a + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE) != NULL);
    show("committed", a + 0x1000);
    yes("free a view", VirtualFree(a, 0, MEM_RELEASE));
}

static void heaps(void) {
    HANDLE h = HeapCreate(0, 0x1000, 0);
    char *p[200];
    for (int i = 0; i < 200; i++) {
        p[i] = HeapAlloc(h, HEAP_ZERO_MEMORY, i * 37 + 1);
        memset(p[i], i, i * 37 + 1);
    }
    for (int i = 0; i < 200; i += 2) HeapFree(h, 0, p[i]);
    size_t sum = 0;
    int bad = 0;
    for (int i = 1; i < 200; i += 2) {
        p[i] = HeapReAlloc(h, 0, p[i], i * 61 + 5);
        sum += HeapSize(h, 0, p[i]);
        for (int k = 0; k < i * 37 + 1; k++) bad += p[i][k] != (char)i;
    }
    char *big = HeapAlloc(h, 0, 3 << 20);
    printf("heap sizes %zu bad %d big %d valid %d\n", sum, bad, big != NULL, HeapValidate(h, 0, NULL));
    printf("destroy %d\n", HeapDestroy(h));
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 100);
    char *q = GlobalLock(g);
    printf("global %d size %zu flags %x\n", q != NULL, GlobalSize(g), GlobalFlags(g));
    GlobalUnlock(g);
    printf("free %d\n", GlobalFree(g) == NULL);
    HANDLE m[4] = {GetProcessHeap()};
    printf("heaps %d\n", GetProcessHeaps(0, NULL) >= 1);
}

static void told(const char *what, DWORD flags, char *at, SIZE_T size, ULONG_PTR most) {
    void *v[16];
    ULONG grain = 0;
    ULONG_PTR n = most;
    UINT r = GetWriteWatch(flags, at, size, v, &n, &grain);
    printf("%s: %u", what, r);
    if (r) {
        printf(" error %lu\n", GetLastError());
        return;
    }
    printf(" grain %lx pages", grain);
    for (ULONG_PTR i = 0; i < n; i++) printf(" %llx", (unsigned long long)((char *)v[i] - base));
    printf("\n");
}
static void written(void) {
    base = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    told("nothing yet", 0, base, 0x20000, 16);
    volatile char *p = base;
    char c = p[0x5000];
    p[0x3000] = c;
    p[0x1fff] = 1;
    *(volatile long long *)(p + 0x7ffc) = 0;
    told("some", 0, base, 0x20000, 16);
    told("again", 0, base, 0x20000, 16);
    told("a part", 0, base + 0x2000, 0x5001, 16);
    told("two of them and forget", WRITE_WATCH_FLAG_RESET, base, 0x20000, 2);
    told("the others", WRITE_WATCH_FLAG_RESET, base, 0x20000, 16);
    told("none", 0, base, 0x20000, 16);
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 200000; i++) p[0x4000 + (i & 0xfff)] = (char)i;
        told("a loop", WRITE_WATCH_FLAG_RESET, base, 0x20000, 16);
    }
    DWORD n = 0;
    HANDLE f = CreateFileA("nul", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, base + 0x9000, 16, &n, NULL);
    CloseHandle(f);
    GetSystemDirectoryA(base + 0xa000, 100);
    SIZE_T got = 0;
    ReadProcessMemory(GetCurrentProcess(), base + 0xa000, base + 0xb000, 8, &got);
    GlobalMemoryStatusEx((MEMORYSTATUSEX *)(base + 0xc000));
    QueryPerformanceCounter((LARGE_INTEGER *)(base + 0xd000));
    told("the system", 0, base, 0x20000, 16);
    printf("reset %u\n", ResetWriteWatch(base, 0x20000));
    told("none", 0, base, 0x20000, 16);
    p[0x6000] = 1;
    p[0x8000] = 1;
    DWORD old;
    VirtualProtect(base + 0x8000, 0x1000, PAGE_READONLY, &old);
    VirtualFree(base + 0x6000, 0x1000, MEM_DECOMMIT);
    told("one given back", 0, base, 0x20000, 16);
    VirtualAlloc(base + 0x6000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    told("and taken", 0, base, 0x20000, 16);
    told("too long", 0, base, 0x20001, 16);
    told("no size", 0, base, 0, 16);
    told("no room", 0, base, 0x20000, 0);
    told("flags", 2, base, 0x20000, 16);
    printf("reset too long %u error %lu\n", ResetWriteWatch(base, 0x30000), GetLastError());
    VirtualFree(base, 0, MEM_RELEASE);
    base = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    told("not watched", 0, base, 0x10000, 16);
    yes("watched without reserve", VirtualAlloc(base, 0x1000, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE) != NULL);
    VirtualFree(base, 0, MEM_RELEASE);
}

int main(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    printf("page %lx grain %lx\n", si.dwPageSize, si.dwAllocationGranularity);
    pages();
    sections();
    heaps();
    base = (char *)GetModuleHandle(NULL);
    show("headers", base);
    IMAGE_NT_HEADERS *nt = (void *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        MEMORY_BASIC_INFORMATION m;
        VirtualQuery(base + s[i].VirtualAddress, &m, sizeof m);
        printf("%.8s prot %lx type %lx aprot %lx\n", s[i].Name, m.Protect, m.Type, m.AllocationProtect);
    }
    written();
    base = NULL;
    show("null", NULL);
    show("shared data", (void *)0x7ffe0000);
    char text[64] = "none";
    SIZE_T n = 0;
    yes("read", ReadProcessMemory(GetCurrentProcess(), base, text, 2, &n));
    printf("%.2s %zu\n", text, n);
    yes("read bad", ReadProcessMemory(GetCurrentProcess(), (void *)0x1000, text, 2, &n));
    yes("write bad", WriteProcessMemory(GetCurrentProcess(), (void *)0x1000, text, 2, &n));
    return 0;
}
