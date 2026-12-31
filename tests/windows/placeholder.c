#include <windows.h>
#include <stdio.h>

typedef PVOID(WINAPI *Alloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
typedef PVOID(WINAPI *Map3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
typedef BOOL(WINAPI *Unmap2)(HANDLE, PVOID, ULONG);
#define HOLD 0x40000
#define FILL 0x4000
static char *base;
static Alloc2 alloc2;
static Map3 map3;
static Unmap2 unmap2;

static void yes(const char *what, int ok) { printf("%s: %d error %lu\n", what, ok != 0, ok ? 0 : GetLastError()); }
static void show(const char *what) {
    MEMORY_BASIC_INFORMATION m;
    printf("%s:", what);
    for (char *p = base; p < base + 0x100000; p = (char *)m.BaseAddress + m.RegionSize) {
        if (!VirtualQuery(p, &m, sizeof m)) break;
        size_t n = m.RegionSize;
        if ((char *)m.BaseAddress + n > base + 0x100000) n = base + 0x100000 - (char *)m.BaseAddress;
        printf(" [%x+%x of %x state %lx prot %lx aprot %lx type %lx]", (unsigned)((char *)m.BaseAddress - base), (unsigned)n,
            m.AllocationBase ? (unsigned)((char *)m.AllocationBase - base) : 0xffff, m.State >> 12, m.Protect, m.AllocationProtect, m.Type >> 16);
    }
    printf("\n");
}
static void *fill(const char *what, unsigned at, SIZE_T n, ULONG kind) {
    void *p = alloc2(NULL, base + at, n, kind | FILL, PAGE_READWRITE, NULL, 0);
    yes(what, p != NULL);
    return p;
}

int main(void) {
    HMODULE k = GetModuleHandleA("kernelbase");
    alloc2 = (Alloc2)GetProcAddress(k, "VirtualAlloc2");
    map3 = (Map3)GetProcAddress(k, "MapViewOfFile3");
    unmap2 = (Unmap2)GetProcAddress(k, "UnmapViewOfFile2");
    yes("wrong protection", alloc2(NULL, NULL, 0x100000, MEM_RESERVE | HOLD, PAGE_READWRITE, NULL, 0) != NULL);
    yes("committed", alloc2(NULL, NULL, 0x100000, MEM_RESERVE | MEM_COMMIT | HOLD, PAGE_NOACCESS, NULL, 0) != NULL);
    base = alloc2(NULL, NULL, 0x100000, MEM_RESERVE | HOLD, PAGE_NOACCESS, NULL, 0);
    yes("one", base != NULL);
    show("one");
    yes("normal commit in it", VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE) != NULL);
    fill("fill a part", 0, 0x10000, MEM_RESERVE | MEM_COMMIT);
    yes("cut the middle", VirtualFree(base + 0x40000, 0x20000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    show("cut");
    yes("cut at a page", VirtualFree(base + 0x1000, 0x2000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    show("cut again");
    yes("cut nothing off", VirtualFree(base, 0x1000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    yes("cut over a border", VirtualFree(base, 0x3000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    yes("cut without size", VirtualFree(base + 0x40000, 0, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    yes("join two", VirtualFree(base, 0x3000, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS));
    show("joined");
    yes("join too much", VirtualFree(base, 0x5000, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS));
    yes("join one", VirtualFree(base, 0x3000, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS));
    yes("join the rest", VirtualFree(base, 0x40000, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS));
    char *p = fill("fill the middle", 0x40000, 0x20000, MEM_RESERVE | MEM_COMMIT);
    p[5] = 1;
    show("filled");
    fill("fill it twice", 0x40000, 0x20000, MEM_RESERVE | MEM_COMMIT);
    fill("without reserve", 0, 0x40000, MEM_COMMIT);
    yes("join over it", VirtualFree(base, 0x60000, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS));
    yes("give a part back", VirtualFree(base + 0x50000, 0x10000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    show("a part back");
    yes("give the rest back", VirtualFree(base + 0x40000, 0x10000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    yes("join all", VirtualFree(base, 0x100000, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS));
    show("all");

    HANDLE s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    yes("cut", VirtualFree(base, 0x20000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    yes("cut", VirtualFree(base, 0x10000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    char *a = map3(s, NULL, base, 0, 0x10000, FILL, PAGE_READWRITE, NULL, 0);
    yes("first view", a != NULL);
    char *b = map3(s, NULL, base + 0x10000, 0, 0x10000, FILL, PAGE_READWRITE, NULL, 0);
    yes("second view", b != NULL);
    if (a && b) {
        strcpy(a + 0xfffe, "ab");
        printf("across %d %s\n", a[0], a + 0xfffe);
        a[0] = 'x';
        printf("both %c %c\n", a[0], b[0]);
    }
    show("views");
    yes("not one", map3(s, NULL, base, 0, 0x10000, FILL, PAGE_READWRITE, NULL, 0) != NULL);
    yes("back", unmap2(GetCurrentProcess(), base, MEM_PRESERVE_PLACEHOLDER));
    yes("away", unmap2(GetCurrentProcess(), base + 0x10000, 0));
    show("one view away");
    yes("release the first", VirtualFree(base, 0, MEM_RELEASE));
    yes("release the last", VirtualFree(base + 0x20000, 0, MEM_RELEASE));
    show("nothing");
    p = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    yes("a normal one to a placeholder", VirtualFree(p, 0x20000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER));
    yes("both flags", VirtualFree(p, 0x20000, MEM_RELEASE | 3));
    yes("decommit with a flag", VirtualFree(p, 0x20000, MEM_DECOMMIT | 2));
    return 0;
}
