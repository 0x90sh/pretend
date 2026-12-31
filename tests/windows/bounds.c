#include <windows.h>
#include <stdio.h>
typedef PVOID(WINAPI *Alloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
typedef PVOID(WINAPI *Map3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
static Alloc2 alloc2;
static Map3 map3;
static HANDLE file;

static void ask(const char *what, void *base, size_t size, ULONG kind, size_t low, size_t high, size_t align, int count) {
    MEM_ADDRESS_REQUIREMENTS r = {(void *)low, (void *)high, align};
    MEM_EXTENDED_PARAMETER p[2] = {{0}};
    for (int i = 0; i < 2; i++) p[i].Type = MemExtendedParameterAddressRequirements, p[i].Pointer = &r;
    for (int i = 0; i < 2; i++) {
        SetLastError(0);
        char *a = i ? map3(file, GetCurrentProcess(), base, 0, size, kind & ~(MEM_RESERVE | MEM_COMMIT), PAGE_READWRITE, p, count)
                    : alloc2(GetCurrentProcess(), base, size, kind, PAGE_READWRITE, p, count);
        printf("%s %s: %d error %lu", what, i ? "view" : "memory", a != NULL, a ? 0 : GetLastError());
        if (a) {
            printf(" above %d below %d aligned %d", (size_t)a >= low, !high || (size_t)a + size - 1 <= high, !align || !((size_t)a & (align - 1)));
            if (i) UnmapViewOfFile(a); else VirtualFree(a, 0, MEM_RELEASE);
        }
        printf("\n");
    }
}
int main(void) {
    HMODULE k = GetModuleHandleA("kernelbase");
    alloc2 = (Alloc2)GetProcAddress(k, "VirtualAlloc2");
    map3 = (Map3)GetProcAddress(k, "MapViewOfFile3");
    file = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    ULONG rc = MEM_RESERVE | MEM_COMMIT;
    ask("nothing wished", NULL, 0x20000, rc, 0, 0, 0, 1);
    ask("one megabyte", NULL, 0x20000, rc, 0, 0, 0x100000, 1);
    ask("64 megabytes", NULL, 0x20000, rc, 0, 0, 0x4000000, 1);
    ask("from the top", NULL, 0x20000, rc | MEM_TOP_DOWN, 0, 0, 0x100000, 1);
    ask("page size", NULL, 0x20000, rc, 0, 0, 0x1000, 1);
    ask("64k", NULL, 0x20000, rc, 0, 0, 0x10000, 1);
    ask("odd", NULL, 0x20000, rc, 0, 0, 0x30000, 1);
    ask("window", NULL, 0x20000, rc, 0x30000000, 0x3fffffff, 0, 1);
    ask("window and megabyte", NULL, 0x20000, rc, 0x30010000, 0x3fffffff, 0x100000, 1);
    ask("window from the top", NULL, 0x20000, rc | MEM_TOP_DOWN, 0x30000000, 0x3fffffff, 0, 1);
    ask("only below", NULL, 0x20000, rc, 0, 0x3fffffff, 0, 1);
    ask("only above", NULL, 0x20000, rc, 0x50000000, 0, 0, 1);
    ask("too small", NULL, 0x20000, rc, 0x30000000, 0x3000ffff, 0, 1);
    ask("crooked low", NULL, 0x20000, rc, 0x30001000, 0x3fffffff, 0, 1);
    ask("crooked high", NULL, 0x20000, rc, 0x30000000, 0x40000000, 0, 1);
    ask("high in a block", NULL, 0x20000, rc, 0x30000000, 0x3fffefff, 0, 1);
    ask("wrong way round", NULL, 0x20000, rc, 0x40000000, 0x3fffffff, 0, 1);
    ask("with an address", (void *)0x30000000, 0x20000, rc, 0x30000000, 0x3fffffff, 0, 1);
    ask("with an address and nothing wished", (void *)0x30000000, 0x20000, rc, 0, 0, 0, 1);
    ask("twice", NULL, 0x20000, rc, 0, 0, 0x100000, 2);
    ask("high above everything", NULL, 0x20000, rc, 0, (size_t)-1, 0, 1);
    MEM_EXTENDED_PARAMETER p = {0};
    for (int t = 0; t < 8; t++) {
        if (t == 1 || t == 3) continue;
        p.Type = t;
        p.ULong64 = 0;
        SetLastError(0);
        void *a = alloc2(NULL, NULL, 0x10000, rc, PAGE_READWRITE, &p, 1);
        printf("kind %d: %d error %lu\n", t, a != NULL, a ? 0 : GetLastError());
    }
    return 0;
}
