#include <windows.h>
#include <stdio.h>

static char big[48 << 20];
static int first = 5;
#pragma section("far", read, write)
__declspec(allocate("far")) static int second = 6;

int main(void) {
    MEMORY_BASIC_INFORMATION b;
    char *base = (char *)GetModuleHandleW(0), *p = base;
    while (VirtualQuery(p, &b, sizeof b) && b.AllocationBase == base) {
        if (b.RegionSize > 40 << 20) printf("%d MB state %lx protect %lx allocated %lx type %lx\n", (int)(b.RegionSize >> 20), b.State, b.Protect, b.AllocationProtect, b.Type);
        p = (char *)b.BaseAddress + b.RegionSize;
    }
    long long sum = 0;
    for (size_t i = 0; i < sizeof big; i += 4096) sum += big[i];
    for (size_t i = 0; i < sizeof big; i += 1 << 20) big[i] = 1;
    big[sizeof big - 1] = 2;
    for (size_t i = 0; i < sizeof big; i += 4096) sum += big[i];
    VirtualQuery(big + (24 << 20), &b, sizeof b);
    printf("%lld %d %d %lx %d\n", sum, first, second, b.Protect, big[sizeof big - 1]);
    DWORD old = 0;
    printf("%d %lx\n", VirtualProtect(big + (24 << 20), 8192, PAGE_READONLY, &old), old);
    char buf[4] = {0};
    SIZE_T got = 0;
    BOOL ok = ReadProcessMemory(GetCurrentProcess(), big + (30 << 20), buf, 4, &got);
    printf("%d %d\n", ok, buf[0]);
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 100 << 20, 0);
    char *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    v[99 << 20] = 3;
    printf("%d %d %d\n", v[99 << 20], v[98 << 20], (int)got);
    return 0;
}
