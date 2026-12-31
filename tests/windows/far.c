// only: 32
// link: /LARGEADDRESSAWARE
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG(NTAPI *Ask)(ULONG, void *, ULONG, ULONG *);

int main(void) {
    Ask ask = (Ask)GetProcAddress(GetModuleHandleA("ntdll"), "NtQuerySystemInformation");
    int kinds[] = {0, 62, 114};
    for (int i = 0; i < 3; i++) {
        unsigned char b[64] = {0};
        ULONG n = 0;
        LONG s = ask(kinds[i], b, sizeof(void *) == 8 ? 64 : 44, &n);
        size_t high = 0;
        memcpy(&high, b + (sizeof(void *) == 8 ? 0x28 : 0x20), sizeof high);
        printf("%d: %08lx, up to %zx\n", kinds[i], s, high);
    }
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    printf("from %p to %p\n", si.lpMinimumApplicationAddress, si.lpMaximumApplicationAddress);
    MEMORYSTATUSEX ms = {sizeof ms};
    GlobalMemoryStatusEx(&ms);
    printf("in all %llx\n", ms.ullTotalVirtual);
    char *top = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    printf("highest above 2 GB: %d\n", (size_t)top >> 31 != 0);
    top[5] = 7;
    MEMORY_BASIC_INFORMATION mi;
    printf("asked %d, %lx\n", (int)(VirtualQuery(top, &mi, sizeof mi) == sizeof mi), mi.Protect);
    int n = 0;
    while (n < 100 && VirtualAlloc(NULL, 100 << 20, MEM_RESERVE, PAGE_NOACCESS))
        n++;
    printf("more than 2 GB in pieces: %d\n", n > 20);
    printf("error %lu\n", GetLastError());
    return 0;
}
