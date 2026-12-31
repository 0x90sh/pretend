// libs: psapi
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
typedef LONG(NTAPI *Ask)(ULONG, void *, ULONG, ULONG *);
typedef struct {
    HANDLE pid;
    struct {
        USHORT len, max;
        wchar_t *text;
    } name;
} Name;
static Ask ask;
static char list[1 << 24];

static void name(const char *what, ULONG pid, USHORT max, USHORT len, ULONG size) {
    static wchar_t text[300];
    Name n = {(HANDLE)(ULONG_PTR)pid, {len, max, text}};
    ULONG needed = 77;
    text[0] = 0;
    LONG s = ask(88, &n, size, &needed);
    const wchar_t *end = wcsrchr(text, '\\');
    printf("%s: %lx needs %lu, %d of %d, %ls\n", what, s, needed, n.name.len > 0, s ? n.name.max > 0 : n.name.max == n.name.len + 2, end ? end : L"-");
}
int main(void) {
    ask = (Ask)GetProcAddress(GetModuleHandleA("ntdll"), "NtQuerySystemInformation");
    ULONG me = GetCurrentProcessId(), needed;
    for (ULONG n = 0; n <= 16; n += 4) {
        ULONG c[4] = {0};
        needed = 77;
        LONG s = ask(253, c, n, &needed);
        printf("counts in %lu bytes: %lx needs %lu, %d %d %d\n", n, s, needed, c[0] > 10, c[1] > c[0], c[2] > c[1]);
    }
    ULONG c[3] = {0}, all = 0, len;
    ask(253, c, 12, 0);
    ask(5, list, sizeof list, &len);
    for (char *p = list;; p += *(ULONG *)p) {
        all++;
        if (!*(ULONG *)p) break;
    }
    PERFORMANCE_INFORMATION i = {sizeof i};
    printf("the same count: %d\n", abs((int)(all - c[0])) < 20);
    printf("in one: %d", GetPerformanceInfo(&i, sizeof i));
    printf(" %d\n", abs((int)(i.ProcessCount - c[0])) < 20);
    name("own", me, 600, 0, sizeof(Name));
    name("own, no room", me, 8, 0, sizeof(Name));
    name("the kernel", 4, 600, 0, sizeof(Name));
    name("nobody", 0x7ffffff0, 600, 0, sizeof(Name));
    name("with a length", me, 600, 4, sizeof(Name));
    name("short", me, 600, 0, sizeof(Name) - 4);
    return 0;
}
