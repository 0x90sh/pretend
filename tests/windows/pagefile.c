// libs: ntdll psapi
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <winternl.h>

typedef struct { ULONG next, total, used, peak; UNICODE_STRING name; } FILE18;
static BOOL CALLBACK each(void *c, ENUM_PAGE_FILE_INFORMATION *i, LPCWSTR name) {
    ++*(int *)c;
    if (*(int *)c == 1)
        printf("  %ls size %lu used below %d peak below %d\n", name, i->cb, i->TotalInUse <= i->TotalSize, i->PeakUsage <= i->TotalSize);
    return TRUE;
}
int main(void) {
    static BYTE b[4096];
    int classes[] = {18, 144};
    for (int i = 0; i < 2; i++) {
        ULONG n = 0;
        NTSTATUS s = NtQuerySystemInformation(classes[i], b, 8, &n);
        printf("%d short: %lx needs more %d\n", classes[i], s, n > 8);
        s = NtQuerySystemInformation(classes[i], b, sizeof b, &n);
        FILE18 *f = (FILE18 *)b;
        ULONG *more = (ULONG *)(f + 1);
        printf("%d: %lx first %.*ls room %d at %d bytes of all %d", classes[i], s, f->name.Length / 2, f->name.Buffer, f->name.MaximumLength - f->name.Length, (int)((BYTE *)f->name.Buffer - b), n >= sizeof *f);
        printf(" order %d", f->used <= f->peak && f->peak <= f->total);
        if (i && !s)
            printf(" least %d most %d", more[0] <= f->total, more[1] >= f->total);
        printf("\n");
    }
    int c = 0;
    BOOL r = EnumPageFilesW(each, &c);
    printf("enum %d some %d\n", r, c > 0);
    MEMORYSTATUSEX m = {sizeof m};
    GlobalMemoryStatusEx(&m);
    FILE18 *f = (FILE18 *)b;
    printf("more than memory %d\n", m.ullTotalPageFile > m.ullTotalPhys);
    return 0;
}
