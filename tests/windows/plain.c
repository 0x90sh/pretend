// libs: ntdll
// only: 64
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
NTSTATUS NTAPI NtQueryInformationJobObject(HANDLE, int, void *, ULONG, ULONG *);
NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, void *, int, void *, SIZE_T, SIZE_T *);
NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN);
NTSTATUS NTAPI NtQueryObject(HANDLE, int, void *, ULONG, ULONG *);
NTSTATUS NTAPI NtQuerySection(HANDLE, int, void *, SIZE_T, SIZE_T *);
static __declspec(align(16)) BYTE b[4096];
static HANDLE job, other;
static NTSTATUS ask(int what, int k, ULONG size, ULONG *n) {
    memset(b, 0, sizeof b);
    *n = 0;
    if (what == 0) return NtQuerySystemInformation(k, b, size, n);
    if (what == 1) return NtQueryInformationJobObject(job, k, b, size, n);
    return NtQueryInformationProcess(other, k, b, size, n);
}
static void sizes(const char *name, int what, const int *list, int count, const int *shown, int show) {
    for (int i = 0; i < count; i++) {
        NTSTATUS was = 1;
        ULONG told = 0, good = 0;
        printf("%s %d:", name, list[i]);
        for (ULONG z = 0; z <= 440; z++) {
            ULONG n;
            NTSTATUS r = ask(what, list[i], z, &n);
            if (r != was || n != told) printf(" %lu=%lx(%lu)", z, r, n);
            if (r == 0 && was != 0) good = z;
            was = r, told = n;
        }
        for (int j = 0; j < show; j++)
            if (shown[j] == list[i]) {
                ULONG n;
                ask(what, list[i], good, &n);
                printf(" :");
                for (ULONG q = 0; q < good && q < 40; q++) printf("%s%02x", q % 4 ? "" : " ", b[q]);
            }
        printf("\n");
    }
}
static DWORD find(const char *name) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 p = {sizeof p};
    DWORD r = 0;
    for (BOOL ok = Process32First(s, &p); ok && !r; ok = Process32Next(s, &p))
        if (!_stricmp(p.szExeFile, name)) r = p.th32ProcessID;
    CloseHandle(s);
    return r;
}
static ULONG_PTR *pages;
static void page(const char *name, void *p) {
    for (ULONG_PTR i = 1; i <= pages[0]; i++)
        if ((pages[i] ^ (ULONG_PTR)p) < 4096) {
            printf("%s: protection %d%s\n", name, (int)(pages[i] & 31), pages[i] & 256 ? ", shared" : "");
            return;
        }
    printf("%s: not in memory\n", name);
}
int main(void) {
    int systems[] = {17, 59, 65, 70, 86, 87, 91, 92, 101, 109, 112, 113, 115, 122, 124, 126, 147, 151, 157, 158, 159, 174, 193, 195, 196, 202, 207, 227};
    int same[] = {59, 65, 70, 86, 87, 92, 112, 115, 147, 151, 157, 158, 174, 195, 207, 227};
    sizes("system", 0, systems, 28, same, 16);
    int jobs[] = {16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29, 32, 33, 34, 35, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 51};
    int empty[] = {16, 17, 18, 19, 21, 26, 28, 29, 32, 33, 34, 43, 44, 46, 47, 48, 49, 51};
    job = CreateJobObjectA(0, 0);
    sizes("job", 1, jobs, 30, empty, 18);

    int about[] = {0, 1, 2, 3, 4, 7, 10, 12, 14, 15, 18, 19, 20, 21, 22, 23, 24, 26, 28, 29, 30, 31, 32, 33, 34, 36, 37, 38, 39, 44, 45, 46, 49, 52, 54, 55, 58, 59, 65, 69, 70, 72, 73, 76, 77, 79, 81, 84, 89, 92, 94, 97, 106, 109, 110, 111, 114, 115};
    int fixed[] = {7, 19, 26, 28, 29, 31, 33, 34, 39, 46, 54, 55, 59, 70, 79, 94, 106, 109, 110, 111};
    DWORD rights[] = {PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_QUERY_INFORMATION};
    for (int i = 0; i < 2; i++) {
        other = OpenProcess(rights[i], 0, find("explorer.exe"));
        printf("opened with %lx: %d\n", rights[i], other != 0);
        sizes("process", 2, about, sizeof about / sizeof *about, fixed, 20);
    }

    IO_STATUS_BLOCK s;
    HANDLE d = CreateFileA("C:\\Windows", GENERIC_READ, 7, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0);
    printf("lists of files:");
    for (int k = 0; k < 90; k++)
        if (k != 50 && NtQueryDirectoryFile(d, 0, 0, 0, &s, b, sizeof b, k, 1, 0, 1) != (NTSTATUS)0xc0000003) printf(" %d", k);
    SIZE_T n = 0, before[1], after[1];
    NtQueryVirtualMemory(GetCurrentProcess(), 0, 5, before, 8, &n);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 1 << 20, 0);
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"System32");
    int forms[] = {38, 60, 63, 78, 79, 80, 81};
    for (int i = 0; i < 7; i++) {
        NTSTATUS r = NtQueryDirectoryFile(d, 0, 0, 0, &s, b, sizeof b, forms[i], 1, &name, 1);
        int at = (int)s.Information - *(int *)(b + 60);
        printf("\n  form %d: %lx, name at %d, number twice: %d", forms[i], r, at, at > 95 && !memcmp(b + 72, b + 80, 8));
    }
    printf("\nobjects: %lx %lx\nsections:", NtQueryObject(m, 5, b, sizeof b, 0), NtQueryObject(m, 7, b, sizeof b, 0));
    for (int k = 0; k < 7; k++) printf(" %lx", NtQuerySection(m, k, b, 0x100, 0));

    char *view = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    for (int i = 0; i < 1 << 20; i += 4096) view[i] = 1;
    NTSTATUS r = NtQueryVirtualMemory(GetCurrentProcess(), 0, 5, after, 8, &n);
    printf("\nshared memory: %lx, %d pages more\n", r, (int)(after[0] - before[0]));

    BYTE *p[5];
    DWORD kinds[] = {PAGE_READWRITE, PAGE_EXECUTE_READWRITE, PAGE_READONLY, PAGE_READWRITE | PAGE_GUARD, PAGE_NOACCESS}, old;
    for (int i = 0; i < 5; i++) {
        p[i] = VirtualAlloc(0, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        p[i][0] = 1;
        VirtualProtect(p[i], 65536, kinds[i], &old);
    }
    pages = malloc(1 << 22);
    pages[0] = 0;
    BOOL ok = QueryWorkingSet(GetCurrentProcess(), pages, 8);
    printf("too small for the pages: %d %lu, told how many %d\n", ok, GetLastError(), pages[0] > 50);
    printf("pages in memory: %d\n", QueryWorkingSet(GetCurrentProcess(), pages, 1 << 22));
    page("written", p[0]);
    page("never touched", p[0] + 0x5000);
    page("code and data", p[1]);
    page("read only", p[2]);
    page("guarded", p[3]);
    page("closed", p[4]);
    page("NtClose", (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtClose"));
    page("the page of the system", (void *)0x7ffe0000);
    page("a view", view);
    page("the stack", &s);
    PSAPI_WORKING_SET_EX_INFORMATION one = {p[0]};
    QueryWorkingSetEx(GetCurrentProcess(), &one, sizeof one);
    printf("one of them: %d %d\n", (int)one.VirtualAttributes.Valid, (int)one.VirtualAttributes.Win32Protection);
    return 0;
}
