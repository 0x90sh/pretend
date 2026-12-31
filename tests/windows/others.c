#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
typedef LONG(NTAPI *Ask)(HANDLE, ULONG, void *, ULONG, ULONG *);

int main(void) {
    Ask ask = (Ask)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryInformationProcess");
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 e = {sizeof e};
    DWORD pid = 0;
    for (BOOL k = Process32First(s, &e); k; k = Process32Next(s, &e))
        if (!lstrcmpiA(e.szExeFile, "sihost.exe")) pid = e.th32ProcessID;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    printf("open: %d\n", !!h);
    static __declspec(align(16)) BYTE b[65536];
    static const ULONG kinds[][2] = {{1, 48}, {2, 48}, {3, 88}, {3, 96}, {4, 32}, {10, 16}, {12, 4}, {14, 72}, {15, 16}, {18, 2},
        {20, 4}, {22, 4}, {24, 4}, {28, 4}, {29, 4}, {32, 16}, {33, 4}, {39, 4}, {42, 32}, {45, 4}, {46, 4}, {51, 64}, {58, 64}, {61, 1},
        {66, 8}, {67, 8}, {72, 8}, {75, 4}, {77, 12}, {81, 4}, {82, 8}, {85, 4}, {94, 8}, {97, 8}, {106, 4}, {109, 4}, {110, 4}, {111, 4},
        {114, 16}, {500, 4}};
    for (int i = 0; i < (int)(sizeof kinds / sizeof *kinds); i++) {
        if (sizeof(void *) == 4 && (kinds[i][0] < 4 || kinds[i][0] == 14 || kinds[i][0] == 51 || kinds[i][0] == 42)) continue;
        ULONG needed = 0;
        LONG st = ask(h, kinds[i][0], b, kinds[i][1], &needed);
        printf("%lu: %lx %lu\n", kinds[i][0], st, st ? 0 : needed);
    }
    ULONG needed;
    LONG st = ask(h, 64, b, sizeof b, &needed);
    ULONG *w = (ULONG *)b;
    printf("record: %lx, pid %d, file %ls\n", st, w[1] == pid, wcsrchr((wchar_t *)(b + w[21]), '\\'));
    return 0;
}
