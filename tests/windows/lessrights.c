// libs: ntdll
#include <windows.h>
#include <stdio.h>

typedef LONG(NTAPI *ASK)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG(NTAPI *SET)(HANDLE, ULONG, void *, ULONG);
typedef LONG(NTAPI *VM)(HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *);
static __declspec(align(16)) BYTE b[0x2000];
static void *nt(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA("ntdll"), name);
}
static void lengths(const char *what, void *f, BOOL sets, const HANDLE *all, int n, int classes, const char *without) {
    printf("-- %s\n", what);
    for (int c = 0; c < classes; c++) {
        char word[8];
        sprintf(word, " %d ", c);
        if (strstr(without, word)) continue;
        printf("%d:", c);
        for (int i = 0; i < n; i++) {
            LONG s = 0;
            int size;
            for (size = 0; size < 1300; size += size < 4 ? 1 : 4) {
                memset(b, 0, 1300);
                s = sets ? ((SET)f)(all[i], c, b, size) : ((ASK)f)(all[i], c, b, size, NULL);
                if (s != 0xc0000004) break;
            }
            printf(" %d/%lx", s >= 0 || s == 0xc0000023 ? 0 : size, s);
        }
        printf("\n");
    }
}
int main(void) {
    DWORD p = GetCurrentProcessId(), t = GetCurrentThreadId();
    HANDLE process[] = {OpenProcess(SYNCHRONIZE, FALSE, p), OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p), NULL, GetCurrentThread()};
    HANDLE thread[] = {OpenThread(SYNCHRONIZE, FALSE, t), OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, t), NULL, GetCurrentProcess()};
    HANDLE changes[] = {OpenProcess(SYNCHRONIZE, FALSE, p), OpenProcess(PROCESS_SET_LIMITED_INFORMATION, FALSE, p), NULL};
    HANDLE alters[] = {OpenThread(SYNCHRONIZE, FALSE, t), OpenThread(THREAD_SET_LIMITED_INFORMATION, FALSE, t), NULL};
    lengths("asked about a process", nt("NtQueryInformationProcess"), FALSE, process, 4, 118, "");
    lengths("asked about a thread", nt("NtQueryInformationThread"), FALSE, thread, 4, 61, "");
    lengths("set for a process", nt("NtSetInformationProcess"), TRUE, changes, 3, 118, " 5 9 21 34 35 39 41 45 49 52 53 56 57 62 77 85 95 97 98 99 101 102 108 ");
    lengths("set for a thread", nt("NtSetInformationThread"), TRUE, alters, 3, 61, " 2 4 24 25 32 42 44 49 ");

    printf("-- memory\n");
    HANDLE memory[] = {process[0], process[1], OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, p), OpenProcess(PROCESS_VM_READ, FALSE, p), NULL};
    VM ask = nt("NtQueryVirtualMemory");
    for (int c = 0; c < 16; c++) {
        printf("%d:", c);
        for (int i = 0; i < 5; i++) {
            LONG s = 0;
            SIZE_T n;
            for (int size = 0; size < 0x2000; size += size < 64 ? 8 : 256) {
                memset(b, 0, sizeof b);
                s = ask(memory[i], (void *)main, c, b, size, &n);
                if (s != 0xc0000004 && s != 0x80000005) break;
            }
            printf(" %lx", c == 1 && s == 0xc0000004 ? 0 : s);
        }
        printf("\n");
    }
    return 0;
}
