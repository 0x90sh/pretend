// libs: ntdll
#include <windows.h>
#include <winternl.h>
#include <stdio.h>

NTSTATUS NTAPI NtQueryInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, FILE_INFORMATION_CLASS);
NTSTATUS NTAPI NtQueryVolumeInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);

static int steady(int c) {
    switch (c) {
    case 5: case 6 + 100: case 7: case 8: case 14: case 16: case 17: case 20: case 21: case 28: case 29: case 34 + 100: case 35: case 41: case 43: case 47: case 51: case 54: case 71: case 53: case 67: case 74: case 76: case 82: return 1;
    }
    return 0;
}
static void all(const char *what, HANDLE h) {
    static unsigned char b[1 << 16];
    printf("-- %s\n", what);
    for (int c = 0; c < 84; c++) {
        IO_STATUS_BLOCK io;
        if (c == 9 || c == 48 || c == 49 || c == 18 || c == 46) continue;
        memset(b, 0xcc, sizeof b);
        io.Status = 0x77, io.Information = 0x77;
        NTSTATUS s = NtQueryInformationFile(h, &io, b, sizeof b, c);
        printf("%d: %lx", c, s);
        if (s >= 0 && c == 47) printf(b[0] ? " has a list" : " %lu", (ULONG)io.Information);
        else if (s >= 0) {
            printf(" %lu", (ULONG)io.Information);
            if (steady(c)) for (ULONG i = 0; i < io.Information && i < 48; i++) printf(" %02x", b[i]);
            ULONG n = (ULONG)io.Information;
            int least = 0;
            for (ULONG k = 0; k <= n; k++) if (NtQueryInformationFile(h, &io, b, k, c) >= 0) { least = k; break; }
            printf(" least %d", least);
        }
        printf("\n");
    }
}
int main(void) {
    char dir[MAX_PATH], p[MAX_PATH];
    DWORD n;
    GetTempPathA(MAX_PATH, dir);
    strcat(dir, "pdinfo");
    CreateDirectoryA(dir, NULL);
    sprintf(p, "%s\\f.txt", dir);
    HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, "hello file", 10, &n, NULL);
    all("a file", h);
    HANDLE d = CreateFileA(dir, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    all("a folder", d);
    HANDLE r, w;
    CreatePipe(&r, &w, NULL, 0);
    all("a pipe", w);
    HANDLE nul = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    all("nothing", nul);
    HANDLE few;
    DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &few, SYNCHRONIZE, FALSE, 0);
    all("a file without rights", few);
    DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &few, FILE_READ_ATTRIBUTES, FALSE, 0);
    all("a file with the right to see its attributes", few);
    CloseHandle(few);
    CloseHandle(h);
    CloseHandle(d);
    DeleteFileA(p);
    RemoveDirectoryA(dir);
    return 0;
}
