// Control codes name the access they need: a write-only handle cannot peek, a read-only one cannot
// send.
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
static void ask(const char *who, HANDLE h, const char *what, DWORD code) {
    char in[64] = {0}, out[256];
    DWORD n = 0;
    BOOL ok = DeviceIoControl(h, code, in, sizeof in, out, sizeof out, &n, 0);
    printf("%s, %s: %lu\n", who, what, ok ? 0 : GetLastError());
}
int main(void) {
    HANDLE r, w;
    DWORD have = 77, mode = PIPE_NOWAIT;
    CreatePipe(&r, &w, 0, 0);
    BOOL ok = PeekNamedPipe(r, 0, 0, 0, &have, 0);
    printf("read end: %d %lu\n", ok, have);
    ok = PeekNamedPipe(w, 0, 0, 0, &have, 0);
    printf("write end: %d %lu\n", ok, ok ? 0 : GetLastError());
    ok = SetNamedPipeHandleState(w, &mode, 0, 0);
    printf("mode of the write end: %d\n", ok);
    ok = PeekNamedPipe(w, 0, 0, 0, &have, 0);
    printf("write end again: %d %lu\n", ok, ok ? 0 : GetLastError());
    struct { const char *name; DWORD access; } all[] = {{"nothing", 0}, {"attributes", FILE_READ_ATTRIBUTES}, {"read", GENERIC_READ}, {"write", GENERIC_WRITE}, {"both", GENERIC_READ | GENERIC_WRITE}};
    for (int i = 0; i < 5; i++) {
        HANDLE h = CreateFileA("rights.txt", all[i].access, 7, 0, OPEN_ALWAYS, 0, 0);
        ask(all[i].name, h, "sparse", FSCTL_SET_SPARSE);
        ask(all[i].name, h, "zero", FSCTL_SET_ZERO_DATA);
        ask(all[i].name, h, "ranges", FSCTL_QUERY_ALLOCATED_RANGES);
        ask(all[i].name, h, "compression", FSCTL_GET_COMPRESSION);
        ask(all[i].name, h, "reparse point", FSCTL_GET_REPARSE_POINT);
        ask(all[i].name, h, "object id", FSCTL_GET_OBJECT_ID);
        CloseHandle(h);
    }
    HANDLE h = CreateFileA("rights.txt", GENERIC_READ | GENERIC_WRITE, 7, 0, OPEN_ALWAYS, 0, 0);
    char text[] = "0123456789abcdef", back[40] = {0};
    DWORD n;
    WriteFile(h, text, 16, &n, 0);
    LONGLONG parts[][2] = {{3, 6}, {12, 100}, {6, 3}, {-1, 5}, {8, 8}};
    for (int i = 0; i < 5; i++) {
        ok = DeviceIoControl(h, FSCTL_SET_ZERO_DATA, parts[i], 16, 0, 0, &n, 0);
        printf("zero %lld to %lld: %lu\n", parts[i][0], parts[i][1], ok ? 0 : GetLastError());
    }
    SetFilePointer(h, 0, 0, FILE_BEGIN);
    ReadFile(h, back, 40, &n, 0);
    printf("%lu bytes: ", n);
    for (DWORD i = 0; i < n; i++) putchar(back[i] ? back[i] : '.');
    printf("\n");
    CloseHandle(h);
    DeleteFileA("rights.txt");
    return 0;
}
