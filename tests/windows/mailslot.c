#include <stdio.h>
#include <windows.h>

#define NAME "\\\\.\\mailslot\\pdtest\\a"
static char b[100];
static DWORD n;

static DWORD WINAPI later(void *p) {
    Sleep(100);
    HANDLE h = CreateFileA(NAME, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    DWORD done;
    int r = WriteFile(h, "hello", 5, &done, 0);
    printf("wrote %d %lu\n", r, done);
    CloseHandle(h);
    return 0;
}
static void take(HANDLE h, const char *what) {
    n = 7;
    SetLastError(0);
    int r = ReadFile(h, b, 100, &n, 0);
    printf("%s: %d %lu, error %lu\n", what, r, n, GetLastError());
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    HANDLE h = CreateMailslotA(NAME, 0, 300, 0);
    DWORD t = GetTickCount();
    take(h, "empty");
    printf("waited %d\n", GetTickCount() - t >= 280);
    HANDLE k = CreateThread(0, 0, later, 0, 0, 0);
    ReadFile(h, b, 100, &n, 0);
    WaitForSingleObject(k, INFINITE);
    printf("letter %lu %.5s\n", n, b);
    SetMailslotInfo(h, 0);
    take(h, "at once");
    SetMailslotInfo(h, 50);
    take(h, "short");
    DWORD max, next, count, wait;
    int r = GetMailslotInfo(h, &max, &next, &count, &wait);
    printf("info %d: %lu %ld %lu %lu\n", r, max, (long)next, count, wait);
    OVERLAPPED o = {0};
    o.hEvent = CreateEventA(0, 1, 0, 0);
    SetLastError(0);
    r = ReadFile(h, b, 100, &n, &o);
    printf("overlapped %d %lu", r, GetLastError());
    printf(", wait %lu", WaitForSingleObject(o.hEvent, 2000));
    r = GetOverlappedResult(h, &o, &n, 0);
    printf(", result %d %lu\n", r, GetLastError());
    return 0;
}
