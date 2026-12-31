#include <windows.h>
#include <stdio.h>
int main(void) {
    DWORD level = 1, flags = 2;
    BOOL ok = GetProcessShutdownParameters(&level, &flags);
    printf("%d %lx %lx\n", ok, level, flags);
    ok = SetProcessShutdownParameters(0x300, SHUTDOWN_NORETRY);
    printf("%d\n", ok);
    ok = GetProcessShutdownParameters(&level, &flags);
    printf("%d %lx %lx\n", ok, level, flags);
    SetLastError(0);
    ok = SetProcessShutdownParameters(0x5000, 0);
    printf("%d %lu\n", ok, GetLastError());
    ok = GetProcessShutdownParameters(&level, &flags);
    printf("%d %lx %lx\n", ok, level, flags);
    return 0;
}
