// ConsoleControl from a program that is no console: it may only say that one of its processes comes
// to the foreground. The structure has no 32-bit form, so every call is refused there.
// quiet
// libs: user32
#include <windows.h>
#include <stdio.h>
int main(void) {
    LONG(NTAPI * call)(int, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("user32"), "ConsoleControl");
    struct {
        HANDLE process;
        BOOL on;
    } s = {GetCurrentProcess(), 1};
    DWORD me = GetCurrentProcessId(), rights[] = {PROCESS_ALL_ACCESS, PROCESS_SET_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION};
    GetDesktopWindow();
    printf("itself: %lx\nwith rights:", call(5, &s, sizeof s));
    for (int i = 0; i < 4; i++) s.process = OpenProcess(rights[i], 0, me), printf(" %lx", call(5, &s, sizeof s));
    HANDLE wrong[] = {0, (HANDLE)0x12344, CreateEventA(0, 0, 0, 0)};
    printf("\nwrong handles:");
    for (int i = 0; i < 3; i++) s.process = wrong[i], printf(" %lx", call(5, &s, sizeof s));
    ULONG sizes[] = {0, 4, 12, 15, 17, 24};
    printf("\nwrong sizes:");
    for (int i = 0; i < 6; i++) printf(" %lx", call(5, &s, sizes[i]));
    printf("\nwrong places: %lx %lx %lx\n", call(5, 0, 16), call(5, (void *)0x10000, 16), call(5, (char *)&s + 1, 16));
    printf("no such command: %lx %lx %lx\n", call(8, &s, 16), call(9, &s, 16), call(-1, &s, 16));
    return 0;
}
