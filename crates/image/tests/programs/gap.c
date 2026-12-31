#include <windows.h>

#pragma section(".junk", read, execute)
__declspec(allocate(".junk")) const char junk[20000] = {1};

volatile int five = 5;

__declspec(noinline) int part(void) {
    return five;
}
__declspec(noinline) void unused(void) {
    ExitProcess(2);
}
__declspec(noinline) void second(void) {
    HRSRC found = FindResourceA(0, MAKEINTRESOURCEA(1), (LPCSTR)24);
    const char *text = found ? (const char *)LockResource(LoadResource(0, found)) : "";
    while (*text && *text != '<') text++;
    ExitProcess(part() + *text);
}
__declspec(code_seg(".junk")) void first(void) {
    if (junk[GetTickCount() ? 0 : 1] == 1) ExitProcess(1);
    unused();
    second();
}
