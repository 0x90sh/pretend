/* The library that mapper.c loads. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int ready;

BOOL WINAPI DllMain(HINSTANCE self, DWORD why, void *more) {
    if (why == DLL_PROCESS_ATTACH) ready = 7;
    return TRUE;
}

__declspec(noinline) int weigh(const char *s) {
    int n = 0;
    while (*s) n = n * 31 + *s++;
    return n;
}

__declspec(dllexport) int Work(int n) {
    char name[64] = "";
    DWORD size = sizeof name;
    GetComputerNameA(name, &size);
    SetEnvironmentVariableA("PART", "mapped by hand");
    printf("inside of %s: %d\n", name, weigh("a text of the mapped library"));
    fflush(stdout);
    return n * ready;
}
