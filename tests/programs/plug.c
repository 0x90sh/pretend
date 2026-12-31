/* A library. `area` takes three numbers, `is_alive` says whether the library was told to go,
   `open_table` takes text of 2 bytes per character. */
#include <windows.h>

#ifndef _WIN64
#pragma comment(linker, "/export:area=_area@12")
#endif

static int alive;

#ifdef _WIN64
__declspec(dllexport)
#endif
int __stdcall area(int a, int b, int c) { return a * b + c; }

__declspec(dllexport) int is_alive(void) { return alive; }

__declspec(dllexport) HANDLE open_table(const WCHAR *name) {
    return CreateFileW(name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
}

BOOL WINAPI DllMain(HINSTANCE self, DWORD why, void *more) {
    (void)self;
    (void)more;
    alive = why != DLL_PROCESS_DETACH;
    return TRUE;
}
