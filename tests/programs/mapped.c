/* A library that is loaded by hand from memory, see checks.c. */
#include <stdio.h>
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE me, DWORD reason, void *more) {
    char line[64];
    (void)me, (void)more;
    if (reason == DLL_PROCESS_ATTACH) {
        lstrcpynA(line, GetCommandLineA(), sizeof line);
        OutputDebugStringA(line);
    }
    return TRUE;
}

__declspec(dllexport) void begin(void) {
    char room[MAX_PATH];
    HMODULE lib = LoadLibraryA("version.dll");
    GetTempPathA(sizeof room, room);
    if (GetFileAttributesA("C:\\ProgramData\\mapped.cfg") == INVALID_FILE_ATTRIBUTES && lib) puts("mapped");
    fflush(stdout);
}
