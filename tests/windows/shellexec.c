// libs: shell32 user32 ole32
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>
static void start(const char *what, const char *verb, const char *file, const char *args, const char *dir, ULONG mask) {
    SHELLEXECUTEINFOA e = {sizeof e};
    e.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | mask;
    e.lpVerb = verb; e.lpFile = file; e.lpParameters = args; e.lpDirectory = dir;
    e.nShow = SW_HIDE;
    SetLastError(0);
    BOOL ok = ShellExecuteExA(&e);
    DWORD err = GetLastError(), code = 77;
    printf("%s: %d %lu, instance %s", what, ok, ok ? 0 : err, (INT_PTR)e.hInstApp > 32 ? "good" : "bad");
    if (!ok) printf(" %d", (int)(INT_PTR)e.hInstApp);
    if (e.hProcess) {
        WaitForSingleObject(e.hProcess, 20000);
        GetExitCodeProcess(e.hProcess, &code);
        printf(", ended with %lu", code);
        CloseHandle(e.hProcess);
    }
    printf("\n");
    fflush(stdout);
}
int main(int argc, char **argv) {
    char dir[MAX_PATH], bat[MAX_PATH], find[MAX_PATH];
    if (argc > 2) return atoi(argv[2]);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    GetTempPathA(MAX_PATH, dir);
    start("cmd by name", 0, "cmd", "/c exit 9", 0, 0);
    start("with a verb", "open", "cmd.exe", "/c exit 8", dir, 0);
    start("whole path", 0, "C:\\Windows\\System32\\cmd.exe", "/c if /i \"%cd%\\\"==\"%temp%\\\" (exit 5) else exit 6", dir, 0);
    char me[MAX_PATH];
    GetModuleFileNameA(0, me, MAX_PATH);
    start("this program", 0, me, "code 23", 0, 0);
    start("without waiting for the shell", 0, "cmd", "/c exit 4", 0, SEE_MASK_NOASYNC);
    sprintf(bat, "%srv shell test.bat", dir);
    FILE *f = fopen(bat, "w");
    fputs("@exit 31\n", f);
    fclose(f);
    start("a script", 0, bat, "", 0, 0);
    DeleteFileA(bat);
    start("no such program", 0, "pd-no-such-program", 0, 0, 0);
    start("no such verb", "pdverb", "cmd", 0, 0, 0);
    printf("find cmd: %d", (INT_PTR)FindExecutableA("cmd.exe", 0, find) > 32); printf(" %s\n", _strlwr(find));
    printf("old call: %d\n", (INT_PTR)ShellExecuteA(0, 0, "cmd", "/c exit", 0, SW_HIDE) > 32);
    printf("old call, nothing there: %d\n", (int)(INT_PTR)ShellExecuteA(0, 0, "C:\\pd nothing\\x.exe", 0, 0, SW_HIDE));
    CoUninitialize();
    return 0;
}
