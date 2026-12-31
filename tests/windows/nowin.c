#include <windows.h>
#include <stdio.h>
#include <string.h>
static void attach(const char *who, DWORD id) {
    BOOL ok = AttachConsole(id);
    printf("  that of %s: %lu\n", who, ok ? 0 : GetLastError());
}
static void child(const char *how) {
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0);
    HANDLE in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0);
    printf("  output %d, input %d\n", out != INVALID_HANDLE_VALUE, in != INVALID_HANDLE_VALUE);
    DWORD ids[100], n = GetConsoleProcessList(ids, 100), wrote = 0, mode = 0;
    printf("  processes there: %lu, the first is me: %d\n", n, n && ids[0] == GetCurrentProcessId());
    printf("  mode %d", GetConsoleMode(out, &mode));
    printf(" %lx\n", mode);
    BOOL ok = WriteConsoleA(out, "nobody reads this\r\n", 19, &wrote, 0);
    printf("  written: %d %lu\n", ok, wrote);
    CONSOLE_SCREEN_BUFFER_INFO b = {0};
    ok = GetConsoleScreenBufferInfo(out, &b);
    printf("  place: %d %d,%d\n", ok, b.dwCursorPosition.X, b.dwCursorPosition.Y);
    ok = SetConsoleTitleA("a title");
    char t[40] = "";
    GetConsoleTitleA(t, 40);
    printf("  title: %d %s\n", ok, t);
    INPUT_RECORD r[4];
    n = 99;
    ok = GetNumberOfConsoleInputEvents(in, &n);
    printf("  waiting input: %d %lu\n", ok, n);
    n = 99;
    ok = PeekConsoleInputA(in, r, 4, &n);
    printf("  look at it: %d %lu\n", ok, n);
    printf("  wait: %lx\n", WaitForSingleObject(in, 20));
    ok = FreeConsole();
    out = CreateFileA("CONOUT$", GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0);
    printf("  after leaving: %d, output %d\n", ok, out != INVALID_HANDLE_VALUE);
    ok = FreeConsole();
    printf("  leaving nothing: %d\n", ok);
    attach("nobody", 0x7ffffff0);
    attach("me", GetCurrentProcessId());
    attach("the parent", ATTACH_PARENT_PROCESS);
    attach("the parent again", ATTACH_PARENT_PROCESS);
    n = GetConsoleProcessList(ids, 100);
    printf("  more than me there: %d, the last is me: %d\n", n > 1, n && ids[0] == GetCurrentProcessId());
    fflush(stdout);
}
int main(int argc, char **argv) {
    if (argc > 1) {
        child(argv[1]);
        return 7;
    }
    const struct { const char *name; DWORD flags; } all[] = {{"none", CREATE_NO_WINDOW}, {"again", CREATE_NO_WINDOW}, {"detached", DETACHED_PROCESS}};
    for (int i = 0; i < 3; i++) {
        char me[MAX_PATH], line[MAX_PATH + 40], text[4096];
        SECURITY_ATTRIBUTES sa = {sizeof sa, 0, TRUE};
        HANDLE r, w;
        GetModuleFileNameA(0, me, MAX_PATH);
        sprintf(line, "\"%s\" %s", me, all[i].name);
        CreatePipe(&r, &w, &sa, 0);
        SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si = {sizeof si};
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = si.hStdError = w;
        PROCESS_INFORMATION pi;
        printf("%s: %d\n", all[i].name, CreateProcessA(0, line, 0, 0, TRUE, all[i].flags, 0, 0, &si, &pi));
        CloseHandle(w);
        DWORD n, code;
        while (ReadFile(r, text, sizeof text, &n, 0) && n) fwrite(text, 1, n, stdout);
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
        printf("ended with %lu\n", code);
    }
    return 0;
}
