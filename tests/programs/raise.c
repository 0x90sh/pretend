/* Asks for administrator rights, as uninstallers do. Never run it on a real desktop, where Windows
   would prompt the user. */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

static int has(void) {
    HANDLE t;
    DWORD is = 0, kind = 0, n;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    GetTokenInformation(t, TokenElevation, &is, 4, &n);
    GetTokenInformation(t, TokenElevationType, &kind, 4, &n);
    CloseHandle(t);
    return is * 10 + kind;
}
int main(int n, char **v) {
    char me[MAX_PATH], dir[MAX_PATH];
    DWORD code = 0, len;
    GetModuleFileNameA(0, me, MAX_PATH);
    GetCurrentDirectoryA(MAX_PATH, dir);
    if (n > 1 && !strcmp(v[1], "said")) {
        FILE *f = fopen("C:\\Users\\Public\\said.txt", "w");
        STARTUPINFOA s;
        GetStartupInfoA(&s);
        HANDLE p = CreateFileA("C:\\Program Files\\raise.txt", GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
        fprintf(f, "rights %d, %d words, %s, show %d in %s, %s, ", has(), n, v[2], s.wShowWindow, dir, s.lpDesktop);
        fprintf(f, "may write %d", p != INVALID_HANDLE_VALUE);
        fclose(f);
        return 7;
    }
    printf("rights %d\n", has());
    if (n > 1) {
        STARTUPINFOA s = {sizeof s};
        PROCESS_INFORMATION p;
        char line[] = "asks.exe";
        BOOL ok = CreateProcessA(v[1], line, 0, 0, 0, 0, 0, 0, &s, &p);
        printf("without the shell %d %lu\n", ok, ok ? 0 : GetLastError());
        return 0;
    }
    SHELLEXECUTEINFOA e = {sizeof e};
    e.fMask = SEE_MASK_NOCLOSEPROCESS;
    e.lpVerb = "runas";
    e.lpFile = me;
    e.lpParameters = "said \"two words\"";
    e.lpDirectory = "C:\\Windows";
    e.nShow = SW_SHOWNOACTIVATE;
    if (!ShellExecuteExA(&e)) return printf("no: %lu, %d\n", GetLastError(), (int)(INT_PTR)e.hInstApp), 1;
    WaitForSingleObject(e.hProcess, INFINITE);
    GetExitCodeProcess(e.hProcess, &code);
    char text[400] = "";
    HANDLE f = CreateFileA("C:\\Users\\Public\\said.txt", GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
    ReadFile(f, text, sizeof text - 1, &len, 0);
    printf("ended with %lu: %s\n", code, text);
    return 0;
}
