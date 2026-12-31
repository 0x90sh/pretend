// Console blocks run in a process of their own with a hidden console of 120 x 30.
#include "api.h"
#include "wide.h"

static HANDLE out, in;
static BOOL elsewhere_with(const char *block, DWORD console) {
    WCHAR me[MAX_PATH], line[MAX_PATH + 80];
    if (GetEnvironmentVariableA("PD_ALONE", NULL, 0)) {
        in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        SetConsoleScreenBufferSize(out, (COORD){120, 30});
        SetConsoleCtrlHandler(NULL, FALSE);
        return FALSE;
    }
    SetEnvironmentVariableA("PD_ALONE", "1");
    GetModuleFileNameW(NULL, me, MAX_PATH);
    swprintf(line, _countof(line), L"\"%s\" %S alone", me, block);
    STARTUPINFOW s = {sizeof s};
    s.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    s.wShowWindow = SW_HIDE;
    s.hStdOutput = s.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
    SetHandleInformation(s.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    PROCESS_INFORMATION p;
    DWORD code = 0;
    if (!CreateProcessW(NULL, line, NULL, NULL, TRUE, console, NULL, NULL, &s, &p)) say("does not start: %lu", GetLastError());
    else {
        WaitForSingleObject(p.hProcess, 20000);
        GetExitCodeProcess(p.hProcess, &code);
        if (code) say("ended with %lx", code);
        CloseHandle(p.hProcess), CloseHandle(p.hThread);
    }
    SetEnvironmentVariableA("PD_ALONE", NULL);
    return TRUE;
}
static BOOL elsewhere(const char *block) {
    return elsewhere_with(block, CREATE_NO_WINDOW);
}
static void cursor(const char *what) {
    CONSOLE_SCREEN_BUFFER_INFO i = {0};
    GetConsoleScreenBufferInfo(out, &i);
    say("%s: %d,%d colour %x", what, i.dwCursorPosition.X, i.dwCursorPosition.Y, i.wAttributes);
}
static void row(int y, int n) {
    WCHAR w[120];
    DWORD got = 0;
    COORD c = {0, (SHORT)y};
    ReadConsoleOutputCharacterW(out, w, n, c, &got);
    say_wn("row", w, got);
}
static void key(WCHAR c, WORD vk, BOOL down) {
    INPUT_RECORD r = {KEY_EVENT};
    DWORD n;
    r.Event.KeyEvent.bKeyDown = down, r.Event.KeyEvent.wRepeatCount = 1;
    r.Event.KeyEvent.wVirtualKeyCode = vk, r.Event.KeyEvent.uChar.UnicodeChar = c;
    WriteConsoleInputW(in, &r, 1, &n);
}
static void typed(const WCHAR *s) {
    for (; *s; s++) key(*s, *s == '\r' ? VK_RETURN : 0, TRUE), key(*s, *s == '\r' ? VK_RETURN : 0, FALSE);
}
