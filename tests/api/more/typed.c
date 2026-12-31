#include "base/console.h"

static void waiting(const char *when) {
    INPUT_RECORD r[8];
    DWORD n = 0, left = 0;
    BOOL ok = PeekConsoleInputW(in, r, 8, &n);
    GetNumberOfConsoleInputEvents(in, &left);
    say("%s: %d, %lu of %lu", when, ok, n, left);
    for (DWORD i = 0; i < n; i++)
        if (r[i].EventType == KEY_EVENT) say("  key %d %x %x state %lx", r[i].Event.KeyEvent.bKeyDown, r[i].Event.KeyEvent.wVirtualKeyCode, r[i].Event.KeyEvent.uChar.UnicodeChar, r[i].Event.KeyEvent.dwControlKeyState);
        else if (r[i].EventType == MOUSE_EVENT) say("  mouse %d,%d %lx", r[i].Event.MouseEvent.dwMousePosition.X, r[i].Event.MouseEvent.dwMousePosition.Y, r[i].Event.MouseEvent.dwButtonState);
        else say("  kind %d", r[i].EventType);
}
T(WriteConsoleInputW) {
    if (elsewhere("WriteConsoleInputW")) return;
    FlushConsoleInputBuffer(in);
    INPUT_RECORD r[3] = {{KEY_EVENT}, {MOUSE_EVENT}, {MENU_EVENT}};
    r[0].Event.KeyEvent.bKeyDown = TRUE, r[0].Event.KeyEvent.wRepeatCount = 1;
    r[0].Event.KeyEvent.wVirtualKeyCode = 'A', r[0].Event.KeyEvent.uChar.UnicodeChar = 0x20ac, r[0].Event.KeyEvent.dwControlKeyState = SHIFT_PRESSED;
    r[1].Event.MouseEvent.dwMousePosition = (COORD){7, 3}, r[1].Event.MouseEvent.dwButtonState = 1;
    DWORD n = 0;
    BOOL ok = WriteConsoleInputW(in, r, 3, &n);
    say("%d %lu", ok, n);
    waiting("then");
    FlushConsoleInputBuffer(in);
    SetConsoleMode(in, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    typed(L"hi \xe4\r");
    WCHAR w[20];
    ok = ReadConsoleW(in, w, 20, &n, NULL);
    say("%d %lu", ok, n), say_wn("line", w, n);
    ok = WriteConsoleInputW(in, r, 0, &n);
    say("none %d %lu", ok, n);
    say_e("to the screen", WriteConsoleInputW(out, r, 1, &n));
    say_e("to a pipe", WriteConsoleInputW(GetStdHandle(STD_OUTPUT_HANDLE), r, 1, &n));
}
T(PeekConsoleInputW) {
    if (elsewhere("PeekConsoleInputW")) return;
    INPUT_RECORD r[4];
    DWORD n = 9;
    FlushConsoleInputBuffer(in);
    waiting("empty");
    typed(L"ab");
    waiting("typed");
    BOOL ok = PeekConsoleInputW(in, r, 1, &n);
    say("room for one %d %lu %c", ok, n, r[0].Event.KeyEvent.uChar.UnicodeChar);
    ReadConsoleInputW(in, r, 2, &n);
    waiting("two read");
    say_e("the screen", PeekConsoleInputW(out, r, 1, &n));
    say_e("NULL", PeekConsoleInputW(NULL, r, 1, &n));
}
T(SetConsoleCP) {
    if (elsewhere("SetConsoleCP")) return;
    UINT before = GetConsoleCP(), shown = GetConsoleOutputCP();
    static const UINT pages[] = {1252, 437, 65001, 12345};
    for (int i = 0; i < _countof(pages); i++) {
        SetLastError(0);
        BOOL ok = SetConsoleCP(pages[i]);
        say("%u: %d, error %lu, now %u", pages[i], ok, ok ? 0 : GetLastError(), GetConsoleCP());
    }
    say("output as before %d", GetConsoleOutputCP() == shown);
    char b[8] = "";
    DWORD n = 0;
    SetConsoleCP(437);
    SetConsoleMode(in, ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    typed(L"\xe4\r");
    ReadFile(in, b, 8, &n, NULL);
    say_bytes("in 437", b, n);
    SetConsoleCP(before);
    FreeConsole();
    say_e("without a console", SetConsoleCP(437));
    say("%u", GetConsoleCP());
}

static LONG WINAPI asked(EXCEPTION_POINTERS *p) {
    say("a handler was asked about %lx", p->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void watched(const char *how) {
    char line[MAX_PATH + 80] = "\"";
    STARTUPINFOA s = {sizeof s};
    PROCESS_INFORMATION p;
    DEBUG_EVENT e;
    s.dwFlags = STARTF_USESTDHANDLES;
    s.hStdOutput = s.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
    SetHandleInformation(s.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    GetModuleFileNameA(NULL, line + 1, MAX_PATH);
    strcat(line, "\" RaiseFailFastException alone");
    SetEnvironmentVariableA("PD_FAST", how);
    if (!CreateProcessA(NULL, line, NULL, NULL, TRUE, DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, NULL, NULL, &s, &p)) {
        say("does not start: %lu", GetLastError());
        return;
    }
    for (int going = 1; going && WaitForDebugEvent(&e, 10000);) {
        if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) CloseHandle(e.u.CreateProcessInfo.hFile);
        if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) CloseHandle(e.u.LoadDll.hFile);
        if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) going = 0;
        EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord;
        if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && r->ExceptionCode != EXCEPTION_BREAKPOINT && r->ExceptionCode != 0x4000001f) {
            say("%s: %lx, flags %lx, first chance %lu, %lu more", how, r->ExceptionCode, r->ExceptionFlags, e.u.Exception.dwFirstChance, r->NumberParameters);
            for (DWORD i = 0; i < r->NumberParameters && i < 3; i++) say("  %lx", (DWORD)r->ExceptionInformation[i]);
            say("  a place %d", r->ExceptionAddress != NULL);
            TerminateProcess(p.hProcess, 0);
        }
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, DBG_CONTINUE);
    }
    TerminateProcess(p.hProcess, 0);
    CloseHandle(p.hProcess), CloseHandle(p.hThread);
}
T(RaiseFailFastException) {
    char how[8];
    if (!GetEnvironmentVariableA("PD_FAST", how, 8)) {
        watched("nothing"), watched("own"), watched("place");
        SetEnvironmentVariableA("PD_FAST", NULL);
        return;
    }
    EXCEPTION_RECORD r = {0xe1234567, 0, NULL, NULL, 2, {11, 22}};
    AddVectoredExceptionHandler(1, asked);
    SetUnhandledExceptionFilter(asked);
    say("%s, in the child", how);
    __try {
        if (how[0] == 'n') RaiseFailFastException(NULL, NULL, 0);
        else RaiseFailFastException(&r, NULL, how[0] == 'p' ? FAIL_FAST_GENERATE_EXCEPTION_ADDRESS : 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("caught");
    }
    say("went on");
}
