#include "console.h"

T(GetConsoleMode) {
    if (elsewhere("GetConsoleMode")) return;
    DWORD m = 0;
    BOOL ok = GetConsoleMode(in, &m);
    say("in %d %lx", ok, m);
    ok = GetConsoleMode(out, &m);
    say("out %d %lx", ok, m);
    say_e("a pipe", GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &m));
    say_e("nothing", GetConsoleMode(NULL, &m));
}
T(SetConsoleMode) {
    if (elsewhere("SetConsoleMode")) return;
    DWORD m = 0;
    say("%d", SetConsoleMode(in, ENABLE_PROCESSED_INPUT));
    GetConsoleMode(in, &m);
    say("%lx", m);
    say_e("echo without lines", SetConsoleMode(in, ENABLE_ECHO_INPUT));
    say("sequences %d", SetConsoleMode(out, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING));
    GetConsoleMode(out, &m);
    say("%lx", m);
    WriteConsoleA(out, "\x1b[31mred\x1b[0m", 12, &m, NULL);
    cursor("after a sequence");
    say_e("unknown bits", SetConsoleMode(out, 0x10000));
    say_e("a pipe", SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), 1));
}
T(WriteConsoleW) {
    if (elsewhere("WriteConsoleW")) return;
    DWORD n = 0;
    BOOL ok = WriteConsoleW(out, L"hello \xe4\x20ac\r\nnext\tx", 16, &n, NULL);
    say("%d %lu", ok, n);
    row(0, 10), row(1, 12);
    cursor("at");
    say("nothing %d", WriteConsoleW(out, L"", 0, &n, NULL));
    WCHAR big[150];
    for (int i = 0; i < 150; i++) big[i] = 'a' + i % 26;
    WriteConsoleW(out, big, 150, &n, NULL);
    cursor("over the end of the line");
    for (int i = 0; i < 30; i++) WriteConsoleW(out, L"\n", 1, &n, NULL);
    cursor("scrolled");
    say_e("a pipe", WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), L"x", 1, &n, NULL));
    say_e("the wrong end", WriteConsoleW(in, L"x", 1, &n, NULL));
    HANDLE copy;
    DuplicateHandle(GetCurrentProcess(), out, GetCurrentProcess(), &copy, SYNCHRONIZE, FALSE, 0);
    say_e("a copy without rights", WriteConsoleW(copy, L"x", 1, &n, NULL));
    say_e("as a file", WriteFile(copy, "x", 1, &n, NULL));
}
T(WriteConsoleA) {
    if (elsewhere("WriteConsoleA")) return;
    DWORD n = 0;
    SetConsoleOutputCP(1252);
    BOOL ok = WriteConsoleA(out, "gr\xfc\xdf" "e", 5, &n, NULL);
    say("%d %lu", ok, n);
    SetConsoleOutputCP(CP_UTF8);
    ok = WriteConsoleA(out, " \xe2\x82\xac", 4, &n, NULL);
    say("%d %lu", ok, n);
    row(0, 8);
    WriteConsoleA(out, "\xe2", 1, &n, NULL);
    WriteConsoleA(out, "\x82\xac!", 3, &n, NULL);
    row(0, 10);
    ok = WriteFile(out, "\rFILE", 5, &n, NULL);
    say("as a file %d %lu", ok, n);
    row(0, 10);
}
T(ReadConsoleW) {
    if (elsewhere("ReadConsoleW")) return;
    WCHAR w[32] = L"";
    DWORD n = 0;
    typed(L"hello\r");
    BOOL ok = ReadConsoleW(in, w, 32, &n, NULL);
    say("%d %lu", ok, n);
    say_wn("text", w, n);
    row(0, 8);
    typed(L"abcdef\r");
    ReadConsoleW(in, w, 4, &n, NULL);
    say_wn("part", w, n);
    ReadConsoleW(in, w, 32, &n, NULL);
    say_wn("rest", w, n);
    typed(L"ab\bc\r");
    ReadConsoleW(in, w, 32, &n, NULL);
    say_wn("corrected", w, n);
    SetConsoleMode(in, 0);
    typed(L"xy");
    ReadConsoleW(in, w, 32, &n, NULL);
    say_wn("without lines", w, n);
    say_e("a pipe", ReadConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), w, 1, &n, NULL));
}
T(ReadConsoleA) {
    if (elsewhere("ReadConsoleA")) return;
    char b[32] = "";
    DWORD n = 0;
    SetConsoleCP(1252);
    typed(L"h\xe4llo\r");
    BOOL ok = ReadConsoleA(in, b, 32, &n, NULL);
    say("%d", ok);
    say_bytes("text", b, n);
    typed(L"file\r");
    ok = ReadFile(in, b, 32, &n, NULL);
    say("as a file %d", ok);
    say_bytes("text", b, n);
}
T(ReadConsoleInputW) {
    if (elsewhere("ReadConsoleInputW")) return;
    INPUT_RECORD r[8];
    DWORD n = 0;
    FlushConsoleInputBuffer(in);
    key('a', 'A', TRUE), key('a', 'A', FALSE);
    BOOL ok = ReadConsoleInputW(in, r, 1, &n);
    say("%d %lu: %x down %d %c %x", ok, n, r[0].EventType, r[0].Event.KeyEvent.bKeyDown, r[0].Event.KeyEvent.uChar.UnicodeChar, r[0].Event.KeyEvent.wVirtualKeyCode);
    ok = ReadConsoleInputW(in, r, 8, &n);
    say("%d %lu: down %d", ok, n, r[0].Event.KeyEvent.bKeyDown);
    INPUT_RECORD all[3] = {{MOUSE_EVENT}, {WINDOW_BUFFER_SIZE_EVENT}, {FOCUS_EVENT}};
    all[0].Event.MouseEvent.dwMousePosition.X = 5;
    WriteConsoleInputW(in, all, 3, &n);
    ReadConsoleInputW(in, r, 8, &n);
    say("%lu kinds %x %x %x", n, r[0].EventType, r[1].EventType, r[2].EventType);
    say_e("the wrong end", ReadConsoleInputW(out, r, 1, &n));
}
T(PeekConsoleInputA) {
    if (elsewhere("PeekConsoleInputA")) return;
    INPUT_RECORD r[8];
    DWORD n = 7;
    FlushConsoleInputBuffer(in);
    BOOL ok = PeekConsoleInputA(in, r, 8, &n);
    say("empty %d %lu", ok, n);
    key('b', 'B', TRUE);
    for (int i = 0; i < 2; i++) {
        ok = PeekConsoleInputA(in, r, 8, &n);
        say("%d %lu %c", ok, n, r[0].Event.KeyEvent.uChar.AsciiChar);
    }
    say_e("a pipe", PeekConsoleInputA(GetStdHandle(STD_OUTPUT_HANDLE), r, 8, &n));
}
T(GetNumberOfConsoleInputEvents) {
    if (elsewhere("GetNumberOfConsoleInputEvents")) return;
    DWORD n = 7;
    FlushConsoleInputBuffer(in);
    BOOL ok = GetNumberOfConsoleInputEvents(in, &n);
    say("%d %lu", ok, n);
    typed(L"abc");
    GetNumberOfConsoleInputEvents(in, &n);
    say("%lu, a wait ends %lu", n, WaitForSingleObject(in, 0));
    FlushConsoleInputBuffer(in);
    say("none left: a wait ends %lu", WaitForSingleObject(in, 0));
    say_e("the wrong end", GetNumberOfConsoleInputEvents(out, &n));
}
T(GetConsoleScreenBufferInfo) {
    if (elsewhere("GetConsoleScreenBufferInfo")) return;
    CONSOLE_SCREEN_BUFFER_INFO i = {0};
    say("%d", GetConsoleScreenBufferInfo(out, &i));
    say("%dx%d at %d,%d colour %x", i.dwSize.X, i.dwSize.Y, i.dwCursorPosition.X, i.dwCursorPosition.Y, i.wAttributes);
    say("window %d,%d to %d,%d", i.srWindow.Left, i.srWindow.Top, i.srWindow.Right, i.srWindow.Bottom);
    say("largest %d", i.dwMaximumWindowSize.X > 0 && i.dwMaximumWindowSize.Y > 0);
    say_e("a pipe", GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &i));
    say_e("the wrong end", GetConsoleScreenBufferInfo(in, &i));
}
T(SetConsoleTextAttribute) {
    if (elsewhere("SetConsoleTextAttribute")) return;
    DWORD n;
    WORD a[4];
    say("%d", SetConsoleTextAttribute(out, FOREGROUND_RED | FOREGROUND_INTENSITY | BACKGROUND_BLUE));
    WriteConsoleW(out, L"ab", 2, &n, NULL);
    SetConsoleTextAttribute(out, 7);
    WriteConsoleW(out, L"cd", 2, &n, NULL);
    ReadConsoleOutputAttribute(out, a, 4, (COORD){0, 0}, &n);
    say("%x %x %x %x", a[0], a[1], a[2], a[3]);
    say_e("unknown bits", SetConsoleTextAttribute(out, 0x3000));
    say_e("a pipe", SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), 7));
}
T(SetConsoleCursorPosition) {
    if (elsewhere("SetConsoleCursorPosition")) return;
    say("%d", SetConsoleCursorPosition(out, (COORD){10, 5}));
    cursor("at");
    say_e("outside", SetConsoleCursorPosition(out, (COORD){120, 5}));
    say_e("below 0", SetConsoleCursorPosition(out, (COORD){-1, 5}));
    cursor("still");
    say_e("a pipe", SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), (COORD){0, 0}));
}
T(FillConsoleOutputCharacterW) {
    if (elsewhere("FillConsoleOutputCharacterW")) return;
    DWORD n = 0;
    BOOL ok = FillConsoleOutputCharacterW(out, L'*', 125, (COORD){2, 0}, &n);
    say("%d %lu", ok, n);
    row(0, 5), row(1, 10);
    cursor("stays");
    ok = FillConsoleOutputCharacterW(out, L'+', 100, (COORD){110, 29}, &n);
    say("at the end %d %lu", ok, n);
    ok = FillConsoleOutputCharacterW(out, L'+', 100, (COORD){70, 30}, &n);
    say("outside %d %lu", ok, n);
}
T(GetConsoleCP) {
    if (elsewhere("GetConsoleCP")) return;
    say("%d", GetConsoleCP() == GetOEMCP());
    say("%d", SetConsoleCP(1252));
    say("%u", GetConsoleCP());
    say_e("no such page", SetConsoleCP(12345));
    FreeConsole();
    say_e("no console", GetConsoleCP());
}
T(GetConsoleOutputCP) {
    if (elsewhere("GetConsoleOutputCP")) return;
    say("%d", GetConsoleOutputCP() == GetOEMCP());
    say("%d", SetConsoleOutputCP(CP_UTF8));
    say("%u", GetConsoleOutputCP());
    say_e("no such page", SetConsoleOutputCP(12345));
}
T(SetConsoleTitleW) {
    if (elsewhere("SetConsoleTitleW")) return;
    WCHAR w[64] = L"";
    say("%d", SetConsoleTitleW(L"a t\xeftle"));
    say("%lu", GetConsoleTitleW(w, 64));
    say_w("title", w);
    say("%d", SetConsoleTitleW(L""));
    SetLastError(0);
    DWORD n = GetConsoleTitleW(w, 64);
    say("empty %lu error %lu", n, GetLastError());
}
static LONG heard;
static HANDLE came;
static BOOL WINAPI first_one(DWORD what) {
    heard = heard * 10 + 1 + what;
    SetEvent(came);
    return TRUE;
}
static BOOL WINAPI second_one(DWORD what) {
    heard = heard * 10 + 5 + what;
    return FALSE;
}
T(SetConsoleCtrlHandler) {
    if (elsewhere("SetConsoleCtrlHandler")) return;
    came = CreateEventA(NULL, FALSE, FALSE, NULL);
    say("%d", SetConsoleCtrlHandler(first_one, TRUE));
    say("%d", SetConsoleCtrlHandler(second_one, TRUE));
    say("%d", GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0));
    say("%lu", WaitForSingleObject(came, 5000));
    say("the last one first: %ld", heard);
    heard = 0;
    GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
    say("%lu", WaitForSingleObject(came, 5000));
    say("break: %ld", heard);
    say("%d", SetConsoleCtrlHandler(second_one, FALSE));
    say_e("not there any more", SetConsoleCtrlHandler(second_one, FALSE));
    heard = 0;
    say("not at all %d", SetConsoleCtrlHandler(NULL, TRUE));
    GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
    say("%lu %ld", WaitForSingleObject(came, 200), heard);
}
T(GetConsoleWindow) {
    if (elsewhere("GetConsoleWindow")) return;
    say("made without a window %d", GetConsoleWindow() != NULL);
    FreeConsole();
    say("none %d", GetConsoleWindow() != NULL);
    AllocConsole();
    HWND w = GetConsoleWindow();
    HMODULE u = LoadLibraryA("user32");
    BOOL(WINAPI *is)(HWND) = (void *)GetProcAddress(u, "IsWindow"), (WINAPI *seen)(HWND) = (void *)GetProcAddress(u, "IsWindowVisible");
    int(WINAPI *kind)(HWND, WCHAR *, int) = (void *)GetProcAddress(u, "GetClassNameW");
    WCHAR c[64] = L"";
    say("own one %d hidden %d", is(w), !seen(w));
    kind(w, c, 64);
    say_w("class", c);
    FreeConsole();
}
T(FreeConsole) {
    if (elsewhere("FreeConsole")) return;
    DWORD n;
    say("%d", FreeConsole());
    say_e("again", FreeConsole());
    say_e("write", WriteConsoleA(out, "x", 1, &n, NULL));
    say_e("open", CreateFileA("CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
}
T(AllocConsole) {
    if (elsewhere("AllocConsole")) return;
    say_e("one is there", AllocConsole());
    FreeConsole();
    say("%d", AllocConsole());
    HANDLE h = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD m = 0, n = 0;
    BOOL ok = GetConsoleMode(h, &m);
    say("new one %d %lx", ok, m);
    ok = GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &m);
    say("output goes to it %d", ok);
    out = h;
    WriteConsoleW(h, L"hello", 5, &n, NULL);
    cursor("at");
}
T(AttachConsole) {
    if (elsewhere("AttachConsole")) return;
    say_e("one is there", AttachConsole(ATTACH_PARENT_PROCESS));
    DWORD own = GetCurrentProcessId(), all[8];
    say("processes %lu", GetConsoleProcessList(all, 8));
    WCHAR line[] = L"cmd.exe /c pause";
    STARTUPINFOW s = {sizeof s};
    PROCESS_INFORMATION p;
    HANDLE r, w;
    CreatePipe(&r, &w, NULL, 0);
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    s.dwFlags = STARTF_USESTDHANDLES, s.hStdInput = r;
    CreateProcessW(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &s, &p);
    Sleep(300);
    FreeConsole();
    say("%d", AttachConsole(p.dwProcessId));
    say("processes %lu, window %d", GetConsoleProcessList(all, 8), GetConsoleWindow() != NULL);
    TerminateProcess(p.hProcess, 0);
    FreeConsole();
    say_e("no such process", AttachConsole(0x7ffffff0));
    say_e("itself", AttachConsole(own));
}
