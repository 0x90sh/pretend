// libs: user32
#include "console.h"

static BOOL windowed(const char *block) {
    if (elsewhere_with(block, CREATE_NEW_CONSOLE)) return TRUE;
    SetConsoleTitleA("my title");
    Sleep(300);
    return FALSE;
}
T(GetConsoleOriginalTitleW) {
    if (windowed("GetConsoleOriginalTitleW")) return;
    HWND h = GetConsoleWindow();
    char a[100];
    WCHAR w[MAX_PATH + 80], me[MAX_PATH];
    DWORD l = GetModuleFileNameW(NULL, me, MAX_PATH);
    memset(w, '#', sizeof w);
    say("%d", GetConsoleOriginalTitleW(w, _countof(w)) == l);
    say("%d %x", !_wcsnicmp(w, me, l), w[l]);
    say("%d", GetConsoleOriginalTitleW(w, l) == l);
    say("%d %x", !_wcsnicmp(w, me, l - 1), w[l - 1]);
    memset(a, '#', sizeof a);
    say("%d", GetWindowTextA(h, a, sizeof a));
    say("%s", a);
    memset(a, '#', sizeof a);
    say("%lu", GetConsoleTitleA(a, sizeof a));
    say("%.10s", a);
    memset(a, '#', sizeof a);
    say("%d", (int)SendMessageA(h, WM_GETTEXT, 4, (LPARAM)a));
    say("%s", a);
    say("%d", (int)SendMessageW(h, WM_GETTEXTLENGTH, 0, 0));
    say("%d", SetWindowTextW(h, L"other"));
    GetWindowTextW(h, w, 100);
    say_w("window", w);
    GetConsoleTitleW(w, 100);
    say_w("console", w);
    say("%d %d", (int)SendMessageA(h, WM_NULL, 0, 0), PostMessageA(h, WM_NULL, 0, 0));
    DWORD pid = 0;
    say("%d", GetWindowThreadProcessId(h, &pid) == GetCurrentThreadId());
    say("%d", pid == GetCurrentProcessId());
}
T(SetConsoleWindowInfo) {
    if (windowed("SetConsoleWindowInfo")) return;
    HWND h = GetConsoleWindow();
    RECT r, s;
    say("%d", GetWindowRect(h, &r));
    say("%d", MoveWindow(h, 50, 60, r.right - r.left, r.bottom - r.top, TRUE));
    GetWindowRect(h, &s);
    say("%ld %ld %d", s.left, s.top, EqualRect(&r, &(RECT){r.left, r.top, r.left + s.right - s.left, r.top + s.bottom - s.top}));
    LONG style = GetWindowLongA(h, GWL_STYLE);
    say("%lx", style);
    say("%d", SetWindowLongA(h, GWL_STYLE, style & ~(WS_SIZEBOX | WS_MAXIMIZEBOX)) == style);
    say("%lx", GetWindowLongA(h, GWL_STYLE));
    HMENU m = GetSystemMenu(h, FALSE);
    say("%d", DeleteMenu(m, SC_CLOSE, MF_BYCOMMAND));
    say("%x", GetMenuState(m, SC_CLOSE, MF_BYCOMMAND));
    say_e("destroy", DestroyWindow(h));
    say("%d %d %d", IsWindowVisible(h), IsIconic(h), IsWindowUnicode(h));
    say("%lx", GetClassLongA(h, GCL_STYLE));
    say("%d", SetConsoleWindowInfo(out, TRUE, &(SMALL_RECT){0, 0, 99, 19}));
    CONSOLE_SCREEN_BUFFER_INFO i;
    GetConsoleScreenBufferInfo(out, &i);
    say("%d,%d-%d,%d", i.srWindow.Left, i.srWindow.Top, i.srWindow.Right, i.srWindow.Bottom);
    say_e("beside it", SetConsoleWindowInfo(out, TRUE, &(SMALL_RECT){-1, 0, 50, 10}));
}
T(AddConsoleAliasW) {
    if (elsewhere("AddConsoleAliasW")) return;
    WCHAR exe[] = L"pd.exe", w[200];
    say("%d", AddConsoleAliasW(L"ll", L"dir /w $1", exe));
    say("%lu", GetConsoleAliasW(L"ll", w, sizeof w, exe));
    say_w("one", w);
    say_e("none", GetConsoleAliasW(L"xx", w, sizeof w, exe));
    AddConsoleAliasW(L"a", L"b", exe);
    say("%lu", GetConsoleAliasesLengthW(exe));
    DWORD n = GetConsoleAliasesW(w, sizeof w, exe);
    say_wn("all", w, n / 2);
    say("%lu", GetConsoleAliasExesLengthW());
    say("%d", AddConsoleAliasW(L"ll", NULL, exe));
    say("%lu", GetConsoleAliasesLengthW(exe));
}
T(WriteConsoleOutputCharacterA) {
    if (elsewhere("WriteConsoleOutputCharacterA")) return;
    DWORD n;
    say("%d", SetConsoleOutputCP(932));
    say("%d", WriteConsoleA(out, "\x82\xa0!", 3, &n, NULL));
    cursor("behind");
    row(0, 6);
    WriteConsoleA(out, "\x82", 1, &n, NULL);
    cursor("half");
    WriteConsoleA(out, "\xa0", 1, &n, NULL);
    cursor("whole");
    row(0, 8);
    char a[20] = {0};
    say("%d", ReadConsoleOutputCharacterA(out, a, 8, (COORD){0, 0}, &n));
    say("%lu", n);
    say("%d", WriteConsoleOutputCharacterA(out, "abc", 3, (COORD){1, 0}, &n));
    row(0, 8);
}
T(SetConsoleActiveScreenBuffer) {
    if (elsewhere("SetConsoleActiveScreenBuffer")) return;
    DWORD n, m;
    HANDLE s = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    HANDLE r = CreateConsoleScreenBuffer(GENERIC_READ, FILE_SHARE_READ, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    say_e("write", WriteConsoleA(r, "x", 1, &n, NULL));
    say_e("show", SetConsoleActiveScreenBuffer(r));
    say_e("mode", GetConsoleMode(r, &m));
    say("%d", WriteConsoleA(out, "first", 5, &n, NULL));
    say("%d", WriteConsoleA(s, "second", 6, &n, NULL));
    say("%d", SetConsoleActiveScreenBuffer(s));
    out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    row(0, 6);
    say_e("no kind", CreateConsoleScreenBuffer(GENERIC_READ, 0, NULL, 7, NULL) != INVALID_HANDLE_VALUE);
    HANDLE c = CreateFileA("CON", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    say("out %d", GetConsoleScreenBufferInfo(c, &(CONSOLE_SCREEN_BUFFER_INFO){0}));
    c = CreateFileA("CON", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    say("in %d", GetNumberOfConsoleInputEvents(c, &n));
    say_e("both", CreateFileA("CON", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
}
