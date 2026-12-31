#include <windows.h>
#include <stdio.h>
#include <string.h>
#define W 120
#define H 6
static HANDLE out, in;
static void at(const char *what) {
    CONSOLE_SCREEN_BUFFER_INFO b = {0};
    GetConsoleScreenBufferInfo(out, &b);
    printf("%s: %d,%d colour %x\n", what, b.dwCursorPosition.X, b.dwCursorPosition.Y, b.wAttributes);
}
static void row(int y, int n) {
    WCHAR t[W];
    WORD a[W];
    DWORD got = 0, more = 0;
    COORD c = {0, (SHORT)y};
    ReadConsoleOutputCharacterW(out, t, n, c, &got);
    ReadConsoleOutputAttribute(out, a, n, c, &more);
    printf("  %2d %lu %lu [", y, got, more);
    DWORD end = got;
    while (end && t[end - 1] == ' ') end--;
    for (DWORD i = 0; i < end; i++) t[i] < 32 || t[i] > 126 ? printf("<%x>", t[i]) : putchar(t[i]);
    printf("]");
    for (DWORD i = 0; i < more; i++) if (!i || a[i] != a[i - 1]) printf(" %lu:%x", i, a[i]);
    printf("\n");
}
static void say(const WCHAR *t) {
    DWORD n;
    WriteConsoleW(out, t, (DWORD)wcslen(t), &n, 0);
}
static void letters(int n) {
    WCHAR t[2 * W];
    for (int i = 0; i < n; i++) t[i] = L'a' + i % 26;
    t[n] = 0;
    say(t);
}
static void go(int x, int y) {
    COORD c = {(SHORT)x, (SHORT)y};
    SetConsoleCursorPosition(out, c);
}
static void clear(void) {
    DWORD n;
    COORD c = {0, 0};
    SetConsoleTextAttribute(out, 7);
    FillConsoleOutputCharacterA(out, ' ', W * H, c, &n);
    FillConsoleOutputAttribute(out, 7, W * H, c, &n);
    go(0, 0);
}
static void block(const char *what, int x, int y, int l, int t, int r, int b) {
    CHAR_INFO c[64];
    for (int i = 0; i < 64; i++) c[i].Char.UnicodeChar = '#', c[i].Attributes = 0x99;
    COORD size = {8, 8}, from = {(SHORT)x, (SHORT)y};
    SMALL_RECT s = {(SHORT)l, (SHORT)t, (SHORT)r, (SHORT)b};
    BOOL ok = ReadConsoleOutputW(out, c, size, from, &s);
    printf("%s: %d, %d,%d to %d,%d\n", what, ok, s.Left, s.Top, s.Right, s.Bottom);
    for (int i = 0; i < 8; i++) {
        printf("  ");
        for (int j = 0; j < 8; j++) printf("%c%x ", c[i * 8 + j].Char.UnicodeChar, c[i * 8 + j].Attributes);
        printf("\n");
    }
}
static void keys(const char *what) {
    INPUT_RECORD r[32];
    DWORD n = 0;
    GetNumberOfConsoleInputEvents(in, &n);
    printf("%s: %lu waiting:", what, n);
    if (n) ReadConsoleInputW(in, r, 32, &n);
    for (DWORD i = 0; i < n; i++)
        if (r[i].EventType == KEY_EVENT) printf(" %s%x", r[i].Event.KeyEvent.bKeyDown ? "+" : "-", r[i].Event.KeyEvent.uChar.UnicodeChar);
        else printf(" event %d", r[i].EventType);
    printf("\n");
}
static BOOL WINAPI pressed(DWORD what) {
    printf("handler: %lu\n", what);
    fflush(stdout);
    return TRUE;
}
static void texts(void) {
    DWORD n;
    SetConsoleMode(out, 3);
    clear();
    say(L"one\r\ntwo\n\tthree\bX\a!");
    at("text"); row(0, W); row(1, W); row(2, W);
    clear();
    say(L"ab\ncd\r\b\be\0f"); at("only line feeds"); row(0, W); row(1, W);
    clear();
    SetConsoleTextAttribute(out, 0x1e);
    letters(W); at("full line");
    say(L"u\r\nv"); at("next"); row(0, W); row(1, W); row(2, W);
    clear();
    say(L"1\r\n2\r\n3\r\n4\r\n5\r\n6"); at("six");
    SetConsoleTextAttribute(out, 0x2f);
    say(L"\r\n7"); at("seven"); row(0, 5); row(4, 5); row(5, W);
    clear();
    SetConsoleMode(out, 1);
    letters(W + 4); at("no wrap"); row(0, W); row(1, 5);
    clear();
    SetConsoleMode(out, 2);
    say(L"a\r\n\tb\x1b[c"); at("raw"); row(0, W);
    clear();
    SetConsoleMode(out, 3);
    WriteConsoleA(out, "A\xc4\xb3Z", 4, &n, 0); row(0, 6);
}
static void parts(void) {
    DWORD n;
    COORD c = {W - 3, 1};
    clear();
    printf("fill %d", FillConsoleOutputCharacterA(out, 'x', 8, c, &n)); printf(" %lu\n", n);
    c.X = W - 5; c.Y = H - 1;
    printf("fill %d", FillConsoleOutputAttribute(out, 0x4c, 50, c, &n)); printf(" %lu\n", n);
    c.X = W - 2; c.Y = 2;
    printf("write %d", WriteConsoleOutputCharacterA(out, "hello", 5, c, &n)); printf(" %lu\n", n);
    c.X = 0; c.Y = H; n = 77;
    printf("outside %d", FillConsoleOutputCharacterA(out, 'x', 8, c, &n)); printf(" %lu\n", n);
    row(1, W); row(2, W); row(3, W); row(H - 1, W); at("filled");
    block("inside", 1, 2, W - 4, 1, W - 1, 3);
    block("over the edge", 0, 0, W - 3, 4, W + 4, 9);
    block("outside", 0, 0, W + 10, 30, W + 12, 32);
    block("starts before", 2, 1, -2, -1, 2, 1);
    CHAR_INFO w[6];
    for (int i = 0; i < 6; i++) w[i].Char.UnicodeChar = L'P' + i, w[i].Attributes = (WORD)(0x10 + i);
    COORD ws = {3, 2}, w0 = {0, 0};
    SMALL_RECT to = {W - 2, 0, W, 1};
    printf("put %d", WriteConsoleOutputW(out, w, ws, w0, &to)); printf(" %d,%d to %d,%d\n", to.Left, to.Top, to.Right, to.Bottom);
    row(0, W); row(1, W);
    clear();
    say(L"11111\r\n22222\r\n33333\r\n44444");
    SMALL_RECT from = {1, 0, 3, 1}, clip = {0, 0, 5, 2};
    COORD dest = {2, 2};
    CHAR_INFO blank;
    blank.Char.UnicodeChar = '.'; blank.Attributes = 0x70;
    printf("scroll %d\n", ScrollConsoleScreenBufferW(out, &from, &clip, dest, &blank));
    row(0, 8); row(1, 8); row(2, 8); row(3, 8);
    dest.X = 1; dest.Y = -1;
    printf("scroll %d\n", ScrollConsoleScreenBufferW(out, &from, 0, dest, &blank));
    row(0, 8); row(1, 8);
}
static void sequences(void) {
    char title[50] = "";
    printf("sequences %d\n", SetConsoleMode(out, 7));
    clear();
    say(L"\x1b[2;3HX\x1b[31mred\x1b[1;44mblue\x1b[0m.\x1b[3Dq\x1b[7mi\x1b[m"); at("colours"); row(1, W);
    say(L"\x1b[1;1H\x1b[38;5;9ma\x1b[48;5;4mb\x1b[92mc\x1b[39md\x1b[49me\x1b[0m"); row(0, 8);
    say(L"\x1b[1;1Habcdef\x1b[4G\x1b[K\x1b[2B\x1b[1Cz\x1b[s\x1b[Hy\x1b[uw"); at("moves"); row(0, 10); row(1, 10); row(2, 10);
    say(L"\x1b[1;1H\x1b[J"); letters(W); at("late wrap");
    say(L"x"); at("after it"); row(0, W); row(1, 5);
    say(L"\n"); at("line feed");
    say(L"\x1b[1;5H\x1b[3P\x1b[2@\x1b[2X"); at("cells"); row(0, W);
    say(L"\x1b[3;1Hc\x1b[2;1H\x1b[L"); row(1, 5); row(2, 5); row(3, 5);
    say(L"\x1b[M"); row(1, 5); row(2, 5);
    say(L"\x1b[2J"); at("erased"); row(0, 5);
    say(L"\x1b]0;my title\x07"); GetConsoleTitleA(title, 50); printf("title %s\n", title);
}
static void input(void) {
    DWORD n;
    FlushConsoleInputBuffer(in);
    say(L"\x1b[4;7H\x1b[6n"); keys("where");
    INPUT_RECORD r[2] = {0};
    r[0].EventType = r[1].EventType = KEY_EVENT;
    r[0].Event.KeyEvent.bKeyDown = 1;
    r[0].Event.KeyEvent.uChar.UnicodeChar = r[1].Event.KeyEvent.uChar.UnicodeChar = 'k';
    r[0].Event.KeyEvent.wRepeatCount = r[1].Event.KeyEvent.wRepeatCount = 1;
    printf("type %d", WriteConsoleInputW(in, r, 2, &n)); printf(" %lu\n", n);
    printf("wait %lx\n", WaitForSingleObject(in, 0));
    keys("typed");
    printf("wait %lx\n", WaitForSingleObject(in, 0));
    r[1] = r[0]; r[1].Event.KeyEvent.uChar.UnicodeChar = '\r'; r[1].Event.KeyEvent.wVirtualKeyCode = VK_RETURN;
    WriteConsoleInputW(in, r, 2, &n);
    char line[20] = "";
    printf("line %d", ReadConsoleA(in, line, 20, &n, 0)); printf(" %lu:", n);
    for (DWORD i = 0; i < n; i++) printf(" %x", line[i]);
    printf("\n");
}
static void use(HANDLE h, const char *what) {
    out = h;
    printf("%s\n", what);
    row(0, 8);
}
static HANDLE conout(void) { return CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0); }
static void buffers(void) {
    CONSOLE_SCREEN_BUFFER_INFO b;
    DWORD mode = 0;
    SetConsoleMode(out, 3);
    HANDLE first = out, second = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, 0, CONSOLE_TEXTMODE_BUFFER, 0);
    clear(); say(L"first");
    GetConsoleScreenBufferInfo(second, &b);
    printf("second %d, at %d,%d\n", second != INVALID_HANDLE_VALUE, b.dwCursorPosition.X, b.dwCursorPosition.Y);
    out = second; say(L"second");
    use(second, "second");
    HANDLE a = conout();
    use(a, "opened");
    printf("active %d\n", SetConsoleActiveScreenBuffer(second));
    HANDLE c = conout();
    use(c, "opened after that");
    use(a, "opened before");
    use(first, "first");
    CloseHandle(c); CloseHandle(second);
    c = conout();
    use(c, "opened when the second is gone");
    GetConsoleMode(c, &mode); printf("mode %lx\n", mode);
    out = first;
}
static void child(void) {
    out = conout();
    in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0);
    SMALL_RECT tiny = {0, 0, 1, 1}, all = {0, 0, W - 1, H - 1};
    COORD size = {W, H};
    CONSOLE_SCREEN_BUFFER_INFO b;
    SetConsoleWindowInfo(out, TRUE, &tiny);
    printf("size: %d\n", SetConsoleScreenBufferSize(out, size));
    SetConsoleWindowInfo(out, TRUE, &all);
    GetConsoleScreenBufferInfo(out, &b);
    printf("%d x %d, seen %d,%d to %d,%d\n", b.dwSize.X, b.dwSize.Y, b.srWindow.Left, b.srWindow.Top, b.srWindow.Right, b.srWindow.Bottom);
    texts();
    parts();
    sequences();
    input();
    buffers();
    fflush(stdout);
    SetConsoleCtrlHandler(pressed, TRUE);
    BOOL ok = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, GetCurrentProcessId());
    Sleep(300);
    printf("break to me: %d\n", ok);
    fflush(stdout);
    ok = GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
    Sleep(300);
    printf("control and c to all: %d\n", ok);
    fflush(stdout);
    SetLastError(0);
    ok = GenerateConsoleCtrlEvent(7, 0);
    printf("wrong: %d %lu\n", ok, GetLastError());
    fflush(stdout);
    SetConsoleCtrlHandler(pressed, FALSE);
    GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
    Sleep(5000);
}
int main(int argc, char **argv) {
    if (argc > 1) {
        SetConsoleCtrlHandler(0, FALSE);
        child();
        return 7;
    }
    char me[MAX_PATH], line[MAX_PATH + 40], text[4096];
    SECURITY_ATTRIBUTES sa = {sizeof sa, 0, TRUE};
    HANDLE r, w;
    GetModuleFileNameA(0, me, MAX_PATH);
    sprintf(line, "\"%s\" child", me);
    CreatePipe(&r, &w, &sa, 0);
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = {sizeof si};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = w;
    PROCESS_INFORMATION pi;
    CreateProcessA(0, line, 0, 0, TRUE, CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, 0, 0, &si, &pi);
    CloseHandle(w);
    DWORD n, code;
    while (ReadFile(r, text, sizeof text, &n, 0) && n) fwrite(text, 1, n, stdout);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    printf("ended with %lx\n", code);
    return 0;
}
