// libs: user32 gdi32
#include "ui.h"

T(GetParent) {
    HWND h = top(), c = child(h), o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10), n = make(L"pd plain", WS_OVERLAPPED, h, 0, 0, 10, 10);
    say("%d %d %d %d", GetParent(h) == NULL, GetParent(c) == h, GetParent(o) == h, GetParent(n) == NULL);
    say_e("no window", GetParent(NULL));
    say_e("desktop", GetParent(GetDesktopWindow()));
    DestroyWindow(h);
}
T(SetParent) {
    HWND a = top(), b = top(), c = child(a);
    SetWindowLongPtrW(c, GWLP_USERDATA, 3);
    telling = 1;
    say("was %d", SetParent(c, b) == a);
    telling = 0;
    say("now %d", GetParent(c) == b);
    RECT r;
    GetWindowRect(c, &r);
    MapWindowPoints(NULL, b, (POINT *)&r, 2);
    say_rect("at", &r);
    say_e("into itself", SetParent(b, c));
    say_e("no window", SetParent(NULL, b));
    say_e("to nothing", SetParent(c, (HWND)0x7777));
    say("to the desktop %d", SetParent(c, NULL) == b);
    say("parent %d %d", GetParent(c) == NULL || GetParent(c) == GetDesktopWindow(), GetAncestor(c, GA_PARENT) == GetDesktopWindow());
    DestroyWindow(c), DestroyWindow(a), DestroyWindow(b);
}
T(GetWindow) {
    HWND h = top(), a = child(h), b = child(h), c = child(h);
    say("first %d last %d", GetWindow(b, GW_HWNDFIRST) == a, GetWindow(b, GW_HWNDLAST) == c);
    say("next %d before %d", GetWindow(b, GW_HWNDNEXT) == c, GetWindow(b, GW_HWNDPREV) == a);
    say("child %d", GetWindow(h, GW_CHILD) == a);
    say_e("no child", GetWindow(a, GW_CHILD));
    HWND o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10);
    say("owner %d popup %d", GetWindow(o, GW_OWNER) == h, GetWindow(h, GW_ENABLEDPOPUP) == h);
    say_e("strange", GetWindow(h, 9));
    say_e("no window", GetWindow(NULL, GW_CHILD));
    DestroyWindow(h);
}
T(GetAncestor) {
    HWND h = top(), a = child(h), b = child(a), o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10), i = child(o);
    say("%d %d %d", GetAncestor(b, GA_PARENT) == a, GetAncestor(b, GA_ROOT) == h, GetAncestor(b, GA_ROOTOWNER) == h);
    say("%d %d", GetAncestor(i, GA_ROOT) == o, GetAncestor(i, GA_ROOTOWNER) == h);
    say("top %d", GetAncestor(h, GA_PARENT) == GetDesktopWindow());
    say_e("strange", GetAncestor(h, 7));
    say_e("no window", GetAncestor(NULL, GA_ROOT));
    say("desktop %d %d", GetAncestor(GetDesktopWindow(), GA_PARENT) == NULL, GetAncestor(GetDesktopWindow(), GA_ROOT) == NULL);
    DestroyWindow(h);
}
T(GetTopWindow) {
    HWND h = top(), a = child(h), b = child(h);
    say("%d", GetTopWindow(h) == a);
    BringWindowToTop(b);
    say("%d", GetTopWindow(h) == b);
    say_e("nothing inside", GetTopWindow(a));
    say("of the desktop %d", IsWindow(GetTopWindow(NULL)));
    say_e("no window", GetTopWindow((HWND)0x7777));
    DestroyWindow(h);
}
T(IsChild) {
    HWND h = top(), a = child(h), b = child(a), o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10);
    say("%d %d %d %d %d", IsChild(h, a), IsChild(h, b), IsChild(a, h), IsChild(h, h), IsChild(h, o));
    say_e("no window", IsChild(NULL, a));
    DestroyWindow(h);
}

static HWND seen[20];
static int count, most;
static BOOL CALLBACK each(HWND h, LPARAM l) {
    DWORD pid;
    GetWindowThreadProcessId(h, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    wchar_t t[20];
    GetWindowTextW(h, t, 20);
    if (wcsncmp(t, L"pd", 2)) return TRUE;
    say("%ls %d", t, (int)l);
    if (count < 20) seen[count] = h;
    return ++count != most;
}
static HWND named(HWND parent, DWORD style, const wchar_t *t) {
    HWND h = make(L"pd plain", style, parent, 0, 0, 50, 50);
    SetWindowTextW(h, t);
    return h;
}
T(EnumWindows) {
    HWND a = named(NULL, WS_OVERLAPPED, L"pd a"), b = named(NULL, WS_POPUP, L"pd b"), c = named(a, WS_CHILD, L"pd c"), d = named(a, WS_POPUP, L"pd d");
    count = most = 0;
    say("%d", EnumWindows(each, 5));
    count = 0, most = 2;
    say_e("stopped", EnumWindows(each, 6));
    DestroyWindow(a), DestroyWindow(b);
}
T(EnumChildWindows) {
    HWND a = named(NULL, WS_OVERLAPPED, L"pd a"), b = named(a, WS_CHILD, L"pd b"), c = named(a, WS_CHILD, L"pd c"), d = named(b, WS_CHILD, L"pd d");
    count = most = 0;
    say_e("all", EnumChildWindows(a, each, 1));
    count = 0, most = 1;
    say_e("stopped", EnumChildWindows(a, each, 2));
    say_e("nothing inside", EnumChildWindows(d, each, 3));
    say_e("no window", EnumChildWindows((HWND)0x7777, each, 3));
    DestroyWindow(a);
}
T(EnumThreadWindows) {
    HWND a = named(NULL, WS_OVERLAPPED, L"pd a"), b = named(NULL, WS_POPUP, L"pd b"), c = named(a, WS_CHILD, L"pd c");
    count = most = 0;
    say("%d", EnumThreadWindows(GetCurrentThreadId(), each, 1));
    say_e("no thread", EnumThreadWindows(3, each, 1));
    DestroyWindow(a), DestroyWindow(b);
}
T(FindWindowW) {
    HWND a = named(NULL, WS_OVERLAPPED, L"pd find me");
    say("%d %d %d", FindWindowW(L"pd plain", NULL) == a, FindWindowW(NULL, L"PD FIND ME") == a, FindWindowW(L"PD PLAIN", L"pd find me") == a);
    ATOM n = (ATOM)GetClassLongW(a, GCW_ATOM);
    say("by number %d", FindWindowW((LPCWSTR)(size_t)n, L"pd find me") == a);
    say_e("no such", FindWindowW(L"pd plain", L"another"));
    say_e("no class", FindWindowW(L"pd none", NULL));
    DestroyWindow(a);
    say_e("gone", FindWindowW(NULL, L"pd find me"));
}
T(FindWindowA) {
    HWND a = named(NULL, WS_OVERLAPPED, L"pd find a");
    say("%d %d", FindWindowA("pd plain", "pd find a") == a, FindWindowA(NULL, "pd find a") == a);
    say_e("no such", FindWindowA("pd plain", ""));
    DestroyWindow(a);
}
T(FindWindowExW) {
    HWND h = top(), a = child(h), b = child(h), e = make(L"EDIT", WS_CHILD, h, 0, 0, 5, 5);
    say("%d %d", FindWindowExW(h, NULL, L"pd plain", NULL) == a, FindWindowExW(h, a, L"pd plain", NULL) == b);
    say_e("no more", FindWindowExW(h, b, L"pd plain", NULL));
    say("edit %d any %d", FindWindowExW(h, NULL, L"edit", NULL) == e, FindWindowExW(h, b, NULL, NULL) == e);
    say_e("behind a stranger", FindWindowExW(h, h, NULL, NULL));
    say_e("no parent", FindWindowExW((HWND)0x7777, NULL, NULL, NULL));
    HWND m = CreateWindowExW(0, L"pd plain", L"pd message", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    say("for messages %d %d", FindWindowExW(HWND_MESSAGE, NULL, L"pd plain", L"pd message") == m, FindWindowExW(NULL, NULL, NULL, L"pd message") == m);
    DestroyWindow(m), DestroyWindow(h);
}
T(GetWindowThreadProcessId) {
    HWND h = top();
    DWORD pid = 0;
    say("%d", GetWindowThreadProcessId(h, &pid) == GetCurrentThreadId());
    say("%d", pid == GetCurrentProcessId());
    say("no place %d", GetWindowThreadProcessId(h, NULL) != 0);
    pid = 7;
    say_e("no window", GetWindowThreadProcessId(NULL, &pid));
    say("stays %lu", pid);
    DestroyWindow(h);
}
T(WindowFromPoint) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE, NULL, 20, 30, 100, 100), c = child(h), s = make(L"STATIC", WS_CHILD | WS_VISIBLE, h, 10, 75, 50, 20);
    SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    POINT a = {25, 35}, b = {35, 55}, d = {35, 110}, out = {-30000, -30000};
    say("%d %d", WindowFromPoint(a) == h, WindowFromPoint(b) == c);
    say("a text lets through %d", WindowFromPoint(d) == h);
    EnableWindow(c, FALSE);
    say("disabled %d", WindowFromPoint(b) == h);
    say_e("nothing there", WindowFromPoint(out));
    SetWindowRgn(h, CreateRectRgn(10, 10, 100, 100), FALSE);
    say("cut away %d", WindowFromPoint(a) != h);
    DestroyWindow(h);
}
T(ChildWindowFromPointEx) {
    HWND h = make(L"pd plain", WS_POPUP, NULL, 20, 30, 100, 100), c = child(h), s = make(L"STATIC", WS_CHILD, h, 10, 75, 50, 20);
    POINT a = {5, 5}, b = {15, 25}, d = {15, 80}, out = {200, 5};
    say("%d %d", ChildWindowFromPointEx(h, a, CWP_ALL) == h, ChildWindowFromPointEx(h, b, CWP_ALL) == c);
    say("hidden %d %d", ChildWindowFromPointEx(h, d, CWP_ALL) == s, ChildWindowFromPointEx(h, d, CWP_SKIPINVISIBLE) == h);
    EnableWindow(c, FALSE);
    say("disabled %d", ChildWindowFromPointEx(h, b, CWP_SKIPDISABLED) == h);
    say_e("outside", ChildWindowFromPointEx(h, out, CWP_ALL));
    say_e("no window", ChildWindowFromPointEx(NULL, a, CWP_ALL));
    DestroyWindow(h);
}
T(GetLastActivePopup) {
    HWND h = top(), o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10);
    say("%d", GetLastActivePopup(h) == h);
    ShowWindow(h, SW_SHOW), ShowWindow(o, SW_SHOW);
    SetActiveWindow(o);
    say("%d", GetLastActivePopup(h) == o);
    DestroyWindow(o);
    say("%d", GetLastActivePopup(h) == h);
    say_e("no window", GetLastActivePopup(NULL));
    DestroyWindow(h);
}
T(GetDlgCtrlID) {
    HWND h = top(), c = CreateWindowExW(0, L"pd plain", L"", WS_CHILD, 0, 0, 1, 1, h, (HMENU)0x1234, NULL, NULL);
    say("%x", GetDlgCtrlID(c));
    say_e("top", GetDlgCtrlID(h));
    say_e("no window", GetDlgCtrlID(NULL));
    DestroyWindow(h);
}
T(ClientToScreen) {
    HWND h = make(L"pd plain", WS_POPUP | WS_BORDER, NULL, 20, 30, 100, 100), c = child(h);
    POINT p = {1, 2}, q = {1, 2};
    say("%d", ClientToScreen(h, &p));
    say("%ld %ld", p.x, p.y);
    ClientToScreen(c, &q);
    say("%ld %ld", q.x, q.y);
    say_e("no window", ClientToScreen(NULL, &p));
    DestroyWindow(h);
}
T(ScreenToClient) {
    HWND h = make(L"pd plain", WS_POPUP | WS_BORDER, NULL, 20, 30, 100, 100), c = child(h);
    POINT p = {0, 0};
    say("%d", ScreenToClient(c, &p));
    say("%ld %ld", p.x, p.y);
    say_e("no window", ScreenToClient(NULL, &p));
    say("desktop %d", ScreenToClient(GetDesktopWindow(), &p));
    say("%ld %ld", p.x, p.y);
    DestroyWindow(h);
}
T(MapWindowPoints) {
    HWND h = make(L"pd plain", WS_POPUP, NULL, 20, 30, 100, 100), c = child(h);
    POINT p[2] = {{0, 0}, {5, 5}};
    int n = MapWindowPoints(c, NULL, p, 2);
    say("%d %d: %ld %ld %ld %ld", (short)LOWORD(n), (short)HIWORD(n), p[0].x, p[0].y, p[1].x, p[1].y);
    n = MapWindowPoints(NULL, h, p, 1);
    say("%d %d: %ld %ld", (short)LOWORD(n), (short)HIWORD(n), p[0].x, p[0].y);
    say_e("no window", MapWindowPoints((HWND)0x7777, h, p, 1));
    SetWindowLongW(h, GWL_EXSTYLE, WS_EX_LAYOUTRTL);
    p[0].x = 5, p[0].y = 5;
    MapWindowPoints(h, NULL, p, 1);
    say("from the right %ld %ld", p[0].x, p[0].y);
    DestroyWindow(h);
}
