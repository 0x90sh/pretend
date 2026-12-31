// libs: user32 gdi32
#include "ui.h"

static LRESULT CALLBACK create_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    say_message(h, m, w, l);
    if (m == WM_NCCREATE || m == WM_CREATE) {
        CREATESTRUCTW *c = (CREATESTRUCTW *)l;
        say("%x %ls %d %d %d %d %lx %lx param %d", m, c->lpszName ? c->lpszName : L"none", c->x, c->y, c->cx, c->cy, c->style, c->dwExStyle, (int)(size_t)c->lpCreateParams);
        if (c->lpCreateParams == (void *)3 && m == WM_NCCREATE) return 0;
        if (c->lpCreateParams == (void *)4 && m == WM_CREATE) return -1;
    }
    return DefWindowProcW(h, m, w, l);
}
static ATOM create_class(void) {
    WNDCLASSW c = {0, create_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"pd create"};
    return RegisterClassW(&c);
}
T(CreateWindowExW) {
    create_class();
    telling = 1;
    HWND h = CreateWindowExW(WS_EX_TOOLWINDOW, L"pd create", L"name", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 20, 300, 200, NULL, NULL, NULL, (void *)1);
    say("made %d", IsWindow(h));
    HWND c = CreateWindowExW(0, L"pd create", NULL, WS_CHILD, 1, 2, 30, 40, h, (HMENU)5, NULL, (void *)2);
    say("child %d", GetDlgCtrlID(c));
    SetLastError(0);
    say("no at first %d", CreateWindowExW(0, L"pd create", NULL, WS_POPUP, 1, 2, 30, 40, h, NULL, NULL, (void *)3) == NULL);
    say("no at last %d", CreateWindowExW(0, L"pd create", NULL, WS_POPUP, 1, 2, 30, 40, h, NULL, NULL, (void *)4) == NULL);
    telling = 0;
    say_e("no class", CreateWindowExW(0, L"pd none", NULL, 0, 1, 2, 30, 40, NULL, NULL, NULL, NULL));
    say_e("child of nobody", CreateWindowExW(0, L"pd create", NULL, WS_CHILD, 1, 2, 30, 40, NULL, NULL, NULL, NULL));
    say_e("wrong parent", CreateWindowExW(0, L"pd create", NULL, WS_CHILD, 1, 2, 30, 40, (HWND)0x4444, NULL, NULL, NULL));
    say_e("wrong menu", CreateWindowExW(0, L"pd create", NULL, WS_OVERLAPPED, 1, 2, 30, 40, NULL, (HMENU)0x4444, NULL, NULL));
    DestroyWindow(h);
}
T(CreateWindowExA) {
    HWND h = CreateWindowExA(0, "STATIC", "text \xe4", WS_POPUP | WS_BORDER, -20, 30, 100, 50, NULL, NULL, NULL, NULL);
    wchar_t t[20];
    GetWindowTextW(h, t, 20);
    say_bytes("text", t, 14);
    RECT r;
    GetWindowRect(h, &r);
    say_rect("at", &r);
    say("style %lx", GetWindowLongW(h, GWL_STYLE));
    DestroyWindow(h);
    say_e("no class", CreateWindowExA(0, "pd none", NULL, 0, 1, 2, 30, 40, NULL, NULL, NULL, NULL));
    h = CreateWindowExA(0, "BUTTON", "b", WS_OVERLAPPED, CW_USEDEFAULT, 0, CW_USEDEFAULT, 0, HWND_MESSAGE, NULL, NULL, NULL);
    say("for messages %d parent %d", h != NULL, GetParent(h) == NULL);
    DestroyWindow(h);
}
T(DestroyWindow) {
    HWND h = top(), c = child(h), o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10);
    SetWindowLongPtrW(h, GWLP_USERDATA, 1);
    SetWindowLongPtrW(c, GWLP_USERDATA, 2);
    SetWindowLongPtrW(o, GWLP_USERDATA, 3);
    ShowWindow(h, SW_SHOWNA);
    pump();
    telling = 1;
    say("%d", DestroyWindow(h));
    telling = 0;
    say("%d %d %d", IsWindow(h), IsWindow(c), IsWindow(o));
    say_e("again", DestroyWindow(h));
    say_e("desktop", DestroyWindow(GetDesktopWindow()));
}
T(IsWindow) {
    HWND h = top();
    say("%d %d %d", IsWindow(h), IsWindow(NULL), IsWindow((HWND)0x5555));
    DestroyWindow(h);
    say_e("gone", IsWindow(h));
}

T(ShowWindow) {
    HWND h = top();
    telling = 1;
    say("%d", ShowWindow(h, SW_SHOWNOACTIVATE));
    say("again %d", ShowWindow(h, SW_SHOWNOACTIVATE));
    say("hide %d", ShowWindow(h, SW_HIDE));
    say("hide %d", ShowWindow(h, SW_HIDE));
    telling = 0;
    static const int all[] = {SW_SHOWMAXIMIZED, SW_MINIMIZE, SW_RESTORE, SW_SHOWNORMAL, SW_SHOWMINNOACTIVE, SW_SHOWNA, SW_FORCEMINIMIZE, SW_SHOWNORMAL, SW_SHOWDEFAULT};
    for (int i = 0; i < 9; i++) {
        BOOL was = ShowWindow(h, all[i]);
        say("%d: was %d now visible %d small %d large %d", all[i], was != 0, IsWindowVisible(h), IsIconic(h), IsZoomed(h));
    }
    say_e("no window", ShowWindow(NULL, SW_SHOW));
    DestroyWindow(h);
}
T(IsWindowVisible) {
    HWND h = top(), c = child(h);
    say("%d %d", IsWindowVisible(h), IsWindowVisible(c));
    ShowWindow(h, SW_SHOWNA);
    say("%d %d", IsWindowVisible(h), IsWindowVisible(c));
    ShowWindow(c, SW_HIDE);
    say("%d", IsWindowVisible(c));
    say_e("no window", IsWindowVisible(NULL));
    DestroyWindow(h);
}
T(IsIconic) {
    HWND h = top();
    say("%d", IsIconic(h));
    ShowWindow(h, SW_SHOWMINNOACTIVE);
    say("%d", IsIconic(h));
    RECT r;
    GetClientRect(h, &r);
    say_rect("inside", &r);
    say_e("no window", IsIconic(NULL));
    DestroyWindow(h);
}
T(IsZoomed) {
    HWND h = top();
    ShowWindow(h, SW_MAXIMIZE);
    say("%d", IsZoomed(h));
    RECT r, w;
    GetWindowRect(h, &r);
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &w, 0);
    say("around the work area %d %d %d %d", (int)(w.left - r.left), (int)(w.top - r.top), (int)(r.right - w.right), (int)(r.bottom - w.bottom));
    ShowWindow(h, SW_RESTORE);
    say("%d", IsZoomed(h));
    GetWindowRect(h, &r);
    say_rect("back", &r);
    DestroyWindow(h);
}
T(GetWindowRect) {
    HWND h = top(), c = child(h);
    RECT r, k;
    say("%d", GetWindowRect(h, &r));
    say_rect("top", &r);
    GetWindowRect(c, &k);
    say("child %ld %ld %ld %ld", k.left - r.left, k.top - r.top, k.right - k.left, k.bottom - k.top);
    say_e("no window", GetWindowRect(NULL, &r));
    say("desktop %d", GetWindowRect(GetDesktopWindow(), &r));
    say("size %d", r.right == GetSystemMetrics(SM_CXSCREEN) && r.bottom == GetSystemMetrics(SM_CYSCREEN));
    DestroyWindow(h);
}
T(GetClientRect) {
    static const struct { DWORD style, ex; } all[] = {{WS_OVERLAPPEDWINDOW, 0}, {WS_POPUP, 0}, {WS_POPUP | WS_BORDER, 0}, {WS_POPUP | WS_DLGFRAME, 0}, {WS_POPUP | WS_THICKFRAME, 0}, {WS_CAPTION, 0}, {WS_CAPTION, WS_EX_TOOLWINDOW}, {WS_POPUP | WS_VSCROLL | WS_HSCROLL, 0}, {WS_POPUP, WS_EX_CLIENTEDGE}, {WS_POPUP, WS_EX_STATICEDGE}, {WS_CAPTION | WS_SYSMENU, WS_EX_DLGMODALFRAME}, {WS_POPUP | WS_BORDER | WS_THICKFRAME, WS_EX_CLIENTEDGE}, {WS_POPUP | WS_VSCROLL, WS_EX_LEFTSCROLLBAR}};
    RECT r;
    for (int i = 0; i < sizeof all / sizeof *all; i++) {
        HWND h = make(L"pd plain", WS_POPUP, NULL, 0, 0, 100, 100);
        DestroyWindow(h);
        h = CreateWindowExW(all[i].ex, L"pd plain", L"", all[i].style, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
        POINT p = {0};
        GetClientRect(h, &r);
        ClientToScreen(h, &p);
        say("%lx %lx: %ld %ld at %ld %ld", all[i].style, all[i].ex, r.right, r.bottom, p.x, p.y);
        DestroyWindow(h);
    }
    say_e("no window", GetClientRect(NULL, &r));
}
T(SetWindowPos) {
    HWND h = top(), a = child(h), b = child(h);
    SetWindowLongPtrW(h, GWLP_USERDATA, 1);
    RECT r;
    telling = 1;
    say("%d", SetWindowPos(h, NULL, 50, 60, 300, 250, SWP_NOZORDER | SWP_NOACTIVATE));
    say("same %d", SetWindowPos(h, NULL, 50, 60, 300, 250, SWP_NOZORDER | SWP_NOACTIVATE));
    say("move %d", SetWindowPos(h, NULL, 70, 80, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
    say("frame %d", SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED));
    say("show %d", SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW));
    telling = 0;
    GetWindowRect(h, &r);
    say_rect("at", &r);
    say("order %d", GetWindow(h, GW_CHILD) == a);
    say("last %d", SetWindowPos(a, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE));
    say("order %d", GetWindow(h, GW_CHILD) == b);
    SetWindowPos(b, a, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    say("behind %d", GetWindow(h, GW_CHILD) == a);
    SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    say("%lx", GetWindowLongW(h, GWL_EXSTYLE) & WS_EX_TOPMOST);
    SetWindowPos(h, HWND_NOTOPMOST, 0, 0, -5, 10, SWP_NOMOVE | SWP_NOACTIVATE);
    GetWindowRect(h, &r);
    say("%lx size %ld %ld", GetWindowLongW(h, GWL_EXSTYLE) & WS_EX_TOPMOST, r.right - r.left, r.bottom - r.top);
    say_e("no window", SetWindowPos(NULL, NULL, 0, 0, 0, 0, 0));
    say_e("behind nothing", SetWindowPos(h, (HWND)0x4444, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE));
    say_e("strange flags", SetWindowPos(h, NULL, 0, 0, 0, 0, 0x100000 | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER));
    DestroyWindow(h);
}
T(MoveWindow) {
    HWND h = top(), c = child(h);
    RECT r;
    say("%d", MoveWindow(h, 5, 6, 200, 150, TRUE));
    GetWindowRect(h, &r);
    say_rect("top", &r);
    MoveWindow(c, 3, 4, 33, 44, FALSE);
    GetWindowRect(c, &r);
    MapWindowPoints(NULL, h, (POINT *)&r, 2);
    say_rect("child", &r);
    say_e("no window", MoveWindow(NULL, 0, 0, 1, 1, TRUE));
    MoveWindow(h, 5, 6, 10, 10, TRUE);
    GetWindowRect(h, &r);
    say_rect("smallest", &r);
    DestroyWindow(h);
}
T(AdjustWindowRectEx) {
    static const struct { DWORD style, ex; BOOL menu; } all[] = {{WS_OVERLAPPEDWINDOW, 0, 0}, {WS_OVERLAPPEDWINDOW, 0, 1}, {WS_CAPTION, 0, 0}, {WS_POPUP, 0, 0}, {WS_BORDER, 0, 0}, {WS_DLGFRAME, 0, 0}, {WS_CAPTION, WS_EX_TOOLWINDOW, 0}, {WS_CHILD, WS_EX_CLIENTEDGE, 0}, {WS_THICKFRAME, WS_EX_STATICEDGE, 0}, {WS_CAPTION | WS_VSCROLL, WS_EX_DLGMODALFRAME, 0}};
    for (int i = 0; i < 10; i++) {
        RECT r = {100, 100, 200, 200};
        BOOL ok = AdjustWindowRectEx(&r, all[i].style, all[i].menu, all[i].ex);
        say("%lx %lx: %d %ld %ld %ld %ld", all[i].style, all[i].ex, ok, r.left, r.top, r.right, r.bottom);
    }
    say_e("nothing", AdjustWindowRectEx(NULL, 0, 0, 0));
}
T(GetWindowPlacement) {
    HWND h = top();
    WINDOWPLACEMENT p = {sizeof p};
    say("%d show %u flags %x", GetWindowPlacement(h, &p), p.showCmd, p.flags);
    say("min %ld %ld max %ld %ld", p.ptMinPosition.x, p.ptMinPosition.y, p.ptMaxPosition.x, p.ptMaxPosition.y);
    say_rect("normal", &p.rcNormalPosition);
    ShowWindow(h, SW_SHOWMAXIMIZED);
    GetWindowPlacement(h, &p);
    say("show %u flags %x max %ld %ld", p.showCmd, p.flags, p.ptMaxPosition.x, p.ptMaxPosition.y);
    say_rect("normal", &p.rcNormalPosition);
    ShowWindow(h, SW_MINIMIZE);
    GetWindowPlacement(h, &p);
    say("show %u flags %x", p.showCmd, p.flags);
    ShowWindow(h, SW_RESTORE);
    say("large again %d", IsZoomed(h));
    p.length = 3;
    say_e("wrong size", GetWindowPlacement(h, &p));
    say_e("no window", GetWindowPlacement(NULL, &p));
    DestroyWindow(h);
}
T(SetWindowPlacement) {
    HWND h = top();
    WINDOWPLACEMENT p = {sizeof p, 0, SW_SHOWNORMAL, {1, 2}, {-1, -1}, {30, 40, 330, 240}}, q = {sizeof q};
    say("%d", SetWindowPlacement(h, &p));
    RECT r;
    GetWindowRect(h, &r);
    say("visible %d %ld %ld", IsWindowVisible(h), r.right - r.left, r.bottom - r.top);
    p.showCmd = SW_SHOWMINNOACTIVE, p.flags = WPF_RESTORETOMAXIMIZED;
    SetWindowPlacement(h, &p);
    say("small %d", IsIconic(h));
    GetWindowPlacement(h, &q);
    say("flags %x show %u", q.flags, q.showCmd);
    say_rect("normal", &q.rcNormalPosition);
    ShowWindow(h, SW_RESTORE);
    say("large %d", IsZoomed(h));
    p.length = 3;
    say_e("wrong size", SetWindowPlacement(h, &p));
    say_e("no window", SetWindowPlacement(NULL, &q));
    DestroyWindow(h);
}
T(EnableWindow) {
    HWND h = top(), c = child(h);
    SetWindowLongPtrW(h, GWLP_USERDATA, 1);
    telling = 1;
    say("%d", EnableWindow(h, FALSE));
    say("%d", EnableWindow(h, FALSE));
    say("%d", EnableWindow(h, TRUE));
    say("%d", EnableWindow(h, TRUE));
    telling = 0;
    say_e("no window", EnableWindow(NULL, TRUE));
    DestroyWindow(h);
}
T(IsWindowEnabled) {
    HWND h = top(), c = child(h);
    say("%d", IsWindowEnabled(h));
    EnableWindow(h, FALSE);
    say("%d inside %d style %lx", IsWindowEnabled(h), IsWindowEnabled(c), GetWindowLongW(h, GWL_STYLE) & WS_DISABLED);
    say_e("no window", IsWindowEnabled(NULL));
    DestroyWindow(h);
}
T(BringWindowToTop) {
    HWND h = top(), a = child(h), b = child(h);
    say("first %d", GetWindow(h, GW_CHILD) == a);
    say("%d", BringWindowToTop(b));
    say("first %d", GetWindow(h, GW_CHILD) == b);
    say_e("no window", BringWindowToTop(NULL));
    DestroyWindow(h);
}

T(BeginDeferWindowPos) {
    HDWP p = BeginDeferWindowPos(3);
    say("%d", p != NULL);
    say("nothing to do %d", EndDeferWindowPos(p));
    say_e("less than none", BeginDeferWindowPos(-1));
    p = BeginDeferWindowPos(0);
    say("none %d", p != NULL);
    EndDeferWindowPos(p);
}
T(DeferWindowPos) {
    HWND h = top(), a = child(h), b = child(h);
    HDWP p = BeginDeferWindowPos(1);
    p = DeferWindowPos(p, a, NULL, 1, 1, 20, 20, SWP_NOZORDER);
    p = DeferWindowPos(p, b, HWND_TOP, 30, 1, 25, 25, 0);
    say("more than said %d", p != NULL);
    RECT r;
    GetWindowRect(a, &r);
    say("not yet %ld", r.right - r.left);
    say_e("no window", DeferWindowPos(p, NULL, NULL, 0, 0, 0, 0, 0));
    say_e("no list", DeferWindowPos(NULL, a, NULL, 0, 0, 0, 0, 0));
    say("now %d", EndDeferWindowPos(p));
    GetWindowRect(a, &r);
    say("%ld first %d", r.right - r.left, GetWindow(h, GW_CHILD) == b);
    DestroyWindow(h);
}
T(EndDeferWindowPos) {
    HWND h = top();
    SetWindowLongPtrW(h, GWLP_USERDATA, 1);
    HDWP p = BeginDeferWindowPos(1);
    p = DeferWindowPos(p, h, NULL, 10, 10, 210, 220, SWP_NOZORDER | SWP_NOACTIVATE);
    telling = 1;
    say("%d", EndDeferWindowPos(p));
    telling = 0;
    say_e("again", EndDeferWindowPos(p));
    DestroyWindow(h);
}

T(SetLayeredWindowAttributes) {
    HWND h = top();
    say_e("not layered", SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA));
    SetWindowLongW(h, GWL_EXSTYLE, WS_EX_LAYERED);
    say_e("alpha", SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA));
    say_e("color", SetLayeredWindowAttributes(h, RGB(1, 2, 3), 0, LWA_COLORKEY));
    say_e("strange", SetLayeredWindowAttributes(h, 0, 0, 0x100));
    say_e("no window", SetLayeredWindowAttributes(NULL, 0, 0, LWA_ALPHA));
    DestroyWindow(h);
}
T(GetLayeredWindowAttributes) {
    HWND h = top();
    COLORREF c = 9;
    BYTE a = 9;
    DWORD f = 9;
    say_e("not layered", GetLayeredWindowAttributes(h, &c, &a, &f));
    SetWindowLongW(h, GWL_EXSTYLE, WS_EX_LAYERED);
    say_e("not set", GetLayeredWindowAttributes(h, &c, &a, &f));
    SetLayeredWindowAttributes(h, RGB(1, 2, 3), 200, LWA_ALPHA | LWA_COLORKEY);
    say_e("set", GetLayeredWindowAttributes(h, &c, &a, &f));
    say("%lx %d %lx", c, a, f);
    say("nothing wanted %d", GetLayeredWindowAttributes(h, NULL, NULL, NULL));
    SetWindowLongW(h, GWL_EXSTYLE, 0);
    SetWindowLongW(h, GWL_EXSTYLE, WS_EX_LAYERED);
    say_e("after taking it away", GetLayeredWindowAttributes(h, &c, &a, &f));
    DestroyWindow(h);
}
T(UpdateLayeredWindow) {
    HWND h = CreateWindowExW(WS_EX_LAYERED, L"STATIC", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    BITMAPINFO i = {{sizeof(BITMAPINFOHEADER), 64, 32, 1, 32}};
    void *bits;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateDIBSection(NULL, &i, 0, &bits, NULL, 0);
    HGDIOBJ old = SelectObject(dc, b);
    POINT at = {40, 50}, from = {0, 0};
    SIZE s = {64, 32};
    BLENDFUNCTION f = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
    say_e("picture", UpdateLayeredWindow(h, NULL, &at, &s, dc, &from, 0, &f, ULW_ALPHA));
    RECT r;
    GetWindowRect(h, &r);
    say_rect("now", &r);
    at.x = 41;
    say_e("only the place", UpdateLayeredWindow(h, NULL, &at, NULL, NULL, NULL, 0, NULL, 0));
    GetWindowRect(h, &r);
    say_rect("now", &r);
    say_e("strange", UpdateLayeredWindow(h, NULL, &at, &s, dc, &from, 0, &f, 0x100));
    SetWindowLongW(h, GWL_EXSTYLE, 0);
    say_e("not layered", UpdateLayeredWindow(h, NULL, &at, &s, dc, &from, 0, &f, ULW_ALPHA));
    say_e("no window", UpdateLayeredWindow(NULL, NULL, &at, &s, dc, &from, 0, &f, ULW_ALPHA));
    SelectObject(dc, old);
    DeleteObject(b), DeleteDC(dc), DestroyWindow(h);
}
T(SetWindowRgn) {
    HWND h = top();
    HRGN g = CreateRectRgn(10, 10, 60, 60);
    say("%d", SetWindowRgn(h, g, TRUE));
    say_e("ours no longer", GetRgnBox(g, &(RECT){0}));
    say("outside %d", (int)SendMessageW(h, WM_NCHITTEST, 0, MAKELPARAM(105, 125)));
    say("away %d", SetWindowRgn(h, NULL, FALSE));
    say_e("no window", SetWindowRgn(NULL, NULL, FALSE));
    say_e("no region", SetWindowRgn(h, (HRGN)0x1234, FALSE));
    DestroyWindow(h);
}
T(GetWindowRgn) {
    HWND h = top();
    HRGN g = CreateRectRgn(0, 0, 0, 0), e = CreateEllipticRgn(0, 0, 100, 100);
    say_e("none", GetWindowRgn(h, g));
    SetWindowRgn(h, CreateRectRgn(10, 11, 60, 62), FALSE);
    RECT r = {0};
    say("%d", GetWindowRgn(h, g));
    GetRgnBox(g, &r);
    say_rect("is", &r);
    SetWindowRgn(h, e, FALSE);
    say("round %d", GetWindowRgn(h, g));
    say("box %d", GetWindowRgnBox(h, &r));
    say_rect("is", &r);
    say_e("no window", GetWindowRgn(NULL, g));
    SetWindowRgn(h, NULL, FALSE);
    say("again none %d", GetWindowRgn(h, g));
    DeleteObject(g), DestroyWindow(h);
}
T(ShowOwnedPopups) {
    HWND h = top(), a = make(L"pd plain", WS_POPUP | WS_VISIBLE, h, 0, 0, 20, 20), b = make(L"pd plain", WS_POPUP, h, 0, 0, 20, 20);
    say("%d %d", IsWindowVisible(a), IsWindowVisible(b));
    say("%d", ShowOwnedPopups(h, FALSE));
    say("%d %d", IsWindowVisible(a), IsWindowVisible(b));
    ShowOwnedPopups(h, TRUE);
    say("%d %d", IsWindowVisible(a), IsWindowVisible(b));
    say_e("no window", ShowOwnedPopups(NULL, TRUE));
    ShowWindow(h, SW_SHOWNA);
    ShowWindow(h, SW_SHOWMINNOACTIVE);
    say("with the owner made small %d", IsWindowVisible(a));
    ShowWindow(h, SW_SHOWNOACTIVATE);
    say("and back %d", IsWindowVisible(a));
    DestroyWindow(h);
}
T(FlashWindowEx) {
    HWND h = top();
    ShowWindow(h, SW_SHOWNA);
    FLASHWINFO f = {sizeof f, h, FLASHW_CAPTION, 1, 0};
    BOOL was = FlashWindowEx(&f);
    say("yes or no %d", was == 0 || was == 1);
    f.dwFlags = FLASHW_STOP;
    FlashWindowEx(&f);
    f.cbSize = 3;
    say_e("wrong size", FlashWindowEx(&f));
    f.cbSize = sizeof f, f.hwnd = NULL;
    say_e("no window", FlashWindowEx(&f));
    DestroyWindow(h);
}
