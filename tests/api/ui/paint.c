// libs: user32 gdi32
#include "ui.h"

static HWND shown(void) {
    HWND h = make(L"pd plain", WS_POPUP | WS_CLIPCHILDREN | WS_VISIBLE, NULL, 50, 60, 200, 150);
    UpdateWindow(h);
    ValidateRect(h, NULL);
    return h;
}
static void say_update(HWND h) {
    RECT r;
    BOOL some = GetUpdateRect(h, &r, FALSE);
    HRGN g = CreateRectRgn(0, 0, 0, 0);
    int kind = GetUpdateRgn(h, g, FALSE);
    say("%d kind %d: %ld %ld %ld %ld", some, kind, r.left, r.top, r.right, r.bottom);
    DeleteObject(g);
}
T(InvalidateRect) {
    HWND h = shown();
    RECT a = {10, 10, 30, 30}, b = {50, 20, 70, 40}, c = {-5, -5, 5, 5}, out = {500, 500, 600, 600};
    say("%d", InvalidateRect(h, &a, FALSE));
    say_update(h);
    InvalidateRect(h, &b, TRUE);
    say_update(h);
    InvalidateRect(h, &c, FALSE);
    say_update(h);
    ValidateRect(h, NULL);
    InvalidateRect(h, &out, FALSE);
    say_update(h);
    InvalidateRect(h, NULL, TRUE);
    say_update(h);
    say_e("no window", InvalidateRect((HWND)0x7777, NULL, TRUE));
    HWND k = make(L"pd plain", WS_POPUP, NULL, 0, 0, 10, 10);
    InvalidateRect(k, NULL, TRUE);
    say_update(k);
    DestroyWindow(k), DestroyWindow(h);
}
T(InvalidateRgn) {
    HWND h = shown();
    HRGN a = CreateRectRgn(10, 10, 30, 30), b = CreateRectRgn(50, 50, 60, 60);
    CombineRgn(a, a, b, RGN_OR);
    say("%d", InvalidateRgn(h, a, FALSE));
    say_update(h);
    say("all %d", InvalidateRgn(h, NULL, FALSE));
    say_update(h);
    say_e("no window", InvalidateRgn(NULL, a, FALSE));
    DeleteObject(a), DeleteObject(b), DestroyWindow(h);
}
T(ValidateRect) {
    HWND h = shown();
    RECT a = {0, 0, 200, 50}, b = {50, 50, 100, 100};
    InvalidateRect(h, NULL, FALSE);
    say("%d", ValidateRect(h, &a));
    say_update(h);
    ValidateRect(h, &b);
    say_update(h);
    ValidateRect(h, NULL);
    say_update(h);
    say_e("no window", ValidateRect((HWND)0x7777, NULL));
    DestroyWindow(h);
}
T(GetUpdateRect) {
    HWND h = shown(), c = child(h);
    ValidateRect(c, NULL);
    RECT r = {9, 9, 9, 9};
    say_e("nothing", GetUpdateRect(h, &r, FALSE));
    say_rect("is", &r);
    say("nowhere %d", GetUpdateRect(h, NULL, FALSE));
    InvalidateRect(h, NULL, FALSE);
    say("child too %d", GetUpdateRect(c, &r, FALSE));
    say_rect("is", &r);
    say("%d", GetUpdateRect(h, NULL, TRUE));
    say_e("no window", GetUpdateRect(NULL, &r, FALSE));
    DestroyWindow(h);
}
static int paints;
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_ERASEBKGND) say("erase");
    if (m == WM_PAINT && paints++ < 20) {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(h, &p);
        RECT c;
        int kind = GetClipBox(dc, &c);
        say("paint %d dc %d erase %d: %ld %ld %ld %ld clip %d: %ld %ld %ld %ld", (int)GetWindowLongPtrW(h, GWLP_USERDATA), dc == p.hdc, p.fErase, p.rcPaint.left, p.rcPaint.top, p.rcPaint.right, p.rcPaint.bottom, kind, c.left, c.top, c.right, c.bottom);
        EndPaint(h, &p);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
T(BeginPaint) {
    HWND h = shown();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)paint_proc);
    paints = 0;
    RECT r = {20, 20, 60, 50}, out = {500, 500, 600, 600};
    InvalidateRect(h, &r, TRUE);
    MSG m;
    say("message %d", PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE));
    say("still there %d", PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE));
    DispatchMessageW(&m);
    say("no more %d", PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE));
    InvalidateRect(h, &r, FALSE);
    UpdateWindow(h);
    PAINTSTRUCT p;
    HDC dc = BeginPaint(h, &p);
    say("without need %d", dc != NULL);
    say_rect("is", &p.rcPaint);
    EndPaint(h, &p);
    say_e("no window", BeginPaint(NULL, &p));
    DestroyWindow(h);
}
T(EndPaint) {
    HWND h = shown();
    PAINTSTRUCT p;
    InvalidateRect(h, NULL, FALSE);
    BeginPaint(h, &p);
    say("%d", EndPaint(h, &p));
    say_update(h);
    DestroyWindow(h);
}
T(UpdateWindow) {
    HWND h = shown(), c = child(h);
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)paint_proc), SetWindowLongPtrW(c, GWLP_WNDPROC, (LONG_PTR)paint_proc);
    SetWindowLongPtrW(h, GWLP_USERDATA, 1), SetWindowLongPtrW(c, GWLP_USERDATA, 2);
    paints = 0;
    InvalidateRect(h, NULL, FALSE);
    say("%d", UpdateWindow(h));
    say("again %d", UpdateWindow(h));
    say_e("no window", UpdateWindow(NULL));
    DestroyWindow(h);
}
T(RedrawWindow) {
    HWND h = shown(), c = child(h);
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)paint_proc), SetWindowLongPtrW(c, GWLP_WNDPROC, (LONG_PTR)paint_proc);
    SetWindowLongPtrW(h, GWLP_USERDATA, 1), SetWindowLongPtrW(c, GWLP_USERDATA, 2);
    ValidateRect(c, NULL);
    paints = 0;
    RECT r = {0, 0, 40, 40};
    say("%d", RedrawWindow(h, &r, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN));
    say_update(h), say_update(c);
    say("now %d", RedrawWindow(h, NULL, NULL, RDW_UPDATENOW));
    RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_NOCHILDREN);
    say_update(h), say_update(c);
    RedrawWindow(h, NULL, NULL, RDW_VALIDATE);
    say_update(h);
    HRGN g = CreateRectRgn(5, 6, 7, 8);
    RedrawWindow(h, NULL, g, RDW_INVALIDATE | RDW_NOCHILDREN);
    say_update(h);
    RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_NOCHILDREN);
    say("only the background %d", RedrawWindow(h, NULL, NULL, RDW_ERASENOW | RDW_NOCHILDREN));
    say_e("no window", RedrawWindow((HWND)0x7777, NULL, NULL, RDW_INVALIDATE));
    DeleteObject(g), DestroyWindow(h);
}

static void say_dc(const char *what, HDC dc) {
    POINT p = {0};
    RECT r = {0};
    GetDCOrgEx(dc, &p);
    int kind = GetClipBox(dc, &r);
    say("%s origin %ld %ld clip %d: %ld %ld %ld %ld", what, p.x, p.y, kind, r.left, r.top, r.right, r.bottom);
}
T(GetDC) {
    HWND h = shown(), c = child(h);
    HDC a = GetDC(h), b = GetDC(c), s = GetDC(NULL);
    say("%d %d %d", a != NULL, b != NULL, s != NULL);
    say_dc("window", a), say_dc("child", b);
    say("depth %d of the screen %d", GetDeviceCaps(s, BITSPIXEL) * GetDeviceCaps(s, PLANES), GetDeviceCaps(s, HORZRES) == GetSystemMetrics(SM_CXSCREEN));
    say_e("no window", GetDC((HWND)0x7777));
    ReleaseDC(h, a), ReleaseDC(c, b), ReleaseDC(NULL, s);
    DestroyWindow(h);
}
T(GetDCEx) {
    HWND h = shown(), c = child(h);
    HDC a = GetDCEx(h, NULL, DCX_CACHE | DCX_CLIPCHILDREN), w = GetDCEx(h, NULL, DCX_WINDOW | DCX_CACHE);
    say("%d %d", a != NULL, w != NULL);
    say_dc("cut around the child", a), say_dc("whole", w);
    ReleaseDC(h, a), ReleaseDC(h, w);
    HRGN g = CreateRectRgn(60, 70, 90, 100);
    a = GetDCEx(h, g, DCX_CACHE | DCX_INTERSECTRGN);
    say_dc("cut by a region", a);
    ReleaseDC(h, a);
    say_e("no window", GetDCEx((HWND)0x7777, NULL, DCX_CACHE));
    DestroyWindow(h);
}
T(GetWindowDC) {
    HWND h = make(L"pd plain", WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL, 50, 60, 200, 150);
    HDC a = GetWindowDC(h), s = GetWindowDC(NULL);
    say("%d %d", a != NULL, s != NULL);
    say_dc("with the frame", a);
    ReleaseDC(h, a), ReleaseDC(NULL, s);
    say_e("no window", GetWindowDC((HWND)0x7777));
    DestroyWindow(h);
}
T(ReleaseDC) {
    HWND h = shown();
    HDC a = GetDC(h);
    say("%d", ReleaseDC(h, a));
    say_e("again", ReleaseDC(h, a));
    say_e("nothing", ReleaseDC(h, NULL));
    HDC m = CreateCompatibleDC(NULL);
    say_e("one in memory", ReleaseDC(NULL, m));
    DeleteDC(m), DestroyWindow(h);
}
T(WindowFromDC) {
    HWND h = shown();
    HDC a = GetDC(h), m = CreateCompatibleDC(a), s = GetDC(NULL);
    say("%d", WindowFromDC(a) == h);
    say_e("in memory", WindowFromDC(m));
    say("screen %d", WindowFromDC(s) == GetDesktopWindow() || WindowFromDC(s) == NULL);
    ReleaseDC(h, a), ReleaseDC(NULL, s), DeleteDC(m);
    say_e("no dc", WindowFromDC(NULL));
    DestroyWindow(h);
}

T(ScrollWindow) {
    HWND h = shown(), c = child(h);
    ValidateRect(c, NULL), ValidateRect(h, NULL);
    say("%d", ScrollWindow(h, 0, -15, NULL, NULL));
    say_update(h);
    RECT r;
    GetWindowRect(c, &r);
    MapWindowPoints(NULL, h, (POINT *)&r, 2);
    say_rect("the child goes along", &r);
    ValidateRect(h, NULL);
    RECT part = {0, 0, 100, 100};
    say("%d", ScrollWindow(h, 7, 0, &part, NULL));
    say_update(h);
    GetWindowRect(c, &r);
    MapWindowPoints(NULL, h, (POINT *)&r, 2);
    say_rect("not with a part", &r);
    say_e("no window", ScrollWindow(NULL, 1, 1, NULL, NULL));
    DestroyWindow(h);
}
T(ScrollWindowEx) {
    HWND h = shown(), c = child(h);
    ValidateRect(c, NULL), ValidateRect(h, NULL);
    HRGN g = CreateRectRgn(0, 0, 0, 0);
    RECT r = {9, 9, 9, 9}, clip = {20, 20, 120, 120}, box;
    say("kind %d", ScrollWindowEx(h, 5, 10, NULL, NULL, g, &r, 0));
    say_rect("to draw", &r);
    say("region %d", GetRgnBox(g, &box));
    say_rect("box", &box);
    say_update(h);
    say("kind %d", ScrollWindowEx(h, 0, 10, NULL, &clip, NULL, &r, SW_INVALIDATE | SW_ERASE));
    say_rect("to draw", &r);
    say_update(h);
    ValidateRect(h, NULL);
    say("with children %d", ScrollWindowEx(h, 3, 0, NULL, NULL, NULL, NULL, SW_SCROLLCHILDREN | SW_INVALIDATE));
    GetWindowRect(c, &r);
    MapWindowPoints(NULL, h, (POINT *)&r, 2);
    say_rect("child", &r);
    InvalidateRect(h, &(RECT){0, 0, 10, 10}, FALSE);
    ScrollWindowEx(h, 0, 20, NULL, NULL, NULL, NULL, 0);
    say_update(h);
    say("nothing %d", ScrollWindowEx(h, 0, 0, NULL, NULL, NULL, NULL, 0));
    say_e("no window", ScrollWindowEx(NULL, 1, 1, NULL, NULL, NULL, NULL, 0));
    DeleteObject(g), DestroyWindow(h);
}
T(LockWindowUpdate) {
    HWND h = shown();
    say("%d", LockWindowUpdate(h));
    say_e("another at the same time", LockWindowUpdate(GetDesktopWindow()));
    say("free %d", LockWindowUpdate(NULL));
    say_e("no window", LockWindowUpdate((HWND)0x7777));
    DestroyWindow(h);
}

T(SetScrollInfo) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    SCROLLINFO i = {sizeof i, SIF_ALL, 0, 99, 10, 95};
    say("%d", SetScrollInfo(h, SB_VERT, &i, FALSE));
    i.fMask = SIF_POS, i.nPos = 50;
    say("%d", SetScrollInfo(h, SB_VERT, &i, TRUE));
    i.fMask = SIF_RANGE | SIF_PAGE, i.nMax = 5, i.nPage = 10;
    say("all fits %d", SetScrollInfo(h, SB_VERT, &i, TRUE));
    say("bar gone %d", !(GetWindowLongW(h, GWL_STYLE) & WS_VSCROLL));
    i.nMax = 50;
    say("back %d %d", SetScrollInfo(h, SB_VERT, &i, TRUE), (GetWindowLongW(h, GWL_STYLE) & WS_VSCROLL) != 0);
    i.nMax = 5, i.fMask |= SIF_DISABLENOSCROLL;
    SetScrollInfo(h, SB_VERT, &i, TRUE);
    say("gray %d", (GetWindowLongW(h, GWL_STYLE) & WS_VSCROLL) != 0);
    i.fMask = SIF_RANGE, i.nMin = 0, i.nMax = 20;
    SetScrollInfo(h, SB_HORZ, &i, TRUE);
    say("the other bar %d", (GetWindowLongW(h, GWL_STYLE) & WS_HSCROLL) != 0);
    HWND s = make(L"SCROLLBAR", WS_CHILD | SBS_VERT, h, 0, 0, 20, 100);
    i.fMask = SIF_ALL, i.nMin = 1, i.nMax = 30, i.nPage = 3, i.nPos = 7;
    say("control %d", SetScrollInfo(s, SB_CTL, &i, TRUE));
    say_e("no window", SetScrollInfo(NULL, SB_VERT, &i, TRUE));
    DestroyWindow(h);
}
T(GetScrollInfo) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    SCROLLINFO i = {sizeof i, SIF_ALL, 7, 7, 7, 7, 7};
    say_e("at first", GetScrollInfo(h, SB_VERT, &i));
    say("%d %d %u %d %d", i.nMin, i.nMax, i.nPage, i.nPos, i.nTrackPos);
    say_e("no such bar", GetScrollInfo(h, SB_HORZ, &i));
    SCROLLINFO s = {sizeof s, SIF_ALL, -5, 80, 8, 33};
    SetScrollInfo(h, SB_VERT, &s, FALSE);
    say("%d", GetScrollInfo(h, SB_VERT, &i));
    say("%d %d %u %d %d", i.nMin, i.nMax, i.nPage, i.nPos, i.nTrackPos);
    i.nMin = 77, i.fMask = SIF_POS;
    GetScrollInfo(h, SB_VERT, &i);
    say("only the place %d %d", i.nMin, i.nPos);
    i.cbSize = 3;
    say_e("wrong size", GetScrollInfo(h, SB_VERT, &i));
    i.cbSize = sizeof i;
    HWND c = make(L"SCROLLBAR", WS_CHILD | SBS_VERT, h, 0, 0, 20, 100);
    SetScrollInfo(c, SB_CTL, &s, FALSE);
    i.fMask = SIF_ALL;
    say("control %d", GetScrollInfo(c, SB_CTL, &i));
    say("%d %d %u %d", i.nMin, i.nMax, i.nPage, i.nPos);
    say_e("no window", GetScrollInfo(NULL, SB_VERT, &i));
    DestroyWindow(h);
}
T(SetScrollPos) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    say_e("first", SetScrollPos(h, SB_VERT, 5, FALSE));
    say("was %d", SetScrollPos(h, SB_VERT, 500, FALSE));
    say("was %d", SetScrollPos(h, SB_VERT, -3, FALSE));
    say_e("is", GetScrollPos(h, SB_VERT));
    say_e("no window", SetScrollPos(NULL, SB_VERT, 5, FALSE));
    DestroyWindow(h);
}
T(GetScrollPos) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    SetScrollPos(h, SB_VERT, 12, FALSE);
    say("%d", GetScrollPos(h, SB_VERT));
    say_e("no such bar", GetScrollPos(h, SB_HORZ));
    say_e("no window", GetScrollPos(NULL, SB_VERT));
    DestroyWindow(h);
}
T(SetScrollRange) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    SetScrollPos(h, SB_VERT, 90, FALSE);
    say("%d", SetScrollRange(h, SB_VERT, 10, 40, TRUE));
    say("place %d", GetScrollPos(h, SB_VERT));
    say("the same twice %d %d", SetScrollRange(h, SB_VERT, 0, 0, TRUE), (GetWindowLongW(h, GWL_STYLE) & WS_VSCROLL) != 0);
    say_e("too much", SetScrollRange(h, SB_VERT, -2000000000, 2000000000, TRUE));
    say_e("no window", SetScrollRange(NULL, SB_VERT, 1, 2, TRUE));
    DestroyWindow(h);
}
T(GetScrollRange) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    int a = 9, b = 9;
    say("%d", GetScrollRange(h, SB_VERT, &a, &b));
    say("%d %d", a, b);
    SetScrollRange(h, SB_VERT, 10, 40, TRUE);
    GetScrollRange(h, SB_VERT, &a, &b);
    say("%d %d", a, b);
    a = b = 9;
    say_e("no such bar", GetScrollRange(h, SB_HORZ, &a, &b));
    say("%d %d", a, b);
    say_e("no window", GetScrollRange(NULL, SB_VERT, &a, &b));
    DestroyWindow(h);
}
T(ShowScrollBar) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE, NULL, 50, 60, 200, 150);
    RECT r;
    say("%d", ShowScrollBar(h, SB_BOTH, TRUE));
    GetClientRect(h, &r);
    say("%ld %ld", r.right, r.bottom);
    ShowScrollBar(h, SB_HORZ, FALSE);
    GetClientRect(h, &r);
    say("%ld %ld", r.right, r.bottom);
    HWND s = make(L"SCROLLBAR", WS_CHILD | SBS_VERT, h, 0, 0, 20, 100);
    ShowScrollBar(s, SB_CTL, TRUE);
    say("control %d", IsWindowVisible(s));
    say_e("no window", ShowScrollBar(NULL, SB_BOTH, TRUE));
    DestroyWindow(h);
}
T(EnableScrollBar) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE | WS_VSCROLL, NULL, 50, 60, 200, 150);
    say("%d", EnableScrollBar(h, SB_VERT, ESB_DISABLE_BOTH));
    say_e("again", EnableScrollBar(h, SB_VERT, ESB_DISABLE_BOTH));
    say("one %d", EnableScrollBar(h, SB_VERT, ESB_DISABLE_UP));
    say("back %d", EnableScrollBar(h, SB_BOTH, ESB_ENABLE_BOTH));
    HWND s = make(L"SCROLLBAR", WS_CHILD | SBS_VERT, h, 0, 0, 20, 100);
    say("control %d %d", EnableScrollBar(s, SB_CTL, ESB_DISABLE_BOTH), IsWindowEnabled(s));
    say_e("no window", EnableScrollBar(NULL, SB_VERT, ESB_ENABLE_BOTH));
    DestroyWindow(h);
}

static HDC dc;
static DWORD *points;
static void picture(void) {
    static BITMAPINFO i = {{sizeof(BITMAPINFOHEADER), 32, -16, 1, 32}};
    if (!dc) SelectObject(dc = CreateCompatibleDC(NULL), CreateDIBSection(NULL, &i, 0, (void **)&points, NULL, 0));
    memset(points, 0x11, 32 * 16 * 4);
}
static void say_picture(void) {
    GdiFlush();
    for (int y = 0; y < 16; y++) {
        char t[400], *at = t;
        for (int x = 0, n; x < 32; x += n) {
            for (n = 1; x + n < 32 && points[y * 32 + x + n] == points[y * 32 + x];) n++;
            at += sprintf(at, " %dx%06lx", n, points[y * 32 + x] & 0xffffff);
        }
        static char before[400];
        if (!y || strcmp(before, t)) say("%d:%s", y, t);
        strcpy(before, t);
    }
}
T(FillRect) {
    picture();
    RECT r = {2, 3, 10, 9};
    HBRUSH b = CreateSolidBrush(RGB(10, 20, 30));
    say("%d", FillRect(dc, &r, b));
    OffsetRect(&r, 12, 0);
    FillRect(dc, &r, (HBRUSH)(COLOR_HIGHLIGHT + 1));
    say_picture();
    say("no dc %d", FillRect(NULL, &r, b));
    DeleteObject(b);
}
T(FrameRect) {
    picture();
    RECT r = {2, 3, 10, 9};
    say("%d", FrameRect(dc, &r, GetStockObject(WHITE_BRUSH)));
    say_picture();
}
T(InvertRect) {
    picture();
    RECT r = {2, 3, 10, 9};
    say("%d", InvertRect(dc, &r));
    say_picture();
}
T(DrawFocusRect) {
    picture();
    RECT r = {2, 3, 10, 9};
    say("%d", DrawFocusRect(dc, &r));
    say_picture();
    DrawFocusRect(dc, &r);
    say_picture();
}
T(DrawEdge) {
    static const UINT all[][2] = {{EDGE_RAISED, BF_RECT}, {EDGE_SUNKEN, BF_RECT | BF_ADJUST}, {EDGE_ETCHED, BF_RECT | BF_MIDDLE}, {EDGE_BUMP, BF_LEFT | BF_BOTTOM}, {BDR_SUNKENOUTER, BF_RECT | BF_FLAT}, {EDGE_RAISED, BF_RECT | BF_SOFT}};
    for (int i = 0; i < 6; i++) {
        picture();
        RECT r = {2, 2, 14, 12};
        say("%x %x: %d", all[i][0], all[i][1], DrawEdge(dc, &r, all[i][0], all[i][1]));
        say_rect("rest", &r);
        say_picture();
    }
}
T(DrawFrameControl) {
    static const UINT all[][2] = {{DFC_BUTTON, DFCS_BUTTONPUSH}, {DFC_BUTTON, DFCS_BUTTONPUSH | DFCS_PUSHED}, {DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_CHECKED}, {DFC_CAPTION, DFCS_CAPTIONCLOSE}, {DFC_SCROLL, DFCS_SCROLLDOWN}, {DFC_MENU, DFCS_MENUCHECK}};
    for (int i = 0; i < 6; i++) {
        picture();
        RECT r = {2, 1, 16, 15};
        say("%x %x: %d", all[i][0], all[i][1], DrawFrameControl(dc, &r, all[i][0], all[i][1]));
        say_picture();
    }
    say("strange %d", DrawFrameControl(dc, &(RECT){0, 0, 5, 5}, 99, 0));
}
T(DrawTextW) {
    picture();
    HFONT f = CreateFontW(-12, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, NONANTIALIASED_QUALITY, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, f);
    RECT r = {0, 0, 0, 0};
    say("%d", DrawTextW(dc, L"One line", -1, &r, DT_CALCRECT | DT_SINGLELINE));
    say_rect("needs", &r);
    say("%d", DrawTextW(dc, L"Two\nlines", -1, &r, DT_CALCRECT));
    say_rect("needs", &r);
    r.right = 60;
    say("%d", DrawTextW(dc, L"Words that do not fit into one", -1, &r, DT_CALCRECT | DT_WORDBREAK));
    say_rect("needs", &r);
    SetRect(&r, 0, 0, 0, 0);
    say("%d", DrawTextW(dc, L"&File\twide", -1, &r, DT_CALCRECT | DT_EXPANDTABS));
    say_rect("needs", &r);
    SetRect(&r, 0, 0, 0, 0);
    DrawTextW(dc, L"&File", -1, &r, DT_CALCRECT | DT_NOPREFIX);
    say_rect("with its mark", &r);
    SetRect(&r, 0, 0, 32, 16);
    say("%d", DrawTextW(dc, L"Hi", 2, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE));
    int black = 0;
    GdiFlush();
    for (int i = 0; i < 32 * 16; i++) black += (points[i] & 0xffffff) != 0x111111;
    say("drawn %d", black > 10);
    say("nothing %d", DrawTextW(dc, L"", 0, &r, DT_CALCRECT));
    SelectObject(dc, old), DeleteObject(f);
}
T(DrawTextExW) {
    picture();
    HFONT f = CreateFontW(-12, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, NONANTIALIASED_QUALITY, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, f);
    RECT r = {0, 0, 0, 0};
    DRAWTEXTPARAMS p = {sizeof p, 4, 5, 6};
    wchar_t t[80] = L"a\tb";
    say("%d", DrawTextExW(dc, t, -1, &r, DT_CALCRECT | DT_EXPANDTABS | DT_TABSTOP, &p));
    say_rect("needs", &r);
    say("read %u", p.uiLengthDrawn);
    SetRect(&r, 0, 0, 60, 20);
    wcscpy(t, L"A long text with an end");
    DrawTextExW(dc, t, -1, &r, DT_END_ELLIPSIS | DT_MODIFYSTRING | DT_SINGLELINE, NULL);
    say("cut %ls", t);
    wcscpy(t, L"C:\\folder\\in the middle\\name.txt");
    SetRect(&r, 0, 0, 100, 20);
    DrawTextExW(dc, t, -1, &r, DT_PATH_ELLIPSIS | DT_MODIFYSTRING | DT_SINGLELINE, NULL);
    say("path %ls", t);
    SelectObject(dc, old), DeleteObject(f);
}
