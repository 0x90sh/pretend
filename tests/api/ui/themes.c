// libs: user32 gdi32 uxtheme
#include "ui.h"
#include <uxtheme.h>
#include <vssym32.h>

T(IsThemeActive) {
    say("%d", IsThemeActive());
    say("composited %d", IsCompositionActive());
    say("allowed %lx", GetThemeAppProperties());
}
T(GetCurrentThemeName) {
    wchar_t name[MAX_PATH] = L"", color[50] = L"", size[50] = L"";
    say("%lx", GetCurrentThemeName(name, MAX_PATH, color, 50, size, 50));
    say("a file %d", GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES);
    say("colour %d size %d", color[0] != 0, size[0] != 0);
    say("no room %lx", GetCurrentThemeName(name, 3, NULL, 0, NULL, 0));
}
T(GetWindowTheme) {
    HWND h = top(), b = make(L"BUTTON", WS_CHILD, h, 0, 0, 50, 20);
    say("none %d %d", GetWindowTheme(h) != NULL, GetWindowTheme(b) != NULL);
    HTHEME t = OpenThemeData(h, L"BUTTON");
    say("opened %d", GetWindowTheme(h) == t);
    HTHEME e = OpenThemeData(h, L"EDIT");
    say("the last one %d", GetWindowTheme(h) == e);
    CloseThemeData(e), CloseThemeData(t);
    say("no window %d", GetWindowTheme((HWND)0x7777) != NULL);
    DestroyWindow(h);
}
static int changes;
static LRESULT CALLBACK counts(HWND h, UINT m, WPARAM w, LPARAM l) {
    changes += m == WM_THEMECHANGED;
    return DefWindowProcW(h, m, w, l);
}
T(SetWindowTheme) {
    HWND h = top();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)counts);
    say("%lx told %d", SetWindowTheme(h, L"Explorer", NULL), changes);
    HTHEME a = OpenThemeData(h, L"TREEVIEW"), b = OpenThemeData(NULL, L"TREEVIEW"), c = OpenThemeData(NULL, L"Explorer::TREEVIEW");
    say("%d %d own %d that of the name %d", a != NULL, b != NULL, a != b, a == c);
    CloseThemeData(a), CloseThemeData(b), CloseThemeData(c);
    say("off %lx told %d", SetWindowTheme(h, L"", L""), changes);
    a = OpenThemeData(h, L"BUTTON");
    say("without %d", a != NULL);
    say("back %lx told %d", SetWindowTheme(h, NULL, NULL), changes);
    a = OpenThemeData(h, L"BUTTON");
    say("again %d", a != NULL);
    CloseThemeData(a);
    say("no window %lx", SetWindowTheme((HWND)0x7777, L"Explorer", NULL));
    DestroyWindow(h);
}
static void color(const wchar_t *kind, int part, int state, int what) {
    HTHEME t = OpenThemeData(NULL, kind);
    COLORREF c = 0x1234567;
    HRESULT r = GetThemeColor(t, part, state, what, &c);
    say("%ls %d %d %d: %lx %lx", kind, part, state, what, r, c);
    CloseThemeData(t);
}
T(GetThemeColor) {
    color(L"BUTTON", BP_PUSHBUTTON, PBS_NORMAL, TMT_TEXTCOLOR);
    color(L"BUTTON", BP_PUSHBUTTON, PBS_DISABLED, TMT_TEXTCOLOR);
    color(L"EDIT", EP_EDITTEXT, ETS_NORMAL, TMT_FILLCOLOR);
    color(L"EDIT", EP_EDITTEXT, ETS_DISABLED, TMT_TEXTCOLOR);
    color(L"TASKDIALOG", 2, 0, TMT_TEXTCOLOR);
    color(L"TEXTSTYLE", TEXT_MAININSTRUCTION, 0, TMT_TEXTCOLOR);
    color(L"WINDOW", 1, 1, TMT_CAPTIONTEXT);
    color(L"BUTTON", 77, 1, TMT_TEXTCOLOR);
    color(L"BUTTON", BP_PUSHBUTTON, 1, 9999);
    COLORREF c = 5;
    say("nothing %lx %lx", GetThemeColor(NULL, 1, 1, TMT_TEXTCOLOR, &c), c);
}
#define NUMBER(call) (v = -7, r = call, say("%lx %d", r, v))
T(GetThemeInt) {
    HTHEME b = OpenThemeData(NULL, L"BUTTON"), p = OpenThemeData(NULL, L"PROGRESS");
    HRESULT r;
    int v;
    NUMBER(GetThemeInt(p, PP_FILL, 1, TMT_PROGRESSCHUNKSIZE, &v));
    NUMBER(GetThemeInt(b, BP_PUSHBUTTON, 1, TMT_BORDERSIZE, &v));
    NUMBER(GetThemeEnumValue(b, BP_PUSHBUTTON, 1, TMT_BGTYPE, &v));
    NUMBER(GetThemeEnumValue(b, BP_PUSHBUTTON, 1, TMT_CONTENTALIGNMENT, &v));
    NUMBER(GetThemeBool(b, BP_PUSHBUTTON, 1, TMT_TRANSPARENT, &v));
    CloseThemeData(b), CloseThemeData(p);
}
T(GetThemeMetric) {
    HTHEME b = OpenThemeData(NULL, L"BUTTON"), s = OpenThemeData(NULL, L"SCROLLBAR");
    HRESULT r;
    int v;
    NUMBER(GetThemeMetric(b, NULL, BP_CHECKBOX, 1, TMT_TEXTBORDERSIZE, &v));
    NUMBER(GetThemeMetric(s, NULL, SBP_ARROWBTN, 1, TMT_WIDTH, &v));
    MARGINS m = {-1, -1, -1, -1};
    say("%lx", GetThemeMargins(b, NULL, BP_PUSHBUTTON, 1, TMT_CONTENTMARGINS, NULL, &m));
    say("%d %d %d %d", m.cxLeftWidth, m.cxRightWidth, m.cyTopHeight, m.cyBottomHeight);
    say("%lx", GetThemeMargins(b, NULL, BP_PUSHBUTTON, 1, TMT_SIZINGMARGINS, NULL, &m));
    say("%d %d %d %d", m.cxLeftWidth, m.cxRightWidth, m.cyTopHeight, m.cyBottomHeight);
    CloseThemeData(b), CloseThemeData(s);
}
T(GetThemeFont) {
    HTHEME t = OpenThemeData(NULL, L"TEXTSTYLE"), b = OpenThemeData(NULL, L"BUTTON");
    LOGFONTW f = {0};
    say("%lx", GetThemeFont(t, NULL, TEXT_MAININSTRUCTION, 0, TMT_FONT, &f));
    say("%ls %ld %ld", f.lfFaceName, f.lfHeight, f.lfWeight);
    memset(&f, 0, sizeof f);
    say("%lx", GetThemeFont(t, NULL, TEXT_BODYTEXT, 0, TMT_FONT, &f));
    say("%ls %ld %ld", f.lfFaceName, f.lfHeight, f.lfWeight);
    say("%lx", GetThemeFont(b, NULL, BP_PUSHBUTTON, 1, TMT_FONT, &f));
    memset(&f, 0, sizeof f);
    say("%lx", GetThemeSysFont(b, TMT_MSGBOXFONT, &f));
    say("%ls", f.lfFaceName);
    CloseThemeData(t), CloseThemeData(b);
}
T(GetThemeSysSize) {
    HTHEME b = OpenThemeData(NULL, L"BUTTON");
    say("%d %d %d", GetThemeSysSize(b, SM_CXVSCROLL), GetThemeSysSize(b, SM_CXBORDER), GetThemeSysSize(NULL, SM_CXVSCROLL));
    say("%lx %lx", GetThemeSysColor(b, COLOR_WINDOW), GetThemeSysColor(NULL, COLOR_WINDOW));
    say("%d", GetThemeSysBool(b, TMT_FLATMENUS));
    CloseThemeData(b);
}
T(IsThemePartDefined) {
    HTHEME b = OpenThemeData(NULL, L"BUTTON");
    say("%d %d %d", IsThemePartDefined(b, BP_PUSHBUTTON, 0), IsThemePartDefined(b, 99, 0), IsThemePartDefined(NULL, BP_PUSHBUTTON, 0));
    CloseThemeData(b);
}
T(GetThemeBackgroundExtent) {
    HTHEME t = OpenThemeData(NULL, L"TAB");
    RECT in = {10, 10, 60, 40}, r = {0};
    HDC dc = GetDC(NULL);
    say("%lx", GetThemeBackgroundExtent(t, dc, TABP_PANE, 0, &in, &r));
    say_rect("around", &r);
    WORD hit = 99;
    POINT at = {20, 20};
    say("%lx", HitTestThemeBackground(t, dc, TABP_PANE, 0, HTTB_BACKGROUNDSEG, &in, NULL, at, &hit));
    say("%d", hit);
    HRGN g = NULL;
    say("%lx", GetThemeBackgroundRegion(t, dc, TABP_PANE, 0, &in, &g));
    SetRectEmpty(&r);
    GetRgnBox(g, &r);
    say_rect("region", &r);
    DeleteObject(g);
    ReleaseDC(NULL, dc), CloseThemeData(t);
}
static void lasts(HTHEME b, int part, int from, int to) {
    DWORD ms = 77;
    HRESULT r = GetThemeTransitionDuration(b, part, from, to, TMT_TRANSITIONDURATIONS, &ms);
    say("%lx %lu", r, ms);
}
T(GetThemeTransitionDuration) {
    HTHEME b = OpenThemeData(NULL, L"BUTTON");
    lasts(b, BP_PUSHBUTTON, PBS_NORMAL, PBS_HOT);
    lasts(b, BP_PUSHBUTTON, PBS_PRESSED, PBS_NORMAL);
    lasts(b, 99, 1, 2);
    CloseThemeData(b);
}
T(BeginBufferedPaint) {
    HWND h = top();
    HDC dc = GetDC(h), in = NULL;
    RECT r = {0, 0, 30, 20}, t = {0};
    say("%lx %lx", BufferedPaintInit(), BufferedPaintInit());
    HPAINTBUFFER b = BeginBufferedPaint(dc, &r, BPBF_TOPDOWNDIB, NULL, &in);
    say("%d %d", b != NULL, in != NULL);
    say("%lx", GetBufferedPaintTargetRect(b, &t));
    say_rect("goal", &t);
    say("%d %d", GetBufferedPaintDC(b) == in, GetBufferedPaintTargetDC(b) == dc);
    FillRect(in, &r, GetStockObject(WHITE_BRUSH));
    RGBQUAD *p = NULL;
    int wide = 0;
    say("%lx", GetBufferedPaintBits(b, &p, &wide));
    say("%d %x", wide >= 30, p ? *(DWORD *)p & 0xffffff : 0);
    say("%lx", BufferedPaintSetAlpha(b, NULL, 0x80));
    say("%x", p ? *(DWORD *)p : 0);
    say("%lx", BufferedPaintClear(b, NULL));
    say("%x", p ? *(DWORD *)p : 0);
    say("%lx", EndBufferedPaint(b, FALSE));
    say("%lx %lx", BufferedPaintUnInit(), BufferedPaintUnInit());
    ReleaseDC(h, dc), DestroyWindow(h);
}
static int frames, begun, busy;
static LRESULT CALLBACK animates(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m != WM_PAINT) return DefWindowProcW(h, m, w, l);
    PAINTSTRUCT s;
    HDC dc = BeginPaint(h, &s), from = NULL, to = NULL;
    RECT r = {0, 0, 40, 30};
    frames++;
    busy = BufferedPaintRenderAnimation(h, dc);
    if (!busy && !begun++) {
        BP_ANIMATIONPARAMS a = {sizeof a, 0, BPAS_LINEAR, 150};
        HANIMATIONBUFFER b = BeginBufferedAnimation(h, dc, &r, BPBF_COMPATIBLEBITMAP, NULL, &a, &from, &to);
        say("%d %d %d", b != NULL, from != NULL, to != NULL);
        if (from) FillRect(from, &r, GetStockObject(BLACK_BRUSH));
        if (to) FillRect(to, &r, GetStockObject(WHITE_BRUSH));
        say("%lx", EndBufferedAnimation(b, TRUE));
        busy = 1;
    }
    EndPaint(h, &s);
    return 0;
}
T(BeginBufferedAnimation) {
    HWND h = top();
    BufferedPaintInit();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)animates);
    ShowWindow(h, SW_SHOWNOACTIVATE);
    DWORD start = GetTickCount();
    while ((busy || !begun) && GetTickCount() - start < 5000) {
        pump();
        Sleep(5);
    }
    say("ended %d after more than one picture %d", !busy, frames > 1);
    InvalidateRect(h, NULL, FALSE);
    pump();
    say("stays so %d", !busy);
    say("%lx", BufferedPaintStopAllAnimations(h));
    BufferedPaintUnInit();
    DestroyWindow(h);
}
