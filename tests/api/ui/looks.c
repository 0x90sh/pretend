// libs: user32 gdi32 imm32 uxtheme dwmapi oleacc ole32 oleaut32
#include "ui.h"
#include <imm.h>
#include <uxtheme.h>
#include <vssym32.h>
#include <dwmapi.h>
#define COBJMACROS
#include <oleacc.h>

static HWND focused(void) {
    HWND h = top();
    ShowWindow(h, SW_SHOW);
    pump();
    return h;
}
T(ImmGetContext) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    say("%d", c != NULL);
    say("the same %d", ImmGetContext(h) == c);
    ImmReleaseContext(h, c), ImmReleaseContext(h, c);
    say("no window %d", ImmGetContext((HWND)0x7777) != NULL);
    DestroyWindow(h);
}
T(ImmReleaseContext) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    say("%d", ImmReleaseContext(h, c));
    DestroyWindow(h);
}
T(ImmGetCompositionStringW) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    wchar_t t[20];
    say("nothing is being written %ld %ld", ImmGetCompositionStringW(c, GCS_COMPSTR, t, sizeof t), ImmGetCompositionStringW(c, GCS_RESULTSTR, NULL, 0));
    say("no context %d", ImmGetCompositionStringW(NULL, GCS_COMPSTR, t, sizeof t) <= 0);
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmSetCompositionWindow) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    COMPOSITIONFORM f = {CFS_POINT, {30, 40}}, g = {0};
    say("%d", ImmSetCompositionWindow(c, &f));
    say("%d", ImmGetCompositionWindow(c, &g));
    say("%lx %ld %ld", g.dwStyle, g.ptCurrentPos.x, g.ptCurrentPos.y);
    say("no context %d", ImmSetCompositionWindow(NULL, &f));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmSetCandidateWindow) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    CANDIDATEFORM f = {1, CFS_CANDIDATEPOS, {30, 40}}, g = {0};
    say("%d", ImmSetCandidateWindow(c, &f));
    say("%d", ImmGetCandidateWindow(c, 1, &g));
    say("%lu %lx %ld %ld", g.dwIndex, g.dwStyle, g.ptCurrentPos.x, g.ptCurrentPos.y);
    f.dwIndex = 9;
    say("too far %d", ImmSetCandidateWindow(c, &f));
    say("no context %d", ImmSetCandidateWindow(NULL, &f));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmNotifyIME) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    BOOL r = ImmNotifyIME(c, NI_COMPOSITIONSTR, CPS_CANCEL, 0);
    say("yes or no %d", r == 0 || r == 1);
    say("no context %d", ImmNotifyIME(NULL, NI_COMPOSITIONSTR, CPS_CANCEL, 0));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmGetOpenStatus) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    say("%d", ImmGetOpenStatus(c));
    say("no context %d", ImmGetOpenStatus(NULL));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmSetOpenStatus) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    say("%d", ImmSetOpenStatus(c, TRUE));
    say("%d", ImmGetOpenStatus(c));
    ImmSetOpenStatus(c, FALSE);
    say("%d", ImmGetOpenStatus(c));
    say("no context %d", ImmSetOpenStatus(NULL, TRUE));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmGetConversionStatus) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    DWORD a = 99, b = 99;
    say("%d", ImmGetConversionStatus(c, &a, &b));
    say("%lx %lx", a, b);
    say("no context %d", ImmGetConversionStatus(NULL, &a, &b));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmSetConversionStatus) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    DWORD a = 99, b = 99;
    say("%d", ImmSetConversionStatus(c, IME_CMODE_NATIVE, IME_SMODE_AUTOMATIC));
    ImmGetConversionStatus(c, &a, &b);
    say("%lx %lx", a, b);
    say("no context %d", ImmSetConversionStatus(NULL, 0, 0));
    ImmReleaseContext(h, c), DestroyWindow(h);
}
T(ImmAssociateContext) {
    HWND h = focused();
    HIMC c = ImmGetContext(h), n = ImmCreateContext();
    say("made %d", n != NULL);
    say("was %d", ImmAssociateContext(h, n) == c);
    say("is %d", ImmGetContext(h) == n);
    say("away %d", ImmAssociateContext(h, NULL) == n);
    say("none %d", ImmGetContext(h) == NULL);
    ImmAssociateContext(h, c);
    say("destroyed %d", ImmDestroyContext(n));
    DestroyWindow(h);
}
T(ImmAssociateContextEx) {
    HWND h = focused();
    HIMC c = ImmGetContext(h);
    say("%d", ImmAssociateContextEx(h, NULL, 0));
    say("none %d", ImmGetContext(h) == NULL);
    say("%d", ImmAssociateContextEx(h, NULL, IACE_DEFAULT));
    say("the first again %d", ImmGetContext(h) == c);
    say("no window %d", ImmAssociateContextEx((HWND)0x7777, NULL, IACE_DEFAULT));
    DestroyWindow(h);
}

T(OpenThemeData) {
    HWND h = top();
    HTHEME a = OpenThemeData(h, L"BUTTON"), b = OpenThemeData(h, L"nothing like it;Edit");
    say("%d one of several %d", a != NULL, b != NULL);
    say("of the window %d", GetWindowTheme(h) == b);
    say_e("no such", OpenThemeData(h, L"pd no such class"));
    CloseThemeData(a), CloseThemeData(b), DestroyWindow(h);
}
T(CloseThemeData) {
    HTHEME a = OpenThemeData(NULL, L"BUTTON");
    say("%lx", CloseThemeData(a));
    say("nothing %lx", CloseThemeData(NULL));
}
static HDC dc;
static DWORD *points;
static void picture(void) {
    static BITMAPINFO i = {{sizeof(BITMAPINFOHEADER), 100, -40, 1, 32}};
    if (!dc) SelectObject(dc = CreateCompatibleDC(NULL), CreateDIBSection(NULL, &i, 0, (void **)&points, NULL, 0));
    memset(points, 0x55, 100 * 40 * 4);
}
static int changed(void) {
    int n = 0;
    GdiFlush();
    for (int i = 0; i < 100 * 40; i++) n += (points[i] & 0xffffff) != 0x555555;
    return n;
}
T(DrawThemeBackground) {
    HTHEME a = OpenThemeData(NULL, L"BUTTON");
    RECT r = {0, 0, 100, 40}, in;
    picture();
    say("%lx", DrawThemeBackground(a, dc, BP_PUSHBUTTON, PBS_NORMAL, &r, NULL));
    say("filled %d", changed() > 3000);
    say("inside %lx", GetThemeBackgroundContentRect(a, dc, BP_PUSHBUTTON, PBS_NORMAL, &r, &in));
    say("smaller %d", in.left > 0 && in.right < 100);
    say("let through %d", IsThemeBackgroundPartiallyTransparent(a, BP_PUSHBUTTON, PBS_NORMAL));
    say("nothing %lx", DrawThemeBackground(NULL, dc, BP_PUSHBUTTON, PBS_NORMAL, &r, NULL));
    CloseThemeData(a);
}
T(GetThemePartSize) {
    HTHEME a = OpenThemeData(NULL, L"BUTTON");
    SIZE s = {0};
    picture();
    say("%lx", GetThemePartSize(a, dc, BP_CHECKBOX, CBS_UNCHECKEDNORMAL, NULL, TS_TRUE, &s));
    say("%ld %ld", s.cx, s.cy);
    GetThemePartSize(a, dc, BP_RADIOBUTTON, RBS_UNCHECKEDNORMAL, NULL, TS_DRAW, &s);
    say("%ld %ld", s.cx, s.cy);
    say("no such %lx", GetThemePartSize(a, dc, 99, 1, NULL, TS_TRUE, &s));
    say("nothing %lx", GetThemePartSize(NULL, dc, BP_CHECKBOX, 1, NULL, TS_TRUE, &s));
    CloseThemeData(a);
}
T(DrawThemeTextEx) {
    HTHEME a = OpenThemeData(NULL, L"BUTTON");
    RECT r = {0, 0, 100, 40}, need = {0};
    DTTOPTS o = {sizeof o, DTT_TEXTCOLOR, RGB(255, 0, 0)};
    picture();
    say("%lx", DrawThemeTextEx(a, dc, BP_PUSHBUTTON, PBS_NORMAL, L"Text", -1, DT_CENTER | DT_VCENTER | DT_SINGLELINE, &r, &o));
    say("drawn %d", changed() > 20);
    say("size %lx", GetThemeTextExtent(a, dc, BP_PUSHBUTTON, PBS_NORMAL, L"Text", -1, DT_SINGLELINE, NULL, &need));
    say("%d", need.right > 10);
    say("nothing %lx", DrawThemeTextEx(NULL, dc, BP_PUSHBUTTON, PBS_NORMAL, L"Text", -1, 0, &r, &o));
    CloseThemeData(a);
}
T(IsAppThemed) {
    say("%d theme %d", IsAppThemed(), IsThemeActive());
    HWND h = top();
    say("window %lx", SetWindowTheme(h, L"Explorer", NULL));
    DestroyWindow(h);
}

T(DwmIsCompositionEnabled) {
    BOOL b = 9;
    say("%lx", DwmIsCompositionEnabled(&b));
    say("%d", b);
    say("nowhere %lx", DwmIsCompositionEnabled(NULL));
}
T(DwmExtendFrameIntoClientArea) {
    HWND h = top();
    MARGINS m = {1, 1, 1, 1};
    say("%lx", DwmExtendFrameIntoClientArea(h, &m));
    say("no window %lx", DwmExtendFrameIntoClientArea((HWND)0x7777, &m));
    say("nothing %lx", DwmExtendFrameIntoClientArea(h, NULL));
    DestroyWindow(h);
}
T(DwmSetWindowAttribute) {
    HWND h = top();
    BOOL on = TRUE;
    say("%lx", DwmSetWindowAttribute(h, DWMWA_TRANSITIONS_FORCEDISABLED, &on, sizeof on));
    say("dark %lx", DwmSetWindowAttribute(h, 20, &on, sizeof on));
    say("wrong size %lx", DwmSetWindowAttribute(h, DWMWA_TRANSITIONS_FORCEDISABLED, &on, 1));
    say("strange %lx", DwmSetWindowAttribute(h, 999, &on, sizeof on));
    say("no window %lx", DwmSetWindowAttribute((HWND)0x7777, DWMWA_TRANSITIONS_FORCEDISABLED, &on, sizeof on));
    DestroyWindow(h);
}
T(DwmGetWindowAttribute) {
    HWND h = make(L"pd plain", WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL, 100, 100, 300, 200);
    RECT r = {0}, w;
    DWORD n = 99;
    GetWindowRect(h, &w);
    say("%lx", DwmGetWindowAttribute(h, DWMWA_EXTENDED_FRAME_BOUNDS, &r, sizeof r));
    say("not larger %d", r.left >= w.left && r.right <= w.right && r.right > r.left);
    say("cloaked %lx", DwmGetWindowAttribute(h, DWMWA_CLOAKED, &n, sizeof n));
    only_machine("not cloaked", n == 0);
    say("frame drawn %lx", DwmGetWindowAttribute(h, DWMWA_NCRENDERING_ENABLED, &n, sizeof n));
    say("wrong size %lx", DwmGetWindowAttribute(h, DWMWA_EXTENDED_FRAME_BOUNDS, &r, 3));
    say("strange %lx", DwmGetWindowAttribute(h, 999, &r, sizeof r));
    say("no window %lx", DwmGetWindowAttribute((HWND)0x7777, DWMWA_EXTENDED_FRAME_BOUNDS, &r, sizeof r));
    DestroyWindow(h);
}
T(DwmDefWindowProc) {
    HWND h = top();
    LRESULT r = 99;
    say("%d", DwmDefWindowProc(h, WM_USER, 0, 0, &r));
    say("no mouse there %d", DwmDefWindowProc(h, WM_NCHITTEST, 0, MAKELPARAM(200, 200), &r));
    DestroyWindow(h);
}

T(CreateStdAccessibleObject) {
    CoInitialize(NULL);
    HWND h = top(), b = make(L"BUTTON", WS_CHILD | WS_VISIBLE, h, 0, 0, 50, 20);
    SetWindowTextW(b, L"&Press");
    IAccessible *a = NULL;
    say("%lx", CreateStdAccessibleObject(b, OBJID_CLIENT, &IID_IAccessible, (void **)&a));
    if (a) {
        VARIANT me = {0}, v = {0};
        BSTR t = NULL;
        me.vt = VT_I4;
        say("name %lx", IAccessible_get_accName(a, me, &t));
        say("%ls", t ? t : L"none");
        say("role %lx", IAccessible_get_accRole(a, me, &v));
        say("%d %ld", v.vt, v.lVal);
        say("state %lx", IAccessible_get_accState(a, me, &v));
        say("%lx", v.lVal);
        long n = 9;
        IAccessible_get_accChildCount(a, &n);
        say("children %ld", n);
        SysFreeString(t), IAccessible_Release(a);
    }
    say("no window %lx", CreateStdAccessibleObject(NULL, OBJID_CLIENT, &IID_IAccessible, (void **)&a));
    DestroyWindow(h);
}
T(AccessibleObjectFromWindow) {
    CoInitialize(NULL);
    HWND h = top();
    IAccessible *a = NULL;
    say("%lx", AccessibleObjectFromWindow(h, OBJID_WINDOW, &IID_IAccessible, (void **)&a));
    if (a) {
        VARIANT me = {0};
        BSTR t = NULL;
        me.vt = VT_I4;
        IAccessible_get_accName(a, me, &t);
        say("%ls", t ? t : L"none");
        SysFreeString(t), IAccessible_Release(a);
    }
    say("no window %lx", AccessibleObjectFromWindow((HWND)0x7777, OBJID_WINDOW, &IID_IAccessible, (void **)&a));
    DestroyWindow(h);
}
T(LresultFromObject) {
    CoInitialize(NULL);
    HWND h = top();
    IAccessible *a = NULL, *b = NULL;
    CreateStdAccessibleObject(h, OBJID_CLIENT, &IID_IAccessible, (void **)&a);
    LRESULT r = a ? LresultFromObject(&IID_IAccessible, 0, (IUnknown *)a) : 0;
    say("%d", r > 0);
    say("back %lx", ObjectFromLresult(r, &IID_IAccessible, 0, (void **)&b));
    say("%d", b != NULL);
    say("nothing %d", LresultFromObject(&IID_IAccessible, 0, NULL) > 0);
    if (a) IAccessible_Release(a);
    if (b) IAccessible_Release(b);
    DestroyWindow(h);
}
