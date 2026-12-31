// libs: user32 gdi32
// The clipboard, in a window station of its own so that the user's is left alone.
#include "ui.h"

static BOOL own(void) {
    static HDESK d;
    if (!d) {
        HWINSTA s = CreateWindowStationW(NULL, 0, WINSTA_ALL_ACCESS, NULL);
        if (s && SetProcessWindowStation(s)) d = CreateDesktopW(L"clip", NULL, NULL, 0, GENERIC_ALL, NULL);
        if (d && !SetThreadDesktop(d)) d = NULL;
        if (!d) say("no own station, error %lu", GetLastError());
    }
    return d != NULL;
}
static HGLOBAL text(const wchar_t *t) {
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (wcslen(t) + 1) * 2);
    wcscpy(GlobalLock(g), t);
    GlobalUnlock(g);
    return g;
}
static LRESULT CALLBACK clip_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_DESTROYCLIPBOARD || m == WM_CLIPBOARDUPDATE || m == WM_RENDERALLFORMATS || m == WM_DRAWCLIPBOARD || m == WM_CHANGECBCHAIN) say("%x", m);
    if (m == WM_RENDERFORMAT) {
        say("render %d", (int)w);
        SetClipboardData((UINT)w, text(L"late"));
    }
    if (m == WM_RENDERALLFORMATS && OpenClipboard(h)) {
        SetClipboardData(CF_UNICODETEXT, text(L"last"));
        CloseClipboard();
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND clip_window(void) {
    HWND h = top();
    pump();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)clip_proc);
    return h;
}
T(OpenClipboard) {
    if (!own()) return;
    HWND h = clip_window();
    say("%d", OpenClipboard(h));
    say("window %d again %d", GetOpenClipboardWindow() == h, OpenClipboard(h));
    HWND o = top();
    say_e("another window", OpenClipboard(o));
    CloseClipboard();
    say_e("no window", OpenClipboard((HWND)0x7777));
    DestroyWindow(o), DestroyWindow(h);
}
T(CloseClipboard) {
    if (!own()) return;
    say_e("not open", CloseClipboard());
    OpenClipboard(NULL);
    say_e("open", CloseClipboard());
}
T(EmptyClipboard) {
    if (!own()) return;
    HWND h = clip_window();
    say_e("not open", EmptyClipboard());
    OpenClipboard(h);
    say("%d owner %d", EmptyClipboard(), GetClipboardOwner() == h);
    SetClipboardData(CF_UNICODETEXT, text(L"x"));
    say("formats %d", CountClipboardFormats());
    CloseClipboard();
    OpenClipboard(h);
    EmptyClipboard();
    say("formats %d", CountClipboardFormats());
    CloseClipboard();
    DestroyWindow(h);
    say("owner gone %d", GetClipboardOwner() == NULL);
}
T(SetClipboardData) {
    if (!own()) return;
    HWND h = clip_window();
    DWORD n = GetClipboardSequenceNumber();
    AddClipboardFormatListener(h);
    say_e("not open", SetClipboardData(CF_UNICODETEXT, NULL));
    OpenClipboard(h), EmptyClipboard();
    HGLOBAL g = text(L"copied");
    say("%d", SetClipboardData(CF_UNICODETEXT, g) == g);
    CloseClipboard();
    say("counted on %d", GetClipboardSequenceNumber() != n);
    pump();
    RemoveClipboardFormatListener(h);
    OpenClipboard(h), EmptyClipboard();
    say("later %d", SetClipboardData(CF_UNICODETEXT, NULL) == NULL);
    CloseClipboard();
    OpenClipboard(NULL);
    wchar_t *t = GlobalLock(GetClipboardData(CF_UNICODETEXT));
    say("%ls", t ? t : L"nothing");
    CloseClipboard();
    OpenClipboard(h), EmptyClipboard(), SetClipboardData(CF_UNICODETEXT, NULL), CloseClipboard();
    DestroyWindow(h);
    OpenClipboard(NULL);
    t = GlobalLock(GetClipboardData(CF_UNICODETEXT));
    say("after the window %ls", t ? t : L"nothing");
    CloseClipboard();
}
T(GetClipboardData) {
    if (!own()) return;
    say_e("not open", GetClipboardData(CF_UNICODETEXT));
    OpenClipboard(NULL), EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, text(L"wide \xe4"));
    CloseClipboard();
    OpenClipboard(NULL);
    char *a = GlobalLock(GetClipboardData(CF_TEXT));
    say_bytes("narrow", a ? a : "none", 7);
    a = GlobalLock(GetClipboardData(CF_OEMTEXT));
    say_bytes("oem", a ? a : "none", 7);
    LCID *l = GlobalLock(GetClipboardData(CF_LOCALE));
    say("locale %d", l && *l);
    say_e("no such", GetClipboardData(CF_BITMAP));
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 5);
    strcpy(GlobalLock(g), "from");
    GlobalUnlock(g);
    SetClipboardData(CF_TEXT, g);
    CloseClipboard();
    OpenClipboard(NULL);
    wchar_t *w = GlobalLock(GetClipboardData(CF_UNICODETEXT));
    say("wide %ls", w ? w : L"none");
    CloseClipboard();
}
T(IsClipboardFormatAvailable) {
    if (!own()) return;
    OpenClipboard(NULL), EmptyClipboard();
    say_e("none", IsClipboardFormatAvailable(CF_UNICODETEXT));
    SetClipboardData(CF_UNICODETEXT, text(L"x"));
    CloseClipboard();
    say("%d %d %d", IsClipboardFormatAvailable(CF_UNICODETEXT), IsClipboardFormatAvailable(CF_TEXT), IsClipboardFormatAvailable(CF_BITMAP));
    OpenClipboard(NULL);
    for (UINT f = 0; (f = EnumClipboardFormats(f));) say("format %u", f);
    CloseClipboard();
    UINT want[] = {CF_BITMAP, CF_TEXT};
    say("best %d", GetPriorityClipboardFormat(want, 2));
}
T(RegisterClipboardFormatW) {
    UINT a = RegisterClipboardFormatW(L"pd format"), b = RegisterClipboardFormatW(L"PD Format");
    say("%d %d", a >= 0xc000 && a <= 0xffff, a == b);
    say_e("empty", RegisterClipboardFormatW(L""));
}
T(GetClipboardFormatNameW) {
    UINT a = RegisterClipboardFormatW(L"pd format");
    wchar_t t[20] = L"";
    say("%d", GetClipboardFormatNameW(a, t, 20));
    say("%ls", t);
    say("%d", GetClipboardFormatNameW(a, t, 5));
    say("%ls", t);
    say_e("one of Windows", GetClipboardFormatNameW(CF_TEXT, t, 20));
}
