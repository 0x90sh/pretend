// libs: user32 gdi32 imm32 shcore
#include "base/console.h"
#include <shellscalingapi.h>
#include <ddeml.h>
#include <imm.h>

static HWND window(const char *class, DWORD style, HWND parent, int id) {
    return CreateWindowExA(0, class, "pd", style, 0, 0, 100, 50, parent, (HMENU)(INT_PTR)id, GetModuleHandleA(NULL), NULL);
}
static void name_of(const char *what, HANDLE desk) {
    char name[80] = "";
    DWORD n = 0;
    BOOL ok = GetUserObjectInformationA(desk, UOI_NAME, name, sizeof name, &n);
    say("%s: %d %s", what, ok, name);
}
T(OpenInputDesktop) {
    HDESK d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    say("%d, not this one %d", d != NULL, d != GetThreadDesktop(GetCurrentThreadId()));
    name_of("input", d);
    char kind[20] = "";
    DWORD n = 0;
    BOOL ok = GetUserObjectInformationA(d, UOI_TYPE, kind, sizeof kind, &n);
    say("kind %d %s", ok, kind);
    say_e("closed", CloseDesktop(d));
    say_e("closed twice", CloseDesktop(d));
    d = OpenInputDesktop(0, TRUE, DESKTOP_READOBJECTS);
    GetHandleInformation(d, &n);
    say("children get it %lu", n & HANDLE_FLAG_INHERIT);
    CloseDesktop(d);
    say_e("unknown flag", d = OpenInputDesktop(0x100, FALSE, DESKTOP_READOBJECTS));
    if (d) CloseDesktop(d);
}
T(AreDpiAwarenessContextsEqual) {
    static const int all[] = {-1, -2, -3, -4, -5, 0, 5};
    for (int i = 0; i < _countof(all); i++) {
        char line[80] = "";
        for (int j = 0; j < _countof(all); j++) sprintf(line + strlen(line), " %d", AreDpiAwarenessContextsEqual((DPI_AWARENESS_CONTEXT)(INT_PTR)all[i], (DPI_AWARENESS_CONTEXT)(INT_PTR)all[j]));
        say("%d:%s", all[i], line);
    }
    DPI_AWARENESS_CONTEXT before = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    say("now %d", AreDpiAwarenessContextsEqual(GetThreadDpiAwarenessContext(), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    say("before %d", AreDpiAwarenessContextsEqual(before, DPI_AWARENESS_CONTEXT_UNAWARE));
    SetThreadDpiAwarenessContext(before);
}
T(SetProcessDpiAwareness) {
    if (elsewhere("SetProcessDpiAwareness")) return;
    PROCESS_DPI_AWARENESS a = 9;
    say("%lx", GetProcessDpiAwareness(NULL, &a));
    say("at first %d", a);
    say("no such %lx", SetProcessDpiAwareness(3));
    say("set %lx", SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE));
    say("again %lx", SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE));
    say("another %lx", SetProcessDpiAwareness(PROCESS_DPI_UNAWARE));
    GetProcessDpiAwareness(GetCurrentProcess(), &a);
    say("now %d, aware %d", a, IsProcessDPIAware());
    say("a window: %d", GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(window("STATIC", 0, NULL, 0))));
}
static LRESULT CALLBACK old_way(HWND h, UINT m, WPARAM w, LPARAM l) {
    return m == WM_USER ? 1 : DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK new_way(HWND h, UINT m, WPARAM w, LPARAM l) {
    return m == WM_USER ? 2 : DefWindowProcW(h, m, w, l);
}
T(SetClassLongPtrW) {
    HMODULE me = GetModuleHandleA(NULL);
    WNDCLASSW c = {CS_DBLCLKS, old_way, 8, 0, me, NULL, NULL, (HBRUSH)(COLOR_WINDOW + 1), NULL, L"pd-long"};
    RegisterClassW(&c);
    HWND a = CreateWindowW(L"pd-long", L"", 0, 0, 0, 10, 10, NULL, NULL, me, NULL);
    say("by this name %d", GetProcAddress(GetModuleHandleA("user32"), "SetClassLongPtrW") != NULL);
    say("procedure before %d", SetClassLongPtrW(a, GCLP_WNDPROC, (LONG_PTR)new_way) == (LONG_PTR)old_way);
    HWND b = CreateWindowW(L"pd-long", L"", 0, 0, 0, 10, 10, NULL, NULL, me, NULL);
    say("old window %d, new window %d", (int)SendMessageW(a, WM_USER, 0, 0), (int)SendMessageW(b, WM_USER, 0, 0));
    say("brush before %d", (int)SetClassLongPtrW(a, GCLP_HBRBACKGROUND, COLOR_BTNFACE + 1));
    say("brush now %d", (int)GetClassLongPtrW(b, GCLP_HBRBACKGROUND));
    say("style before %d", (int)SetClassLongPtrW(a, GCL_STYLE, CS_HREDRAW));
    say("own number before %d", (int)SetClassLongPtrW(a, 0, 1234));
    say("own number %d", (int)GetClassLongPtrW(b, 0));
    say_e("no such place", SetClassLongPtrW(a, 100, 1));
    say_e("a place that is not known", SetClassLongPtrW(a, -100, 1));
    say_e("no window", SetClassLongPtrW(NULL, GCLP_HCURSOR, 0));
    DestroyWindow(a), DestroyWindow(b);
    UnregisterClassW(L"pd-long", me);
}
T(GetClassLongPtrA) {
    HMODULE me = GetModuleHandleA(NULL);
    WNDCLASSA c = {CS_DBLCLKS | CS_OWNDC, DefWindowProcA, 8, 16, me, NULL, LoadCursorA(NULL, IDC_CROSS), (HBRUSH)(COLOR_WINDOW + 1), "MENUNAME", "pd-get"};
    ATOM atom = RegisterClassA(&c);
    HWND a = window("pd-get", 0, NULL, 0);
    say("by this name %d", GetProcAddress(GetModuleHandleA("user32"), "GetClassLongPtrA") != NULL);
    say("style %x, bytes %d %d", (int)GetClassLongPtrA(a, GCL_STYLE), (int)GetClassLongPtrA(a, GCL_CBCLSEXTRA), (int)GetClassLongPtrA(a, GCL_CBWNDEXTRA));
    say("atom %d, module %d, cursor %d, brush %d", GetClassLongPtrA(a, GCW_ATOM) == atom, GetClassLongPtrA(a, GCLP_HMODULE) == (ULONG_PTR)me, GetClassLongPtrA(a, GCLP_HCURSOR) == (ULONG_PTR)c.hCursor, (int)GetClassLongPtrA(a, GCLP_HBRBACKGROUND));
    say("menu %s", (char *)GetClassLongPtrA(a, GCLP_MENUNAME));
    say("procedure callable %d", CallWindowProcA((WNDPROC)GetClassLongPtrA(a, GCLP_WNDPROC), a, WM_GETTEXTLENGTH, 0, 0) == 2);
    say_e("no such place", GetClassLongPtrA(a, 100));
    say_e("no window", GetClassLongPtrA((HWND)0x7777, GCL_STYLE));
    DestroyWindow(a);
    UnregisterClassA("pd-get", me);
}
T(GetClassInfoExA) {
    HMODULE me = GetModuleHandleA(NULL);
    WNDCLASSEXA c = {sizeof c, CS_VREDRAW, DefWindowProcA, 3, 4, me, NULL, NULL, (HBRUSH)5, NULL, "pd-info"}, g = {sizeof g};
    ATOM atom = RegisterClassExA(&c);
    BOOL r = GetClassInfoExA(me, "PD-info", &g);
    say("its atom %d", r == atom);
    say("%x, %d, %d, %d, brush %d, module %d, menu %d", g.style, g.lpfnWndProc == DefWindowProcA, g.cbClsExtra, g.cbWndExtra, (int)(INT_PTR)g.hbrBackground, g.hInstance == me, g.lpszMenuName != NULL);
    memset(&g, 0, sizeof g), g.cbSize = sizeof g;
    say("by its atom %d", GetClassInfoExA(me, (LPCSTR)(ULONG_PTR)atom, &g) == atom);
    r = GetClassInfoExA(NULL, "EDIT", &g);
    say("one of windows %d, %x, %d, own bytes %d, cursor %d", r != 0, g.style, g.cbClsExtra, g.cbWndExtra, g.hCursor != NULL);
    say_e("unknown", GetClassInfoExA(me, "pd-unknown", &g));
    say_e("other module", GetClassInfoExA(GetModuleHandleA("gdi32"), "pd-info", &g));
    g.cbSize = 5;
    say_e("wrong size", GetClassInfoExA(me, "pd-info", &g));
    say_e("NULL", GetClassInfoExA(me, NULL, &g));
    UnregisterClassA("pd-info", me);
}
T(RemoveClipboardFormatListener) {
    HWND a = window("STATIC", 0, NULL, 0);
    say_e("not one yet", RemoveClipboardFormatListener(a));
    say_e("added", AddClipboardFormatListener(a));
    say_e("removed", RemoveClipboardFormatListener(a));
    say_e("removed twice", RemoveClipboardFormatListener(a));
    say_e("no window", RemoveClipboardFormatListener(NULL));
    DestroyWindow(a);
    say_e("a dead window", RemoveClipboardFormatListener(a));
}
static void pressed(HWND p, const char *when) {
    say("%s: %d %d %d %d", when, IsDlgButtonChecked(p, 10), IsDlgButtonChecked(p, 11), IsDlgButtonChecked(p, 12), IsDlgButtonChecked(p, 13));
}
T(CheckRadioButton) {
    HWND p = window("STATIC", 0, NULL, 0);
    for (int i = 10; i < 14; i++) window("BUTTON", WS_CHILD | (i < 13 ? BS_RADIOBUTTON : BS_CHECKBOX), p, i);
    pressed(p, "at first");
    say_e("11", CheckRadioButton(p, 10, 12, 11)), pressed(p, "then");
    say_e("12", CheckRadioButton(p, 10, 12, 12)), pressed(p, "then");
    CheckDlgButton(p, 10, BST_CHECKED), pressed(p, "two of them");
    say_e("the last one", CheckRadioButton(p, 10, 13, 13)), pressed(p, "then");
    say_e("outside", CheckRadioButton(p, 10, 12, 13)), pressed(p, "then");
    say_e("not there", CheckRadioButton(p, 50, 52, 51)), pressed(p, "then");
    say_e("no window", CheckRadioButton(NULL, 10, 12, 11));
    DestroyWindow(p);
}
T(CharLowerBuffA) {
    char b[] = "HELLO World 12_@[`{Z";
    say("%lu", CharLowerBuffA(b, 5)), say_a("five", b);
    say("%lu", CharLowerBuffA(b, sizeof b - 1)), say_a("all", b);
    char z[] = "AB\0CD";
    say("%lu", CharLowerBuffA(z, 5)), say_bytes("with a zero", z, 6);
    char u[128], v[128];
    WCHAR w[128];
    for (int i = 0; i < 128; i++) u[i] = (char)(i + 128);
    int k = MultiByteToWideChar(CP_ACP, 0, u, 128, w, 128);
    CharLowerBuffW(w, k);
    k = WideCharToMultiByte(CP_ACP, 0, w, k, v, 128, NULL, NULL);
    CharLowerBuffA(u, 128);
    say("the other half %d", k == 128 && !memcmp(u, v, 128));
    say("nothing %lu", CharLowerBuffA(b, 0));
}
T(GetCaretPos) {
    HWND a = window("STATIC", WS_POPUP, NULL, 0);
    POINT p = {77, 77};
    BOOL ok = GetCaretPos(&p);
    say("none: %d, %ld,%ld", ok, p.x, p.y);
    say("made %d", CreateCaret(a, NULL, 2, 10));
    ok = GetCaretPos(&p);
    say("%d, %ld,%ld", ok, p.x, p.y);
    SetCaretPos(5, 7), GetCaretPos(&p);
    say("moved to %ld,%ld", p.x, p.y);
    SetCaretPos(-3, 4000), GetCaretPos(&p);
    say("outside %ld,%ld", p.x, p.y);
    say("destroyed %d", DestroyCaret());
    ok = GetCaretPos(&p);
    say("after that %d, %ld,%ld", ok, p.x, p.y);
    DestroyWindow(a);
}
T(RealGetWindowClassW) {
    WNDCLASSW c;
    WCHAR w[40] = L"-";
    GetClassInfoW(NULL, L"BUTTON", &c);
    c.lpszClassName = L"pd-button", c.hInstance = GetModuleHandleA(NULL), c.style &= ~CS_GLOBALCLASS;
    RegisterClassW(&c);
    HWND a = window("STATIC", 0, NULL, 0), b = window("pd-button", 0, NULL, 0);
    say("%u", RealGetWindowClassW(a, w, 40)), say_w("static", w);
    GetClassNameW(b, w, 40), say_w("the other call says", w);
    say("%u", RealGetWindowClassW(b, w, 40)), say_w("really", w);
    say("%u", RealGetWindowClassW(b, w, 4)), say_w("little room", w);
    say_e("no window", RealGetWindowClassW(NULL, w, 40));
    DestroyWindow(a), DestroyWindow(b);
    UnregisterClassW(L"pd-button", GetModuleHandleA(NULL));
}
