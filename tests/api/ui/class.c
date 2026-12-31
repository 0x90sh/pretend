// libs: user32
#include "ui.h"

static WNDCLASSW wide(const wchar_t *name) {
    WNDCLASSW c = {CS_HREDRAW | CS_DBLCLKS, plain_proc, 12, 16, GetModuleHandleW(NULL), LoadIconW(NULL, IDI_APPLICATION), LoadCursorW(NULL, IDC_CROSS), (HBRUSH)(COLOR_BTNFACE + 1), L"a menu", name};
    return c;
}
static LRESULT CALLBACK narrow_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }
static WNDCLASSA narrow(const char *name) {
    WNDCLASSA c = {0, narrow_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, MAKEINTRESOURCEA(7), name};
    return c;
}

T(RegisterClassW) {
    WNDCLASSW c = wide(L"pd one");
    ATOM a = RegisterClassW(&c);
    say("a number %d", a >= 0xc000);
    say_e("twice", RegisterClassW(&c));
    c.lpszClassName = L"";
    say_e("no name", RegisterClassW(&c));
    c.lpszClassName = NULL;
    say_e("none", RegisterClassW(&c));
    static wchar_t name[300];
    for (int i = 0; i < 256; i++) name[i] = L'n';
    c.lpszClassName = name;
    say_e("256", RegisterClassW(&c));
    name[256] = L'n';
    say_e("257", RegisterClassW(&c));
    c.lpszClassName = L"pd two", c.cbWndExtra = -1;
    say_e("less than nothing", RegisterClassW(&c));
    c.cbWndExtra = 0, c.style = 0x10000000;
    say_e("strange style", RegisterClassW(&c));
    c.style = 0, c.lpfnWndProc = NULL;
    say_e("no procedure", RegisterClassW(&c));
    HWND h = CreateWindowExW(0, (LPCWSTR)(size_t)a, L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say("made by number %d", h != NULL);
    DestroyWindow(h);
}
T(RegisterClassA) {
    WNDCLASSA c = narrow("pd narrow");
    ATOM a = RegisterClassA(&c);
    say("a number %d", a >= 0xc000);
    say_e("twice", RegisterClassA(&c));
    c.lpszClassName = "PD NARROW";
    say_e("in capitals", RegisterClassA(&c));
    HWND h = CreateWindowExW(0, L"pd narrow", L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say("wide window %d", IsWindowUnicode(h));
    DestroyWindow(h);
}
T(RegisterClassExW) {
    WNDCLASSEXW c = {sizeof c, 0, plain_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"pd large", NULL};
    say("a number %d", RegisterClassExW(&c) >= 0xc000);
    c.cbSize = 5;
    say_e("wrong size", RegisterClassExW(&c));
    c.cbSize = sizeof c, c.lpszClassName = L"Button";
    say("name of a control %d", RegisterClassExW(&c) != 0);
    HWND h = CreateWindowExW(0, L"BUTTON", L"x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say("ours comes first %d", GetWindowLongPtrW(h, GWLP_WNDPROC) == (LONG_PTR)plain_proc);
    DestroyWindow(h);
    say("gone %d", UnregisterClassW(L"button", c.hInstance));
    c.lpszClassName = L"pd for all", c.style = CS_GLOBALCLASS;
    RegisterClassExW(&c);
    h = CreateWindowExW(0, L"pd for all", L"x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(L"kernel32"), NULL);
    say("for another module %d", h != NULL);
    DestroyWindow(h);
}
T(UnregisterClassW) {
    WNDCLASSW c = wide(L"pd gone");
    ATOM a = RegisterClassW(&c);
    HWND h = CreateWindowExW(0, L"pd gone", L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say_e("in use", UnregisterClassW(L"pd gone", c.hInstance));
    DestroyWindow(h);
    say_e("by number", UnregisterClassW((LPCWSTR)(size_t)a, c.hInstance));
    say_e("again", UnregisterClassW(L"pd gone", c.hInstance));
    say_e("of the system", UnregisterClassW(L"#32770", NULL));
}
T(UnregisterClassA) {
    WNDCLASSA c = narrow("pd gone a");
    RegisterClassA(&c);
    say_e("first", UnregisterClassA("pd gone a", c.hInstance));
    say_e("again", UnregisterClassA("pd gone a", c.hInstance));
}
T(GetClassInfoW) {
    WNDCLASSW c = wide(L"pd info"), i;
    RegisterClassW(&c);
    memset(&i, 0xcc, sizeof i);
    say("%d", GetClassInfoW(c.hInstance, L"PD Info", &i) != 0);
    say("style %x extra %d %d", i.style, i.cbClsExtra, i.cbWndExtra);
    say("same %d %d %d %d %d", i.lpfnWndProc == c.lpfnWndProc, i.hInstance == c.hInstance, i.hIcon == c.hIcon, i.hCursor == c.hCursor, i.hbrBackground == c.hbrBackground);
    say("menu %ls", i.lpszMenuName);
    say("name %d", i.lpszClassName != NULL);
    say_e("no such", GetClassInfoW(c.hInstance, L"pd no info", &i));
    say_e("control", GetClassInfoW(NULL, L"EDIT", &i));
    say("style %x extra %d %d instance %d", i.style, i.cbClsExtra, i.cbWndExtra, i.hInstance == NULL);
    say("dialog %d", GetClassInfoW(NULL, L"#32770", &i));
    say("style %x extra %d", i.style, i.cbWndExtra);
}
T(GetClassInfoA) {
    WNDCLASSA c = narrow("pd info a"), i = {0};
    RegisterClassA(&c);
    say("%d", GetClassInfoA(c.hInstance, "pd info a", &i) != 0);
    say("same %d menu %d", i.lpfnWndProc == c.lpfnWndProc, (int)(size_t)i.lpszMenuName);
    say_e("no such", GetClassInfoA(c.hInstance, "pd none", &i));
    static const char *all[] = {"BUTTON", "STATIC", "LISTBOX", "COMBOBOX", "SCROLLBAR", "MDICLIENT", "ComboLBox", "#32768"};
    for (int k = 0; k < 8; k++) {
        memset(&i, 0, sizeof i);
        say("%s %d %x %d", all[k], GetClassInfoA(NULL, all[k], &i) != 0, i.style, i.cbWndExtra);
    }
}
T(GetClassInfoExW) {
    WNDCLASSEXW i = {sizeof i};
    WNDCLASSW c = wide(L"pd info x");
    ATOM a = RegisterClassW(&c);
    say("number comes back %d", GetClassInfoExW(c.hInstance, L"pd info x", &i) == a);
    say("%x %d %d small icon %d", i.style, i.cbWndExtra, i.hIcon == c.hIcon, i.hIconSm != NULL);
    say("size stays %d", i.cbSize == sizeof i);
    say("by number %d", GetClassInfoExW(c.hInstance, (LPCWSTR)(size_t)a, &i) == a);
    say_e("no such", GetClassInfoExW(c.hInstance, L"pd none", &i));
}
T(GetClassNameW) {
    wchar_t t[40] = L"";
    HWND h = top();
    say("%d", GetClassNameW(h, t, 40));
    say("%ls", t);
    say("cut %d", GetClassNameW(h, t, 4));
    say("%ls", t);
    say_e("no room", GetClassNameW(h, t, 0));
    say_e("no window", GetClassNameW(NULL, t, 40));
    HWND b = CreateWindowExW(0, L"buTTon", L"x", WS_CHILD, 0, 0, 5, 5, h, NULL, NULL, NULL);
    GetClassNameW(b, t, 40);
    say("%ls", t);
    DestroyWindow(h);
}
T(GetClassNameA) {
    char t[40] = "";
    HWND h = top();
    say("%d", GetClassNameA(h, t, 40));
    say("%s", t);
    say("cut %d", GetClassNameA(h, t, 4));
    say("%s", t);
    say_e("no window", GetClassNameA((HWND)0x1234567, t, 40));
    DestroyWindow(h);
}
T(GetClassLongW) {
    WNDCLASSW c = wide(L"pd long");
    ATOM a = RegisterClassW(&c);
    HWND h = CreateWindowExW(0, L"pd long", L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say("%lx %ld %ld", GetClassLongW(h, GCL_STYLE), GetClassLongW(h, GCL_CBCLSEXTRA), GetClassLongW(h, GCL_CBWNDEXTRA));
    say("number %d", GetClassLongW(h, GCW_ATOM) == a);
    say_e("own", GetClassLongW(h, 8) == 0);
    say_e("too far", GetClassLongW(h, 12));
    say_e("strange", GetClassLongW(h, -100));
    say_e("no window", GetClassLongW(NULL, GCL_STYLE));
    DestroyWindow(h);
}
T(GetClassLongPtrW) {
    WNDCLASSW c = wide(L"pd long ptr");
    RegisterClassW(&c);
    HWND h = CreateWindowExW(0, L"pd long ptr", L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say("procedure %d", GetClassLongPtrW(h, GCLP_WNDPROC) == (ULONG_PTR)c.lpfnWndProc);
    say("module %d", GetClassLongPtrW(h, GCLP_HMODULE) == (ULONG_PTR)c.hInstance);
    say("icon %d cursor %d", GetClassLongPtrW(h, GCLP_HICON) == (ULONG_PTR)c.hIcon, GetClassLongPtrW(h, GCLP_HCURSOR) == (ULONG_PTR)c.hCursor);
    say("brush %d", (int)GetClassLongPtrW(h, GCLP_HBRBACKGROUND));
    const wchar_t *menu = (const wchar_t *)GetClassLongPtrW(h, GCLP_MENUNAME);
    say("menu %ls", menu ? menu : L"none");
    say("for the other kind %d", GetClassLongPtrA(h, GCLP_WNDPROC) != (ULONG_PTR)c.lpfnWndProc);
    DestroyWindow(h);
}
T(SetClassLongW) {
    WNDCLASSW c = wide(L"pd set long");
    RegisterClassW(&c);
    HWND h = CreateWindowExW(0, L"pd set long", L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say("before %lx", SetClassLongW(h, GCL_STYLE, CS_VREDRAW));
    say("now %lx", GetClassLongW(h, GCL_STYLE));
    say_e("own", SetClassLongW(h, 4, 77));
    say("%lu %lu", GetClassLongW(h, 4), SetClassLongW(h, 4, 78));
    say_e("too far", SetClassLongW(h, 9, 1));
    say_e("no window", SetClassLongW(NULL, GCL_STYLE, 0));
    say("extra %ld", SetClassLongW(h, GCL_CBWNDEXTRA, 32));
    HWND i = CreateWindowExW(0, L"pd set long", L"x", 0, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL);
    say_e("more room", (SetWindowLongW(i, 28, 5), GetWindowLongW(i, 28)) == 5);
    DestroyWindow(h), DestroyWindow(i);
}

T(GetWindowLongW) {
    HWND h = top(), c = child(h);
    say("%lx %lx", GetWindowLongW(h, GWL_STYLE), GetWindowLongW(h, GWL_EXSTYLE));
    say("%lx %lx id %ld", GetWindowLongW(c, GWL_STYLE), GetWindowLongW(c, GWL_EXSTYLE), GetWindowLongW(c, GWL_ID));
    say("user %ld", GetWindowLongW(h, GWLP_USERDATA));
    say_e("own", GetWindowLongW(h, 0));
    say_e("last", GetWindowLongW(h, 4));
    say_e("too far", GetWindowLongW(h, 5));
    say_e("strange", GetWindowLongW(h, -3));
    say_e("no window", GetWindowLongW(NULL, GWL_STYLE));
    DestroyWindow(h);
}
T(GetWindowLongA) {
    HWND h = top();
    say("%lx", GetWindowLongA(h, GWL_STYLE));
    say("%lx", GetWindowLongA(h, GWL_EXSTYLE));
    say_e("no window", GetWindowLongA((HWND)0x77777, GWL_STYLE));
    DestroyWindow(h);
}
T(GetWindowLongPtrW) {
    HWND h = top();
    say("procedure %d module %d", GetWindowLongPtrW(h, GWLP_WNDPROC) == (LONG_PTR)plain_proc, GetWindowLongPtrW(h, GWLP_HINSTANCE) == (LONG_PTR)GetModuleHandleW(NULL));
    say("owner %d", GetWindowLongPtrW(h, GWLP_HWNDPARENT) == 0);
    HWND e = make(L"EDIT", WS_CHILD, h, 0, 0, 10, 10);
    say("parent %d id %d", GetWindowLongPtrW(e, GWLP_HWNDPARENT) == (LONG_PTR)h, (int)GetWindowLongPtrW(e, GWLP_ID));
    say_e("no window", GetWindowLongPtrW(NULL, GWLP_USERDATA));
    DestroyWindow(h);
}
T(GetWindowLongPtrA) {
    HWND h = top();
    LONG_PTR p = GetWindowLongPtrA(h, GWLP_WNDPROC);
    say("another procedure %d", p != (LONG_PTR)plain_proc && p != 0);
    say("works %d", (int)CallWindowProcA((WNDPROC)p, h, WM_NCHITTEST, 0, 0));
    DestroyWindow(h);
}
static LRESULT CALLBACK style_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_STYLECHANGING || m == WM_STYLECHANGED) {
        STYLESTRUCT *s = (STYLESTRUCT *)l;
        say("%x %d %lx %lx", m, (int)w, s->styleOld, s->styleNew);
        if (m == WM_STYLECHANGING && w == GWL_STYLE) s->styleNew |= WS_DISABLED;
    }
    return DefWindowProcW(h, m, w, l);
}
T(SetWindowLongW) {
    HWND h = top();
    say("%ld %ld", SetWindowLongW(h, GWLP_USERDATA, 77), SetWindowLongW(h, GWLP_USERDATA, 78));
    say("own %ld %ld", SetWindowLongW(h, 4, -5), GetWindowLongW(h, 4));
    say_e("too far", SetWindowLongW(h, 6, 1));
    say_e("no window", SetWindowLongW(NULL, 0, 1));
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)style_proc);
    LONG was = SetWindowLongW(h, GWL_STYLE, WS_OVERLAPPED | WS_CAPTION);
    say("was %lx is %lx", was, GetWindowLongW(h, GWL_STYLE));
    was = SetWindowLongW(h, GWL_EXSTYLE, WS_EX_TOOLWINDOW | WS_EX_TOPMOST);
    say("was %lx is %lx", was, GetWindowLongW(h, GWL_EXSTYLE));
    DestroyWindow(h);
}
T(SetWindowLongA) {
    HWND h = top(), c = child(h);
    SetWindowLongA(c, GWL_ID, 1234);
    say("id %d %d", GetDlgCtrlID(c), GetDlgItem(h, 1234) == c);
    say_e("no window", SetWindowLongA((HWND)0x99999, 0, 1));
    DestroyWindow(h);
}
static WNDPROC before;
static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_SETTEXT) say("text %ls", (wchar_t *)l);
    if (m == WM_USER + 1) return 42 + CallWindowProcW(before, h, m, w, l);
    return CallWindowProcW(before, h, m, w, l);
}
T(SetWindowLongPtrW) {
    HWND h = top();
    before = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)sub_proc);
    say("was ours %d", before == plain_proc);
    SetWindowTextW(h, L"new");
    say("%d", (int)SendMessageW(h, WM_USER + 1, 0, 0));
    HWND e = make(L"EDIT", WS_CHILD, h, 0, 0, 50, 20);
    before = (WNDPROC)SetWindowLongPtrW(e, GWLP_WNDPROC, (LONG_PTR)sub_proc);
    SetWindowTextW(e, L"in the field");
    say("length %d", GetWindowTextLengthW(e));
    say("user %d", (int)SetWindowLongPtrW(e, GWLP_USERDATA, -1));
    say("user %d", (int)GetWindowLongPtrW(e, GWLP_USERDATA));
    DestroyWindow(h);
}
static LRESULT CALLBACK sub_proc_a(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_SETTEXT) say("text %s", (char *)l);
    return CallWindowProcA(before, h, m, w, l);
}
T(SetWindowLongPtrA) {
    HWND h = top();
    before = (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)sub_proc_a);
    say("unicode now %d", IsWindowUnicode(h));
    SetWindowTextW(h, L"wide \x00e4");
    wchar_t t[20];
    GetWindowTextW(h, t, 20);
    say_bytes("is", t, 14);
    DestroyWindow(h);
}
T(IsWindowUnicode) {
    HWND h = top(), a = CreateWindowExA(0, "EDIT", "x", WS_CHILD, 0, 0, 5, 5, h, NULL, NULL, NULL);
    HWND w = CreateWindowExW(0, L"EDIT", L"x", WS_CHILD, 0, 0, 5, 5, h, NULL, NULL, NULL);
    say("%d %d %d", IsWindowUnicode(h), IsWindowUnicode(a), IsWindowUnicode(w));
    say_e("no window", IsWindowUnicode(NULL));
    DestroyWindow(h);
}

T(SetPropW) {
    HWND h = top();
    say("%d", SetPropW(h, L"pd prop", (HANDLE)0x1234));
    say("%d", SetPropW(h, L"PD PROP", (HANDLE)0x5678));
    say("%x", (int)(size_t)GetPropW(h, L"pd prop"));
    ATOM a = GlobalAddAtomW(L"pd prop two");
    say("by number %d", SetPropW(h, (LPCWSTR)(size_t)a, (HANDLE)9));
    say("%x", (int)(size_t)GetPropW(h, L"pd prop two"));
    GlobalDeleteAtom(a);
    say_e("no window", SetPropW(NULL, L"pd prop", (HANDLE)1));
    DestroyWindow(h);
}
T(GetPropW) {
    HWND h = top();
    say_e("none", GetPropW(h, L"pd nothing"));
    SetPropA(h, "pd from a", (HANDLE)3);
    say("%d", (int)(size_t)GetPropW(h, L"pd from a"));
    say_e("no window", GetPropW((HWND)0x55555, L"pd prop"));
    DestroyWindow(h);
}
T(RemovePropW) {
    HWND h = top();
    SetPropW(h, L"pd away", (HANDLE)3);
    say("%d", (int)(size_t)RemovePropW(h, L"pd away"));
    say_e("again", RemovePropW(h, L"pd away"));
    say_e("get", GetPropW(h, L"pd away"));
    DestroyWindow(h);
}
T(GetWindowTextW) {
    wchar_t t[20] = L"zz";
    HWND h = top();
    say("%d", GetWindowTextW(h, t, 20));
    say("%ls", t);
    say("cut %d", GetWindowTextW(h, t, 3));
    say("%ls", t);
    SetWindowTextW(h, NULL);
    say_e("empty", GetWindowTextW(h, t, 20));
    say_e("no window", GetWindowTextW(NULL, t, 20));
    HWND e = make(L"EDIT", WS_CHILD, h, 0, 0, 50, 20);
    say("field %d", GetWindowTextW(e, t, 20));
    say("%ls", t);
    DestroyWindow(h);
}
T(GetWindowTextA) {
    char t[20] = "zz";
    HWND h = top();
    SetWindowTextW(h, L"\x00e4\x4e2d b");
    say("%d", GetWindowTextA(h, t, 20));
    say_bytes("is", t, 5);
    say("%d", GetWindowTextA(h, t, 2));
    say_bytes("is", t, 2);
    say_e("no window", GetWindowTextA(NULL, t, 20));
    DestroyWindow(h);
}
T(GetWindowTextLengthW) {
    HWND h = top();
    say("%d", GetWindowTextLengthW(h));
    SetWindowTextW(h, L"");
    say_e("empty", GetWindowTextLengthW(h));
    say_e("no window", GetWindowTextLengthW(NULL));
    DestroyWindow(h);
}
T(SetWindowTextW) {
    HWND h = top();
    wchar_t t[40];
    say("%d", SetWindowTextW(h, L"line\tand\nmore"));
    GetWindowTextW(h, t, 40);
    say_bytes("is", t, 26);
    say_e("no window", SetWindowTextW(NULL, L"x"));
    HWND c = make(L"BUTTON", WS_CHILD, h, 0, 0, 50, 20);
    SetWindowTextW(c, L"&Press");
    GetWindowTextW(c, t, 40);
    say("%ls", t);
    DestroyWindow(h);
}
T(SetWindowTextA) {
    HWND h = top();
    wchar_t t[40] = L"";
    say("%d", SetWindowTextA(h, "a\xe4\x80"));
    GetWindowTextW(h, t, 40);
    say_bytes("is", t, 8);
    say_e("no window", SetWindowTextA(NULL, "x"));
    DestroyWindow(h);
}
