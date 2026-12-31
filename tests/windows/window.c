// libs: user32
// quiet
#include <windows.h>
#include <stdio.h>

static const struct { UINT m; const char *name; } names[] = {
    {WM_GETMINMAXINFO, "getminmaxinfo"}, {WM_NCCREATE, "nccreate"}, {WM_NCCALCSIZE, "nccalcsize"}, {WM_CREATE, "create"},
    {WM_SHOWWINDOW, "showwindow"}, {WM_WINDOWPOSCHANGING, "changing"}, {WM_WINDOWPOSCHANGED, "changed"}, {WM_SIZE, "size"},
    {WM_MOVE, "move"}, {WM_CLOSE, "close"}, {WM_DESTROY, "destroy"}, {WM_NCDESTROY, "ncdestroy"}, {WM_SETTEXT, "settext"},
    {WM_GETTEXT, "gettext"}, {WM_GETTEXTLENGTH, "gettextlength"}, {WM_STYLECHANGING, "stylechanging"}, {WM_STYLECHANGED, "stylechanged"},
    {WM_TIMER, "timer"}, {WM_COMMAND, "command"}, {WM_ENABLE, "enable"}, {WM_PARENTNOTIFY, "parentnotify"}, {WM_USER, "user"},
    {WM_USER + 1, "user1"}, {WM_CHAR, "char"}, {WM_KEYDOWN, "keydown"}, {WM_KEYUP, "keyup"}, {WM_LBUTTONDOWN, "lbuttondown"},
};
static HWND top, child;
static int ticks, quiet;

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    const char *who = h == child ? "child" : "top";
    for (int i = 0; i < sizeof names / sizeof *names && !quiet; i++)
        if (names[i].m == m) {
            printf("  %s %s", who, names[i].name);
            if (m == WM_CREATE || m == WM_NCCREATE) {
                CREATESTRUCTW *c = (void *)l;
                printf(" %d %d %d %d '%ls' '%ls' param %d style %lx ex %lx", c->x, c->y, c->cx, c->cy, c->lpszName, c->lpszClass,
                    (int)(size_t)c->lpCreateParams, c->style, c->dwExStyle);
            } else if (m == WM_NCCALCSIZE) {
                RECT *r = (void *)l;
                printf(" w %d %ld %ld %ld %ld", (int)w, r->left, r->top, r->right, r->bottom);
            } else if (m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED) {
                WINDOWPOS *p = (void *)l;
                printf(" %d %d %d %d", p->x, p->y, p->cx, p->cy);
            } else if (m == WM_SETTEXT) {
                printf(" '%ls'", (wchar_t *)l);
            } else if (m != WM_GETMINMAXINFO && m != WM_GETTEXT && m != WM_STYLECHANGING && m != WM_STYLECHANGED && m != WM_PARENTNOTIFY) {
                printf(" %x %x", (int)w, (int)l);
            }
            printf("\n");
        }
    if (m == WM_TIMER && ++ticks == 3) {
        KillTimer(h, w);
        PostMessageW(h, WM_CLOSE, 0, 0);
    }
    if (m == WM_DESTROY && h == top) PostQuitMessage(42);
    return DefWindowProcW(h, m, w, l);
}

static BOOL CALLBACK each(HWND h, LPARAM l) {
    printf("  child id %d\n", GetDlgCtrlID(h));
    ++*(int *)l;
    return TRUE;
}
static void where(HWND h) {
    RECT a, b;
    GetWindowRect(h, &a);
    GetClientRect(h, &b);
    printf("rect %ld %ld %ld %ld client %ld %ld\n", a.left, a.top, a.right, a.bottom, b.right, b.bottom);
}

int main(void) {
    WNDCLASSEXW c = {sizeof c, CS_DBLCLKS, proc, 4, 16, GetModuleHandleW(0), 0, LoadCursor(0, IDC_ARROW), (HBRUSH)(COLOR_WINDOW + 1), 0, L"pd window", 0};
    WNDCLASSEXW got = {sizeof got};
    ATOM a = RegisterClassExW(&c);
    printf("atom %d", a >= 0xc000);
    printf(" again %d", RegisterClassExW(&c));
    printf(" error %lu\n", GetLastError());
    printf("info %d", GetClassInfoExW(c.hInstance, L"PD Window", &got) == a);
    printf(" %x %d %d %d %d '%ls'\n", got.style, got.cbClsExtra, got.cbWndExtra, got.lpfnWndProc == proc, got.hbrBackground == c.hbrBackground, got.lpszClassName);
    printf("no class %p", CreateWindowExW(0, L"pd none", L"", 0, 0, 0, 0, 0, 0, 0, 0, 0));
    printf(" error %lu\n", GetLastError());

    top = CreateWindowExW(WS_EX_TOOLWINDOW, L"pd window", L"First title", WS_OVERLAPPEDWINDOW, -3000, -2000, 400, 300, 0, 0, c.hInstance, (void *)77);
    printf("window %d %d visible %d enabled %d unicode %d\n", top != 0, IsWindow(top), IsWindowVisible(top), IsWindowEnabled(top), IsWindowUnicode(top));
    where(top);
    printf("show %d\n", ShowWindow(top, SW_SHOWNOACTIVATE));
    printf("visible %d style %lx ex %lx\n", IsWindowVisible(top), GetWindowLongW(top, GWL_STYLE), GetWindowLongW(top, GWL_EXSTYLE));

    child = CreateWindowExW(0, L"pd window", L"inner", WS_CHILD | WS_VISIBLE, 10, 20, 100, 50, top, (HMENU)5, c.hInstance, 0);
    printf("child %d parent %d id %d ischild %d\n", child != 0, GetParent(child) == top, GetDlgCtrlID(child), IsChild(top, child));
    where(child);
    POINT p = {1, 2};
    ClientToScreen(child, &p);
    printf("point %ld %ld\n", p.x, p.y);
    int n = 0;
    EnumChildWindows(top, each, (LPARAM)&n);
    printf("children %d first %d top %d\n", n, GetWindow(top, GW_CHILD) == child, GetAncestor(child, GA_ROOT) == top);

    printf("move\n");
    printf("%d\n", MoveWindow(top, -2900, -1900, 500, 350, TRUE));
    where(top);
    printf("%d\n", SetWindowPos(child, 0, 5, 6, 70, 80, SWP_NOZORDER | SWP_NOACTIVATE));
    where(child);
    wchar_t t[40] = L"";
    printf("text %d\n", SetWindowTextW(top, L"Second title"));
    printf("length %d\n", GetWindowTextLengthW(top));
    n = GetWindowTextW(top, t, 8);
    printf("got %d '%ls'\n", n, t);
    n = GetClassNameW(top, t, 40);
    printf("class %d '%ls'", n, t);
    printf(" find %d\n", FindWindowW(L"pd window", L"Second title") == top);
    printf("long %d", (int)SetWindowLongPtrW(top, 8, 1234));
    printf(" %d", (int)GetWindowLongPtrW(top, 8));
    printf(" user %d", (int)SetWindowLongPtrW(top, GWLP_USERDATA, 99));
    printf(" %d", (int)GetWindowLongPtrW(top, GWLP_USERDATA));
    printf(" bad %d", (int)GetWindowLongPtrW(top, 200));
    printf(" error %lu\n", GetLastError());
    printf("class long %d", (int)SetClassLongW(top, 0, 55));
    printf(" %d extra %d\n", (int)GetClassLongW(child, 0), (int)GetClassLongW(child, GCL_CBWNDEXTRA));
    printf("style\n");
    printf("old %lx\n", SetWindowLongW(top, GWL_STYLE, GetWindowLongW(top, GWL_STYLE) & ~WS_MAXIMIZEBOX));
    printf("now %lx\n", GetWindowLongW(top, GWL_STYLE));
    printf("enable %d\n", EnableWindow(child, FALSE));
    printf("enabled %d\n", IsWindowEnabled(child));
    printf("enable %d\n", EnableWindow(child, TRUE));
    printf("prop %d", SetPropW(top, L"pd prop", (HANDLE)17));
    printf(" %d", (int)(size_t)GetPropW(top, L"pd prop"));
    printf(" %d", (int)(size_t)GetPropW(top, L"pd other"));
    printf(" %d", (int)(size_t)RemovePropW(top, L"pd prop"));
    printf(" %d\n", (int)(size_t)GetPropW(top, L"pd prop"));

    printf("messages\n");
    MSG m;
    quiet = 1;
    while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    quiet = 0;
    printf("post %d", PostMessageW(top, WM_USER, 1, 2));
    printf(" %d", PostMessageW(child, WM_USER + 1, 3, 4));
    printf(" bad %d", PostMessageW((HWND)0x7ffe1234, WM_USER, 0, 0));
    printf(" error %lu\n", GetLastError());
    printf("send %d\n", (int)SendMessageW(child, WM_USER, 9, 9));
    printf("peek %d", PeekMessageW(&m, child, 0, 0, PM_NOREMOVE));
    printf(" %x", m.message);
    printf(" %d", PeekMessageW(&m, 0, WM_USER + 1, WM_USER + 1, PM_REMOVE));
    printf(" %x\n", m.message);
    printf("%d\n", (int)DispatchMessageW(&m));
    printf("timer %d\n", (int)SetTimer(top, 7, 20, 0));
    BOOL r;
    while ((r = GetMessageW(&m, 0, 0, 0)) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    printf("quit %d %d window %d child %d\n", r, (int)m.wParam, IsWindow(top), IsWindow(child));
    printf("gone %d", GetWindowLongW(top, GWL_STYLE));
    printf(" error %lu\n", GetLastError());
    printf("unregister %d", UnregisterClassW(L"pd window", c.hInstance));
    printf(" %d", UnregisterClassW(L"pd window", c.hInstance));
    printf(" error %lu\n", GetLastError());
    return 0;
}
