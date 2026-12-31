// quiet
// libs: user32
#include <stdio.h>
#include <windows.h>

static HWND parent, sibling;
static int depth;

static BOOL CALLBACK any(HWND h, LPARAM p) {
    LPARAM *q = (LPARAM *)p;
    if ((HWND)q[0] == h) q[1]++;
    return TRUE;
}
static void look(const char *when, HWND h, const wchar_t *name) {
    LPARAM a[2] = {(LPARAM)h, 0}, b[2] = {(LPARAM)h, 0};
    HWND next = GetWindow(h, GW_HWNDNEXT), before = GetWindow(h, GW_HWNDPREV);
    int child = (GetWindowLongW(h, GWL_STYLE) & WS_CHILD) != 0;
    EnumChildWindows(parent, any, (LPARAM)a);
    EnumThreadWindows(GetCurrentThreadId(), any, (LPARAM)b);
    printf("%*s%s: ", depth * 2, "", when);
    if (child)
        printf("first %d, next %s, before %s, found %d, by number %d, ", GetWindow(parent, GW_CHILD) == h, next == sibling ? "sibling" : next ? "other" : "none",
               before == sibling ? "sibling" : before ? "other" : "none", FindWindowExW(parent, NULL, name, NULL) == h, GetDlgItem(parent, 7) == h);
    else
        printf("found %d, ", FindWindowW(name, NULL) == h);
    printf("listed %d %d, parent %d, inside %d, is a window %d\n", (int)a[1], (int)b[1], GetParent(h) == parent, IsChild(parent, h), IsWindow(h));
}
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    const char *name = m == WM_GETMINMAXINFO ? "WM_GETMINMAXINFO" : m == WM_NCCREATE ? "WM_NCCREATE" : m == WM_NCCALCSIZE ? "WM_NCCALCSIZE" : m == WM_CREATE ? "WM_CREATE" : m == WM_SIZE ? "WM_SIZE" : m == WM_NCDESTROY ? "WM_NCDESTROY" : m == WM_DESTROY ? "WM_DESTROY" : NULL;
    if (name && h != parent) look(name, h, L"Newborn");
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK frame(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_SIZE) {
        int n = 0;
        for (HWND c = GetTopWindow(h); c; c = GetWindow(c, GW_HWNDNEXT)) n++;
        printf("%*sthe frame gets another size and sees %d windows inside\n", depth * 2, "", n);
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK part(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_NCCREATE) {
        HWND p = GetParent(h);
        SetWindowLongW(p, GWL_EXSTYLE, GetWindowLongW(p, GWL_EXSTYLE) & ~WS_EX_CLIENTEDGE);
        SetWindowPos(p, NULL, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK hook(int code, WPARAM w, LPARAM l) {
    wchar_t name[20];
    if (code == HCBT_CREATEWND && GetClassNameW((HWND)w, name, 20) && !wcscmp(name, L"Newborn")) look("hook", (HWND)w, name);
    return CallNextHookEx(NULL, code, w, l);
}
static void reg(const wchar_t *name, WNDPROC p) {
    WNDCLASSW c = {0};
    c.lpfnWndProc = p;
    c.lpszClassName = name;
    RegisterClassW(&c);
}
static void both(const char *what) {
    puts(what);
    depth = 1;
    HWND h = CreateWindowExW(0, L"Newborn", L"", WS_CHILD, 0, 0, 50, 50, parent, (HMENU)7, NULL, NULL);
    look("made", h, L"Newborn");
    DestroyWindow(h);
    puts("  above the others");
    h = CreateWindowExW(WS_EX_TOPMOST, L"Newborn", L"", WS_POPUP, 0, 0, 50, 50, parent, NULL, NULL, NULL);
    look("made", h, L"Newborn");
    DestroyWindow(h);
    puts("  with a title");
    h = CreateWindowExW(0, L"Newborn", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    look("made", h, L"Newborn");
    DestroyWindow(h);
    depth = 0;
}

int main(void) {
    reg(L"Newborn", proc);
    reg(L"Frame", frame);
    reg(L"Part", part);
    parent = CreateWindowExW(0, L"Frame", L"", WS_OVERLAPPEDWINDOW, 0, 0, 300, 300, NULL, NULL, NULL, NULL);
    sibling = CreateWindowExW(0, L"Static", L"", WS_CHILD, 0, 0, 10, 10, parent, (HMENU)1, NULL, NULL);
    both("plain");
    HHOOK k = SetWindowsHookExW(WH_CBT, hook, NULL, GetCurrentThreadId());
    both("with a hook");
    puts("a part that takes the edge of its frame away");
    SetWindowLongW(parent, GWL_EXSTYLE, WS_EX_CLIENTEDGE | WS_EX_WINDOWEDGE);
    SetWindowPos(parent, NULL, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    HWND h = CreateWindowExW(0, L"Part", L"", WS_CHILD, 0, 0, 0, 0, parent, (HMENU)7, NULL, NULL);
    printf("made %d\n", h != NULL);
    UnhookWindowsHookEx(k);
    static const int sizes[] = {0, 1, 5, 16, 17, 18, 40};
    static const DWORD bars[] = {WS_VSCROLL, WS_HSCROLL, WS_VSCROLL | WS_HSCROLL, WS_VSCROLL | WS_BORDER};
    for (int i = 0; i < 4 * 7 * 7; i++) {
        int x = sizes[i / 7 % 7], y = sizes[i % 7];
        RECT r;
        h = CreateWindowExW(0, L"Static", L"", WS_CHILD | bars[i / 49], 0, 0, x, y, parent, NULL, NULL, NULL);
        GetClientRect(h, &r);
        printf("%d by %d: %ld by %ld%s", x, y, r.right, r.bottom, i % 7 == 6 ? "\n" : ", ");
        DestroyWindow(h);
    }
    DestroyWindow(parent);
    return 0;
}
