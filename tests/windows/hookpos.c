// quiet
// libs: user32
#include <stdio.h>
#include <windows.h>

static int inside;
static HWND parent, letters;

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (inside) printf(" %x", m);
    return DefWindowProcW(h, m, w, l);
}
static const char *who(HWND h) {
    return !h ? "none" : h == GetDesktopWindow() ? "the desktop" : h == parent ? "its parent" : h == letters ? "the one for messages" : "another";
}
static void place(HWND h) {
    RECT r = {0}, c = {0};
    POINT p = {0, 0};
    GetWindowRect(h, &r), GetClientRect(h, &c), ClientToScreen(h, &p);
    printf("  place %ld %ld %ld %ld, inside %ld %ld at %ld %ld\n", r.left, r.top, r.right, r.bottom, c.right, c.bottom, p.x, p.y);
}
static LRESULT CALLBACK hook(int code, WPARAM w, LPARAM l) {
    HWND h = (HWND)w;
    wchar_t name[20] = L"";
    if (code != HCBT_CREATEWND || !GetClassNameW(h, name, 20) || wcscmp(name, L"Hooked")) return CallNextHookEx(NULL, code, w, l);
    printf("  above %s, root %s, owner %s, parent %s, by number %s\n", who(GetAncestor(h, GA_PARENT)), GetAncestor(h, GA_ROOT) == h ? "itself" : "another",
           who(GetWindow(h, GW_OWNER)), who(GetParent(h)), who((HWND)GetWindowLongPtrW(h, GWLP_HWNDPARENT)));
    printf("  style %lx, extended %lx\n", GetWindowLongW(h, GWL_STYLE), GetWindowLongW(h, GWL_EXSTYLE));
    place(h);
    inside = 1;
    printf(" ");
    BOOL b = SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_NOOWNERZORDER);
    printf(" frame %d\n ", b);
    b = SetWindowPos(h, NULL, 30, 40, 200, 100, SWP_NOZORDER | SWP_NOACTIVATE);
    printf(" moved %d\n", b);
    inside = 0;
    place(h);
    return CallNextHookEx(NULL, code, w, l);
}

int main(void) {
    static const struct { const char *name; DWORD style; } all[] = {
        {"overlapped", WS_OVERLAPPEDWINDOW}, {"popup with an owner", WS_POPUP | WS_CAPTION}, {"child", WS_CHILD | WS_BORDER}, {"wants to be seen", WS_POPUP | WS_VISIBLE | WS_MAXIMIZE}, {"only for messages", 0}};
    WNDCLASSW c = {0, proc, 0, 0, GetModuleHandleW(NULL), 0, 0, 0, 0, L"Hooked"};
    RegisterClassW(&c);
    c.lpszClassName = L"Frame", RegisterClassW(&c);
    parent = CreateWindowW(L"Frame", L"", WS_POPUP, 10, 10, 300, 300, NULL, NULL, NULL, NULL);
    HWND m = CreateWindowW(L"Frame", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    letters = GetAncestor(m, GA_PARENT);
    HHOOK k = SetWindowsHookExW(WH_CBT, hook, NULL, GetCurrentThreadId());
    for (int i = 0; i < 5; i++) {
        printf("%s\n", all[i].name);
        HWND h = CreateWindowExW(0, L"Hooked", L"x", all[i].style, 5, 6, 150, 160, i == 4 ? HWND_MESSAGE : i ? parent : NULL, NULL, NULL, NULL);
        printf("  then above %s, style %lx, extended %lx\n", who(GetAncestor(h, GA_PARENT)), GetWindowLongW(h, GWL_STYLE), GetWindowLongW(h, GWL_EXSTYLE));
        if (i != 3) place(h);
        DestroyWindow(h);
    }
    UnhookWindowsHookEx(k);
    DestroyWindow(m);
    DestroyWindow(parent);
    return 0;
}
