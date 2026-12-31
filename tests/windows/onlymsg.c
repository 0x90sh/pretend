// quiet
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")
static int sizes;
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    if (m == WM_GETMINMAXINFO && sizes) printf("[%ld %ld] ", ((MINMAXINFO *)b)->ptMinTrackSize.x, ((MINMAXINFO *)b)->ptMinTrackSize.y);
    return DefWindowProcA(w, m, a, b);
}
static void about(const char *t, HWND w) {
    char n[80] = "";
    int l = w ? GetClassNameA(w, n, 80) : 0;
    printf(" %s %d %s", t, l, n);
}
static int themes(void) {
    LONG(NTAPI * ask)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryObject");
    static BYTE b[4096];
    int n = 0;
    for (ULONG_PTR h = 4; h < 0x1000; h += 4) {
        ULONG l;
        wchar_t **name = (wchar_t **)(b + sizeof(void *));
        if (ask((HANDLE)h, 2, b, sizeof b, &l) < 0 || wcscmp(*name, L"Section")) continue;
        if (ask((HANDLE)h, 1, b, sizeof b, &l) < 0 || !*name) continue;
        n += wcsstr(*name, L"Theme") != 0;
    }
    return n;
}
int main(void) {
    WNDCLASSA k = {0};
    k.lpfnWndProc = proc, k.lpszClassName = "PdOnly";
    RegisterClassA(&k);
    static const DWORD st[] = {0, WS_POPUP, WS_CHILD};
    for (int i = 0; i < 3; i++) {
        HWND w = CreateWindowExA(0, "PdOnly", "x", st[i], 3, 4, 50, 60, HWND_MESSAGE, NULL, NULL, NULL);
        HWND p = GetAncestor(w, GA_PARENT);
        RECT r = {0};
        printf("%lx:", GetWindowLongA(w, GWL_STYLE));
        about("above", p), about("by number", (HWND)GetWindowLongPtrA(w, GWLP_HWNDPARENT)), about("GetParent", GetParent(w));
        about("root", GetAncestor(w, GA_ROOT)), about("root owner", GetAncestor(w, GA_ROOTOWNER));
        GetWindowRect(p, &r);
        printf("\n  above it: %ld %ld %ld %ld style %lx %lx visible %d", r.left, r.top, r.right, r.bottom, GetWindowLongA(p, GWL_STYLE), GetWindowLongA(p, GWL_EXSTYLE), IsWindowVisible(p));
        printf(", sections of the theme %d\n", themes());
        SetWindowLongA(w, GWL_STYLE, GetWindowLongA(w, GWL_STYLE) | WS_VISIBLE);
        printf("  visible %d\n", IsWindowVisible(w));
        DestroyWindow(w);
    }
    HWND w = CreateWindowA("PdOnly", "x", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    int n = themes();
    DestroyWindow(w);
    printf("a window like others: sections of the theme %d, then %d\n", n, themes());
    static const DWORD ex[] = {0, WS_EX_TOOLWINDOW, WS_EX_CLIENTEDGE | WS_EX_TOOLWINDOW};
    static const DWORD ss[] = {0, WS_OVERLAPPEDWINDOW, WS_POPUP | WS_CAPTION, WS_POPUP | WS_THICKFRAME, WS_CAPTION | WS_SYSMENU, WS_CAPTION | WS_THICKFRAME};
    sizes = 1;
    for (int e = 0; e < 3; e++)
        for (int i = 0; i < 6; i++) {
            w = CreateWindowExA(ex[e], "PdOnly", "x", ss[i], 3, 4, 5, 6, NULL, NULL, NULL, NULL);
            RECT r;
            GetWindowRect(w, &r);
            printf("%lx %lx: %ld %ld ", ex[e], ss[i], r.right - r.left, r.bottom - r.top);
            SetWindowPos(w, 0, 0, 0, 7, 8, SWP_NOZORDER | SWP_NOACTIVATE);
            GetWindowRect(w, &r);
            printf("then %ld %ld\n", r.right - r.left, r.bottom - r.top);
            DestroyWindow(w);
        }
    return 0;
}
