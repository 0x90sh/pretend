#include <windows.h>
#include <stdio.h>
#include <commctrl.h>
#pragma comment(lib, "user32")
#pragma comment(lib, "comctl32")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
static const char *who(void *p) {
    static char b[4][300]; static int n; HMODULE h = 0; char *s = b[n++ & 3];
    if (!GetModuleHandleExA(6, p, &h)) return "none";
    GetModuleFileNameA(h, s, 300);
    char *e = strrchr(s, '\\'); return e ? e + 1 : s;
}
static void show(const char *t, HWND h) {
    wchar_t c[100], r[100];
    GetClassNameW(h, c, 100); RealGetWindowClassW(h, r, 100);
    WNDCLASSEXW x = {sizeof x};
    int ok = GetClassInfoExW(NULL, c, &x);
    printf("%s: %ls real %ls, proc in %s, class proc in %s, module %s; class info %d proc in %s, extra %d\n", t, c, r, who((void *)GetWindowLongPtrW(h, GWLP_WNDPROC)),
        who((void *)GetClassLongPtrW(h, GCLP_WNDPROC)), who((void *)GetWindowLongPtrW(h, GWLP_HINSTANCE)), ok, ok ? who(x.lpfnWndProc) : "-", (int)GetClassLongPtrW(h, GCL_CBWNDEXTRA));
}
int main(void) {
    InitCommonControls();
    HWND p = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 200, 200, 0, 0, 0, 0);
    static const wchar_t *cl[] = {L"COMBOBOX", L"LISTBOX", L"EDIT", L"BUTTON", L"STATIC", L"SCROLLBAR", L"ComboLBox"};
    for (int i = 0; i < 7; i++) {
        HWND h = CreateWindowExW(0, cl[i], L"x", WS_CHILD | (i ? 0 : 3), 0, 0, 100, 100, p, 0, 0, 0);
        if (!h) { printf("%ls: %d\n", cl[i], (int)GetLastError()); continue; }
        show("child", h);
        if (!i) {
            COMBOBOXINFO c = {sizeof c};
            GetComboBoxInfo(h, &c);
            show("  list", c.hwndList);
            HWND d = CreateWindowExW(0, cl[i], L"x", WS_CHILD | 2, 0, 0, 100, 100, p, 0, 0, 0);
            GetComboBoxInfo(d, &c);
            show("  item", c.hwndItem);
        }
    }
    return 0;
}
