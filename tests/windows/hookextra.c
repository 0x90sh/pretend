// A hook sees a window before it is created (HCBT_CREATEWND), but the extra bytes exist already and
// can be written. A window that the hook rejects goes away without a message.
// quiet
// libs: user32
#include <windows.h>
#include <stdio.h>
static int refuse, asked, seen;
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    if (m == WM_USER) return GetWindowLongPtrA(w, 0) + 1;
    if (m == WM_NCCREATE) printf(" nccreate(%d)", (int)GetWindowLongPtrA(w, 0));
    if (m == WM_NCDESTROY) printf(" ncdestroy");
    return DefWindowProcA(w, m, a, b);
}
static INT_PTR CALLBACK dialog(HWND w, UINT m, WPARAM a, LPARAM b) {
    if (m == WM_INITDIALOG) printf(" init(%d)", (int)b);
    return m == WM_INITDIALOG;
}
static LRESULT CALLBACK hook(int code, WPARAM w, LPARAM l) {
    if (code == HCBT_CREATEWND) {
        HWND h = (HWND)w;
        char name[40] = "";
        GetClassNameA(h, name, 40);
        if (!strcmp(name, "PdExtra")) {
            SetLastError(0);
            printf(" hook: was %d", (int)SetWindowLongPtrA(h, 0, 41));
            printf(" error %lu, now %d, answer %d", GetLastError(), (int)GetWindowLongPtrA(h, 0), (int)SendMessageA(h, WM_USER, 0, 0));
            if (refuse) return 1;
        } else if (!strcmp(name, "#32770") && asked++ == 0) {
            printf(" hook: dialog %d", (int)SendMessageA(h, WM_GETDLGCODE, 0, 0));
            SendMessageA(h, WM_SETTEXT, 0, (LPARAM) "from the hook");
            seen = (int)SendMessageA(h, WM_GETTEXTLENGTH, 0, 0);
            printf(" text %d", seen);
        }
    }
    return CallNextHookEx(0, code, w, l);
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    WNDCLASSA k = {0};
    k.lpfnWndProc = proc, k.lpszClassName = "PdExtra", k.cbWndExtra = 2 * sizeof(LONG_PTR);
    RegisterClassA(&k);
    SetWindowsHookExA(WH_CBT, hook, 0, GetCurrentThreadId());
    printf("window:");
    HWND h = CreateWindowExA(0, "PdExtra", "a", WS_POPUP, 1, 2, 30, 40, 0, 0, 0, 0);
    printf(" made %d, still %d\n", h != 0, (int)GetWindowLongPtrA(h, 0));
    printf("destroyed:");
    DestroyWindow(h);
    printf("\nnot wanted:");
    refuse = 1, SetLastError(77);
    h = CreateWindowExA(0, "PdExtra", "a", WS_POPUP, 1, 2, 30, 40, 0, 0, 0, 0);
    printf(" made %d\n", h != 0);
    struct {
        DLGTEMPLATE t;
        WORD menu, class, title;
    } t = {{WS_POPUP, 0, 0, 1, 2, 60, 50}};
    printf("dialog:");
    h = CreateDialogIndirectParamA(0, &t.t, 0, dialog, 5);
    char text[40] = "";
    GetWindowTextA(h, text, 40);
    printf(" made %d, text \"%s\", procedure %d\n", h != 0, text, GetWindowLongPtrA(h, DWLP_DLGPROC) != 0);
    DestroyWindow(h);
    return 0;
}
