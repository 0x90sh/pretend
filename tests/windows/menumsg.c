// quiet
// libs: user32
#include <windows.h>
#include <stdio.h>
static int tells, step;
static HWND owner;
static const char *name_of(HWND w) {
    static char n[4][40];
    static int i;
    char *t = n[i++ & 3];
    if (!w) return "none";
    t[0] = 0;
    GetClassNameA(w, t, 40);
    return t;
}
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    if (tells) switch (m) {
        case WM_SHOWWINDOW: printf(" show(%d %d)", (int)a, (int)b); break;
        case WM_WINDOWPOSCHANGING: printf(" changing(%x)", ((WINDOWPOS *)b)->flags); break;
        case WM_WINDOWPOSCHANGED: printf(" changed(%x)", ((WINDOWPOS *)b)->flags); break;
        case WM_ACTIVATEAPP: printf(" app(%d)", (int)a); break;
        case WM_NCACTIVATE: printf(" frame"); break;
        case WM_ACTIVATE: printf(" activate(%d)", LOWORD(a)); break;
        case WM_SETFOCUS: printf(" focus"); break;
        case WM_KILLFOCUS: printf(" nofocus"); break;
        case WM_MOUSEACTIVATE: printf(" mouse"); break;
        case WM_QUERYNEWPALETTE: printf(" palette"); break;
        case WM_GETICON: printf(" icon"); break;
        case WM_PAINT: printf(" paint"); break;
        case WM_SIZE: printf(" size"); break;
        case WM_MOVE: printf(" move"); break;
        }
    if (tells == 2) switch (m) {
        case WM_MENUSELECT: printf(" select(%d %x)", LOWORD(a), HIWORD(a)); break;
        case WM_INITMENUPOPUP: printf(" popup(%d)", (int)b); break;
        case WM_UNINITMENUPOPUP: printf(" away"); break;
        case WM_EXITMENULOOP: printf(" over"); break;
        }
    return DefWindowProcA(w, m, a, b);
}
static void state(void) { printf(" | active %s, focus %s\n", name_of(GetActiveWindow()), name_of(GetFocus())); }
static HMENU menu, sub;
static void lit(void) {
    printf(" | lit");
    for (int i = 0; i < GetMenuItemCount(menu); i++)
        if (GetMenuState(menu, i, MF_BYPOSITION) & MF_HILITE) printf(" %d", i);
    for (int i = 0; i < GetMenuItemCount(sub); i++)
        if (GetMenuState(sub, i, MF_BYPOSITION) & MF_HILITE) printf(" sub %d", i);
    int n = 0;
    for (HWND w = 0; (w = FindWindowExA(0, w, "#32768", 0)) != 0;) n += IsWindowVisible(w) && GetWindowThreadProcessId(w, 0) == GetCurrentThreadId();
    printf(" | open %d\n", n);
}
static const struct { UINT msg; WPARAM a; LPARAM b; } all[] = {
    {0x1e1, 0, 0}, {0x1e5, 1, 0}, {0x1e5, 0, 0}, {0x1e5, 2, 0}, {0x1e5, 3, 0}, {0x1e5, 9, 0}, {0x1e5, (WPARAM)-1, 0}, {0x1e7, 0, 0}, {0x1e5, 4, 0}, {0x1e7, 0, 0},
    {0x1e5, 5, 0}, {0x1e3, 0, 0}, {0x1e5, 1, 0}, {0x1e4, 0, 0}, {0x1e5, 5, 0}, {0x1f3, 0, 0}};
static void CALLBACK tick(HWND w, UINT m, UINT_PTR id, DWORD t) {
    HWND open = FindWindowA("#32768", 0);
    if (!open || step == sizeof all / sizeof *all) {
        KillTimer(w, id);
        EndMenu();
        return;
    }
    printf("  %x %d:", all[step].msg, (int)all[step].a);
    LRESULT r = SendMessageA(open, all[step].msg, all[step].a, all[step].b);
    if (all[step].msg == 0x1e1) printf(" the menu %d", (HMENU)r == menu);
    else if (all[step].msg == 0x1e3) printf(" a window %d", IsWindow((HWND)r));
    else printf(" = %lld", (long long)r);
    step++;
    lit();
}
int main(void) {
    WNDCLASSA k = {0};
    k.lpfnWndProc = proc, k.lpszClassName = "PdOnly", k.hInstance = GetModuleHandleA(0);
    RegisterClassA(&k);
    setvbuf(stdout, 0, _IONBF, 0);
    HWND w = CreateWindowExA(0, "PdOnly", "x", WS_POPUP, 3, 4, 50, 60, HWND_MESSAGE, 0, 0, 0);
    printf("made"), state();
    tells = 1;
    printf("ShowWindow(SHOWNA)"), ShowWindow(w, SW_SHOWNA), state();
    printf("ShowWindow(HIDE)"), ShowWindow(w, SW_HIDE), state();
    printf("ShowWindow(SHOW)"), ShowWindow(w, SW_SHOW), state();
    printf("ShowWindow(HIDE)"), ShowWindow(w, SW_HIDE), state();
    printf("SetWindowPos"), SetWindowPos(w, 0, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW), state();
    printf("hidden"), SetWindowPos(w, 0, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_HIDEWINDOW | SWP_NOACTIVATE), state();
    printf("SetFocus: %s", name_of(SetFocus(w))), state();
    printf("SetActiveWindow: %s", name_of(SetActiveWindow(w))), state();
    printf("DestroyWindow"), DestroyWindow(w), state();
    printf("made visible");
    w = CreateWindowExA(0, "PdOnly", "x", WS_POPUP | WS_VISIBLE, 3, 4, 50, 60, HWND_MESSAGE, 0, 0, 0), state();
    printf("DestroyWindow"), DestroyWindow(w), state();
    tells = 0;

    owner = CreateWindowExA(0, "PdOnly", "x", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, 0, 0, 0, 0);
    menu = CreatePopupMenu(), sub = CreatePopupMenu();
    AppendMenuA(sub, MF_STRING, 21, "inside");
    AppendMenuA(sub, MF_STRING, 22, "more");
    AppendMenuA(menu, MF_STRING, 11, "one");
    AppendMenuA(menu, MF_STRING, 12, "two");
    AppendMenuA(menu, MF_SEPARATOR, 0, 0);
    AppendMenuA(menu, MF_STRING | MF_GRAYED, 14, "grey");
    AppendMenuA(menu, MF_STRING, 15, "five");
    AppendMenuA(menu, MF_POPUP, (UINT_PTR)sub, "deeper");
    tells = 2;
    SetTimer(owner, 7, 50, tick);
    printf("menu");
    int got = TrackPopupMenu(menu, TPM_RETURNCMD, 10, 10, 0, owner, 0);
    printf("  chosen: %d, asked %d times\n", got, step);
    return 0;
}
