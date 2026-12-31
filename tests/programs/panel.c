#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "comctl32.lib")

static HWND slider;

int doubled(int n) { return n * 2; }

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND && LOWORD(w) == 1) {
        printf("wind %d\n", doubled((int)SendMessageA(slider, TBM_GETPOS, 0, 0)));
        fflush(stdout);
        DestroyWindow(h);
    }
    if (m == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcA(h, m, w, l);
}
int main(void) {
    INITCOMMONCONTROLSEX c = {sizeof c, ICC_BAR_CLASSES | ICC_PROGRESS_CLASS};
    InitCommonControlsEx(&c);
    WNDCLASSA k = {0};
    k.lpfnWndProc = proc;
    k.lpszClassName = "Panel";
    RegisterClassA(&k);
    HWND h = CreateWindowA("Panel", "Panel", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, 0, 0, 0, 0);
    slider = CreateWindowA(TRACKBAR_CLASSA, "", WS_CHILD | WS_VISIBLE, 10, 10, 200, 30, h, (HMENU)7, 0, 0);
    SendMessageA(slider, TBM_SETRANGE, 1, MAKELONG(0, 12));
    HWND bar = CreateWindowA(PROGRESS_CLASSA, "", WS_CHILD | WS_VISIBLE, 10, 50, 200, 20, h, (HMENU)8, 0, 0);
    SendMessageA(bar, PBM_SETPOS, 30, 0);
    CreateWindowA("BUTTON", "OK", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 10, 90, 80, 25, h, (HMENU)1, 0, 0);
    MSG m;
    while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m);
    return 0;
}
