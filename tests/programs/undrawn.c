// A window whose procedure ignores WM_PAINT, so Windows keeps sending it.
#include <windows.h>
#pragma comment(lib, "user32.lib")

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_PAINT) return 0;
    if (m == WM_COMMAND && LOWORD(w) == 1) DestroyWindow(h);
    if (m == WM_DESTROY) PostQuitMessage(5);
    return DefWindowProcA(h, m, w, l);
}
int main(void) {
    WNDCLASSA k = {0};
    k.lpfnWndProc = proc;
    k.lpszClassName = "Undrawn";
    RegisterClassA(&k);
    HWND h = CreateWindowA("Undrawn", "Undrawn", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, 0, 0, 0, 0);
    CreateWindowA("BUTTON", "OK", WS_CHILD | WS_VISIBLE, 10, 90, 80, 25, h, (HMENU)1, 0, 0);
    MSG m;
    while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m);
    return (int)m.wParam;
}
