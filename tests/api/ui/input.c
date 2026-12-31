// libs: user32 comctl32 gdi32
// Keyboard, mouse, foreground window, cursor and caret. Natively the tests run on a desktop that is
// not on screen, so nothing can type or click there.
#include "ui.h"
#include <commctrl.h>

T(SetFocus) {
    HWND h = top(), a = child(h), b = child(h);
    SetWindowLongPtrW(a, GWLP_USERDATA, 1), SetWindowLongPtrW(b, GWLP_USERDATA, 2);
    ShowWindow(h, SW_SHOW);
    pump();
    say("was the window %d", SetFocus(a) == h);
    telling = 1;
    say("%d", SetFocus(b) == a);
    say("same %d", SetFocus(b) == b);
    telling = 0;
    EnableWindow(a, FALSE);
    say_e("disabled", SetFocus(a));
    say("stays %d", GetFocus() == b);
    say_e("no window", SetFocus((HWND)0x7777));
    say("to nobody %d %d", SetFocus(NULL) == b, GetFocus() == NULL);
    DestroyWindow(h);
}
T(GetFocus) {
    HWND h = top(), e = make(L"EDIT", WS_CHILD | WS_VISIBLE, h, 0, 0, 50, 20);
    say("before %d", GetFocus() == NULL);
    ShowWindow(h, SW_SHOW);
    say("with the window %d", GetFocus() == h);
    SetFocus(e);
    say("%d", GetFocus() == e);
    ShowWindow(e, SW_HIDE);
    say("hidden %d %d", GetFocus() == NULL, GetFocus() == h);
    DestroyWindow(h);
    say("gone %d", GetFocus() == NULL);
}
T(GetActiveWindow) {
    HWND h = top(), o = make(L"pd plain", WS_POPUP, h, 0, 0, 10, 10);
    say("%d", GetActiveWindow() == NULL);
    ShowWindow(h, SW_SHOW);
    say("%d", GetActiveWindow() == h);
    ShowWindow(o, SW_SHOWNOACTIVATE);
    say("%d", GetActiveWindow() == h);
    ShowWindow(o, SW_HIDE), ShowWindow(o, SW_SHOW);
    say("%d", GetActiveWindow() == o);
    DestroyWindow(o);
    say("owner next %d", GetActiveWindow() == h);
    DestroyWindow(h);
}
T(SetActiveWindow) {
    HWND a = top(), b = top(), c = child(a);
    SetWindowLongPtrW(a, GWLP_USERDATA, 1), SetWindowLongPtrW(b, GWLP_USERDATA, 2);
    ShowWindow(a, SW_SHOW), ShowWindow(b, SW_SHOW);
    pump();
    telling = 1;
    say("was the other %d", SetActiveWindow(a) == b);
    telling = 0;
    say("%d %d", GetActiveWindow() == a, GetFocus() == a);
    say_e("no window", SetActiveWindow((HWND)0x7777));
    say_e("a child", SetActiveWindow(c));
    DestroyWindow(a), DestroyWindow(b);
}
T(GetForegroundWindow) {
    HWND h = top();
    ShowWindow(h, SW_SHOW);
    HWND f = GetForegroundWindow();
    say("ours or none %d", f == h || !f);
    only_machine("in front", f == h);
    DestroyWindow(h);
    say("gone %d", GetForegroundWindow() != h);
}
T(SetForegroundWindow) {
    HWND a = top(), b = top();
    ShowWindow(a, SW_SHOW), ShowWindow(b, SW_SHOW);
    BOOL ok = SetForegroundWindow(a);
    say("what it says is so %d", (ok != 0) == (GetForegroundWindow() == a));
    only_machine("active", GetActiveWindow() == a);
    only_machine("in front", ok);
    say_e("no window", SetForegroundWindow(NULL));
    DestroyWindow(a), DestroyWindow(b);
}

T(SetCapture) {
    HWND h = top(), c = child(h);
    SetWindowLongPtrW(h, GWLP_USERDATA, 1), SetWindowLongPtrW(c, GWLP_USERDATA, 2);
    telling = 1;
    say("nobody before %d", SetCapture(h) == NULL);
    say("then ours %d", SetCapture(c) == h);
    telling = 0;
    say_e("no window", SetCapture((HWND)0x7777));
    ReleaseCapture();
    DestroyWindow(h);
}
T(GetCapture) {
    HWND h = top();
    say("%d", GetCapture() == NULL);
    SetCapture(h);
    say("%d", GetCapture() == h);
    DestroyWindow(h);
    say("gone %d", GetCapture() == NULL);
}
T(ReleaseCapture) {
    HWND h = top();
    say_e("nothing", ReleaseCapture());
    SetCapture(h);
    telling = 1;
    say("%d %d", ReleaseCapture(), GetCapture() == NULL);
    telling = 0;
    DestroyWindow(h);
}

T(GetKeyState) {
    BYTE k[256] = {0};
    k['A'] = 0x80, k[VK_CAPITAL] = 1, k[VK_SHIFT] = 0x80;
    SetKeyboardState(k);
    say("%hx %hx %hx", GetKeyState(VK_CAPITAL), GetKeyState(VK_SHIFT), GetKeyState('B'));
    only_machine("a letter", GetKeyState('A') == (short)0xff80);
    memset(k, 0, 256);
    SetKeyboardState(k);
    say("%hx %hx", GetKeyState('A'), GetKeyState(VK_SHIFT));
}
T(GetAsyncKeyState) {
    say("%hx", GetAsyncKeyState(VK_F24));
    INPUT i = {INPUT_KEYBOARD};
    i.ki.wVk = VK_F23;
    if (in_machine()) {
        HWND h = top();
        ShowWindow(h, SW_SHOW);
        SendInput(1, &i, sizeof i);
        only_machine("down now", GetAsyncKeyState(VK_F23) < 0);
        i.ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(1, &i, sizeof i);
        only_machine("was down since the last time", GetAsyncKeyState(VK_F23) == 1 || GetAsyncKeyState(VK_F23) == 0);
        DestroyWindow(h);
    }
}
T(GetKeyboardState) {
    BYTE k[256], n[256] = {0};
    n['Q'] = 0x81, n[VK_MENU] = 0x81;
    SetKeyboardState(n);
    say("%d", GetKeyboardState(k));
    say("%x %x", k[VK_MENU], k['W']);
    only_machine("a letter", k['Q'] == 0x81);
    n['Q'] = n[VK_MENU] = 0;
    SetKeyboardState(n);
}
T(SetKeyboardState) {
    BYTE k[256] = {0};
    k[VK_CONTROL] = 0x80;
    say("%d", SetKeyboardState(k));
    say("%d", GetKeyState(VK_CONTROL) < 0);
    k[VK_CONTROL] = 0;
    SetKeyboardState(k);
    say("%d", GetKeyState(VK_CONTROL) < 0);
    say_e("nothing", SetKeyboardState(NULL));
}

#define US ((HKL)(LONG_PTR)0x04090409)
T(GetKeyboardLayout) {
    HKL k = GetKeyboardLayout(0);
    say("%d", k != NULL && LOWORD(k) != 0);
    say("this thread %d", GetKeyboardLayout(GetCurrentThreadId()) == k);
    say_e("no thread", GetKeyboardLayout(5));
}
T(GetKeyboardLayoutList) {
    HKL k[20];
    int n = GetKeyboardLayoutList(0, NULL), got = GetKeyboardLayoutList(20, k), there = 0;
    for (int i = 0; i < got; i++) there |= k[i] == GetKeyboardLayout(0);
    say("%d %d", n > 0 && n == got, there);
}
T(ActivateKeyboardLayout) {
    HKL was = GetKeyboardLayout(0);
    say("%d", ActivateKeyboardLayout(US, 0) == was);
    say("%d", GetKeyboardLayout(0) == US);
    say_e("no such", ActivateKeyboardLayout((HKL)0x1234, 0));
    ActivateKeyboardLayout(was, 0);
    say("back %d", GetKeyboardLayout(0) == was);
}
T(LoadKeyboardLayoutW) {
    say("%d", LoadKeyboardLayoutW(L"00000409", KLF_NOTELLSHELL) == US);
    say_e("not a number", LoadKeyboardLayoutW(L"what", KLF_NOTELLSHELL) == 0);
}
T(GetKeyboardLayoutNameW) {
    wchar_t t[KL_NAMELENGTH] = L"";
    HKL was = GetKeyboardLayout(0);
    ActivateKeyboardLayout(US, 0);
    say("%d", GetKeyboardLayoutNameW(t));
    say("%ls", t);
    ActivateKeyboardLayout(was, 0);
}
T(MapVirtualKeyW) {
    say("%x %x", MapVirtualKeyW(VK_RETURN, MAPVK_VK_TO_VSC), MapVirtualKeyW(0x1c, MAPVK_VSC_TO_VK));
    say("%x %x", MapVirtualKeyW(VK_F1, MAPVK_VK_TO_VSC), MapVirtualKeyW(0x3b, MAPVK_VSC_TO_VK));
    say("none %x", MapVirtualKeyW(0xff, MAPVK_VK_TO_VSC));
}
T(MapVirtualKeyExW) {
    static const UINT all[] = {'A', 'Z', '1', VK_SHIFT, VK_RSHIFT, VK_LCONTROL, VK_RCONTROL, VK_MENU, VK_RMENU, VK_LEFT, VK_DELETE, VK_NUMPAD4, VK_DECIMAL, VK_DIVIDE, VK_OEM_1, VK_OEM_102, VK_LWIN, VK_SNAPSHOT, VK_PAUSE, VK_VOLUME_UP, VK_F13};
    for (int i = 0; i < sizeof all / 4; i++) say("%x: %x %x %x", all[i], MapVirtualKeyExW(all[i], MAPVK_VK_TO_VSC, US), MapVirtualKeyExW(all[i], MAPVK_VK_TO_VSC_EX, US), MapVirtualKeyExW(all[i], MAPVK_VK_TO_CHAR, US));
    static const UINT codes[] = {0x1e, 0x2a, 0x36, 0x1d, 0xe01d, 0x38, 0xe038, 0x4b, 0xe04b, 0x53, 0xe053, 0x37, 0xe037, 0x45, 0x5b, 0xe05b, 0x7f, 0x200};
    for (int i = 0; i < sizeof codes / 4; i++) say("%x: %x %x", codes[i], MapVirtualKeyExW(codes[i], MAPVK_VSC_TO_VK, US), MapVirtualKeyExW(codes[i], MAPVK_VSC_TO_VK_EX, US));
}
T(ToUnicodeEx) {
    BYTE k[256] = {0};
    wchar_t t[10];
    static const struct { UINT vk, scan; BYTE with, caps; } all[] = {{'A', 0x1e}, {'A', 0x1e, VK_SHIFT}, {'A', 0x1e, 0, 1}, {'A', 0x1e, VK_SHIFT, 1}, {'A', 0x1e, VK_CONTROL}, {'2', 3, VK_SHIFT}, {'2', 3, 0, 1}, {VK_OEM_1, 0x27}, {VK_OEM_7, 0x28, VK_SHIFT}, {VK_RETURN, 0x1c}, {VK_RETURN, 0x1c, VK_CONTROL}, {VK_BACK, 0xe}, {VK_BACK, 0xe, VK_CONTROL}, {VK_ESCAPE, 1}, {VK_TAB, 0xf}, {VK_SPACE, 0x39}, {VK_NUMPAD5, 0x4c}, {VK_ADD, 0x4e}, {VK_F1, 0x3b}, {VK_LEFT, 0x4b}, {VK_DELETE, 0x53}, {'A', 0x801e}, {VK_OEM_4, 0x1a, VK_CONTROL}, {'2', 3, VK_CONTROL}, {'A', 0x1e, VK_MENU}};
    for (int i = 0; i < sizeof all / sizeof *all; i++) {
        memset(k, 0, 256);
        if (all[i].with) k[all[i].with] = 0x80;
        k[VK_CAPITAL] = all[i].caps;
        t[0] = 0;
        int n = ToUnicodeEx(all[i].vk, all[i].scan, k, t, 10, 0, US);
        say("%x %x with %x caps %d: %d %x", all[i].vk, all[i].scan, all[i].with, all[i].caps, n, n ? t[0] : 0);
    }
    k[VK_CONTROL] = k[VK_SHIFT] = 0x80;
    say("both %d", ToUnicodeEx('A', 0x1e, k, t, 10, 0, US));
}
T(ToAscii) {
    HKL was = GetKeyboardLayout(0);
    ActivateKeyboardLayout(US, 0);
    BYTE k[256] = {0};
    WORD c = 0;
    int n = ToAscii('G', 0x22, k, &c, 0);
    say("%d %x", n, c);
    k[VK_SHIFT] = 0x80;
    n = ToAscii('G', 0x22, k, &c, 0);
    say("%d %x", n, c);
    say("nothing %d", ToAscii(VK_F1, 0x3b, k, &c, 0));
    ActivateKeyboardLayout(was, 0);
}
T(GetKeyNameTextW) {
    HKL was = GetKeyboardLayout(0);
    ActivateKeyboardLayout(US, 0);
    static const LONG all[] = {0x1e0000, 0x3b0000, 0x1c0000, 0x11c0000, 0x390000, 0x1d0000, 0x11d0000, 0x21d0000, 0x2a0000, 0x360000, 0x380000, 0x1380000, 0x14b0000, 0x4b0000, 0x1530000, 0x530000, 0x0e0000, 0x0f0000, 0x010000, 0x3a0000, 0x450000, 0x1450000, 0x1490000, 0x1510000, 0x1520000, 0x14f0000, 0x1470000, 0x1480000, 0x370000, 0x1370000, 0x1350000, 0x4a0000, 0x4e0000, 0x15b0000, 0x15d0000, 0x270000, 0x570000, 0x460000, 0x4c0000};
    for (int i = 0; i < sizeof all / 4; i++) {
        wchar_t t[40] = L"";
        int n = GetKeyNameTextW(all[i], t, 40);
        say("%lx: %d %ls", all[i], n, t);
    }
    wchar_t t[4];
    say("cut %d", GetKeyNameTextW(0x390000, t, 4));
    say("%ls", t);
    say_e("no such", GetKeyNameTextW(0x7f0000, t, 4));
    ActivateKeyboardLayout(was, 0);
}
T(SendInput) {
    INPUT i[2] = {{INPUT_KEYBOARD}, {INPUT_KEYBOARD}};
    say_e("none", SendInput(0, i, sizeof *i));
    say_e("wrong size", SendInput(1, i, 5));
    if (in_machine()) {
        HWND h = top(), e = make(L"EDIT", WS_CHILD | WS_VISIBLE, h, 0, 0, 90, 20);
        ShowWindow(h, SW_SHOW), SetWindowTextW(e, L""), SetFocus(e);
        i[0].ki.wVk = i[1].ki.wVk = 'K', i[1].ki.dwFlags = KEYEVENTF_KEYUP;
        only_machine("two", SendInput(2, i, sizeof *i) == 2);
        i[0].ki.wVk = i[1].ki.wVk = 0, i[0].ki.wScan = i[1].ki.wScan = 0x4e2d, i[0].ki.dwFlags = KEYEVENTF_UNICODE, i[1].ki.dwFlags |= KEYEVENTF_UNICODE;
        SendInput(2, i, sizeof *i);
        i[0].ki.wScan = i[1].ki.wScan = 0x1e, i[0].ki.dwFlags = KEYEVENTF_SCANCODE, i[1].ki.dwFlags = KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP;
        SendInput(2, i, sizeof *i);
        pump();
        wchar_t t[10] = L"";
        GetWindowTextW(e, t, 10);
        only_machine("typed", !wcscmp(t, L"k\x4e2d" L"a"));
        SetWindowTextW(e, L"");
        for (int k = 0; k < 4; k++) {
            i[0].ki.wScan = i[1].ki.wScan = L"open"[k], i[0].ki.dwFlags = KEYEVENTF_UNICODE, i[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            SendInput(2, i, sizeof *i);
        }
        MSG m;
        BOOL other = PeekMessageW(&m, h, WM_USER, WM_USER, PM_REMOVE);
        pump();
        GetWindowTextW(e, t, 10);
        only_machine("in order", !other && !wcscmp(t, L"open"));
        DestroyWindow(h);
    }
}

T(GetCursorPos) {
    POINT p = {-9999, -9999};
    BOOL ok = GetCursorPos(&p);
    say("%d", ok ? p.x != -9999 : GetLastError() == ERROR_ACCESS_DENIED);
    only_machine("place", ok);
    only_machine("nowhere", !GetCursorPos(NULL) && GetLastError() == ERROR_NOACCESS);
}
T(SetCursorPos) {
    if (in_machine()) {
        POINT p;
        only_machine("set", SetCursorPos(33, 44) && GetCursorPos(&p) && p.x == 33 && p.y == 44);
        only_machine("too far", SetCursorPos(100000, -5) && GetCursorPos(&p) && p.x == GetSystemMetrics(SM_CXSCREEN) - 1 && p.y == 0);
    } else SetCursorPos(1, 1);
}
T(ClipCursor) {
    if (in_machine()) {
        RECT r = {10, 20, 100, 200}, is;
        POINT p;
        only_machine("set", ClipCursor(&r) && GetClipCursor(&is) && EqualRect(&r, &is));
        only_machine("inside", SetCursorPos(500, 5) && GetCursorPos(&p) && p.x == 99 && p.y == 20);
        only_machine("free", ClipCursor(NULL) && GetClipCursor(&is) && is.right == GetSystemMetrics(SM_CXSCREEN));
    } else ClipCursor(NULL);
}
T(GetCursorInfo) {
    CURSORINFO i = {sizeof i};
    SetCursor(LoadCursorW(NULL, IDC_CROSS));
    BOOL ok = GetCursorInfo(&i);
    say("%d", ok == 0 || i.cbSize == 24);
    only_machine("cursor", ok && i.flags == CURSOR_SHOWING && i.hCursor == LoadCursorW(NULL, IDC_CROSS));
    i.cbSize = 3;
    say("wrong size %d", GetCursorInfo(&i));
    only_machine("error", GetLastError() == ERROR_INVALID_PARAMETER);
}
T(SetCursor) {
    HCURSOR c = LoadCursorW(NULL, IDC_WAIT);
    SetCursor(c);
    say("%d", SetCursor(NULL) == c);
    say("%d", SetCursor(c) == NULL);
    say_e("no cursor", SetCursor((HCURSOR)0x7777));
}
T(GetCursor) {
    HCURSOR c = LoadCursorW(NULL, IDC_IBEAM);
    SetCursor(c);
    say("%d", GetCursor() == c);
    HWND h = top();
    say("from the class %d", (int)SendMessageW(h, WM_SETCURSOR, (WPARAM)h, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE)));
    say("%d", GetCursor() == LoadCursorW(NULL, IDC_ARROW));
    SendMessageW(h, WM_SETCURSOR, (WPARAM)h, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
    say("at the frame %d", GetCursor() == LoadCursorW(NULL, IDC_SIZEWE));
    DestroyWindow(h);
}
T(ShowCursor) {
    int n = ShowCursor(TRUE);
    say("%d", n);
    say("%d %d", ShowCursor(FALSE), 0);
    say("%d", ShowCursor(FALSE));
    say("%d", ShowCursor(TRUE));
}

T(CreateCaret) {
    HWND h = top();
    say("%d", CreateCaret(h, NULL, 2, 15));
    GUITHREADINFO i = {sizeof i};
    GetGUIThreadInfo(GetCurrentThreadId(), &i);
    say("window %d", i.hwndCaret == h);
    say_rect("size", &i.rcCaret);
    say_e("no window", CreateCaret(NULL, NULL, 2, 15));
    DestroyWindow(h);
    say_e("gone", DestroyCaret());
}
T(DestroyCaret) {
    HWND h = top();
    CreateCaret(h, NULL, 2, 15);
    say_e("first", DestroyCaret());
    say_e("again", DestroyCaret());
    DestroyWindow(h);
}
T(SetCaretPos) {
    HWND h = top();
    say_e("none", SetCaretPos(1, 2));
    CreateCaret(h, NULL, 2, 15);
    POINT p;
    say("%d %d", SetCaretPos(12, 34), GetCaretPos(&p));
    say("%ld %ld", p.x, p.y);
    DestroyCaret(), DestroyWindow(h);
}
T(ShowCaret) {
    HWND h = top();
    say_e("none", ShowCaret(h));
    CreateCaret(h, NULL, 2, 15);
    say_e("first", ShowCaret(h));
    say_e("again", ShowCaret(h));
    say_e("another window", ShowCaret(GetDesktopWindow()));
    DestroyCaret(), DestroyWindow(h);
}
T(HideCaret) {
    HWND h = top();
    say_e("none", HideCaret(h));
    CreateCaret(h, NULL, 2, 15);
    say_e("hidden at first", HideCaret(h));
    say_e("shown once", ShowCaret(h));
    say_e("shown twice", ShowCaret(h));
    DestroyCaret(), DestroyWindow(h);
}
T(GetCaretBlinkTime) {
    UINT n = GetCaretBlinkTime();
    say("%d", n == INFINITE || n >= 200 && n <= 1200);
}

T(TrackMouseEvent) {
    HWND h = top();
    TRACKMOUSEEVENT t = {sizeof t, TME_LEAVE | TME_HOVER, h, HOVER_DEFAULT}, q = {sizeof q, TME_QUERY};
    say("%d", TrackMouseEvent(&t));
    say("%d", TrackMouseEvent(&q));
    MSG m;
    say("leaves at once, it was never there %d", PeekMessageW(&m, h, WM_MOUSELEAVE, WM_MOUSELEAVE, PM_REMOVE));
    t.dwFlags = TME_LEAVE | TME_CANCEL;
    say("%d", TrackMouseEvent(&t));
    t.cbSize = 5;
    say_e("wrong size", TrackMouseEvent(&t));
    t.cbSize = sizeof t, t.hwndTrack = (HWND)0x7777, t.dwFlags = TME_LEAVE;
    say_e("no window", TrackMouseEvent(&t));
    t.hwndTrack = h, t.dwFlags = 0x1000;
    say_e("strange", TrackMouseEvent(&t));
    DestroyWindow(h);
}
T(_TrackMouseEvent) {
    HWND h = top();
    TRACKMOUSEEVENT t = {sizeof t, TME_LEAVE, h, 0};
    say("%d", _TrackMouseEvent(&t));
    t.cbSize = 5;
    say_e("wrong size", _TrackMouseEvent(&t));
    DestroyWindow(h);
}

T(RegisterHotKey) {
    HWND h = top();
    say_e("window", RegisterHotKey(h, 1, MOD_CONTROL | MOD_ALT | MOD_SHIFT, VK_F22));
    say_e("same keys", RegisterHotKey(h, 2, MOD_CONTROL | MOD_ALT | MOD_SHIFT, VK_F22));
    say_e("same number", RegisterHotKey(h, 1, MOD_CONTROL | MOD_ALT | MOD_SHIFT, VK_F21));
    say_e("thread", RegisterHotKey(NULL, 3, MOD_ALT | MOD_NOREPEAT, VK_F20));
    say_e("strange", RegisterHotKey(h, 4, 0x8000, VK_F19));
    say_e("no window", RegisterHotKey((HWND)0x7777, 1, 0, VK_F19));
    UnregisterHotKey(h, 1), UnregisterHotKey(NULL, 3);
    DestroyWindow(h);
}
T(UnregisterHotKey) {
    HWND h = top();
    RegisterHotKey(h, 1, MOD_CONTROL | MOD_ALT, VK_F22);
    say_e("first", UnregisterHotKey(h, 1));
    say_e("again", UnregisterHotKey(h, 1));
    RegisterHotKey(h, 1, MOD_CONTROL | MOD_ALT, VK_F22);
    DestroyWindow(h);
    h = top();
    say_e("free again", RegisterHotKey(h, 1, MOD_CONTROL | MOD_ALT, VK_F22));
    if (in_machine()) {
        INPUT i[3] = {{INPUT_KEYBOARD}, {INPUT_KEYBOARD}, {INPUT_KEYBOARD}};
        i[0].ki.wVk = VK_CONTROL, i[1].ki.wVk = VK_MENU, i[2].ki.wVk = VK_F22;
        SendInput(3, i, sizeof *i);
        MSG m;
        only_machine("it comes", PeekMessageW(&m, h, WM_HOTKEY, WM_HOTKEY, PM_REMOVE) && m.wParam == 1 && m.lParam == MAKELPARAM(MOD_CONTROL | MOD_ALT, VK_F22));
        for (int k = 0; k < 3; k++) i[k].ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(3, i, sizeof *i);
    }
    UnregisterHotKey(h, 1);
    DestroyWindow(h);
}

T(GetRawInputDeviceList) {
    UINT n = 0;
    say("%u %d", GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST)), n >= 2);
    RAWINPUTDEVICELIST *l = calloc(n + 5, sizeof *l);
    UINT room = n + 5, got = GetRawInputDeviceList(l, &room, sizeof *l), mouse = 0, keys = 0;
    for (UINT i = 0; i < got && i < room; i++) mouse += l[i].dwType == RIM_TYPEMOUSE, keys += l[i].dwType == RIM_TYPEKEYBOARD;
    say("all %d mouse %d keys %d", got == n, mouse > 0, keys > 0);
    room = 1;
    say_e("no room", GetRawInputDeviceList(l, &room, sizeof *l) != (UINT)-1);
    say("needed %d", room == n);
    say_e("wrong size", GetRawInputDeviceList(l, &room, 3) != (UINT)-1);
    free(l);
}
T(GetRawInputDeviceInfoW) {
    RAWINPUTDEVICELIST l[100];
    UINT n = 100, len = 0, right = 0, mouse = 0, keys = 0;
    n = GetRawInputDeviceList(l, &n, sizeof *l);
    for (UINT i = 0; i < n && n < 100; i++) {
        wchar_t name[300] = L"";
        RID_DEVICE_INFO d = {sizeof d};
        len = 0;
        GetRawInputDeviceInfoW(l[i].hDevice, RIDI_DEVICENAME, NULL, &len);
        UINT got = GetRawInputDeviceInfoW(l[i].hDevice, RIDI_DEVICENAME, name, &(UINT){300});
        right += got != (UINT)-1 && !wcsncmp(name, L"\\\\?\\", 4) && wcslen(name) + 1 == len;
        got = GetRawInputDeviceInfoW(l[i].hDevice, RIDI_DEVICEINFO, &d, &(UINT){sizeof d});
        if (got == sizeof d && d.dwType == RIM_TYPEMOUSE) mouse += d.mouse.dwNumberOfButtons >= 2;
        if (got == sizeof d && d.dwType == RIM_TYPEKEYBOARD) keys += d.keyboard.dwNumberOfKeysTotal > 0;
    }
    say("names %d mouse %d keys %d", right == n, mouse > 0, keys > 0);
    say_e("no device", GetRawInputDeviceInfoW((HANDLE)0x7777, RIDI_DEVICENAME, NULL, &len) != (UINT)-1);
}
T(RegisterRawInputDevices) {
    HWND h = top();
    RAWINPUTDEVICE d[2] = {{1, 6, 0, h}, {1, 2, 0, h}};
    say_e("keys and mouse", RegisterRawInputDevices(d, 2, sizeof *d));
    RAWINPUTDEVICE got[4];
    UINT n = 4;
    say("registered %u", GetRegisteredRawInputDevices(got, &n, sizeof *got));
    if (in_machine()) {
        ShowWindow(h, SW_SHOW);
        INPUT i = {INPUT_KEYBOARD};
        i.ki.wVk = 'R', i.ki.wScan = 0x13;
        SendInput(1, &i, sizeof i);
        MSG m;
        RAWINPUT r;
        UINT len = sizeof r;
        only_machine("it comes", PeekMessageW(&m, h, WM_INPUT, WM_INPUT, PM_REMOVE) && m.wParam == RIM_INPUT);
        only_machine("read", GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &r, &len, sizeof(RAWINPUTHEADER)) == len && len);
        only_machine("the key", r.header.dwType == RIM_TYPEKEYBOARD && r.data.keyboard.VKey == 'R' && r.data.keyboard.MakeCode == 0x13 && r.data.keyboard.Message == WM_KEYDOWN && r.data.keyboard.Flags == RI_KEY_MAKE);
        i.ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(1, &i, sizeof i);
        pump();
    }
    d[0].dwFlags = d[1].dwFlags = RIDEV_REMOVE, d[0].hwndTarget = d[1].hwndTarget = NULL;
    say_e("away", RegisterRawInputDevices(d, 2, sizeof *d));
    say_e("wrong size", RegisterRawInputDevices(d, 1, 5));
    d[0].hwndTarget = h;
    say_e("away with a window", RegisterRawInputDevices(d, 1, sizeof *d));
    d[0].dwFlags = RIDEV_INPUTSINK, d[0].hwndTarget = NULL;
    say_e("behind others without a window", RegisterRawInputDevices(d, 1, sizeof *d));
    DestroyWindow(h);
}
T(GetRawInputData) {
    RAWINPUT r;
    UINT n = sizeof r;
    say_e("no such", GetRawInputData((HRAWINPUT)0x7777, RID_INPUT, &r, &n, sizeof(RAWINPUTHEADER)) != (UINT)-1);
    say_e("wrong size", GetRawInputData((HRAWINPUT)0x7777, RID_INPUT, &r, &n, 3) != (UINT)-1);
}
T(RegisterTouchWindow) {
    HWND h = top();
    say_e("window", RegisterTouchWindow(h, 0));
    ULONG f = 9;
    say("%d %lu", IsTouchWindow(h, &f), f);
    say_e("no window", RegisterTouchWindow(NULL, 0));
    UnregisterTouchWindow(h);
    say("%d", IsTouchWindow(h, NULL));
    DestroyWindow(h);
}
T(CloseTouchInputHandle) {
    say_e("no such", CloseTouchInputHandle((HTOUCHINPUT)0x7777));
    say_e("nothing", CloseTouchInputHandle(NULL));
}
T(GetPointerType) {
    POINTER_INPUT_TYPE t = 9;
    say_e("no pointer", GetPointerType(0x7777, &t));
    say_e("nowhere", GetPointerType(1, NULL));
}
T(GetLastInputInfo) {
    LASTINPUTINFO i = {sizeof i};
    say("%d", GetLastInputInfo(&i));
    say("not later than now %d", (int)(GetTickCount() - i.dwTime) >= 0);
    i.cbSize = 4;
    say_e("wrong size", GetLastInputInfo(&i));
}
T(GetDoubleClickTime) {
    UINT n = GetDoubleClickTime();
    say("%d", n >= 100 && n <= 5000);
}
