// libs: user32 gdi32
#include "ui.h"

static HMENU menu(void) {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, 10, L"&One\tCtrl+O");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING | MF_CHECKED, 11, L"Two");
    AppendMenuW(m, MF_STRING | MF_GRAYED, 12, L"Three");
    return m;
}
static void say_menu(HMENU m) {
    int n = GetMenuItemCount(m);
    for (int i = 0; i < n; i++) {
        wchar_t t[40] = L"-";
        GetMenuStringW(m, i, t, 40, MF_BYPOSITION);
        say("%d: id %d state %x %ls", i, (int)GetMenuItemID(m, i), GetMenuState(m, i, MF_BYPOSITION), t);
    }
}
T(CreateMenu) {
    HMENU m = CreateMenu();
    say("%d %d", m != NULL, GetMenuItemCount(m));
    DestroyMenu(m);
}
T(CreatePopupMenu) {
    HMENU m = CreatePopupMenu();
    say("%d %d", IsMenu(m), GetMenuItemCount(m));
    DestroyMenu(m);
}
T(DestroyMenu) {
    HMENU m = menu(), s = menu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More");
    say("%d", DestroyMenu(m));
    say("%d %d", IsMenu(m), IsMenu(s));
    say_e("again", DestroyMenu(m));
}
T(IsMenu) {
    HMENU m = menu();
    say("%d %d %d", IsMenu(m), IsMenu(NULL), IsMenu((HMENU)0x7777));
    DestroyMenu(m);
    say_e("gone", IsMenu(m));
}
T(AppendMenuW) {
    HMENU m = menu(), s = CreatePopupMenu();
    say("%d", AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More"));
    say("%d", AppendMenuW(m, MF_OWNERDRAW, 20, L"own"));
    say("%d", AppendMenuW(m, MF_MENUBARBREAK | MF_DISABLED, 21, L"Beside"));
    HBITMAP b = CreateBitmap(4, 4, 1, 1, NULL);
    say("%d", AppendMenuW(m, MF_BITMAP, 22, (LPCWSTR)b));
    say_menu(m);
    say_e("no menu", AppendMenuW(NULL, MF_STRING, 1, L"x"));
    say_e("no such below", AppendMenuW(m, MF_POPUP, 0x7777, L"x"));
    DestroyMenu(m), DeleteObject(b);
}
T(InsertMenuW) {
    HMENU m = menu();
    say("%d", InsertMenuW(m, 11, MF_BYCOMMAND | MF_STRING, 30, L"before two"));
    say("%d", InsertMenuW(m, 0, MF_BYPOSITION | MF_STRING, 31, L"first"));
    say("%d", InsertMenuW(m, (UINT)-1, MF_BYPOSITION | MF_SEPARATOR, 0, NULL));
    say("%d", InsertMenuW(m, 99, MF_BYPOSITION | MF_STRING, 32, L"far"));
    say_e("no such", InsertMenuW(m, 77, MF_BYCOMMAND | MF_STRING, 33, L"lost"));
    say_menu(m);
    DestroyMenu(m);
}
T(InsertMenuItemW) {
    HMENU m = menu();
    MENUITEMINFOW i = {sizeof i, MIIM_STRING | MIIM_ID | MIIM_STATE | MIIM_DATA};
    i.dwTypeData = L"inserted", i.wID = 40, i.fState = MFS_DEFAULT | MFS_CHECKED, i.dwItemData = 77;
    say("%d", InsertMenuItemW(m, 1, TRUE, &i));
    i.fMask = MIIM_FTYPE, i.fType = MFT_SEPARATOR;
    say("%d", InsertMenuItemW(m, 10, FALSE, &i));
    say_menu(m);
    i.cbSize = 7;
    say_e("wrong size", InsertMenuItemW(m, 0, TRUE, &i));
    i.cbSize = sizeof i;
    say_e("no menu", InsertMenuItemW(NULL, 0, TRUE, &i));
    DestroyMenu(m);
}
T(ModifyMenuW) {
    HMENU m = menu();
    say("%d", ModifyMenuW(m, 10, MF_BYCOMMAND | MF_STRING, 50, L"changed"));
    say("%d", ModifyMenuW(m, 1, MF_BYPOSITION | MF_STRING | MF_CHECKED, 51, L"no line now"));
    say_menu(m);
    say_e("no such", ModifyMenuW(m, 10, MF_BYCOMMAND | MF_STRING, 50, L"x"));
    DestroyMenu(m);
}
T(RemoveMenu) {
    HMENU m = menu(), s = menu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More");
    say("%d", RemoveMenu(m, 4, MF_BYPOSITION));
    say("the one below lives %d", IsMenu(s));
    say("%d %d", RemoveMenu(m, 10, MF_BYCOMMAND), GetMenuItemCount(m));
    say_e("again", RemoveMenu(m, 10, MF_BYCOMMAND));
    say_e("no menu", RemoveMenu(NULL, 10, MF_BYCOMMAND));
    DestroyMenu(m), DestroyMenu(s);
}
T(DeleteMenu) {
    HMENU m = menu(), s = menu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More");
    say("%d", DeleteMenu(m, 4, MF_BYPOSITION));
    say("the one below is gone %d", IsMenu(s));
    say_e("no such", DeleteMenu(m, 77, MF_BYCOMMAND));
    DestroyMenu(m);
}
T(GetMenuItemCount) {
    HMENU m = menu();
    say("%d", GetMenuItemCount(m));
    say_e("no menu", GetMenuItemCount(NULL) != -1);
    DestroyMenu(m);
}
T(GetMenuItemID) {
    HMENU m = menu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)CreatePopupMenu(), L"More");
    say("%d %d %d", GetMenuItemID(m, 0), GetMenuItemID(m, 1), GetMenuItemID(m, 2));
    say("one with more %d", GetMenuItemID(m, 4));
    say_e("too far", GetMenuItemID(m, 9) != (UINT)-1);
    DestroyMenu(m);
}
T(GetMenuItemInfoW) {
    HMENU m = menu(), s = CreatePopupMenu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More");
    wchar_t t[20] = L"";
    MENUITEMINFOW i = {sizeof i, MIIM_FTYPE | MIIM_STATE | MIIM_ID | MIIM_SUBMENU | MIIM_STRING | MIIM_DATA};
    i.dwTypeData = t, i.cch = 20;
    say("%d", GetMenuItemInfoW(m, 0, TRUE, &i));
    say("type %x state %x id %u sub %d %ls %u", i.fType, i.fState, i.wID, i.hSubMenu != NULL, t, i.cch);
    i.cch = 4;
    GetMenuItemInfoW(m, 11, FALSE, &i);
    say("type %x state %x id %u %ls %u", i.fType, i.fState, i.wID, t, i.cch);
    i.cch = 3;
    GetMenuItemInfoW(m, 11, FALSE, &i);
    say("cut %ls %u", t, i.cch);
    i.dwTypeData = NULL;
    GetMenuItemInfoW(m, 4, TRUE, &i);
    say("needs %u sub %d", i.cch, i.hSubMenu == s);
    say_e("no such", GetMenuItemInfoW(m, 77, FALSE, &i));
    i.cbSize = 7;
    say_e("wrong size", GetMenuItemInfoW(m, 0, TRUE, &i));
    DestroyMenu(m);
}
T(SetMenuItemInfoW) {
    HMENU m = menu();
    MENUITEMINFOW i = {sizeof i, MIIM_STRING | MIIM_STATE};
    i.dwTypeData = L"other", i.fState = MFS_DISABLED;
    say("%d", SetMenuItemInfoW(m, 10, FALSE, &i));
    i.fMask = MIIM_FTYPE, i.fType = MFT_RADIOCHECK;
    say("%d", SetMenuItemInfoW(m, 11, FALSE, &i));
    i.fMask = MIIM_SUBMENU, i.hSubMenu = CreatePopupMenu();
    say("%d", SetMenuItemInfoW(m, 3, TRUE, &i));
    say_menu(m);
    say_e("no such", SetMenuItemInfoW(m, 77, FALSE, &i));
    DestroyMenu(m);
}
T(GetMenuState) {
    HMENU m = menu(), s = menu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More");
    say("%x %x %x %x", GetMenuState(m, 10, MF_BYCOMMAND), GetMenuState(m, 1, MF_BYPOSITION), GetMenuState(m, 11, MF_BYCOMMAND), GetMenuState(m, 12, MF_BYCOMMAND));
    say("with four below %x", GetMenuState(m, 4, MF_BYPOSITION));
    say_e("no such", GetMenuState(m, 77, MF_BYCOMMAND) != (UINT)-1);
    DestroyMenu(m);
}
T(GetMenuStringW) {
    HMENU m = menu();
    wchar_t t[20] = L"";
    say("%d", GetMenuStringW(m, 10, t, 20, MF_BYCOMMAND));
    say("%ls", t);
    say("%d", GetMenuStringW(m, 10, t, 4, MF_BYCOMMAND));
    say("%ls", t);
    say("length %d", GetMenuStringW(m, 10, NULL, 0, MF_BYCOMMAND));
    say_e("line", GetMenuStringW(m, 1, t, 20, MF_BYPOSITION));
    say_e("no such", GetMenuStringW(m, 77, t, 20, MF_BYCOMMAND));
    DestroyMenu(m);
}
T(GetSubMenu) {
    HMENU m = menu(), s = menu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)s, L"More");
    say("%d", GetSubMenu(m, 4) == s);
    say_e("none", GetSubMenu(m, 0));
    say_e("too far", GetSubMenu(m, 9));
    say_e("no menu", GetSubMenu(NULL, 0));
    DestroyMenu(m);
}
T(GetSystemMenu) {
    HWND h = top();
    HMENU m = GetSystemMenu(h, FALSE);
    say("%d %d", IsMenu(m), GetMenuItemCount(m));
    for (int i = 0; i < GetMenuItemCount(m); i++) say("%x %x", GetMenuItemID(m, i), GetMenuState(m, i, MF_BYPOSITION));
    say("the same %d", GetSystemMenu(h, FALSE) == m);
    AppendMenuW(m, MF_STRING, 0x100, L"ours");
    say("%d", GetMenuItemCount(GetSystemMenu(h, FALSE)));
    say("back %d", GetSystemMenu(h, TRUE) == NULL);
    say("%d", GetMenuItemCount(GetSystemMenu(h, FALSE)));
    HWND p = make(L"pd plain", WS_POPUP, NULL, 0, 0, 5, 5);
    say_e("window without one", GetSystemMenu(p, FALSE));
    say_e("no window", GetSystemMenu(NULL, FALSE));
    DestroyWindow(p), DestroyWindow(h);
}
T(EnableMenuItem) {
    HMENU m = menu();
    say("was %d", EnableMenuItem(m, 10, MF_BYCOMMAND | MF_GRAYED));
    say("was %d", EnableMenuItem(m, 0, MF_BYPOSITION | MF_ENABLED));
    say("was %d", EnableMenuItem(m, 12, MF_BYCOMMAND | MF_DISABLED));
    say("%x", GetMenuState(m, 12, MF_BYCOMMAND));
    say_e("no such", EnableMenuItem(m, 77, MF_BYCOMMAND) != -1);
    HWND h = top();
    EnableMenuItem(GetSystemMenu(h, FALSE), SC_CLOSE, MF_BYCOMMAND | MF_GRAYED);
    say("no cross %x", GetMenuState(GetSystemMenu(h, FALSE), SC_CLOSE, MF_BYCOMMAND));
    DestroyWindow(h), DestroyMenu(m);
}
T(CheckMenuItem) {
    HMENU m = menu();
    say("was %ld", CheckMenuItem(m, 10, MF_BYCOMMAND | MF_CHECKED));
    say("was %ld", CheckMenuItem(m, 10, MF_BYCOMMAND | MF_UNCHECKED));
    say("was %ld", CheckMenuItem(m, 2, MF_BYPOSITION | MF_UNCHECKED));
    say_e("no such", CheckMenuItem(m, 77, MF_BYCOMMAND) != (DWORD)-1);
    CheckMenuRadioItem(m, 10, 12, 11, MF_BYCOMMAND);
    say_menu(m);
    DestroyMenu(m);
}
T(SetMenuDefaultItem) {
    HMENU m = menu();
    say("none %d", GetMenuDefaultItem(m, FALSE, 0));
    say("%d", SetMenuDefaultItem(m, 11, FALSE));
    say("%d %d", GetMenuDefaultItem(m, FALSE, 0), GetMenuDefaultItem(m, TRUE, 0));
    say("%d", SetMenuDefaultItem(m, 0, TRUE));
    say("%d", GetMenuDefaultItem(m, FALSE, 0));
    say_e("no such", SetMenuDefaultItem(m, 77, FALSE));
    say("away %d", SetMenuDefaultItem(m, (UINT)-1, FALSE));
    say("%d", GetMenuDefaultItem(m, FALSE, 0));
    DestroyMenu(m);
}
T(SetMenu) {
    HWND h = top(), c = child(h);
    HMENU m = CreateMenu();
    AppendMenuW(m, MF_POPUP, (UINT_PTR)menu(), L"&File");
    RECT a, b;
    GetClientRect(h, &a);
    say("%d", SetMenu(h, m));
    GetClientRect(h, &b);
    say("smaller by %ld", a.bottom - b.bottom);
    say("%d", SetMenu(h, NULL));
    GetClientRect(h, &b);
    say("back %ld lives %d", a.bottom - b.bottom, IsMenu(m));
    say_e("child", SetMenu(c, m));
    say_e("no window", SetMenu(NULL, m));
    say_e("no menu", SetMenu(h, (HMENU)0x7777));
    SetMenu(h, m);
    DestroyWindow(h);
    say("gone with the window %d", IsMenu(m));
}
T(GetMenu) {
    HWND h = top(), c = child(h);
    HMENU m = CreateMenu();
    say_e("none", GetMenu(h));
    SetMenu(h, m);
    say("%d", GetMenu(h) == m);
    say_e("no window", GetMenu(NULL));
    DestroyWindow(h);
}
T(DrawMenuBar) {
    HWND h = top();
    HMENU m = CreateMenu();
    SetMenu(h, m);
    AppendMenuW(m, MF_STRING, 5, L"Later");
    say("%d", DrawMenuBar(h));
    say_e("no window", DrawMenuBar(NULL));
    MENUBARINFO i = {sizeof i};
    say("%d", GetMenuBarInfo(h, OBJID_MENU, 0, &i));
    say("%ld high menu %d", i.rcBar.bottom - i.rcBar.top, i.hMenu == m);
    DestroyWindow(h);
}

static void resources(void) {
#pragma pack(push, 2)
    static const struct { WORD version, offset; WORD pop; wchar_t t1[5]; WORD f2, id2; wchar_t t2[5]; WORD f3, id3; wchar_t t3[1]; WORD f4, id4; wchar_t t4[5]; WORD f5, id5; wchar_t t5[5]; } b =
        {0, 0, MF_POPUP, L"&Top", MF_CHECKED, 71, L"One.", 0, 0, L"", MF_END | MF_GRAYED, 72, L"Two.", MF_END, 73, L"Last"};
    static const struct { WORD flags, key, id, pad; } k[] = {{FVIRTKEY | FCONTROL, 'S', 81, 0}, {FVIRTKEY | 0x80, VK_F5, 82, 0}};
#pragma pack(pop)
    struct resource r[] = {{(LPCWSTR)RT_MENU, 5, &b, sizeof b}, {(LPCWSTR)RT_ACCELERATOR, 6, k, sizeof k}};
    add_resources(r, 2);
}
T(LoadMenuW) {
    resources();
    HMENU m = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(5));
    say("%d", m != NULL);
    say_menu(m), say_menu(GetSubMenu(m, 0));
    say_e("no such", LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(9)));
    DestroyMenu(m);
}

static LRESULT CALLBACK track_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_ENTERMENULOOP || m == WM_INITMENU || m == WM_INITMENUPOPUP || m == WM_EXITMENULOOP || m == WM_UNINITMENUPOPUP) say("%x %d", m, m == WM_ENTERMENULOOP || m == WM_EXITMENULOOP ? (int)w : HIWORD(l));
    if (m == WM_MENUSELECT) say("select %d %x", LOWORD(w), HIWORD(w));
    if (m == WM_COMMAND) say("command %d", (int)w);
    if (m == WM_ENTERIDLE) {
        static int step;
        say("idle %d", (int)w);
        static const WPARAM keys[] = {VK_DOWN, VK_DOWN, VK_RETURN};
        PostMessageW(h, WM_KEYDOWN, keys[step++ % 3], 1);
    }
    return DefWindowProcW(h, m, w, l);
}
T(TrackPopupMenu) {
    HWND h = top();
    HMENU m = menu();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)track_proc);
    ShowWindow(h, SW_SHOW);
    pump();
    say("%d", TrackPopupMenu(m, TPM_LEFTALIGN, 200, 200, 0, h, NULL));
    pump();
    say("chosen %d", TrackPopupMenu(m, TPM_RETURNCMD, 200, 200, 0, h, NULL));
    pump();
    say_e("no window", TrackPopupMenu(m, 0, 0, 0, 0, NULL, NULL));
    say_e("no menu", TrackPopupMenu(NULL, 0, 0, 0, 0, h, NULL));
    DestroyMenu(m), DestroyWindow(h);
}
static void CALLBACK end_menu(HWND h, UINT m, UINT_PTR id, DWORD t) {
    KillTimer(h, id);
    GUITHREADINFO i = {sizeof i};
    GetGUIThreadInfo(GetCurrentThreadId(), &i);
    say("open %d owner %d window %d", (i.flags & GUI_POPUPMENUMODE) != 0, i.hwndMenuOwner == h, FindWindowW(L"#32768", NULL) != NULL);
    say("%d", EndMenu());
}
T(TrackPopupMenuEx) {
    HWND h = top();
    HMENU m = menu();
    ShowWindow(h, SW_SHOW);
    pump();
    SetTimer(h, 1, 50, end_menu);
    say_e("closed", TrackPopupMenuEx(m, TPM_RETURNCMD | TPM_NONOTIFY, 200, 200, h, NULL));
    TPMPARAMS p = {3};
    say_e("wrong size", TrackPopupMenuEx(m, 0, 0, 0, h, &p));
    say_e("strange flags", TrackPopupMenuEx(m, 0x800000, 0, 0, h, NULL));
    DestroyMenu(m), DestroyWindow(h);
}

T(CreateAcceleratorTableW) {
    ACCEL a[] = {{FVIRTKEY | FCONTROL, 'S', 1}, {0, 'x', 2}, {FVIRTKEY | FSHIFT | FALT, VK_F1, 3}}, got[5];
    HACCEL k = CreateAcceleratorTableW(a, 3);
    say("%d %d", k != NULL, CopyAcceleratorTableW(k, NULL, 0));
    int n = CopyAcceleratorTableW(k, got, 5);
    for (int i = 0; i < n; i++) say("%x %x %d", got[i].fVirt, got[i].key, got[i].cmd);
    say_e("none", CreateAcceleratorTableW(a, 0));
    DestroyAcceleratorTable(k);
}
T(DestroyAcceleratorTable) {
    ACCEL a = {FVIRTKEY, 'S', 1};
    HACCEL k = CreateAcceleratorTableW(&a, 1);
    say("%d", DestroyAcceleratorTable(k));
    say_e("again", DestroyAcceleratorTable(k));
}
static LRESULT CALLBACK command_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND || m == WM_SYSCOMMAND) say("%x %x %d", m, (int)w, (int)l);
    if (m == WM_INITMENU || m == WM_INITMENUPOPUP) say("%x", m);
    return m == WM_SYSCOMMAND ? 0 : DefWindowProcW(h, m, w, l);
}
T(TranslateAcceleratorW) {
    HWND h = top();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)command_proc);
    ACCEL a[] = {{FVIRTKEY | FCONTROL, 'S', 100}, {FVIRTKEY, VK_F5, 101}, {0, 'x', 102}, {FVIRTKEY | FSHIFT | FCONTROL, 'S', 103}, {FVIRTKEY, VK_F6, SC_MINIMIZE}, {FVIRTKEY, VK_F7, 11}, {FVIRTKEY, VK_F8, 12}};
    HACCEL k = CreateAcceleratorTableW(a, 7);
    BYTE s[256] = {0};
    MSG m = {h, WM_KEYDOWN, VK_F5, 1};
    say("%d", TranslateAcceleratorW(h, k, &m));
    m.wParam = 'S';
    say("without CTRL %d", TranslateAcceleratorW(h, k, &m));
    s[VK_CONTROL] = 0x80;
    SetKeyboardState(s);
    say("%d", TranslateAcceleratorW(h, k, &m));
    s[VK_SHIFT] = 0x80;
    SetKeyboardState(s);
    say("%d", TranslateAcceleratorW(h, k, &m));
    memset(s, 0, 256);
    SetKeyboardState(s);
    m.message = WM_CHAR, m.wParam = 'x';
    say("character %d", TranslateAcceleratorW(h, k, &m));
    m.message = WM_KEYUP, m.wParam = VK_F5;
    say("up %d", TranslateAcceleratorW(h, k, &m));
    HMENU bar = CreateMenu();
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)menu(), L"File");
    SetMenu(h, bar);
    m.message = WM_KEYDOWN, m.wParam = VK_F7;
    say("in the menu %d", TranslateAcceleratorW(h, k, &m));
    m.wParam = VK_F8;
    say("gray there %d", TranslateAcceleratorW(h, k, &m));
    m.wParam = VK_F6;
    GetSystemMenu(h, FALSE);
    say("system menu %d", TranslateAcceleratorW(h, k, &m));
    say_e("no window", TranslateAcceleratorW(NULL, k, &m));
    say_e("no table", TranslateAcceleratorW(h, NULL, &m));
    DestroyAcceleratorTable(k), DestroyWindow(h);
}
