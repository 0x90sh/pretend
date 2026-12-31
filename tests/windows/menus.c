// libs: user32
// quiet
#include <windows.h>
#include <stdio.h>

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND) printf("  command %d from %d\n", LOWORD(w), HIWORD(w));
    return DefWindowProcW(h, m, w, l);
}
static void show(HMENU m, int deep) {
    int n = GetMenuItemCount(m);
    for (int i = 0; i < n; i++) {
        wchar_t t[40] = L"";
        MENUITEMINFOW f = {sizeof f, MIIM_FTYPE | MIIM_STATE | MIIM_ID | MIIM_SUBMENU | MIIM_STRING | MIIM_DATA};
        f.dwTypeData = t, f.cch = 40;
        int r = GetMenuItemInfoW(m, i, TRUE, &f);
        printf("%*s%d: %d type %x state %x id %d data %d '%ls'\n", deep * 2, "", i, r, f.fType, f.fState, f.hSubMenu ? -1 : (int)f.wID, (int)f.dwItemData, t);
        if (f.hSubMenu) show(f.hSubMenu, deep + 1);
    }
}

int main(void) {
    HMENU bar = CreateMenu(), file = CreatePopupMenu(), more = CreatePopupMenu();
    printf("append %d", AppendMenuW(file, MF_STRING, 10, L"&Open\tCtrl+O"));
    printf(" %d", AppendMenuW(file, MF_SEPARATOR, 0, 0));
    printf(" %d", AppendMenuW(file, MF_STRING | MF_GRAYED, 11, L"&Save"));
    printf(" %d", AppendMenuW(file, MF_POPUP, (UINT_PTR)more, L"More"));
    printf(" %d", AppendMenuW(more, MF_STRING, 20, L"deep"));
    printf(" %d\n", AppendMenuW(bar, MF_POPUP, (UINT_PTR)file, L"&File"));
    MENUITEMINFOW f = {sizeof f, MIIM_ID | MIIM_STRING | MIIM_DATA | MIIM_STATE};
    f.wID = 12, f.dwTypeData = L"Inserted", f.dwItemData = 777, f.fState = MFS_CHECKED;
    printf("insert %d\n", InsertMenuItemW(file, 1, TRUE, &f));
    show(bar, 0);
    printf("enable %d", EnableMenuItem(bar, 11, MF_ENABLED));
    printf(" none %d", EnableMenuItem(bar, 99, MF_ENABLED));
    printf(" check %d", (int)CheckMenuItem(file, 0, MF_BYPOSITION | MF_CHECKED));
    printf(" state %x", GetMenuState(bar, 11, MF_BYCOMMAND));
    printf(" %x\n", GetMenuState(file, 0, MF_BYPOSITION));
    wchar_t t[40];
    int n = GetMenuStringW(file, 10, t, 40, MF_BYCOMMAND);
    printf("string %d '%ls' id %d sub %d %d\n", n, t, GetMenuItemID(file, 0), GetSubMenu(bar, 0) == file, GetSubMenu(file, 0) == 0);
    printf("modify %d", ModifyMenuW(file, 10, MF_BYCOMMAND | MF_STRING, 13, L"New name"));
    printf(" remove %d", RemoveMenu(file, 11, MF_BYCOMMAND));
    printf(" delete %d", DeleteMenu(bar, 99, MF_BYCOMMAND));
    printf(" error %lu\n", GetLastError());
    show(bar, 0);

    WNDCLASSW c = {0, proc, 0, 0, GetModuleHandleW(0), 0, 0, 0, 0, L"pd menus"};
    RegisterClassW(&c);
    HWND h = CreateWindowExW(0, L"pd menus", L"menus", WS_OVERLAPPEDWINDOW, -3000, -3000, 300, 200, 0, bar, 0, 0);
    RECT r;
    GetClientRect(h, &r);
    printf("window %d menu %d client %ld\n", h != 0, GetMenu(h) == bar, r.right);
    HMENU sys = GetSystemMenu(h, FALSE);
    printf("system %d close %d\n", IsMenu(sys), GetMenuState(sys, SC_CLOSE, MF_BYCOMMAND) != (UINT)-1);
    ACCEL k[] = {{FVIRTKEY, VK_F5, 50}, {FVIRTKEY | FCONTROL, 'O', 10}, {0, 'x', 51}}, back[4];
    HACCEL table = CreateAcceleratorTableW(k, 3);
    printf("keys %d", CopyAcceleratorTableW(table, 0, 0));
    n = CopyAcceleratorTableW(table, back, 4);
    printf(" %d %d %d\n", n, back[1].key, back[2].cmd);
    MSG a = {h, WM_KEYDOWN, VK_F5, 1}, b = {h, WM_KEYDOWN, 'O', 1}, d = {h, WM_CHAR, 'x', 1};
    printf("translate %d", TranslateAcceleratorW(h, table, &a));
    printf(" %d", TranslateAcceleratorW(h, table, &b));
    printf(" %d\n", TranslateAcceleratorW(h, table, &d));
    printf("destroy %d", DestroyAcceleratorTable(table));
    printf(" %d", DestroyWindow(h));
    printf(" menu %d %d\n", IsMenu(bar), IsMenu(file));
    return 0;
}
