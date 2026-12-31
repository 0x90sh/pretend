// libs: user32 gdi32 imm32
#include "api.h"
#include "base/wide.h"
#include <ddeml.h>
#include <imm.h>

static void items(HMENU m) {
    for (int i = 0; i < GetMenuItemCount(m); i++) {
        char text[40] = "";
        MENUITEMINFOA g = {sizeof g, MIIM_FTYPE | MIIM_STATE | MIIM_ID | MIIM_STRING | MIIM_DATA | MIIM_SUBMENU};
        g.dwTypeData = text, g.cch = sizeof text;
        GetMenuItemInfoA(m, i, TRUE, &g);
        say("  %d: \"%s\" id %u type %x state %x data %d more %d", i, text, g.wID, g.fType, g.fState, (int)g.dwItemData, g.hSubMenu != NULL);
    }
}
T(InsertMenuItemA) {
    HMENU m = CreatePopupMenu(), more = CreatePopupMenu();
    MENUITEMINFOA i = {sizeof i, MIIM_STRING | MIIM_ID | MIIM_DATA};
    i.wID = 10, i.dwTypeData = "First\tCtrl+F", i.dwItemData = 5;
    say_e("into an empty one", InsertMenuItemA(m, 0, TRUE, &i));
    i.wID = 11, i.dwTypeData = "Zero", i.fMask |= MIIM_STATE, i.fState = MFS_CHECKED | MFS_GRAYED;
    say_e("in front", InsertMenuItemA(m, 0, TRUE, &i));
    i.wID = 12, i.fMask = MIIM_FTYPE, i.fType = MFT_SEPARATOR;
    say_e("a line before 10", InsertMenuItemA(m, 10, FALSE, &i));
    i.fMask = MIIM_STRING | MIIM_SUBMENU, i.dwTypeData = "More", i.hSubMenu = more;
    say_e("far behind the end", InsertMenuItemA(m, 99, TRUE, &i));
    items(m);
    say_e("before one that is not there", InsertMenuItemA(m, 77, FALSE, &i));
    say("%d of them", GetMenuItemCount(m));
    i.cbSize = 5;
    say_e("wrong size", InsertMenuItemA(m, 0, TRUE, &i));
    i.cbSize = sizeof i, i.fMask = MIIM_TYPE | MIIM_STRING;
    say_e("both ways at once", InsertMenuItemA(m, 0, TRUE, &i));
    i.fMask = MIIM_ID;
    say_e("no menu", InsertMenuItemA(NULL, 0, TRUE, &i));
    DestroyMenu(m);
}
T(GetKeyNameTextA) {
    char b[40] = "-";
    int n = GetKeyNameTextA(0x3b << 16, b, 40);
    say("%d %s", n, b);
    n = GetKeyNameTextA(0x58 << 16, b, 40);
    say("%d %s", n, b);
    n = GetKeyNameTextA(0x58 << 16, b, 3);
    say("little room %d %s", n, b);
    n = GetKeyNameTextA(0x1c << 16, b, 40);
    say("enter %d", n > 0 && n == (int)strlen(b));
    char other[40];
    int left = GetKeyNameTextA(0x1d << 16, b, 40), right = GetKeyNameTextA(0x1d << 16 | 1 << 24, other, 40);
    say("left and right control differ %d", left && right && strcmp(b, other));
    right = GetKeyNameTextA(0x1d << 16 | 1 << 24 | 1 << 25, other, 40);
    say("not when they shall not %d", right && !strcmp(b, other));
    strcpy(b, "-");
    say_e("no such key", GetKeyNameTextA(0x70 << 16, b, 40));
    say_a("text", b);
    say_e("no room", GetKeyNameTextA(0x3b << 16, b, 0));
}
T(GetPointerDevices) {
    UINT32 n = 77, m;
    BOOL ok = GetPointerDevices(&n, NULL);
    say("%d, a number %d", ok, n < 77);
    POINTER_DEVICE_INFO *all = calloc(n + 1, sizeof *all);
    m = n;
    ok = GetPointerDevices(&m, all);
    int right = 0;
    for (UINT32 i = 0; i < m; i++) right += all[i].device != NULL && all[i].pointerDeviceType >= POINTER_DEVICE_TYPE_INTEGRATED_PEN && all[i].pointerDeviceType <= POINTER_DEVICE_TYPE_TOUCH_PAD;
    say("%d, as many %d, all right %d", ok || !n, m == n, right == (int)m);
    free(all);
    say_e("no count", GetPointerDevices(NULL, NULL));
}
static HDDEDATA CALLBACK nobody(UINT type, UINT format, HCONV c, HSZ a, HSZ b, HDDEDATA d, ULONG_PTR x, ULONG_PTR y) {
    return NULL;
}
T(DdeGetData) {
    DWORD id = 0;
    BYTE b[20];
    say("%u", DdeInitializeA(&id, nobody, APPCMD_CLIENTONLY | CBF_SKIP_ALLNOTIFICATIONS, 0));
    HSZ item = DdeCreateStringHandleA(id, "item", CP_WINANSI);
    HDDEDATA d = DdeCreateDataHandle(id, (BYTE *)"0123456789", 11, 0, item, CF_TEXT, 0);
    say("how long %lu", DdeGetData(d, NULL, 0, 0));
    memset(b, 0xcc, sizeof b);
    say("all %lu", DdeGetData(d, b, sizeof b, 0)), say_bytes("bytes", b, 13);
    memset(b, 0xcc, sizeof b);
    say("three from the fifth on %lu", DdeGetData(d, b, 3, 4)), say_bytes("bytes", b, 5);
    memset(b, 0xcc, sizeof b);
    say("over the end %lu", DdeGetData(d, b, 5, 9)), say_bytes("bytes", b, 5);
    say("behind the end %lu", DdeGetData(d, b, 5, 50));
    say("error %x", DdeGetLastError(id));
    say("NULL %lu", DdeGetData(NULL, b, 5, 0));
    say("error %x", DdeGetLastError(id));
    DdeFreeDataHandle(d);
    say("freed %lu", DdeGetData(d, b, 5, 0));
    say("error %x", DdeGetLastError(id));
    DdeFreeStringHandle(id, item);
    say("%d", DdeUninitialize(id));
}
static HIMC typing(HWND *a) {
    *a = CreateWindowExA(0, "EDIT", "", 0, 0, 0, 100, 50, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HIMC c = ImmGetContext(*a);
    say("a context %d", c != NULL);
    return c;
}
T(ImmSetCompositionFontW) {
    HWND a;
    HIMC c = typing(&a);
    LOGFONTW f = {-20, 0, 0, 0, FW_BOLD}, g = {0};
    wcscpy(f.lfFaceName, L"R\xe4 face");
    say_e("set", ImmSetCompositionFontW(c, &f));
    BOOL ok = ImmGetCompositionFontW(c, &g);
    say("%d, %ld %ld", ok, g.lfHeight, g.lfWeight), say_w("face", g.lfFaceName);

    say_e("no context", ImmSetCompositionFontW(NULL, &f));
    ImmReleaseContext(a, c);
    DestroyWindow(a);
    c = ImmCreateContext();
    say_e("its own", ImmSetCompositionFontW(c, &f));
    ImmDestroyContext(c);
    say_e("destroyed", ImmSetCompositionFontW(c, &f));
}
T(ImmSetCompositionFontA) {
    HWND a;
    HIMC c = typing(&a);
    LOGFONTA f = {18, 0, 0, 0, FW_LIGHT, TRUE}, g = {0};
    LOGFONTW w = {0};
    strcpy(f.lfFaceName, "Some face");
    say_e("set", ImmSetCompositionFontA(c, &f));
    BOOL ok = ImmGetCompositionFontA(c, &g);
    say("%d, %ld %ld %d %s", ok, g.lfHeight, g.lfWeight, g.lfItalic, g.lfFaceName);
    ok = ImmGetCompositionFontW(c, &w);
    say("%d, %ld", ok, w.lfHeight), say_w("face", w.lfFaceName);
    say_e("no context", ImmSetCompositionFontA(NULL, &f));
    ImmReleaseContext(a, c);
    DestroyWindow(a);
}
