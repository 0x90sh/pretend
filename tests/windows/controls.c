// libs: user32 comctl32 gdi32
// quiet
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>

static HWND top, edit;
static WNDPROC before;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND) printf("  command %d code %d\n", LOWORD(w), HIWORD(w));
    if (m == WM_NOTIFY) return 0;
    return DefWindowProcA(h, m, w, l);
}
static LRESULT CALLBACK upper(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_CHAR && w == '-') return 0;
    return CallWindowProcA(before, h, m, m == WM_CHAR && w >= 'a' && w <= 'z' ? w - 32 : w, l);
}
static LRESULT CALLBACK sub(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR data) {
    if (m == WM_USER + 100) return id * 10 + data;
    return DefSubclassProc(h, m, w, l);
}
static HWND make(const char *kind, const char *text, DWORD style, int id) {
    HWND h = CreateWindowExA(0, kind, text, WS_CHILD | WS_VISIBLE | style, 10, 20 * id, 120, 60, top, (HMENU)(size_t)id, 0, 0);
    if (!h) printf("no %s error %lu\n", kind, GetLastError());
    return h;
}
static void type(HWND h, const char *s) { while (*s) SendMessageA(h, WM_CHAR, *s++, 1); }

int main(void) {
    char t[100] = "";
    WNDCLASSA c = {0, proc, 0, 0, GetModuleHandleA(0), 0, 0, 0, 0, "pd controls"};
    RegisterClassA(&c);
    INITCOMMONCONTROLSEX x = {sizeof x, ICC_WIN95_CLASSES};
    printf("common %d\n", InitCommonControlsEx(&x));
    top = CreateWindowExA(0, "pd controls", "controls", WS_OVERLAPPEDWINDOW, -3000, -3000, 400, 400, 0, 0, 0, 0);

    edit = make("EDIT", "start", ES_AUTOHSCROLL, 1);
    before = (WNDPROC)SetWindowLongPtrA(edit, GWLP_WNDPROC, (LONG_PTR)upper);
    SendMessageA(edit, EM_SETSEL, 5, 5);
    type(edit, " a-b\bc");
    GetWindowTextA(edit, t, 100);
    printf("edit '%s' %d modified %d\n", t, GetWindowTextLengthA(edit), (int)SendMessageA(edit, EM_GETMODIFY, 0, 0));
    SendMessageA(edit, EM_SETSEL, 0, 5);
    SendMessageA(edit, EM_REPLACESEL, TRUE, (LPARAM)"end");
    GetWindowTextA(edit, t, 100);
    DWORD a, b;
    SendMessageA(edit, EM_GETSEL, (WPARAM)&a, (LPARAM)&b);
    printf("edit '%s' %lu %lu undo %d\n", t, a, b, (int)SendMessageA(edit, EM_CANUNDO, 0, 0));
    printf("subclass %d", SetWindowSubclass(edit, sub, 3, 4));
    printf(" %d", (int)SendMessageA(edit, WM_USER + 100, 0, 0));
    printf(" %d\n", RemoveWindowSubclass(edit, sub, 3));
    HWND many = make("EDIT", "one\r\ntwo\r\nthree", ES_MULTILINE | ES_AUTOVSCROLL, 2);
    printf("lines %d", (int)SendMessageA(many, EM_GETLINECOUNT, 0, 0));
    *(WORD *)t = 100;
    int n = (int)SendMessageA(many, EM_GETLINE, 1, (LPARAM)t);
    printf(" second %d '%.*s' at %d\n", n, n, t, (int)SendMessageA(many, EM_LINEINDEX, 2, 0));

    HWND box = make("BUTTON", "&check", BS_AUTOCHECKBOX, 3), r1 = make("BUTTON", "a", BS_AUTORADIOBUTTON | WS_GROUP, 4), r2 = make("BUTTON", "b", BS_AUTORADIOBUTTON, 5);
    SendMessageA(box, BM_CLICK, 0, 0);
    SendMessageA(r1, BM_CLICK, 0, 0);
    SendMessageA(r2, BM_CLICK, 0, 0);
    printf("checks %d", (int)SendMessageA(box, BM_GETCHECK, 0, 0));
    printf(" %d", IsDlgButtonChecked(top, 4));
    printf(" %d\n", IsDlgButtonChecked(top, 5));

    HWND list = make("LISTBOX", "", LBS_NOTIFY | LBS_SORT, 6);
    SendMessageA(list, LB_ADDSTRING, 0, (LPARAM)"pear");
    SendMessageA(list, LB_ADDSTRING, 0, (LPARAM)"apple");
    printf("list at %d", (int)SendMessageA(list, LB_ADDSTRING, 0, (LPARAM)"fig"));
    SendMessageA(list, LB_SETCURSEL, 2, 0);
    SendMessageA(list, LB_GETTEXT, 2, (LPARAM)t);
    printf(" count %d", (int)SendMessageA(list, LB_GETCOUNT, 0, 0));
    printf(" current %d '%s'", (int)SendMessageA(list, LB_GETCURSEL, 0, 0), t);
    printf(" find %d\n", (int)SendMessageA(list, LB_FINDSTRING, -1, (LPARAM)"fi"));
    HWND combo = make("COMBOBOX", "", CBS_DROPDOWN, 7);
    SendMessageA(combo, CB_ADDSTRING, 0, (LPARAM)"first");
    SendMessageA(combo, CB_ADDSTRING, 0, (LPARAM)"second");
    SendMessageA(combo, CB_SETCURSEL, 1, 0);
    GetWindowTextA(combo, t, 100);
    printf("combo %d '%s'\n", (int)SendMessageA(combo, CB_GETCOUNT, 0, 0), t);
    HWND scroll = make("SCROLLBAR", "", SBS_VERT, 8);
    SCROLLINFO s = {sizeof s, SIF_ALL, 0, 99, 10, 30}, g = {sizeof g, SIF_ALL};
    SetScrollInfo(scroll, SB_CTL, &s, TRUE);
    GetScrollInfo(scroll, SB_CTL, &g);
    printf("scroll %d %d %u %d\n", g.nMin, g.nMax, g.nPage, g.nPos);
    HWND word = make("STATIC", "words", SS_CENTER, 9);
    SetWindowTextA(word, "other words");
    n = GetWindowTextA(word, t, 100);
    printf("static %d '%s'\n", n, t);

    HWND bar = make(PROGRESS_CLASSA, "", 0, 10);
    SendMessageA(bar, PBM_SETRANGE32, 0, 500);
    SendMessageA(bar, PBM_SETPOS, 123, 0);
    printf("progress %d\n", (int)SendMessageA(bar, PBM_GETPOS, 0, 0));
    HWND view = make(WC_LISTVIEWA, "", LVS_REPORT, 11);
    LVCOLUMNA col = {LVCF_TEXT | LVCF_WIDTH, 0, 80, "head"};
    LVITEMA it = {LVIF_TEXT, 0, 0, 0, 0, "row"};
    SendMessageA(view, LVM_INSERTCOLUMNA, 0, (LPARAM)&col);
    SendMessageA(view, LVM_INSERTITEMA, 0, (LPARAM)&it);
    it.iItem = 1, it.pszText = "row two";
    SendMessageA(view, LVM_INSERTITEMA, 0, (LPARAM)&it);
    LVITEMA back = {0};
    back.pszText = t, back.cchTextMax = 100;
    SendMessageA(view, LVM_GETITEMTEXTA, 1, (LPARAM)&back);
    printf("view %d '%s'\n", (int)SendMessageA(view, LVM_GETITEMCOUNT, 0, 0), t);
    HWND tree = make(WC_TREEVIEWA, "", TVS_HASLINES, 12);
    TVINSERTSTRUCTA in = {TVI_ROOT, TVI_LAST, {TVIF_TEXT, 0, 0, 0, "root"}};
    in.hParent = (HTREEITEM)SendMessageA(tree, TVM_INSERTITEMA, 0, (LPARAM)&in);
    SendMessageA(tree, TVM_INSERTITEMA, 0, (LPARAM)&in);
    printf("tree %d\n", (int)SendMessageA(tree, TVM_GETCOUNT, 0, 0));

    ShowWindow(top, SW_SHOWNOACTIVATE);
    UpdateWindow(top);
    HDC dc = GetDC(top);
    SIZE size = {0};
    TEXTMETRICA tm = {0};
    printf("extent %d", GetTextExtentPoint32A(dc, "some words", 10, &size));
    printf(" %d\n", size.cx > 20 && size.cy > 5);
    printf("metrics %d", GetTextMetricsA(dc, &tm));
    printf(" %d\n", tm.tmHeight > 5 && tm.tmAveCharWidth > 2);
    printf("text %d", TextOutA(dc, 0, 0, "words", 5));
    printf(" release %d\n", ReleaseDC(top, dc));
    printf("destroy %d\n", DestroyWindow(top));
    return 0;
}
