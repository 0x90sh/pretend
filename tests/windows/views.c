// libs: user32 comctl32
// act: look
// act: tool 7 201
// act: choose 3 1
// act: close
// says: Views 0 "Views" focus front menu [0 "&File" [100 "&New\tCtrl+N", -101 "&Old", +102 "&Same", -0 ""]]
// says:   SysTabControl32 2 "" ["First", "Second"] chosen [1]
// says:   SysListView32 3 "" ["one\tfile 1\t10", "two\tfile 2\t20", "three\tfile 3\t30"] chosen [2]
// says:     SysHeader32 0 ""
// says:   SysTreeView32 4 "" ["root", "  left", "    deep", "  right"] chosen [3]
// says:   msctls_statusbar32 5 "Ready" ["Ready", "Ln 1"] chosen []
// says:   msctls_trackbar32 6 "" stands at 42, from 0 to 100
// says:   ToolbarWindow32 7 "" menu [200 "Open", +201 "Bold"]
// says:   msctls_progress32 8 "" stands at 30, from 0 to 100
// says:   Edit 9 "line one\r\nline two"
// says: tooltips_class32 0 "" hidden
// says: tooltips_class32 0 "" hidden
// says: tool 201
// says: item 0
// says: item 1
// says: end
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>

static HWND make(HWND h, const char *class, DWORD style, int id, int y) {
    return CreateWindowA(class, "", WS_CHILD | WS_VISIBLE | style, 0, y, 600, 80, h, (HMENU)(INT_PTR)id, 0, 0);
}
static void fill(HWND h) {
    HWND t = make(h, WC_TABCONTROLA, 0, 2, 0);
    TCITEMA ti = {TCIF_TEXT};
    ti.pszText = "First", SendMessageA(t, TCM_INSERTITEMA, 0, (LPARAM)&ti);
    ti.pszText = "Second", SendMessageA(t, TCM_INSERTITEMA, 1, (LPARAM)&ti);
    SendMessageA(t, TCM_SETCURSEL, 1, 0);

    HWND l = make(h, WC_LISTVIEWA, LVS_REPORT | LVS_SHOWSELALWAYS, 3, 80);
    const char *heads[] = {"Name", "File", "Size"}, *names[] = {"one", "two", "three"};
    for (int i = 0; i < 3; i++) {
        LVCOLUMNA c = {LVCF_TEXT | LVCF_WIDTH, 0, 100, (char *)heads[i]};
        SendMessageA(l, LVM_INSERTCOLUMNA, i, (LPARAM)&c);
    }
    for (int i = 0; i < 3; i++) {
        char b[20];
        LVITEMA it = {LVIF_TEXT, i, 0};
        it.pszText = (char *)names[i], SendMessageA(l, LVM_INSERTITEMA, 0, (LPARAM)&it);
        sprintf(b, "file %d", i + 1), it.iSubItem = 1, it.pszText = b, SendMessageA(l, LVM_SETITEMA, 0, (LPARAM)&it);
        sprintf(b, "%d", i * 10 + 10), it.iSubItem = 2, SendMessageA(l, LVM_SETITEMA, 0, (LPARAM)&it);
    }
    LVITEMA s = {0};
    s.state = s.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
    SendMessageA(l, LVM_SETITEMSTATE, 2, (LPARAM)&s);

    HWND v = make(h, WC_TREEVIEWA, TVS_HASLINES, 4, 160);
    TVINSERTSTRUCTA n = {0};
    n.hInsertAfter = TVI_LAST, n.item.mask = TVIF_TEXT;
    n.item.pszText = "root";
    HTREEITEM root = n.hParent = (HTREEITEM)SendMessageA(v, TVM_INSERTITEMA, 0, (LPARAM)&n);
    n.item.pszText = "left", n.hParent = (HTREEITEM)SendMessageA(v, TVM_INSERTITEMA, 0, (LPARAM)&n);
    n.item.pszText = "deep", SendMessageA(v, TVM_INSERTITEMA, 0, (LPARAM)&n);
    n.item.pszText = "right", n.hParent = root;
    SendMessageA(v, TVM_SELECTITEM, TVGN_CARET, SendMessageA(v, TVM_INSERTITEMA, 0, (LPARAM)&n));

    HWND b = make(h, STATUSCLASSNAMEA, 0, 5, 0);
    int parts[] = {200, -1};
    SendMessageA(b, SB_SETPARTS, 2, (LPARAM)parts);
    SendMessageA(b, SB_SETTEXTA, 0, (LPARAM) "Ready");
    SendMessageA(b, SB_SETTEXTA, 1, (LPARAM) "Ln 1");

    SendMessageA(make(h, TRACKBAR_CLASSA, 0, 6, 240), TBM_SETPOS, 1, 42);

    HWND o = make(h, TOOLBARCLASSNAMEA, CCS_NORESIZE, 7, 320);
    TBBUTTON x[4] = {{I_IMAGENONE, 200, TBSTATE_ENABLED, BTNS_BUTTON}, {0, 0, 0, BTNS_SEP}, {I_IMAGENONE, 201, TBSTATE_ENABLED | TBSTATE_CHECKED, BTNS_CHECK},
                     {I_IMAGENONE, 202, TBSTATE_HIDDEN, BTNS_BUTTON}};
    x[0].iString = (INT_PTR) "Open", x[2].iString = (INT_PTR) "Bold", x[3].iString = (INT_PTR) "Never";
    SendMessageA(o, TB_BUTTONSTRUCTSIZE, sizeof *x, 0);
    SendMessageA(o, TB_ADDBUTTONSA, 4, (LPARAM)x);

    SendMessageA(make(h, PROGRESS_CLASSA, 0, 8, 400), PBM_SETPOS, 30, 0);
    SetWindowTextA(make(h, "EDIT", ES_MULTILINE | WS_VSCROLL, 9, 480), "line one\r\nline two");
}
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND && LOWORD(w) == 201) printf("tool 201\n");
    if (m == WM_NOTIFY && ((NMHDR *)l)->idFrom == 3 && ((NMHDR *)l)->code == LVN_ITEMCHANGED) {
        NMLISTVIEW *n = (NMLISTVIEW *)l;
        if (n->uNewState & LVIS_SELECTED && n->iItem != 2) printf("item %d\n", n->iItem);
    }
    if (m == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcA(h, m, w, l);
}
int main(void) {
    INITCOMMONCONTROLSEX all = {sizeof all, 0xffff};
    InitCommonControlsEx(&all);
    WNDCLASSA c = {0};
    c.lpfnWndProc = proc, c.lpszClassName = "Views", c.hInstance = GetModuleHandleA(0);
    RegisterClassA(&c);
    HMENU bar = CreateMenu(), file = CreatePopupMenu();
    AppendMenuA(file, 0, 100, "&New\tCtrl+N");
    AppendMenuA(file, MF_GRAYED, 101, "&Old");
    AppendMenuA(file, MF_CHECKED, 102, "&Same");
    AppendMenuA(file, MF_SEPARATOR, 0, 0);
    AppendMenuA(bar, MF_POPUP, (UINT_PTR)file, "&File");
    HWND h = CreateWindowA("Views", "Views", WS_OVERLAPPEDWINDOW, 0, 0, 640, 700, 0, bar, c.hInstance, 0);
    fill(h);
    ShowWindow(h, SW_SHOW);
    MSG m;
    while (GetMessageA(&m, 0, 0, 0) > 0) TranslateMessage(&m), DispatchMessageA(&m);
    printf("end\n");
    return 0;
}
