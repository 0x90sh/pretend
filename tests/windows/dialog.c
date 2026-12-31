// libs: user32
// quiet
#include <windows.h>
#include <stdio.h>
#include <string.h>

static BYTE room[2048], *at;
static void put(const void *p, int n) { memcpy(at, p, n); at += n; }
static void word(WORD w) { put(&w, 2); }
static void text(const wchar_t *s) { put(s, 2 * (int)wcslen(s) + 2); }
static void item(DWORD style, short x, short y, short cx, short cy, WORD id, WORD kind, const wchar_t *s) {
    at = room + ((at - room + 3) & ~3);
    DLGITEMTEMPLATE t = {style | WS_CHILD | WS_VISIBLE, 0, x, y, cx, cy, id};
    put(&t, 18);
    word(0xffff), word(kind);
    text(s);
    word(0);
}
static void build(DWORD style) {
    DLGTEMPLATE t = {style, 0, 5, -2000, -2000, 200, 90};
    at = room;
    put(&t, 18);
    word(0), word(0);
    text(L"Key check");
    if (style & DS_SETFONT) word(8), text(L"MS Shell Dlg");
    item(SS_LEFT, 7, 7, 60, 10, 100, 0x82, L"&Key:");
    item(ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 70, 7, 100, 12, 101, 0x81, L"");
    item(BS_AUTOCHECKBOX | WS_TABSTOP, 7, 30, 100, 12, 102, 0x80, L"&Remember");
    item(BS_DEFPUSHBUTTON | WS_TABSTOP, 7, 60, 50, 14, IDOK, 0x80, L"OK");
    item(BS_PUSHBUTTON | WS_TABSTOP, 70, 60, 50, 14, IDCANCEL, 0x80, L"Cancel");
}

static int step;
static INT_PTR CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    wchar_t t[64];
    switch (m) {
    case WM_INITDIALOG:
        printf("init param %d focus %d\n", (int)l, GetDlgCtrlID((HWND)w));
        GetWindowTextW(h, t, 64);
        printf("title '%ls'\n", t);
        SendDlgItemMessageW(h, 101, EM_LIMITTEXT, 10, 0);
        SetTimer(h, 1, 10, 0);
        return TRUE;
    case WM_TIMER:
        printf("step %d\n", ++step);
        if (step == 1) {
            const wchar_t *k = L"WRONG";
            while (*k) SendDlgItemMessageW(h, 101, WM_CHAR, *k++, 1);
            SendDlgItemMessageW(h, IDOK, BM_CLICK, 0, 0);
        } else if (step == 2) {
            SetDlgItemTextW(h, 101, L"");
            for (const wchar_t *k = L"PD-1234-too long"; *k; k++) PostMessageW(GetDlgItem(h, 101), WM_CHAR, *k, 1);
        } else if (step == 3) {
            SendDlgItemMessageW(h, 102, BM_CLICK, 0, 0);
            printf("next %d", GetDlgCtrlID(GetNextDlgTabItem(h, GetDlgItem(h, 101), FALSE)));
            printf(" before %d\n", GetDlgCtrlID(GetNextDlgTabItem(h, GetDlgItem(h, 101), TRUE)));
        } else {
            KillTimer(h, 1);
            PostMessageW(h, WM_COMMAND, IDOK, (LPARAM)GetDlgItem(h, IDOK));
        }
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(w) == 101 && HIWORD(w) == EN_CHANGE) {
            GetDlgItemTextW(h, 101, t, 64);
            printf("change '%ls'\n", t);
        } else if (LOWORD(w) == IDOK) {
            GetDlgItemTextW(h, 101, t, 64);
            int right = !wcscmp(t, L"PD-1234-to");
            printf("ok '%ls' %s checked %d\n", t, right ? "right" : "wrong", IsDlgButtonChecked(h, 102));
            if (right) EndDialog(h, 1000 + step);
        } else if (HIWORD(w) == BN_CLICKED) {
            printf("clicked %d\n", LOWORD(w));
        }
        return TRUE;
    case WM_DESTROY:
        printf("destroy\n");
    }
    return FALSE;
}

int main(void) {
    build(DS_MODALFRAME | WS_POPUP | WS_CAPTION | WS_SYSMENU);
    printf("result %d\n", (int)DialogBoxIndirectParamW(GetModuleHandleW(0), (DLGTEMPLATE *)room, 0, proc, 5));
    step = 0;
    build(DS_MODALFRAME | DS_SETFONT | WS_POPUP | WS_VISIBLE | WS_CAPTION | WS_SYSMENU);
    printf("result %d\n", (int)DialogBoxIndirectParamW(GetModuleHandleW(0), (DLGTEMPLATE *)room, 0, proc, 6));
    step = 0;
    HWND h = CreateDialogIndirectParamW(GetModuleHandleW(0), (DLGTEMPLATE *)room, 0, proc, 7);
    RECT r = {0, 0, 4, 8};
    MapDialogRect(h, &r);
    printf("modeless %d unit %d\n", h != 0, r.right > 4 && r.bottom > 8);
    MSG m;
    while (IsWindow(h) && step < 3 && GetMessageW(&m, 0, 0, 0) > 0)
        if (!IsDialogMessageW(h, &m)) TranslateMessage(&m), DispatchMessageW(&m);
    printf("end %d\n", DestroyWindow(h));
    return 0;
}
