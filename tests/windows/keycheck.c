// libs: user32
// act: type 101 Ada Lovelace
// act: click Check
// act: key Enter
// act: type 102 pd-1234?
// act: key Enter
// act: click OK
// act: type 102 PD-1234
// act: add 102 !
// act: click Remember me
// act: click 104
// act: click 104
// act: choose 105 1
// act: choose 106 0
// act: menu 200
// act: key Escape
// act: key Alt+C
// act: key Enter
// says: name 'Ada Lovelace' key '' marks 0 0 chosen -1 1
// says: name 'Ada Lovelace' key 'pd-1234?' marks 0 0 chosen -1 1
// says: button 103
// says: button 104
// says: button 104
// says: list 0
// says: list 1
// says: list 0
// says: menu
// says: name 'Ada Lovelace' key 'PD-1234!' marks 1 2 chosen 1 0
// says: end 1
#include <windows.h>
#include <stdio.h>
#include <string.h>

static BYTE room[2048];
static BYTE *at;
static void words(const WCHAR *t) {
    memcpy(at, t, (wcslen(t) + 1) * 2);
    at += (wcslen(t) + 1) * 2;
}
static void item(DWORD style, DWORD ex, int x, int y, int cx, int cy, WORD id, WORD kind, const WCHAR *t) {
    at = (BYTE *)(((UINT_PTR)at + 3) & ~(UINT_PTR)3);
    DLGITEMTEMPLATE d = {style | WS_CHILD | WS_VISIBLE, ex, x, y, cx, cy, id};
    memcpy(at, &d, 18), at += 18;
    *(WORD *)at = 0xffff, at += 2, *(WORD *)at = kind, at += 2;
    words(t);
    *(WORD *)at = 0, at += 2;
}
static INT_PTR CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    char t[100];
    switch (m) {
    case WM_INITDIALOG: {
        HMENU bar = CreateMenu(), file = CreatePopupMenu();
        AppendMenuA(file, 0, 200, "&About...\tF1");
        AppendMenuA(file, MF_GRAYED, 201, "&Save");
        AppendMenuA(bar, MF_POPUP, (UINT_PTR)file, "&File");
        SetMenu(h, bar);
        SendDlgItemMessageA(h, 105, LB_ADDSTRING, 0, (LPARAM) "small");
        SendDlgItemMessageA(h, 105, LB_ADDSTRING, 0, (LPARAM) "large");
        SendDlgItemMessageA(h, 106, CB_ADDSTRING, 0, (LPARAM) "red");
        SendDlgItemMessageA(h, 106, CB_ADDSTRING, 0, (LPARAM) "green");
        SendDlgItemMessageA(h, 106, CB_SETCURSEL, 1, 0);
        SetDlgItemTextA(h, 101, "nobody");
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(w) == 103 || LOWORD(w) == 104) printf("button %d\n", LOWORD(w));
        if ((LOWORD(w) == 105 || LOWORD(w) == 106) && HIWORD(w) == LBN_SELCHANGE)
            printf("list %d\n", (int)SendMessageA((HWND)l, LOWORD(w) == 105 ? LB_GETCURSEL : CB_GETCURSEL, 0, 0));
        if (LOWORD(w) == 200) printf("menu\n");
        if (LOWORD(w) == 200) MessageBoxA(h, "A key check.", "About", MB_OK | MB_ICONINFORMATION);
        if (LOWORD(w) == IDOK) {
            char u[100];
            GetDlgItemTextA(h, 101, u, 100);
            GetDlgItemTextA(h, 102, t, 100);
            printf("name '%s' key '%s' marks %d %d chosen %d %d\n", u, t, IsDlgButtonChecked(h, 103), IsDlgButtonChecked(h, 104), (int)SendDlgItemMessageA(h, 105, LB_GETCURSEL, 0, 0),
                   (int)SendDlgItemMessageA(h, 106, CB_GETCURSEL, 0, 0));
            if (strcmp(t, "PD-1234!") == 0) {
                MessageBoxA(h, "Right.", "Check", MB_OK);
                EndDialog(h, 1);
            } else
                MessageBoxA(h, "Wrong key.", "Check", MB_OK | MB_ICONERROR);
        }
        if (LOWORD(w) == IDCANCEL) EndDialog(h, 0);
        return TRUE;
    }
    return FALSE;
}
int main(void) {
    DLGTEMPLATE *d = (DLGTEMPLATE *)room;
    d->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE | DS_SETFONT | DS_CENTER;
    d->cdit = 9, d->cx = 200, d->cy = 120;
    at = room + 18;
    *(WORD *)at = 0, at += 2, *(WORD *)at = 0, at += 2;
    words(L"Who are you?");
    *(WORD *)at = 8, at += 2;
    words(L"MS Shell Dlg");
    item(0, 0, 5, 5, 40, 10, 100, 0x82, L"&Name:");
    item(WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 0, 50, 5, 100, 12, 101, 0x81, L"");
    item(WS_TABSTOP | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL, 0, 50, 20, 100, 12, 102, 0x81, L"");
    item(WS_TABSTOP | BS_AUTOCHECKBOX, 0, 5, 35, 100, 12, 103, 0x80, L"&Remember me");
    item(BS_AUTO3STATE, 0, 5, 50, 100, 12, 104, 0x80, L"Perhaps");
    item(WS_TABSTOP | WS_BORDER | LBS_NOTIFY, 0, 110, 35, 80, 30, 105, 0x83, L"");
    item(WS_TABSTOP | CBS_DROPDOWNLIST, 0, 110, 70, 80, 60, 106, 0x85, L"");
    item(WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 5, 100, 50, 14, IDOK, 0x80, L"&Check");
    item(WS_TABSTOP, 0, 60, 100, 50, 14, IDCANCEL, 0x80, L"Cancel");
    printf("end %d\n", (int)DialogBoxIndirectParamA(GetModuleHandleA(0), d, 0, proc, 0));
    return 0;
}
