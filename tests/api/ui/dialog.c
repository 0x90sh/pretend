// libs: user32 gdi32
#include "ui.h"

#pragma pack(push, 4)
struct item { DWORD style, ex; short x, y, cx, cy; WORD id, kind, class, text, extra, pad; };
struct template { DWORD style, ex; WORD count; short x, y, cx, cy; WORD menu, class, title[4], size; wchar_t font[13]; WORD pad; struct item items[5]; };
#pragma pack(pop)
static const struct template form = {
    DS_SETFONT | DS_MODALFRAME | WS_POPUP | WS_CAPTION | WS_SYSMENU, 0, 5, 10, 10, 150, 90, 0, 0, L"Dlg", 8, L"MS Shell Dlg", 0,
    {{WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 0, 5, 5, 80, 12, 100, 0xffff, 0x81},
     {WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 5, 60, 50, 14, IDOK, 0xffff, 0x80},
     {WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 60, 60, 50, 14, IDCANCEL, 0xffff, 0x80},
     {WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTO3STATE, 0, 5, 22, 80, 10, 101, 0xffff, 0x80},
     {WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 0, 5, 36, 80, 60, 102, 0xffff, 0x85}}};

static INT_PTR CALLBACK form_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_INITDIALOG) {
        say("init %d focus %d", (int)l, GetDlgCtrlID((HWND)w));
        if (l == 7) PostMessageW(h, WM_COMMAND, IDOK, 0);
        return l != 8;
    }
    if (m == WM_COMMAND) {
        if (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL) {
            say("command %d %d", LOWORD(w), HIWORD(w));
            if (GetWindowLongPtrW(h, DWLP_USER)) return TRUE;
            say("end %d", EndDialog(h, 40 + LOWORD(w)));
        }
        return TRUE;
    }
    if (m == WM_USER + 1) {
        SetWindowLongPtrW(h, DWLP_MSGRESULT, 77);
        return TRUE;
    }
    return FALSE;
}
static HWND open(LPARAM l) {
    HWND h = CreateDialogIndirectParamW(GetModuleHandleW(NULL), (LPCDLGTEMPLATEW)&form, NULL, form_proc, l);
    SetWindowLongPtrW(h, DWLP_USER, 1);
    return h;
}
static void resources(void) {
    struct resource r = {(LPCWSTR)RT_DIALOG, 5, &form, sizeof form};
    add_resources(&r, 1);
}
T(CreateDialogIndirectParamW) {
    HWND h = open(5);
    say("%d", h != NULL);
    wchar_t t[40];
    GetClassNameW(h, t, 40);
    say("%ls visible %d", t, IsWindowVisible(h));
    RECT r;
    GetClientRect(h, &r);
    say_rect("inside", &r);
    for (HWND c = GetWindow(h, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        GetClassNameW(c, t, 40);
        GetWindowRect(c, &r);
        MapWindowPoints(NULL, h, (POINT *)&r, 2);
        say("%d %ls %lx %lx: %ld %ld %ld %ld", GetDlgCtrlID(c), t, GetWindowLongW(c, GWL_STYLE), GetWindowLongW(c, GWL_EXSTYLE), r.left, r.top, r.right, r.bottom);
    }
    say("result by the way %d", (int)SendMessageW(h, WM_USER + 1, 0, 0));
    LOGFONTW f = {0};
    GetObjectW((HFONT)SendMessageW(h, WM_GETFONT, 0, 0), sizeof f, &f);
    say("font %ld %ls", f.lfHeight, f.lfFaceName);
    say("default %x", (int)SendMessageW(h, DM_GETDEFID, 0, 0));
    DestroyWindow(h);
}
T(CreateDialogParamW) {
    resources();
    HWND h = CreateDialogParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(5), NULL, form_proc, 9);
    say("%d", h != NULL);
    DestroyWindow(h);
    say_e("no such", CreateDialogParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(6), NULL, form_proc, 9));
}
T(DialogBoxParamW) {
    resources();
    HWND o = top();
    ShowWindow(o, SW_SHOW);
    say("answer %d", (int)DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(5), o, form_proc, 7));
    say("owner may be used again %d", IsWindowEnabled(o));
    say_e("no such", DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(6), NULL, form_proc, 0) != -1);
    say_e("no owner", DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(5), (HWND)0x7777, form_proc, 0));
    DestroyWindow(o);
}
T(EndDialog) {
    HWND h = open(5);
    say("%d", EndDialog(h, 3));
    say("only hidden %d %d", IsWindow(h), IsWindowVisible(h));
    say_e("no window", EndDialog(NULL, 3));
    DestroyWindow(h);
}
T(GetDlgItem) {
    HWND h = open(5);
    say("%d", GetDlgCtrlID(GetDlgItem(h, 101)));
    say_e("no such", GetDlgItem(h, 77));
    say_e("no window", GetDlgItem(NULL, 100));
    DestroyWindow(h);
}
T(SetDlgItemTextW) {
    HWND h = open(5);
    wchar_t t[20];
    say("%d", SetDlgItemTextW(h, 100, L"written"));
    GetWindowTextW(GetDlgItem(h, 100), t, 20);
    say("%ls", t);
    say_e("no such", SetDlgItemTextW(h, 77, L"x"));
    SetDlgItemInt(h, 100, (UINT)-12, TRUE);
    BOOL ok;
    int n = (int)GetDlgItemInt(h, 100, &ok, TRUE);
    say("number %d %d", n, ok);
    DestroyWindow(h);
}
T(GetDlgItemTextW) {
    HWND h = open(5);
    SetDlgItemTextW(h, 100, L"written");
    wchar_t t[20] = L"x";
    say("%d", GetDlgItemTextW(h, 100, t, 20));
    say("%ls", t);
    say("%d", GetDlgItemTextW(h, 100, t, 4));
    say("%ls", t);
    say_e("no such", GetDlgItemTextW(h, 77, t, 20));
    say("emptied %d", t[0] == 0);
    DestroyWindow(h);
}
T(SendDlgItemMessageW) {
    HWND h = open(5);
    say("%d", (int)SendDlgItemMessageW(h, 102, CB_ADDSTRING, 0, (LPARAM)L"one"));
    SendDlgItemMessageW(h, 102, CB_ADDSTRING, 0, (LPARAM)L"two");
    say("%d %d", (int)SendDlgItemMessageW(h, 102, CB_SETCURSEL, 1, 0), (int)SendDlgItemMessageW(h, 102, CB_GETCOUNT, 0, 0));
    say_e("no such", SendDlgItemMessageW(h, 77, CB_GETCOUNT, 0, 0));
    DestroyWindow(h);
}
T(SendDlgItemMessageA) {
    HWND h = open(5);
    char t[20] = "";
    say("%d", (int)SendDlgItemMessageA(h, 102, CB_ADDSTRING, 0, (LPARAM) "narrow"));
    say("%d", (int)SendDlgItemMessageA(h, 102, CB_GETLBTEXT, 0, (LPARAM)t));
    say("%s", t);
    say_e("no such", SendDlgItemMessageA(h, 77, CB_GETCOUNT, 0, 0));
    DestroyWindow(h);
}
T(CheckDlgButton) {
    HWND h = open(5);
    say("%d", CheckDlgButton(h, 101, BST_CHECKED));
    say("%d", IsDlgButtonChecked(h, 101));
    CheckDlgButton(h, 101, BST_INDETERMINATE);
    say("%d", IsDlgButtonChecked(h, 101));
    SendDlgItemMessageW(h, 101, BM_CLICK, 0, 0);
    say("after a click %d", IsDlgButtonChecked(h, 101));
    say_e("no such", CheckDlgButton(h, 77, 1));
    DestroyWindow(h);
}
T(IsDlgButtonChecked) {
    HWND h = open(5);
    say("%d", IsDlgButtonChecked(h, 101));
    SendDlgItemMessageW(h, 101, BM_SETCHECK, 1, 0);
    say("%d", IsDlgButtonChecked(h, 101));
    say_e("no such", IsDlgButtonChecked(h, 77));
    DestroyWindow(h);
}
T(MapDialogRect) {
    HWND h = open(5), o = top();
    RECT r = {4, 8, 100, 80};
    say("%d", MapDialogRect(h, &r));
    say_rect("is", &r);
    say_e("no dialog", MapDialogRect(o, &r));
    DestroyWindow(h), DestroyWindow(o);
}
T(IsDialogMessageW) {
    HWND h = open(5);
    ShowWindow(h, SW_SHOW);
    SetFocus(GetDlgItem(h, 100));
    MSG m = {GetDlgItem(h, 100), WM_KEYDOWN, VK_TAB, 1};
    say("%d", IsDialogMessageW(h, &m));
    say("next %d", GetDlgCtrlID(GetFocus()));
    BYTE k[256] = {0};
    k[VK_SHIFT] = 0x80;
    SetKeyboardState(k);
    IsDialogMessageW(h, &m);
    say("back %d", GetDlgCtrlID(GetFocus()));
    IsDialogMessageW(h, &m);
    say("around %d", GetDlgCtrlID(GetFocus()));
    k[VK_SHIFT] = 0;
    SetKeyboardState(k);
    m.hwnd = GetFocus(), m.wParam = VK_RETURN;
    say("%d", IsDialogMessageW(h, &m));
    m.wParam = VK_ESCAPE;
    say("%d", IsDialogMessageW(h, &m));
    SetWindowTextW(GetDlgItem(h, 101), L"&Check"), SetFocus(GetDlgItem(h, 100));
    m.hwnd = GetFocus(), m.message = WM_SYSCHAR, m.wParam = 'c', m.lParam = 0x20000001;
    say("ALT and a letter %d", IsDialogMessageW(h, &m));
    say("%d checked %d", GetDlgCtrlID(GetFocus()), IsDlgButtonChecked(h, 101));
    HWND o = top();
    m.hwnd = o, m.message = WM_KEYDOWN;
    say("of others %d", IsDialogMessageW(h, &m));
    DestroyWindow(o), DestroyWindow(h);
}
T(IsDialogMessageA) {
    HWND h = open(5);
    ShowWindow(h, SW_SHOW);
    SetFocus(GetDlgItem(h, 100));
    MSG m = {GetDlgItem(h, 100), WM_CHAR, 'q', 1};
    say("%d", IsDialogMessageA(h, &m));
    wchar_t t[9];
    GetDlgItemTextW(h, 100, t, 9);
    say("%ls", t);
    say("no dialog %d", IsDialogMessageA(NULL, &m));
    DestroyWindow(h);
}

static WPARAM press;
static BOOL CALLBACK each_part(HWND h, LPARAM l) {
    wchar_t c[20], t[60];
    GetClassNameW(h, c, 20);
    GetWindowTextW(h, t, 60);
    if (wcscmp(c, L"Button")) say("%ls %ls %d", c, t, GetDlgCtrlID(h));
    else say("%ls %d default %d", c, GetDlgCtrlID(h), (GetWindowLongW(h, GWL_STYLE) & 15) == BS_DEFPUSHBUTTON);
    return TRUE;
}
static void CALLBACK on_box(HWND x, UINT m, UINT_PTR id, DWORD t) {
    HWND h = FindWindowW(L"#32770", L"Title");
    if (!h) return;
    KillTimer(NULL, id);
    EnumChildWindows(h, each_part, 0);
    if (press) PostMessageW(h, WM_COMMAND, press, (LPARAM)GetDlgItem(h, (int)press));
    else PostMessageW(h, WM_CLOSE, 0, 0);
}
static int box(HWND owner, UINT kind, WPARAM key) {
    press = key;
    SetTimer(NULL, 0, 20, on_box);
    return MessageBoxW(owner, L"Text in a box", L"Title", kind);
}
T(MessageBoxW) {
    HWND o = top();
    ShowWindow(o, SW_SHOW);
    say("%d", box(o, MB_OK, IDCANCEL));
    say("%d", box(o, MB_YESNOCANCEL | MB_ICONINFORMATION | MB_DEFBUTTON2, IDNO));
    say("closed %d", box(NULL, MB_OKCANCEL | MB_ICONWARNING, 0));
    say("closed with one button %d", box(NULL, MB_OK | MB_SETFOREGROUND, 0));
    say("%d", box(o, MB_CANCELTRYCONTINUE, IDTRYAGAIN));
    say("owner %d", IsWindowEnabled(o));
    say_e("strange", MessageBoxW(NULL, L"", L"", 9));
    say_e("no owner", MessageBoxW((HWND)0x7777, L"", L"", 0));
    DestroyWindow(o);
}
T(MessageBoxA) {
    press = IDRETRY;
    SetTimer(NULL, 0, 20, on_box);
    say("%d", MessageBoxA(NULL, "Narrow \xe4", "Title", MB_RETRYCANCEL));
    say_e("no owner", MessageBoxA((HWND)0x7777, "", "", 0));
}
T(GetComboBoxInfo) {
    HWND h = open(5), c = GetDlgItem(h, 102), e = make(L"COMBOBOX", WS_CHILD | CBS_DROPDOWN, h, 0, 0, 90, 80);
    COMBOBOXINFO i = {sizeof i};
    say("%d", GetComboBoxInfo(c, &i));
    say("%d item %d list %d", i.hwndCombo == c, i.hwndItem == c, IsWindow(i.hwndList));
    say("button %lx", i.stateButton);
    wchar_t t[20];
    GetClassNameW(i.hwndList, t, 20);
    say("%ls", t);
    say("%d", GetComboBoxInfo(e, &i));
    GetClassNameW(i.hwndItem, t, 20);
    say("%ls", t);
    i.cbSize = 4;
    say_e("wrong size", GetComboBoxInfo(c, &i));
    i.cbSize = sizeof i;
    say_e("no combo", GetComboBoxInfo(h, &i));
    DestroyWindow(h);
}
