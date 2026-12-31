// libs: user32 gdi32 comdlg32 ole32 advapi32
#include "ui.h"
#include <commdlg.h>

static UINT press;
static UINT_PTR timer;
static const wchar_t *type;
static BOOL ready;
static BOOL CALLBACK fill_edit(HWND h, LPARAM l) {
    wchar_t c[MAX_PATH];
    GetClassNameW(h, c, 20);
    if (_wcsicmp(c, L"Edit") || !IsWindowVisible(h)) return TRUE;
    SendMessageW(h, WM_GETTEXT, MAX_PATH, (LPARAM)c);
    ready = !wcscmp(c, type);
    if (!ready) SendMessageW(h, WM_SETTEXT, 0, l);
    return FALSE;
}
static BOOL CALLBACK find_ours(HWND h, LPARAM l) {
    wchar_t c[20];
    DWORD pid;
    GetWindowThreadProcessId(h, &pid);
    GetClassNameW(h, c, 20);
    if (pid != GetCurrentProcessId() || wcscmp(c, L"#32770") || !IsWindowVisible(h)) return TRUE;
    *(HWND *)l = h;
    return FALSE;
}
static void CALLBACK on_dialog(HWND x, UINT m, UINT_PTR id, DWORD t) {
    HWND h = NULL;
    EnumWindows(find_ours, (LPARAM)&h);
    if (!h || !GetDlgItem(h, press)) return;
    ready = !type;
    if (type) EnumChildWindows(h, fill_edit, (LPARAM)type);
    if (ready) PostMessageW(h, WM_COMMAND, press, (LPARAM)GetDlgItem(h, press));
}
static void soon(UINT button, const wchar_t *text) {
    press = button, type = text;
    timer = SetTimer(NULL, 0, 300, on_dialog);
}
// The dialogs store recent folders and files per user, so they get a registry of their own here.
static void own_registry(BOOL on) {
    static HKEY k;
    if (on) RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\pdtest", &k);
    RegOverridePredefKey(HKEY_CURRENT_USER, on ? k : NULL);
    if (!on) RegCloseKey(k), RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\pdtest");
}
static void say_end(const char *what, BOOL ok) {
    say("%s %d why %lx", what, ok, CommDlgExtendedError());
    KillTimer(NULL, timer);
}

T(GetOpenFileNameW) {
    own_registry(TRUE);
    CoInitialize(NULL);
    FILE *f = fopen("pd open.txt", "w");
    fclose(f);
    wchar_t name[MAX_PATH] = L"", title[MAX_PATH] = L"";
    OPENFILENAMEW o = {sizeof o};
    o.lpstrFilter = L"Text\0*.txt\0All\0*.*\0", o.lpstrFile = name, o.nMaxFile = MAX_PATH, o.lpstrFileTitle = title, o.nMaxFileTitle = MAX_PATH;
    o.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR, o.lpstrInitialDir = L".";
    soon(IDCANCEL, NULL);
    say_end("cancel", GetOpenFileNameW(&o));
    soon(IDOK, L"pd open.txt");
    BOOL ok = GetOpenFileNameW(&o);
    say_end("chosen", ok);
    say("%ls %ls %d", title, ok ? name + o.nFileOffset : L"", ok ? wcscmp(name + o.nFileExtension, L"txt") : 0);
    remove("pd open.txt");
    o.lStructSize = 5;
    say_end("wrong size", GetOpenFileNameW(&o));
    o.lStructSize = sizeof o, wcscpy(name, L"a<b>|"), o.Flags |= OFN_EXPLORER;
    say_end("a name that cannot be", GetOpenFileNameW(&o));
    own_registry(FALSE);
}
T(GetSaveFileNameW) {
    own_registry(TRUE);
    CoInitialize(NULL);
    wchar_t name[MAX_PATH] = L"";
    OPENFILENAMEW o = {sizeof o};
    o.lpstrFilter = L"Text\0*.txt\0", o.lpstrFile = name, o.nMaxFile = MAX_PATH, o.lpstrDefExt = L"txt";
    o.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR, o.lpstrInitialDir = L".";
    soon(IDCANCEL, NULL);
    say_end("cancel", GetSaveFileNameW(&o));
    soon(IDOK, L"pd save");
    BOOL ok = GetSaveFileNameW(&o);
    say_end("chosen", ok);
    say("%ls", ok ? name + o.nFileOffset : L"");
    o.lStructSize = 5;
    say_end("wrong size", GetSaveFileNameW(&o));
    own_registry(FALSE);
}
T(PrintDlgExW) {
    PRINTDLGEXW p = {5};
    say("wrong size %lx", PrintDlgExW(&p));
    p.lStructSize = sizeof p, p.nStartPage = START_PAGE_GENERAL;
    say("no owner %lx", PrintDlgExW(&p));
    say("nothing %lx", PrintDlgExW(NULL));
}
T(CommDlgExtendedError) {
    own_registry(TRUE);
    CHOOSECOLORW c = {5};
    say_end("wrong size", ChooseColorW(&c));
    COLORREF custom[16] = {0};
    c.lStructSize = sizeof c, c.lpCustColors = custom, c.rgbResult = RGB(1, 2, 3), c.Flags = CC_RGBINIT;
    soon(IDOK, NULL);
    say_end("colour", ChooseColorW(&c));
    say("%06lx", c.rgbResult);
    soon(IDCANCEL, NULL);
    say_end("cancel", ChooseColorW(&c));
    LOGFONTW f = {-13};
    wcscpy(f.lfFaceName, L"Arial");
    CHOOSEFONTW n = {sizeof n};
    n.lpLogFont = &f, n.Flags = CF_SCREENFONTS | CF_INITTOLOGFONTSTRUCT;
    soon(IDOK, NULL);
    say_end("font", ChooseFontW(&n));
    say("%ls", f.lfFaceName);
    own_registry(FALSE);
}
