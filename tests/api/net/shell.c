// shell32. Calls that would change the machine are in tests/windows/shellexec.c, which only runs
// emulated.
#define _WIN32_WINNT 0x0A00
#include "../api.h"
#include <initguid.h>
#include <knownfolders.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "uuid.lib")

static void make(const char *name) {
    FILE *f = fopen(name, "w");
    fputs("text", f);
    fclose(f);
}
static int there(const char *name) { return GetFileAttributesA(name) != INVALID_FILE_ATTRIBUTES; }
static int below(const wchar_t *p, const wchar_t *variable, const wchar_t *rest) {
    wchar_t b[MAX_PATH] = L"";
    GetEnvironmentVariableW(variable, b, MAX_PATH);
    wcscat(b, rest);
    return p && !_wcsicmp(p, b);
}

T(CommandLineToArgvW) {
    const wchar_t *all[] = {L"a b c", L"\"a b\" c", L"a\\\"b c", L"\"a\\\\\" b", L"  a", L"a \"b\"\"c\" d", L"\"C:\\x y\\p.exe\" /q", L"a\tb", L"\"open", L"a ''"};
    for (int i = 0; i < _countof(all); i++) {
        int n = 0;
        wchar_t **v = CommandLineToArgvW(all[i], &n);
        char line[256] = "";
        for (int k = 0; k < n; k++) sprintf(line + strlen(line), "[%ls]", v[k]);
        say("%ls: %d %s", all[i], n, line);
        LocalFree(v);
    }
    int n = 0;
    wchar_t **v = CommandLineToArgvW(L"", &n), me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    say("empty: %d %d", n, !_wcsicmp(v[0], me));
    LocalFree(v);
    say_e("null", CommandLineToArgvW(NULL, &n));
}
T(SHGetFolderPathW) {
    wchar_t b[MAX_PATH];
    const struct {
        int id;
        const wchar_t *variable, *rest;
    } all[] = {{CSIDL_APPDATA, L"APPDATA", L""}, {CSIDL_LOCAL_APPDATA, L"LOCALAPPDATA", L""}, {CSIDL_PROFILE, L"USERPROFILE", L""}, {CSIDL_COMMON_APPDATA, L"ProgramData", L""},
               {CSIDL_WINDOWS, L"windir", L""}, {CSIDL_SYSTEM, L"windir", L"\\system32"}, {CSIDL_PROGRAM_FILES, L"ProgramFiles", L""}, {CSIDL_FONTS, L"windir", L"\\Fonts"},
               {CSIDL_COMMON_STARTMENU, L"ProgramData", L"\\Microsoft\\Windows\\Start Menu"}, {CSIDL_STARTUP, L"APPDATA", L"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"},
               {CSIDL_SENDTO, L"APPDATA", L"\\Microsoft\\Windows\\SendTo"}, {CSIDL_PROGRAM_FILES_COMMON, L"CommonProgramFiles", L""}, {CSIDL_INTERNET_CACHE, L"LOCALAPPDATA", L"\\Microsoft\\Windows\\INetCache"}};
    for (int i = 0; i < _countof(all); i++) {
        b[0] = 0;
        HRESULT r = SHGetFolderPathW(NULL, all[i].id, NULL, SHGFP_TYPE_CURRENT, b);
        say("%d: %lx %d", all[i].id, r, below(b, all[i].variable, all[i].rest));
    }
    const int more[] = {CSIDL_DESKTOP, CSIDL_PERSONAL, CSIDL_MYPICTURES, CSIDL_MYMUSIC, CSIDL_MYVIDEO, CSIDL_FAVORITES, CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_DOCUMENTS, CSIDL_CONTROLS, CSIDL_BITBUCKET, CSIDL_PRINTERS, 0x99};
    for (int i = 0; i < _countof(more); i++) {
        b[0] = 0;
        HRESULT r = SHGetFolderPathW(NULL, more[i], NULL, SHGFP_TYPE_CURRENT, b);
        say("%x: %lx %d", more[i], r, b[0] != 0);
    }
    say("default %lx", SHGetFolderPathW(NULL, CSIDL_WINDOWS, NULL, SHGFP_TYPE_DEFAULT, b));
}
T(SHGetSpecialFolderPathW) {
    wchar_t b[MAX_PATH];
    say("%d", SHGetSpecialFolderPathW(NULL, b, CSIDL_LOCAL_APPDATA, FALSE));
    say("%d", below(b, L"LOCALAPPDATA", L""));
    say("%d", SHGetSpecialFolderPathW(NULL, b, CSIDL_COMMON_APPDATA, TRUE));
    say("%d", below(b, L"ProgramData", L""));
    say("no path %d", SHGetSpecialFolderPathW(NULL, b, CSIDL_CONTROLS, FALSE));
    say("no folder %d", SHGetSpecialFolderPathW(NULL, b, 0x99, FALSE));
}
T(SHGetSpecialFolderLocation) {
    PIDLIST_ABSOLUTE p = NULL;
    wchar_t b[MAX_PATH];
    say("%lx", SHGetSpecialFolderLocation(NULL, CSIDL_WINDOWS, &p));
    say("%d", SHGetPathFromIDListW(p, b));
    say("%d", below(b, L"windir", L""));
    CoTaskMemFree(p);
    say("desktop %lx", SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &p));
    say("%d %u", p && p->mkid.cb == 0, ILGetSize(p));
    CoTaskMemFree(p);
    say("computer %lx", SHGetSpecialFolderLocation(NULL, CSIDL_DRIVES, &p));
    say("%u %d", ILGetSize(p), SHGetPathFromIDListW(p, b));
    CoTaskMemFree(p);
    p = NULL;
    say("nothing %lx %d", SHGetSpecialFolderLocation(NULL, 0x99, &p), p == NULL);
}
T(SHGetKnownFolderPath) {
    PWSTR p = NULL;
    const struct {
        const GUID *id;
        const wchar_t *variable, *rest;
    } all[] = {{&FOLDERID_RoamingAppData, L"APPDATA", L""}, {&FOLDERID_LocalAppData, L"LOCALAPPDATA", L""}, {&FOLDERID_ProgramData, L"ProgramData", L""}, {&FOLDERID_Profile, L"USERPROFILE", L""},
               {&FOLDERID_LocalAppDataLow, L"USERPROFILE", L"\\AppData\\LocalLow"}, {&FOLDERID_Windows, L"windir", L""}, {&FOLDERID_UserProgramFiles, L"LOCALAPPDATA", L"\\Programs"}, {&FOLDERID_Public, L"PUBLIC", L""}};
    for (int i = 0; i < _countof(all); i++) {
        HRESULT r = SHGetKnownFolderPath(all[i].id, 0, NULL, &p);
        say("%d: %lx %d", i, r, below(p, all[i].variable, all[i].rest));
        CoTaskMemFree(p);
    }
    const GUID *more[] = {&FOLDERID_Downloads, &FOLDERID_Desktop, &FOLDERID_Documents, &FOLDERID_SavedGames, &FOLDERID_ProgramFilesX64, &FOLDERID_ProgramFilesX86};
    for (int i = 0; i < _countof(more); i++) {
        p = NULL;
        HRESULT r = SHGetKnownFolderPath(more[i], KF_FLAG_DONT_VERIFY, NULL, &p);
        say("%d: %lx %d", i, r, p != NULL);
        CoTaskMemFree(p);
    }
    GUID none = {1};
    say("nothing %lx", SHGetKnownFolderPath(&none, 0, NULL, &p));
    say("%d", p == NULL);
    say("no path %lx", SHGetKnownFolderPath(&FOLDERID_ControlPanelFolder, 0, NULL, &p));
}
T(SHGetPathFromIDListW) {
    wchar_t b[MAX_PATH] = L"x", w[MAX_PATH];
    GetWindowsDirectoryW(w, MAX_PATH);
    wcscat(w, L"\\System32\\drivers");
    PIDLIST_ABSOLUTE p = ILCreateFromPathW(w);
    say("%d", SHGetPathFromIDListW(p, b));
    say("%d", !_wcsicmp(b, w));
    ILFree(p);
    say("nothing there %d", ILCreateFromPathW(L"C:\\not-there-at-all") == NULL);
    say("null %d", SHGetPathFromIDListW(NULL, b));
    say("'%ls'", b);
}
T(SHGetFileInfoW) {
    SHFILEINFOW i = {0};
    make("some.txt");
    say("%d", SHGetFileInfoW(L"some.txt", 0, &i, sizeof i, SHGFI_ICON | SHGFI_TYPENAME | SHGFI_ATTRIBUTES) != 0);
    say("%d %d", i.hIcon != NULL, i.szTypeName[0] != 0);
    say("%lx", i.dwAttributes & (SFGAO_FILESYSTEM | SFGAO_FOLDER | SFGAO_CANCOPY | SFGAO_CANDELETE | SFGAO_LINK));
    ICONINFO n;
    BITMAP m;
    GetIconInfo(i.hIcon, &n);
    GetObjectW(n.hbmColor, sizeof m, &m);
    say("%ld %ld", m.bmWidth, m.bmHeight);
    DestroyIcon(i.hIcon);
    say("%d", SHGetFileInfoW(L"some.txt", 0, &i, sizeof i, SHGFI_ICON | SHGFI_SMALLICON) != 0);
    GetIconInfo(i.hIcon, &n);
    GetObjectW(n.hbmColor, sizeof m, &m);
    say("%ld %ld", m.bmWidth, m.bmHeight);
    DestroyIcon(i.hIcon);
    say("by name %d", SHGetFileInfoW(L"not-there.zip", FILE_ATTRIBUTE_NORMAL, &i, sizeof i, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME | SHGFI_SYSICONINDEX) != 0);
    say("%d %d", i.szTypeName[0] != 0, i.iIcon >= 0);
    say("folder %d", SHGetFileInfoW(L"x", FILE_ATTRIBUTE_DIRECTORY, &i, sizeof i, SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) != 0);
    say("name %d", SHGetFileInfoW(L"C:\\Windows", 0, &i, sizeof i, SHGFI_DISPLAYNAME) != 0);
    say("%ls", i.szDisplayName);
    wchar_t me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    say("exe %x", (unsigned)SHGetFileInfoW(me, 0, &i, 0, SHGFI_EXETYPE));
    say("not there %d", SHGetFileInfoW(L"not-there.zip", 0, &i, sizeof i, SHGFI_ICON) != 0);
    remove("some.txt");
}
T(SHGetMalloc) {
    IMalloc *m = NULL;
    say("%lx", SHGetMalloc(&m));
    void *p = m->lpVtbl->Alloc(m, 100);
    say("%d %d %d", p != NULL, (int)m->lpVtbl->GetSize(m, p), m->lpVtbl->DidAlloc(m, p));
    p = m->lpVtbl->Realloc(m, p, 200);
    say("%d", (int)m->lpVtbl->GetSize(m, p));
    m->lpVtbl->Free(m, p);
    IMalloc *c;
    CoGetMalloc(1, &c);
    say("%d", c == m);
}
T(SHGetDesktopFolder) {
    CoInitialize(NULL);
    IShellFolder *d = NULL;
    say("%lx", SHGetDesktopFolder(&d));
    PIDLIST_RELATIVE p = NULL;
    ULONG eaten = 0, attr = SFGAO_FOLDER | SFGAO_FILESYSTEM;
    wchar_t path[] = L"C:\\Windows", b[MAX_PATH];
    say("%lx", d->lpVtbl->ParseDisplayName(d, NULL, NULL, path, &eaten, &p, &attr));
    say("%lx", attr & (SFGAO_FOLDER | SFGAO_FILESYSTEM));
    STRRET s;
    say("%lx", d->lpVtbl->GetDisplayNameOf(d, p, SHGDN_FORPARSING, &s));
    StrRetToBufW(&s, p, b, MAX_PATH);
    say("%ls", b);
    IShellFolder *w = NULL;
    say("%lx", d->lpVtbl->BindToObject(d, p, NULL, &IID_IShellFolder, &w));
    IEnumIDList *e = NULL;
    say("%lx", w->lpVtbl->EnumObjects(w, NULL, SHCONTF_FOLDERS, &e));
    int n = 0, system = 0;
    PITEMID_CHILD c;
    while (e->lpVtbl->Next(e, 1, &c, NULL) == S_OK) {
        w->lpVtbl->GetDisplayNameOf(w, c, SHGDN_INFOLDER | SHGDN_FORPARSING, &s);
        StrRetToBufW(&s, c, b, MAX_PATH);
        system |= !_wcsicmp(b, L"System32");
        n++;
        CoTaskMemFree(c);
    }
    say("%d %d", n > 10, system);
    e->lpVtbl->Release(e);
    w->lpVtbl->Release(w);
    wchar_t none[] = L"C:\\not-there-at-all";
    say("nothing %lx", d->lpVtbl->ParseDisplayName(d, NULL, NULL, none, NULL, &p, NULL));
    d->lpVtbl->Release(d);
    CoUninitialize();
}
T(SHCreateItemFromParsingName) {
    CoInitialize(NULL);
    IShellItem *i = NULL, *up = NULL;
    PWSTR t = NULL;
    SFGAOF a = 0;
    say("%lx", SHCreateItemFromParsingName(L"C:\\Windows\\System32", NULL, &IID_IShellItem, &i));
    say("%lx", i->lpVtbl->GetDisplayName(i, SIGDN_FILESYSPATH, &t));
    say("%d", !_wcsicmp(t, L"C:\\Windows\\System32"));
    CoTaskMemFree(t);
    say("%lx", i->lpVtbl->GetDisplayName(i, SIGDN_NORMALDISPLAY, &t));
    say("%d", !_wcsicmp(t, L"System32"));
    CoTaskMemFree(t);
    say("%lx %lx", i->lpVtbl->GetAttributes(i, SFGAO_FOLDER | SFGAO_FILESYSTEM | SFGAO_STREAM, &a), a);
    say("%lx", i->lpVtbl->GetParent(i, &up));
    up->lpVtbl->GetDisplayName(up, SIGDN_FILESYSPATH, &t);
    say("%d", !_wcsicmp(t, L"C:\\Windows"));
    CoTaskMemFree(t);
    int order = 9;
    say("%lx %d", i->lpVtbl->Compare(i, i, SICHINT_CANONICAL, &order), order);
    up->lpVtbl->Release(up);
    i->lpVtbl->Release(i);
    i = NULL;
    say("nothing %lx %d", SHCreateItemFromParsingName(L"C:\\not-there-at-all", NULL, &IID_IShellItem, &i), i == NULL);
    say("special %lx", SHCreateItemFromParsingName(L"shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", NULL, &IID_IShellItem, &i));
    say("null %lx", SHCreateItemFromParsingName(NULL, NULL, &IID_IShellItem, &i));
    CoUninitialize();
}
T(SHChangeNotify) {
    wchar_t b[MAX_PATH];
    make("changed.txt");
    GetFullPathNameW(L"changed.txt", MAX_PATH, b, NULL);
    SetLastError(0);
    SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW, b, NULL);
    SHChangeNotify(SHCNE_DELETE, SHCNF_PATHW | SHCNF_FLUSH, b, NULL);
    say("still here");
    remove("changed.txt");
}
static DWORD run(const wchar_t *verb, const wchar_t *file, const wchar_t *args, DWORD flags) {
    SHELLEXECUTEINFOW x = {sizeof x, SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC | flags, NULL, verb, file, args, NULL, SW_HIDE};
    SetLastError(0);
    if (!ShellExecuteExW(&x)) {
        say("error %lu instance %d", GetLastError(), (int)(INT_PTR)x.hInstApp);
        return 0;
    }
    DWORD code = 0;
    WaitForSingleObject(x.hProcess, 20000);
    GetExitCodeProcess(x.hProcess, &code);
    say("instance %d process %d exit code %lu", (int)(INT_PTR)x.hInstApp, x.hProcess != NULL, code);
    CloseHandle(x.hProcess);
    return code;
}
T(ShellExecuteExW) {
    CoInitialize(NULL);
    run(NULL, L"cmd.exe", L"/c exit 7", 0);
    run(L"open", L"C:\\Windows\\System32\\cmd.exe", L"/c exit 8", 0);
    run(L"open", L"%ComSpec%", L"/c exit 9", SEE_MASK_DOENVSUBST);
    FILE *f = fopen("some.cmd", "w");
    fputs("@exit 5\n", f);
    fclose(f);
    run(L"open", L"some.cmd", NULL, 0);
    remove("some.cmd");
    run(L"open", L"not-there.exe", NULL, 0);
    run(L"open", L"C:\\not-there\\x.exe", NULL, 0);
    run(L"nothing", L"cmd.exe", NULL, 0);
    make("some.nothinglikethis");
    run(L"edit", L"some.nothinglikethis", NULL, 0);
    remove("some.nothinglikethis");
    SHELLEXECUTEINFOW x = {5};
    say_e("size", ShellExecuteExW(&x));
    say("%d", (int)(INT_PTR)x.hInstApp);
    CoUninitialize();
}
T(ShellExecuteW) {
    CoInitialize(NULL);
    remove("made.txt");
    say("%d", (INT_PTR)ShellExecuteW(NULL, L"open", L"cmd.exe", L"/c echo x> made.txt", NULL, SW_HIDE) > 32);
    for (int i = 0; i < 200 && !there("made.txt"); i++) Sleep(20);
    say("%d", there("made.txt"));
    Sleep(100);
    remove("made.txt");
    say("%d", (int)(INT_PTR)ShellExecuteW(NULL, L"open", L"not-there.exe", NULL, NULL, SW_HIDE));
    say("%d", (int)(INT_PTR)ShellExecuteW(NULL, L"open", L"C:\\not-there\\x.exe", NULL, NULL, SW_HIDE));
    CoUninitialize();
}
T(ShellExecuteA) {
    CoInitialize(NULL);
    remove("made2.txt");
    say("%d", (INT_PTR)ShellExecuteA(NULL, NULL, "cmd.exe", "/c echo x> made2.txt", ".", SW_HIDE) > 32);
    for (int i = 0; i < 200 && !there("made2.txt"); i++) Sleep(20);
    say("%d", there("made2.txt"));
    Sleep(100);
    remove("made2.txt");
    say("%d", (int)(INT_PTR)ShellExecuteA(NULL, "open", "not-there.exe", NULL, NULL, SW_HIDE));
    CoUninitialize();
}
T(Shell_NotifyIconW) {
    NOTIFYICONDATAW n = {sizeof n};
    n.hWnd = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    n.uID = 1;
    n.uFlags = NIF_TIP;
    wcscpy(n.szTip, L"test");
    say("change of nothing %d", Shell_NotifyIconW(NIM_MODIFY, &n));
    say("delete of nothing %d", Shell_NotifyIconW(NIM_DELETE, &n));
    n.hWnd = NULL;
    say("no window %d", Shell_NotifyIconW(NIM_ADD, &n));
    say("message %d", Shell_NotifyIconW(77, &n));
}
T(SHAppBarMessage) {
    APPBARDATA d = {sizeof d};
    d.hWnd = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    say("size %d", (int)SHAppBarMessage(ABM_GETSTATE, &(APPBARDATA){3}));
    say("nonsense %d", (int)SHAppBarMessage(777, &d));
    DestroyWindow(d.hWnd);
}
static int CALLBACK quit(HWND w, UINT what, LPARAM l, LPARAM x) {
    if (what == BFFM_INITIALIZED) {
        say("asked %d", (int)x);
        PostMessageW(w, WM_COMMAND, x == 1 ? IDCANCEL : IDOK, 0);
    }
    return 0;
}
T(SHBrowseForFolderW) {
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    wchar_t name[MAX_PATH] = L"";
    BROWSEINFOW b = {0};
    b.pszDisplayName = name;
    b.lpszTitle = L"Choose";
    b.ulFlags = BIF_RETURNONLYFSDIRS;
    b.lpfn = quit;
    b.lParam = 1;
    say("cancel %d", SHBrowseForFolderW(&b) == NULL);
    PIDLIST_ABSOLUTE root = ILCreateFromPathW(L"C:\\Windows");
    b.pidlRoot = root;
    b.lParam = 2;
    PIDLIST_ABSOLUTE p = SHBrowseForFolderW(&b);
    say("ok %d", p != NULL);
    wchar_t path[MAX_PATH] = L"";
    SHGetPathFromIDListW(p, path);
    say("%ls %ls", path, name);
    ILFree(p);
    ILFree(root);
    CoUninitialize();
}
T(SHFileOperationW) {
    SHFILEOPSTRUCTW o = {0};
    o.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR;
    wchar_t here[MAX_PATH], from[MAX_PATH * 2] = {0}, to[MAX_PATH] = {0};
    GetCurrentDirectoryW(MAX_PATH, here);
    CreateDirectoryA("ops", NULL);
    make("ops\\a.txt");
    make("ops\\b.txt");
    make("ops\\c.dat");
#define F(a) memset(from, 0, sizeof from), swprintf(from, MAX_PATH, L"%ls\\%ls", here, a), o.pFrom = from
#define TO(a) memset(to, 0, sizeof to), swprintf(to, MAX_PATH, L"%ls\\%ls", here, a), o.pTo = to
    F(L"ops\\*.txt"), TO(L"ops\\copy"), o.wFunc = FO_COPY;
    say("copy %d %d", SHFileOperationW(&o), o.fAnyOperationsAborted);
    say("%d %d %d %d", there("ops\\copy\\a.txt"), there("ops\\copy\\b.txt"), there("ops\\copy\\c.dat"), there("ops\\a.txt"));
    F(L"ops\\c.dat"), TO(L"ops\\copy\\d.dat"), o.wFunc = FO_MOVE;
    say("move %d", SHFileOperationW(&o));
    say("%d %d", there("ops\\c.dat"), there("ops\\copy\\d.dat"));
    F(L"ops\\copy"), TO(L"ops\\kept"), o.wFunc = FO_RENAME;
    say("rename %d", SHFileOperationW(&o));
    say("%d %d", there("ops\\copy"), there("ops\\kept\\d.dat"));
    F(L"ops\\nothing"), TO(L"ops\\x"), o.wFunc = FO_COPY;
    say("nothing %d", SHFileOperationW(&o));
    F(L"ops"), o.pTo = NULL, o.wFunc = FO_DELETE;
    say("delete %d", SHFileOperationW(&o));
    say("%d", there("ops"));
    F(L"ops"), o.wFunc = FO_DELETE;
    say("again %d", SHFileOperationW(&o));
}
T(DragQueryFileW) {
    static const wchar_t files[] = L"C:\\one.txt\0C:\\two three.txt\0";
    HGLOBAL g = GlobalAlloc(GHND, sizeof(DROPFILES) + sizeof files);
    DROPFILES *d = GlobalLock(g);
    d->pFiles = sizeof *d;
    d->fWide = TRUE;
    d->pt.x = 3, d->pt.y = 4;
    memcpy(d + 1, files, sizeof files);
    GlobalUnlock(g);
    wchar_t b[64] = L"";
    say("%u", DragQueryFileW((HDROP)g, 0xffffffff, NULL, 0));
    say("%u", DragQueryFileW((HDROP)g, 1, NULL, 0));
    say("%u %ls", DragQueryFileW((HDROP)g, 1, b, 64), b);
    say("%u", DragQueryFileW((HDROP)g, 0, b, 5));
    say("%ls", b);
    say("%u", DragQueryFileW((HDROP)g, 2, b, 64));
    POINT p;
    say("%d", DragQueryPoint((HDROP)g, &p));
    say("%ld %ld", p.x, p.y);
    char a[64] = "";
    say("%u", DragQueryFileA((HDROP)g, 0, a, 64));
    say("%s", a);
    DragFinish((HDROP)g);
}
T(DragFinish) {
    HGLOBAL g = GlobalAlloc(GHND, sizeof(DROPFILES) + 8);
    ((DROPFILES *)GlobalLock(g))->pFiles = sizeof(DROPFILES);
    GlobalUnlock(g);
    say("%u", DragQueryFileW((HDROP)g, 0xffffffff, NULL, 0));
    DragFinish((HDROP)g);
    say("%lx", GlobalFlags(g));
}
T(IsUserAnAdmin) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID s;
    BOOL b = 9;
    AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &s);
    CheckTokenMembership(NULL, s, &b);
    say("%d", b == IsUserAnAdmin());
}
