// libs: user32 advapi32
#include <windows.h>
#include <stdio.h>
#define CELL 0xc0f2
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return m == WM_USER + 7 ? 42 : DefWindowProcA(h, m, w, l); }
static BOOL CALLBACK count(HWND h, LPARAM l) {
    char name[32] = "";
    GetClassNameA(h, name, 32);
    *(int *)l += !strcmp(name, "pdOuter");
    return TRUE;
}
#define TRY(what, call) { SetLastError(0); long long r = (long long)(call); DWORD e = GetLastError(); printf(" " what "=%lld", r); if (e) printf("(%lu)", e); }
static void step(HANDLE job, HANDLE go, HANDLE done, const char *name, DWORD limits, HWND outer) {
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {limits};
    char text[64] = "";
    BOOL set = SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui);
    printf("%s %d\n  window:", name, set);
    DWORD pid = 0;
    int found = 0;
    DWORD_PTR said = 0;
    TRY("is", IsWindow(outer));
    TRY("text", GetWindowTextA(outer, text, 64));
    TRY("class", GetClassNameA(outer, text, 64));
    TRY("post", PostMessageA(outer, WM_NULL, 0, 0));
    TRY("send", SendMessageTimeoutA(outer, WM_USER + 7, 0, 0, SMTO_NORMAL, 3000, &said));
    printf(" said=%d", (int)said);
    TRY("process", GetWindowThreadProcessId(outer, &pid) != 0);
    TRY("find", FindWindowA("pdOuter", 0) != 0);
    EnumWindows(count, (LPARAM)&found);
    printf(" listed=%d", found);
    TRY("desktop", GetClassNameA(GetDesktopWindow(), text, 64));
    TRY("parent", GetParent(outer) != 0);
    TRY("move", SetWindowPos(outer, 0, 5, 5, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
    printf("\n  clipboard:");
    TRY("open", OpenClipboard(0));
    TRY("has", IsClipboardFormatAvailable(CELL));
    TRY("read", GetClipboardData(CELL) != 0);
    TRY("empty", EmptyClipboard());
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8);
    memcpy(GlobalLock(g), "hello", 6);
    GlobalUnlock(g);
    TRY("write", SetClipboardData(CELL, g) != 0);
    TRY("count", CountClipboardFormats());
    CloseClipboard();
    printf("\n  settings:");
    TRY("ask", SystemParametersInfoA(SPI_GETMOUSETRAILS, 0, &found, 0));
    TRY("set", SystemParametersInfoA(SPI_SETDOUBLECLKWIDTH, GetSystemMetrics(SM_CXDOUBLECLK), 0, 0));
    TRY("clicks", SetDoubleClickTime(GetDoubleClickTime()));
    DEVMODEA mode = {{0}};
    mode.dmSize = sizeof mode;
    TRY("screen", ChangeDisplaySettingsA(0, CDS_TEST));
    printf("\n  names:");
    TRY("outer", GlobalFindAtomA("pdOuterAtom") != 0);
    ATOM a = GlobalAddAtomA("pdInnerAtom");
    TRY("own", GlobalFindAtomA("pdInnerAtom") == a && a);
    TRY("message", RegisterWindowMessageA("pdOuterMessage") != 0);
    GlobalDeleteAtom(a);
    printf("\n  desktops:");
    HDESK d;
    TRY("make", (d = CreateDesktopA("pdMore", 0, 0, 0, GENERIC_ALL, 0)) != 0);
    if (d) CloseDesktop(d);
    TRY("open", (d = OpenDesktopA("pdDesk", 0, 0, DESKTOP_READOBJECTS)) != 0);
    if (d) CloseDesktop(d);
    printf("\n  own window:");
    HWND own = CreateWindowA("STATIC", "own", WS_POPUP, 0, 0, 5, 5, 0, 0, 0, 0);
    TRY("text", GetWindowTextA(own, text, 64));
    TRY("destroy", DestroyWindow(own));
    printf("\n");
    (void)go, (void)done;
}
int main(int c, char **v) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (c > 4) {
        HANDLE job = (HANDLE)_strtoui64(v[1], 0, 16), go = (HANDLE)_strtoui64(v[2], 0, 16), done = (HANDLE)_strtoui64(v[3], 0, 16);
        HWND outer = (HWND)_strtoui64(v[4], 0, 16);
        struct { const char *name; DWORD limit; } all[] = {
            {"no limits", 0}, {"handles", 1}, {"read the clipboard", 2}, {"write the clipboard", 4}, {"settings", 8}, {"screen", 0x10}, {"names", 0x20}, {"desktops", 0x40}, {"all", 0xff}, {"no limits again", 0}};
        for (int i = 0; i < 10; i++) step(job, go, done, all[i].name, all[i].limit, outer);
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {1};
        SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui);
        for (int i = 0; i < 2; i++) {
            SetEvent(done);
            WaitForSingleObject(go, 5000);
            char text[32] = "";
            SetLastError(0);
            int n = GetWindowTextA(outer, text, 32);
            printf("granted %d: %d %lu, is a window: %d\n", !i, n, GetLastError(), IsWindow(outer));
        }
        return 0;
    }
    HWINSTA station = CreateWindowStationA(0, 0, GENERIC_ALL, 0);
    SetProcessWindowStation(station);
    HDESK desk = CreateDesktopA("pdDesk", 0, 0, 0, GENERIC_ALL, 0);
    SetThreadDesktop(desk);
    if (OpenClipboard(0)) EmptyClipboard(), CloseClipboard();
    char name[128] = "", where[160], line[400], self[MAX_PATH];
    DWORD n;
    GetUserObjectInformationA(station, UOI_NAME, name, sizeof name, &n);
    wsprintfA(where, "%s\\pdDesk", name);
    WNDCLASSA k = {0, proc, 0, 0, GetModuleHandleA(0), 0, 0, 0, 0, "pdOuter"};
    RegisterClassA(&k);
    HWND outer = CreateWindowA("pdOuter", "outside", WS_POPUP, 0, 0, 9, 9, 0, 0, k.hInstance, 0);
    GlobalAddAtomA("pdOuterAtom");
    RegisterWindowMessageA("pdOuterMessage");

    SECURITY_ATTRIBUTES pass = {sizeof pass, 0, TRUE};
    HANDLE job = CreateJobObjectA(&pass, 0), go = CreateEventA(&pass, 0, 0, 0), done = CreateEventA(&pass, 0, 0, 0);
    GetModuleFileNameA(0, self, MAX_PATH);
    sprintf(line, "\"%s\" %llx %llx %llx %llx", self, (long long)(size_t)job, (long long)(size_t)go, (long long)(size_t)done, (long long)(size_t)outer);
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    si.lpDesktop = where;
    if (!CreateProcessA(0, line, 0, 0, TRUE, CREATE_SUSPENDED, 0, 0, &si, &pi)) return printf("no child: %lu\n", GetLastError());
    printf("in the job: %d\n", AssignProcessToJobObject(job, pi.hProcess));
    ResumeThread(pi.hThread);
    HANDLE both[] = {pi.hProcess, done};
    for (int round = 0;;) {
        DWORD r = MsgWaitForMultipleObjects(2, both, FALSE, 30000, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT) break;
        if (r == WAIT_OBJECT_0 + 1) {
            printf("grant: %d\n", UserHandleGrantAccess(outer, job, !round++));
            SetEvent(go);
        }
        MSG m;
        while (PeekMessageA(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    }
    DWORD code = 77;
    GetExitCodeProcess(pi.hProcess, &code);
    printf("the child: %lu\n", code);
    return 0;
}
