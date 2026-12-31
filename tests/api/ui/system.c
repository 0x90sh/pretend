// libs: user32 gdi32 advapi32
#include "ui.h"

T(GetSystemMetrics) {
    static const int same[] = {SM_CXBORDER, SM_CYBORDER, SM_CXFIXEDFRAME, SM_CXSIZEFRAME, SM_CXEDGE, SM_CYCAPTION, SM_CYSMCAPTION, SM_CYMENU, SM_CXVSCROLL, SM_CYHSCROLL, SM_CXICON, SM_CYSMICON, SM_CXCURSOR, SM_CXMIN, SM_CYMIN, SM_CXMINTRACK, SM_CXPADDEDBORDER, SM_CXMENUCHECK, SM_CLEANBOOT, SM_SHUTTINGDOWN, SM_REMOTESESSION, SM_DBCSENABLED, SM_MOUSEPRESENT, SM_CXDRAG, SM_CXFOCUSBORDER, SM_CXDOUBLECLK};
    for (int i = 0; i < sizeof same / 4; i++) say("%d: %d", same[i], GetSystemMetrics(same[i]));
    int x = GetSystemMetrics(SM_CXSCREEN), y = GetSystemMetrics(SM_CYSCREEN), n = GetSystemMetrics(SM_CMONITORS);
    say("screen %d screens %d all of them %d", x >= 640 && y >= 480, n >= 1, GetSystemMetrics(SM_CXVIRTUALSCREEN) >= x);
    say("max %d %d full %d", GetSystemMetrics(SM_CXMAXIMIZED) == x + 16, GetSystemMetrics(SM_CXFULLSCREEN) == x, GetSystemMetrics(SM_CYFULLSCREEN) < y);
    say_e("strange", GetSystemMetrics(999));
    say_e("below", GetSystemMetrics(-1));
}
T(GetSysColor) {
    static const int all[] = {COLOR_WINDOW, COLOR_WINDOWTEXT, COLOR_BTNFACE, COLOR_BTNSHADOW, COLOR_BTNHIGHLIGHT, COLOR_BTNTEXT, COLOR_GRAYTEXT, COLOR_HIGHLIGHTTEXT, COLOR_3DDKSHADOW, COLOR_3DLIGHT, COLOR_INFOTEXT, COLOR_INFOBK, COLOR_MENU, COLOR_MENUTEXT, COLOR_SCROLLBAR, COLOR_HOTLIGHT};
    for (int i = 0; i < sizeof all / 4; i++) say("%d: %06lx", all[i], GetSysColor(all[i]));
    say_e("strange", GetSysColor(99));
}
T(GetSysColorBrush) {
    HBRUSH b = GetSysColorBrush(COLOR_WINDOW);
    LOGBRUSH l;
    say("%d", GetObjectW(b, sizeof l, &l) == sizeof l);
    say("%x %06lx", l.lbStyle, l.lbColor);
    say("the same %d", GetSysColorBrush(COLOR_WINDOW) == b);
    say("strange %d", GetSysColorBrush(99) == NULL);
}
T(SystemParametersInfoW) {
    UINT n = 99;
    BOOL b = 9;
    RECT r;
    say("%d lines %d", SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &n, 0), n > 0);
    say("%d", SystemParametersInfoW(SPI_GETWORKAREA, 0, &r, 0));
    say("%d", r.right > r.left && r.bottom > r.top);
    NONCLIENTMETRICSW m = {sizeof m};
    say("%d", SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof m, &m, 0));
    say("border %d scroll %d caption %d %d font %ld %ls", m.iBorderWidth, m.iScrollWidth, m.iCaptionWidth, m.iCaptionHeight, m.lfMessageFont.lfHeight, m.lfMessageFont.lfFaceName);
    LOGFONTW f = {0};
    say("%d", SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof f, &f, 0));
    say("%ld %ls", f.lfHeight, f.lfFaceName);
    say("%d", SystemParametersInfoW(SPI_GETSCREENREADER, 0, &b, 0));
    say("%d", b);
    HIGHCONTRASTW h = {sizeof h};
    say("%d on %d", SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof h, &h, 0), (int)(h.dwFlags & HCF_HIGHCONTRASTON));
    say("%d", SystemParametersInfoW(SPI_GETFOREGROUNDLOCKTIMEOUT, 0, &n, 0));
    m.cbSize = 5;
    say_e("wrong size", SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, 5, &m, 0));
    say_e("strange", SystemParametersInfoW(0xfff, 0, &n, 0));
    say_e("nowhere", SystemParametersInfoW(SPI_GETWORKAREA, 0, NULL, 0));
}
T(SystemParametersInfoA) {
    NONCLIENTMETRICSA m = {sizeof m};
    say("%d", SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof m, &m, 0));
    say("%s %ld", m.lfCaptionFont.lfFaceName, m.lfCaptionFont.lfHeight);
    char path[MAX_PATH] = "x";
    say("%d", SystemParametersInfoA(SPI_GETDESKWALLPAPER, MAX_PATH, path, 0));
    say("text %d", path[0] == 0 || strlen(path) > 3);
    say_e("strange", SystemParametersInfoA(0xfff, 0, path, 0));
}
T(MessageBeep) {
    only_machine("beep", MessageBeep(MB_OK));
    if (!in_machine()) (void)MessageBeep;
}
T(GetGuiResources) {
    DWORD user = GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS), gdi = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    HWND h = top();
    HMENU m = CreateMenu();
    HBRUSH b = CreateSolidBrush(1);
    say("more %d %d", GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS) >= user + 2, GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS) == gdi + 1);
    say_e("strange", GetGuiResources(GetCurrentProcess(), 9));
    say_e("no process", GetGuiResources(NULL, 0));
    DeleteObject(b), DestroyMenu(m), DestroyWindow(h);
}
T(GetDpiForWindow) {
    HWND h = top();
    say("%u system %u", GetDpiForWindow(h), GetDpiForSystem());
    say_e("no window", GetDpiForWindow(NULL));
    DestroyWindow(h);
}
T(ExitWindowsEx) {
    // must fail without the shutdown privilege, which a native run gives up for good first
    HANDLE t;
    TOKEN_PRIVILEGES p = {1};
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t);
    LookupPrivilegeValueW(NULL, SE_SHUTDOWN_NAME, &p.Privileges[0].Luid);
    p.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
    BOOL gone = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    say("taken away %d", gone);
    if (gone) say_e("shut down", ExitWindowsEx(EWX_POWEROFF, SHTDN_REASON_FLAG_PLANNED));
    CloseHandle(t);
}
T(WaitForInputIdle) {
    STARTUPINFOW s = {sizeof s};
    PROCESS_INFORMATION p;
    wchar_t line[] = L"cmd.exe /c exit";
    CreateProcessW(NULL, line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &s, &p);
    say_e("a console program", WaitForInputIdle(p.hProcess, 0) != WAIT_FAILED);
    WaitForSingleObject(p.hProcess, INFINITE);
    CloseHandle(p.hProcess), CloseHandle(p.hThread);
    say_e("no process", WaitForInputIdle((HANDLE)0x7777, 0) != WAIT_FAILED);
}
T(AllowSetForegroundWindow) {
    say("no process %d", AllowSetForegroundWindow(3));
    AllowSetForegroundWindow(ASFW_ANY);
    HWND h = top();
    ShowWindow(h, SW_SHOW);
    only_machine("for all", AllowSetForegroundWindow(ASFW_ANY));
    DestroyWindow(h);
}
T(RegisterDeviceNotificationW) {
    HWND h = top();
    struct { DWORD size, type, reserved; GUID id; wchar_t name[1]; } f = {sizeof f, 5, 0, {0xa5dcbf10, 0x6530, 0x11d2, {0x90, 0x1f, 0, 0xc0, 0x4f, 0xb9, 0x51, 0xed}}};
    HDEVNOTIFY n = RegisterDeviceNotificationW(h, &f, DEVICE_NOTIFY_WINDOW_HANDLE);
    say("%d", n != NULL);
    say("away %d", UnregisterDeviceNotification(n));
    say_e("no window", RegisterDeviceNotificationW(NULL, &f, DEVICE_NOTIFY_WINDOW_HANDLE));
    f.size = 3;
    say_e("wrong size", RegisterDeviceNotificationW(h, &f, DEVICE_NOTIFY_WINDOW_HANDLE));
    DestroyWindow(h);
}
T(UnregisterDeviceNotification) {
    say_e("none", UnregisterDeviceNotification(NULL));
}
static const GUID power = {0x5d3e9a59, 0xe9d5, 0x4b00, {0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48}};
T(RegisterPowerSettingNotification) {
    HWND h = top();
    HPOWERNOTIFY n = RegisterPowerSettingNotification(h, &power, DEVICE_NOTIFY_WINDOW_HANDLE);
    say("%d", n != NULL);
    MSG m;
    int came = 0;
    for (int i = 0; i < 50 && !came; i++, Sleep(10)) came = PeekMessageW(&m, h, WM_POWERBROADCAST, WM_POWERBROADCAST, PM_REMOVE);
    say("away %d", UnregisterPowerSettingNotification(n));
    say_e("no window", RegisterPowerSettingNotification((HANDLE)0x7777, &power, DEVICE_NOTIFY_WINDOW_HANDLE));
    DestroyWindow(h);
}
T(UnregisterPowerSettingNotification) {
    HWND h = top();
    HPOWERNOTIFY n = RegisterPowerSettingNotification(h, &power, DEVICE_NOTIFY_WINDOW_HANDLE);
    say("%d", UnregisterPowerSettingNotification(n));
    DestroyWindow(h);
}

T(GetDesktopWindow) {
    HWND h = GetDesktopWindow();
    wchar_t t[40];
    say("%d", IsWindow(h));
    GetClassNameW(h, t, 40);
    say("%ls visible %d parent %d", t, IsWindowVisible(h), GetParent(h) == NULL);
}
static void say_name(const char *what, HANDLE h) {
    wchar_t t[80] = L"";
    DWORD n = 0;
    BOOL ok = GetUserObjectInformationW(h, UOI_NAME, t, sizeof t, &n);
    say("%s: %d %ls %lu", what, ok, t, n);
}
T(GetUserObjectInformationW) {
    wchar_t t[80] = L"";
    DWORD n = 0;
    HWINSTA s = GetProcessWindowStation();
    say("%d", GetUserObjectInformationW(s, UOI_TYPE, t, sizeof t, &n));
    say("%ls %lu", t, n);
    say_e("no room", GetUserObjectInformationW(s, UOI_TYPE, t, 4, &n));
    say("needs %lu", n);
    USEROBJECTFLAGS f = {9, 9, 9};
    say("%d", GetUserObjectInformationW(s, UOI_FLAGS, &f, sizeof f, &n));
    say("visible %d", (f.dwFlags & WSF_VISIBLE) != 0);
    say("%d", GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_TYPE, t, sizeof t, &n));
    say("%ls", t);
    say_e("strange", GetUserObjectInformationW(s, 99, t, sizeof t, &n));
    say_e("no handle", GetUserObjectInformationW((HANDLE)0x7777, UOI_NAME, t, sizeof t, &n));
}
T(GetProcessWindowStation) {
    HWINSTA s = GetProcessWindowStation();
    say_name("station", s);
    say("the same %d", GetProcessWindowStation() == s);
    say_e("not to be closed", CloseWindowStation(s));
}
T(SetProcessWindowStation) {
    HWINSTA was = GetProcessWindowStation(), s = CreateWindowStationW(NULL, 0, WINSTA_ALL_ACCESS, NULL);
    say_e("made", s);
    say_e("ours", SetProcessWindowStation(s));
    say("%d", GetProcessWindowStation() == s);
    say_e("no station", SetProcessWindowStation((HWINSTA)0x7777));
    say_e("back", SetProcessWindowStation(was));
    CloseWindowStation(s);
}
T(CloseWindowStation) {
    HWINSTA s = CreateWindowStationW(L"pd station", 0, WINSTA_ALL_ACCESS, NULL);
    if (!s) s = CreateWindowStationW(NULL, 0, WINSTA_ALL_ACCESS, NULL);
    say_e("first", CloseWindowStation(s));
    say_e("again", CloseWindowStation(s));
}
T(CreateDesktopW) {
    HDESK d = CreateDesktopW(L"pd one more", NULL, NULL, 0, GENERIC_ALL, NULL);
    say_e("made", d);
    say_name("desktop", d);
    HDESK e = OpenDesktopW(L"PD One More", 0, FALSE, GENERIC_ALL);
    say("opened %d another handle %d", e != NULL, e != d);
    CloseDesktop(e), CloseDesktop(d);
    say_e("gone", OpenDesktopW(L"pd one more", 0, FALSE, GENERIC_ALL));
    say_e("with a slash", CreateDesktopW(L"pd\\one", NULL, NULL, 0, GENERIC_ALL, NULL));
}
T(CloseDesktop) {
    HDESK d = CreateDesktopW(L"pd close", NULL, NULL, 0, GENERIC_ALL, NULL);
    say("%d", CloseDesktop(d));
    say_e("again", CloseDesktop(d));
    say_e("the one we are on", CloseDesktop(GetThreadDesktop(GetCurrentThreadId())));
}
static DWORD WINAPI on_desktop(void *d) {
    say_e("set", SetThreadDesktop(d));
    say("is %d", GetThreadDesktop(GetCurrentThreadId()) == d);
    HWND h = CreateWindowExW(0, L"STATIC", L"pd far away", WS_POPUP, 0, 0, 5, 5, NULL, NULL, NULL, NULL);
    say("window %d", h != NULL);
    say("found %d", FindWindowW(NULL, L"pd far away") == h);
    say_e("not with a window", SetThreadDesktop(d));
    DestroyWindow(h);
    return 0;
}
T(SetThreadDesktop) {
    HDESK d = CreateDesktopW(L"pd thread", NULL, NULL, 0, GENERIC_ALL, NULL);
    HANDLE t = CreateThread(NULL, 0, on_desktop, d, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    say_e("no desktop", SetThreadDesktop(NULL));
    CloseHandle(t), CloseDesktop(d);
}
T(GetThreadDesktop) {
    HDESK d = GetThreadDesktop(GetCurrentThreadId());
    say("%d", d != NULL);
    say_e("no thread", GetThreadDesktop(5));
}

static int screens;
static BOOL CALLBACK each_screen(HMONITOR m, HDC dc, RECT *r, LPARAM l) {
    MONITORINFO i = {sizeof i};
    screens += GetMonitorInfoW(m, &i) && EqualRect(&i.rcMonitor, r) && l == 5;
    return TRUE;
}
static BOOL CALLBACK one_screen(HMONITOR m, HDC dc, RECT *r, LPARAM l) { return ++screens, FALSE; }
T(EnumDisplayMonitors) {
    screens = 0;
    say("%d", EnumDisplayMonitors(NULL, NULL, each_screen, 5));
    say("all %d", screens == GetSystemMetrics(SM_CMONITORS));
    screens = 0;
    say("stopped %d %d", EnumDisplayMonitors(NULL, NULL, one_screen, 0), screens);
    RECT part = {1, 1, 20, 20}, none = {-31000, 0, -30000, 5};
    screens = 0;
    EnumDisplayMonitors(NULL, &part, one_screen, 0);
    say("in a part %d", screens);
    screens = 0;
    say("nowhere %d %d", EnumDisplayMonitors(NULL, &none, one_screen, 0), screens);
}
T(MonitorFromWindow) {
    HWND h = make(L"pd plain", WS_POPUP, NULL, 10, 10, 50, 50);
    HMONITOR m = MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
    say("%d", MonitorFromWindow(h, MONITOR_DEFAULTTONULL) == m);
    MoveWindow(h, -31000, 0, 50, 50, FALSE);
    say("away %d %d", MonitorFromWindow(h, MONITOR_DEFAULTTONULL) == NULL, MonitorFromWindow(h, MONITOR_DEFAULTTOPRIMARY) == m);
    say("no window %d %d", MonitorFromWindow(NULL, MONITOR_DEFAULTTONULL) == NULL, MonitorFromWindow(NULL, MONITOR_DEFAULTTOPRIMARY) == m);
    DestroyWindow(h);
}
T(MonitorFromPoint) {
    POINT in = {5, 5}, out = {-31000, 5};
    HMONITOR m = MonitorFromPoint(in, MONITOR_DEFAULTTONULL);
    say("%d", m != NULL);
    say("out %d %d %d", MonitorFromPoint(out, MONITOR_DEFAULTTONULL) == NULL, MonitorFromPoint(out, MONITOR_DEFAULTTOPRIMARY) == m, MonitorFromPoint(out, MONITOR_DEFAULTTONEAREST) != NULL);
    say_e("strange", MonitorFromPoint(out, 9));
}
T(MonitorFromRect) {
    RECT in = {5, 5, 10, 10}, out = {-31000, 0, -30000, 5}, none = {5, 5, 5, 5};
    HMONITOR m = MonitorFromRect(&in, MONITOR_DEFAULTTONULL);
    say("%d", m == MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY));
    say("out %d empty %d", MonitorFromRect(&out, MONITOR_DEFAULTTONULL) == NULL, MonitorFromRect(&none, MONITOR_DEFAULTTONULL) == m);
}
T(GetMonitorInfoW) {
    HMONITOR m = MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFOEXW i = {{sizeof i}};
    say("%d first %lu", GetMonitorInfoW(m, (MONITORINFO *)&i), i.dwFlags);
    say("at %ld %ld %d", i.rcMonitor.left, i.rcMonitor.top, i.rcMonitor.right == GetSystemMetrics(SM_CXSCREEN));
    say("work %d", i.rcWork.bottom <= i.rcMonitor.bottom);
    say("name %d", !wcsncmp(i.szDevice, L"\\\\.\\DISPLAY", 11));
    i.cbSize = 5;
    say_e("wrong size", GetMonitorInfoW(m, (MONITORINFO *)&i));
    i.cbSize = sizeof i;
    say_e("no screen", GetMonitorInfoW((HMONITOR)0x7777, (MONITORINFO *)&i));
}
T(GetMonitorInfoA) {
    HMONITOR m = MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFOEXA i = {{sizeof i}};
    say("%d first %lu name %d", GetMonitorInfoA(m, (MONITORINFO *)&i), i.dwFlags, !strncmp(i.szDevice, "\\\\.\\DISPLAY", 11));
    i.cbSize = 5;
    say_e("wrong size", GetMonitorInfoA(m, (MONITORINFO *)&i));
}
T(EnumDisplayDevicesW) {
    DISPLAY_DEVICEW d = {sizeof d}, m = {sizeof m};
    int first = -1;
    for (int i = 0; EnumDisplayDevicesW(NULL, i, &d, 0); i++)
        if (d.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) {
            first = i;
            break;
        }
    say("%d", first >= 0);
    say("name %d text %d on %d", !wcsncmp(d.DeviceName, L"\\\\.\\DISPLAY", 11), d.DeviceString[0] != 0, (d.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) != 0);
    say("its screen %d", EnumDisplayDevicesW(d.DeviceName, 0, &m, 0));
    say("%d", !wcsncmp(m.DeviceName, d.DeviceName, wcslen(d.DeviceName)) && wcsstr(m.DeviceName, L"\\Monitor"));
    say("no more %d", EnumDisplayDevicesW(NULL, 999, &d, 0));
}
T(EnumDisplaySettingsW) {
    DEVMODEW d = {0};
    d.dmSize = sizeof d;
    say("%d", EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &d));
    say("%d %lu hz %d", d.dmPelsWidth == GetSystemMetrics(SM_CXSCREEN) && d.dmPelsHeight == GetSystemMetrics(SM_CYSCREEN), d.dmBitsPerPel, d.dmDisplayFrequency > 1);
    int n = 0, now = 0;
    DEVMODEW e = {0};
    for (e.dmSize = sizeof e; EnumDisplaySettingsW(NULL, n, &e); n++) now |= e.dmPelsWidth == d.dmPelsWidth && e.dmPelsHeight == d.dmPelsHeight;
    say("some %d with this one %d", n > 1, now);
    say("no such %d", EnumDisplaySettingsW(L"\\\\.\\DISPLAY99", ENUM_CURRENT_SETTINGS, &d));
}
T(GetDisplayConfigBufferSizes) {
    UINT32 p = 0, m = 0;
    say("%ld", GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &p, &m));
    say("%d %d", p >= 1, m >= 2);
    say("strange %ld", GetDisplayConfigBufferSizes(0x4000, &p, &m));
    say("nowhere %ld", GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, NULL, &m));
}
static DISPLAYCONFIG_PATH_INFO paths[64];
static DISPLAYCONFIG_MODE_INFO modes[64];
T(QueryDisplayConfig) {
    UINT32 p = 64, m = 64;
    say("%ld", QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &p, paths, &m, modes, NULL));
    int first = 0, there = 0;
    for (UINT32 i = 0; i < m; i++)
        if (modes[i].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE && !modes[i].sourceMode.position.x && !modes[i].sourceMode.position.y) first = modes[i].sourceMode.width == GetSystemMetrics(SM_CXSCREEN);
    for (UINT32 i = 0; i < p; i++) there += paths[i].flags & DISPLAYCONFIG_PATH_ACTIVE && paths[i].targetInfo.targetAvailable;
    say("paths %d size %d active %d", p == GetSystemMetrics(SM_CMONITORS), first, there == p);
    p = 0, m = 0;
    say("no room %ld", QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &p, paths, &m, modes, NULL));
    say("strange %ld", QueryDisplayConfig(0, &p, paths, &m, modes, NULL));
}
T(DisplayConfigGetDeviceInfo) {
    UINT32 p = 64, m = 64;
    QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &p, paths, &m, modes, NULL);
    DISPLAYCONFIG_SOURCE_DEVICE_NAME s = {{DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof s, paths[0].sourceInfo.adapterId, paths[0].sourceInfo.id}};
    say("%ld", DisplayConfigGetDeviceInfo(&s.header));
    say("%d", !wcsncmp(s.viewGdiDeviceName, L"\\\\.\\DISPLAY", 11));
    DISPLAYCONFIG_TARGET_DEVICE_NAME t = {{DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof t, paths[0].targetInfo.adapterId, paths[0].targetInfo.id}};
    say("%ld", DisplayConfigGetDeviceInfo(&t.header));
    say("path %d", t.monitorDevicePath[0] != 0);
    s.header.size = 3;
    say("wrong size %ld", DisplayConfigGetDeviceInfo(&s.header));
    s.header.size = sizeof s, s.header.id = 0x7777;
    say("no such %ld", DisplayConfigGetDeviceInfo(&s.header));
}
