#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")
#pragma comment(lib, "gdi32")

static int first, others;
static BOOL CALLBACK each(HMONITOR m, HDC dc, LPRECT r, LPARAM p) {
    MONITORINFOEXW i;
    memset(&i, 0, sizeof i);
    i.cbSize = sizeof i;
    BOOL ok = GetMonitorInfoW(m, (LPMONITORINFO)&i);
    if (!ok || !(i.dwFlags & MONITORINFOF_PRIMARY)) {
        others++;
        return TRUE;
    }
    first++;
    RECT a = i.rcMonitor, w = i.rcWork;
    HDC d = CreateDCW(i.szDevice, NULL, NULL, NULL);
    printf("%ls dc %d bits %d planes %d param %d\n", L"first", d != 0, GetDeviceCaps(d, BITSPIXEL), GetDeviceCaps(d, PLANES), (int)p);
    DeleteDC(d);
    printf("name %d\n", !wcsncmp(i.szDevice, L"\\\\.\\DISPLAY", 11));
    printf("same place %d\n", EqualRect(&a, r));
    printf("at zero %d, work inside %d\n", a.left == 0 && a.top == 0, w.left >= 0 && w.right <= a.right && w.bottom <= a.bottom && w.bottom > 100);
    printf("size %d\n", a.right == GetSystemMetrics(SM_CXSCREEN) && a.bottom == GetSystemMetrics(SM_CYSCREEN));
    RECT q;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &q, 0);
    printf("work area %d\n", EqualRect(&q, &w));
    POINT p0 = {0, 0}, far_away = {-30000, -30000};
    printf("point %d %d %d\n", MonitorFromPoint(p0, MONITOR_DEFAULTTONULL) == m, MonitorFromPoint(far_away, MONITOR_DEFAULTTOPRIMARY) == m, MonitorFromPoint(far_away, MONITOR_DEFAULTTONULL) == NULL);
    MONITORINFO s;
    s.cbSize = sizeof s;
    ok = GetMonitorInfoA(m, &s);
    printf("short %d flags %d\n", ok, (int)s.dwFlags);
    s.cbSize = 5, s.dwFlags = 0;
    SetLastError(0);
    BOOL bad = GetMonitorInfoW(m, &s);
    printf("wrong size %d %d\n", bad, (int)GetLastError());
    return TRUE;
}
int main(void) {
    BOOL ok = EnumDisplayMonitors(NULL, NULL, each, 7);
    printf("all %d, first %d, number %d\n", ok, first, first + others == GetSystemMetrics(SM_CMONITORS));
    MONITORINFO s;
    s.cbSize = sizeof s;
    SetLastError(0);
    BOOL bad = GetMonitorInfoW((HMONITOR)0x12345678, &s);
    printf("no screen %d %d\n", bad, (int)GetLastError());
    return 0;
}
