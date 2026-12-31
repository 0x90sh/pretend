// libs: advapi32
#include "api.h"
#include "wide.h"

#define US MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT)
static void say_time(const char *what, const SYSTEMTIME *t) {
    say("%s: %04u-%02u-%02u (%u) %02u:%02u:%02u.%03u", what, t->wYear, t->wMonth, t->wDay, t->wDayOfWeek, t->wHour, t->wMinute, t->wSecond, t->wMilliseconds);
}
static ULONGLONG number(FILETIME f) {
    return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime;
}
static ULONGLONG filed(const SYSTEMTIME *t) {
    FILETIME f = {0};
    SystemTimeToFileTime(t, &f);
    return number(f);
}
static const TIME_ZONE_INFORMATION berlin = {-60, L"MEZ", {0, 10, 0, 5, 3, 0, 0, 0}, 0, L"MESZ", {0, 3, 0, 5, 2, 0, 0, 0}, -60};

T(QueryPerformanceCounter) {
    LARGE_INTEGER a = {0}, b = {0}, f;
    say("%d", QueryPerformanceCounter(&a));
    Sleep(30);
    QueryPerformanceCounter(&b);
    QueryPerformanceFrequency(&f);
    double ms = (b.QuadPart - a.QuadPart) * 1000.0 / f.QuadPart;
    say("%d %d", a.QuadPart > 0, ms >= 29 && ms < 2000);
}
T(QueryPerformanceFrequency) {
    LARGE_INTEGER f = {0}, g = {0};
    say("%d", QueryPerformanceFrequency(&f));
    QueryPerformanceFrequency(&g);
    say("%d %lld", f.QuadPart == g.QuadPart, f.QuadPart);
}
T(GetTickCount) {
    DWORD a = GetTickCount();
    Sleep(50);
    DWORD b = GetTickCount();
    say("%d", b - a >= 31 && b - a < 2000);
    say("like the long one %d", (DWORD)GetTickCount64() - GetTickCount() < 100 || GetTickCount() - (DWORD)GetTickCount64() < 100);
}
T(GetTickCount64) {
    ULONGLONG a = GetTickCount64(), n = 0;
    Sleep(50);
    ULONGLONG b = GetTickCount64();
    say("%d %d", a > 0, b - a >= 31 && b - a < 2000);
    QueryUnbiasedInterruptTime(&n);
    say("%d", n / 10000 <= b + 100);
}
T(GetSystemTime) {
    SYSTEMTIME t = {0};
    FILETIME f;
    GetSystemTime(&t);
    GetSystemTimeAsFileTime(&f);
    say("%d %d %d", t.wYear > 2020, t.wMonth >= 1 && t.wMonth <= 12, t.wDayOfWeek < 7);
    say("the same clock %d", number(f) - filed(&t) < 10000000ull);
}
T(GetLocalTime) {
    SYSTEMTIME t = {0}, u = {0}, l = {0};
    GetSystemTime(&u);
    GetLocalTime(&t);
    SystemTimeToTzSpecificLocalTime(NULL, &u, &l);
    say("%d", t.wYear > 2020);
    say("the zone of this PC %d", filed(&t) - filed(&l) < 20000000ull);
}
T(GetTimeZoneInformation) {
    TIME_ZONE_INFORMATION z;
    memset(&z, 0xcc, sizeof z);
    DWORD r = GetTimeZoneInformation(&z);
    say("%d", r <= 2);
    say("%d %d %d", z.Bias >= -14 * 60 && z.Bias <= 12 * 60, z.StandardBias == 0, wcslen(z.StandardName) > 0);
    SYSTEMTIME u, l;
    GetSystemTime(&u);
    GetLocalTime(&l);
    LONG away = (LONG)(((LONGLONG)filed(&u) - (LONGLONG)filed(&l)) / 600000000);
    LONG now = z.Bias + (r == TIME_ZONE_ID_DAYLIGHT ? z.DaylightBias : z.StandardBias);
    say("the clock agrees %d", abs(away - now) <= 1);
}
T(GetDynamicTimeZoneInformation) {
    DYNAMIC_TIME_ZONE_INFORMATION d;
    TIME_ZONE_INFORMATION z;
    memset(&d, 0, sizeof d);
    DWORD r = GetDynamicTimeZoneInformation(&d), s = GetTimeZoneInformation(&z);
    say("%d %d", r == s, d.Bias == z.Bias);
    say("%d %d %d", !wcscmp(d.StandardName, z.StandardName), wcslen(d.TimeZoneKeyName) > 0, d.DynamicDaylightTimeDisabled);
    HKEY k = NULL;
    WCHAR p[256] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\";
    say("the zone is in the registry %ld", RegOpenKeyExW(HKEY_LOCAL_MACHINE, wcscat(p, d.TimeZoneKeyName), 0, KEY_READ, &k));
    RegCloseKey(k);
    TIME_ZONE_INFORMATION y = {0};
    say("%d", GetTimeZoneInformationForYear(2020, &d, &y));
    say("%d", y.Bias == z.Bias);
}
T(SystemTimeToTzSpecificLocalTime) {
    static const SYSTEMTIME all[] = {{2024, 1, 0, 15, 12, 30, 5, 7}, {2024, 7, 0, 15, 12, 30, 5, 7}, {2024, 3, 0, 31, 0, 59, 59, 999}, {2024, 3, 0, 31, 1, 0, 0, 0}, {2024, 10, 0, 27, 0, 59, 59, 0}, {2024, 10, 0, 27, 1, 0, 0, 0}, {2024, 12, 0, 31, 23, 30, 0, 0}};
    SYSTEMTIME l;
    for (int i = 0; i < _countof(all); i++) {
        BOOL ok = SystemTimeToTzSpecificLocalTime(&berlin, &all[i], &l);
        say_time("universal", &all[i]);
        say("%d", ok);
        say_time("  here", &l);
    }
    SYSTEMTIME bad = {2024, 13, 0, 1};
    say_e("wrong month", SystemTimeToTzSpecificLocalTime(&berlin, &bad, &l));
}
T(TzSpecificLocalTimeToSystemTime) {
    static const SYSTEMTIME all[] = {{2024, 1, 0, 15, 12, 30, 5, 7}, {2024, 7, 0, 15, 12, 30, 5, 7}, {2024, 3, 0, 31, 2, 30, 0, 0}, {2024, 10, 0, 27, 2, 30, 0, 0}, {2024, 10, 0, 27, 3, 0, 0, 0}, {2024, 1, 0, 1, 0, 30, 0, 0}};
    SYSTEMTIME u;
    for (int i = 0; i < _countof(all); i++) {
        BOOL ok = TzSpecificLocalTimeToSystemTime(&berlin, &all[i], &u);
        say("%d", ok);
        say_time("universal", &u);
    }
    SYSTEMTIME bad = {2024, 2, 0, 30};
    say_e("wrong day", TzSpecificLocalTimeToSystemTime(&berlin, &bad, &u));
    SYSTEMTIME n, l = {0};
    GetSystemTime(&n);
    SystemTimeToTzSpecificLocalTime(NULL, &n, &l);
    say("%d", TzSpecificLocalTimeToSystemTime(NULL, &l, &u));
    say("there and back %d", filed(&n) == filed(&u));
}
T(GetTimeFormatW) {
    static const SYSTEMTIME t = {2024, 7, 1, 15, 14, 5, 9, 0}, m = {2024, 7, 1, 15, 0, 5, 9, 0};
    static const DWORD how[] = {0, TIME_NOSECONDS, TIME_NOMINUTESORSECONDS, TIME_NOTIMEMARKER, TIME_FORCE24HOURFORMAT, TIME_NOTIMEMARKER | TIME_FORCE24HOURFORMAT};
    WCHAR w[64];
    for (int i = 0; i < _countof(how); i++) {
        int n = GetTimeFormatW(US, how[i] | LOCALE_NOUSEROVERRIDE, &t, NULL, w, 64);
        say("%lx: %d", how[i], n);
        say_w("  text", w);
    }
    static const WCHAR *const formats[] = {L"HH':'mm':'ss", L"h:mm:ss tt", L"h t", L"'it is' H 'o''clock'", L"hhh mmm sss ttt", L"", L"yyyy H"};
    for (int i = 0; i < _countof(formats); i++) {
        w[0] = 0;
        int n = GetTimeFormatW(US, 0, i & 1 ? &t : &m, formats[i], w, 64);
        say("%d", n);
        say_w("  text", w);
    }
    say("german %d", GetTimeFormatW(0x407, LOCALE_NOUSEROVERRIDE, &t, NULL, w, 64));
    say_w("  text", w);
    say("japanese %d", GetTimeFormatW(0x411, LOCALE_NOUSEROVERRIDE, &t, L"tt h:mm", w, 64));
    say_w("  text", w);
    say("size %d", GetTimeFormatW(US, 0, &t, L"HH", NULL, 0));
    say_e("too small", GetTimeFormatW(US, 0, &t, L"HH:mm", w, 3));
    SYSTEMTIME bad = t;
    bad.wHour = 24;
    say_e("hour 24", GetTimeFormatW(US, 0, &bad, NULL, w, 64));
    say_e("flags with a format", GetTimeFormatW(US, LOCALE_NOUSEROVERRIDE, &t, L"HH", w, 64));
    say_e("no such language", GetTimeFormatW(0xeeee, 0, &t, NULL, w, 64));
    say("now %d", GetTimeFormatW(US, 0, NULL, L"HH:mm", w, 64));
}
T(GetTimeFormatEx) {
    static const SYSTEMTIME t = {2024, 7, 1, 15, 14, 5, 9, 0};
    static const WCHAR *const names[] = {L"en-US", L"de-DE", L"zh-CN", L"ko-KR", L"ar-SA", L"en-GB", L""};
    WCHAR w[64];
    for (int i = 0; i < _countof(names); i++) {
        int n = GetTimeFormatEx(names[i], LOCALE_NOUSEROVERRIDE, &t, NULL, w, 64);
        say_w("language", names[i]);
        say("  %d", n);
        say_w("  text", w);
        GetTimeFormatEx(names[i], TIME_NOSECONDS | LOCALE_NOUSEROVERRIDE, &t, NULL, w, 64);
        say_w("  short", w);
    }
    say_e("wrong name", GetTimeFormatEx(L"!!", 0, &t, NULL, w, 64));
    say_e("too small", GetTimeFormatEx(L"en-US", 0, &t, L"HH:mm", w, 3));
}
static void burn(void) {
    ULONGLONG end = GetTickCount64() + 60;
    volatile DWORD n = 0;
    while (GetTickCount64() < end) n++;
}
T(GetProcessTimes) {
    FILETIME made, ended, kernel, user, now;
    burn();
    say("%d", GetProcessTimes(GetCurrentProcess(), &made, &ended, &kernel, &user));
    GetSystemTimeAsFileTime(&now);
    say("%d %d", number(made) < number(now), number(now) - number(made) < 600000000ull * 5);
    say("used %d", number(kernel) + number(user) > 0);
    ULONGLONG before = number(kernel) + number(user);
    burn();
    GetProcessTimes(GetCurrentProcess(), &made, &ended, &kernel, &user);
    say("grows %d", number(kernel) + number(user) > before);
    say_e("no process", GetProcessTimes((HANDLE)0x4444, &made, &ended, &kernel, &user));
}
static DWORD WINAPI short_life(void *p) {
    burn();
    return 0;
}
T(GetThreadTimes) {
    FILETIME made, ended, kernel, user, now;
    HANDLE t = CreateThread(NULL, 0, short_life, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    say("%d", GetThreadTimes(t, &made, &ended, &kernel, &user));
    GetSystemTimeAsFileTime(&now);
    say("%d %d", number(made) < number(ended), number(ended) <= number(now) + 200000);
    say("used %d", number(kernel) + number(user) > 0);
    CloseHandle(t);
    say("%d", GetThreadTimes(GetCurrentThread(), &made, &ended, &kernel, &user));
    say_e("no thread", GetThreadTimes((HANDLE)0x4444, &made, &ended, &kernel, &user));
}
T(QueryThreadCycleTime) {
    ULONG64 a = 0, b = 0;
    say("%d", QueryThreadCycleTime(GetCurrentThread(), &a));
    burn();
    QueryThreadCycleTime(GetCurrentThread(), &b);
    say("%d %d", a > 0, b > a);
    say_e("no thread", QueryThreadCycleTime((HANDLE)0x4444, &a));
}
