#include "api.h"

static unsigned long long number(FILETIME t) {
    return (unsigned long long)t.dwHighDateTime << 32 | t.dwLowDateTime;
}
T(GetSystemTimeAsFileTime) {
    FILETIME a, b;
    SYSTEMTIME s;
    GetSystemTimeAsFileTime(&a);
    Sleep(30);
    GetSystemTimeAsFileTime(&b);
    say("%d", number(b) - number(a) >= 200000 && number(b) - number(a) < 20000000);
    FileTimeToSystemTime(&a, &s);
    say("%d", s.wYear >= 2024 && s.wYear < 2100);
}
T(GetSystemTimePreciseAsFileTime) {
    FILETIME a, b, c;
    GetSystemTimeAsFileTime(&a);
    GetSystemTimePreciseAsFileTime(&b);
    GetSystemTimePreciseAsFileTime(&c);
    say("%d %d", number(b) + 10000 >= number(a), number(c) >= number(b));
    say("near %d", number(b) - number(a) + 10000 < 10000000);
}
static void date(SYSTEMTIME *s) {
    say("%u-%u-%u %u:%u:%u.%u, day %u", s->wYear, s->wMonth, s->wDay, s->wHour, s->wMinute, s->wSecond, s->wMilliseconds, s->wDayOfWeek);
}
T(FileTimeToSystemTime) {
    SYSTEMTIME s;
    FILETIME t = {0, 0};
    say("%d", FileTimeToSystemTime(&t, &s));
    date(&s);
    t.dwHighDateTime = 0x01dc0000, t.dwLowDateTime = 0x12345678;
    say("%d", FileTimeToSystemTime(&t, &s));
    date(&s);
    t.dwHighDateTime = 0x80000000;
    say_e("too far", FileTimeToSystemTime(&t, &s));
    t.dwHighDateTime = 0x7fffffff;
    say_e("the last", FileTimeToSystemTime(&t, &s));
    date(&s);
}
T(SystemTimeToFileTime) {
    SYSTEMTIME s = {2024, 2, 9, 29, 23, 59, 59, 999};
    FILETIME t;
    say("%d", SystemTimeToFileTime(&s, &t));
    say("%llu", number(t));
    s.wYear = 2023;
    say_e("no such day", SystemTimeToFileTime(&s, &t));
    s.wYear = 1600;
    say_e("too early", SystemTimeToFileTime(&s, &t));
    s.wYear = 2024, s.wHour = 24;
    say_e("no such hour", SystemTimeToFileTime(&s, &t));
}
T(CompareFileTime) {
    FILETIME a = {5, 1}, b = {4, 2}, c = {6, 1};
    say("%ld %ld %ld %ld", CompareFileTime(&a, &b), CompareFileTime(&b, &a), CompareFileTime(&a, &a), CompareFileTime(&a, &c));
}
T(FileTimeToLocalFileTime) {
    FILETIME a = {0x12345678, 0x01dc0000}, b, c;
    TIME_ZONE_INFORMATION z;
    DWORD k = GetTimeZoneInformation(&z);
    LONG bias = z.Bias + (k == TIME_ZONE_ID_DAYLIGHT ? z.DaylightBias : k == TIME_ZONE_ID_STANDARD ? z.StandardBias : 0);
    say("%d", FileTimeToLocalFileTime(&a, &b));
    say("%d", (long long)(number(a) - number(b)) == bias * 600000000LL);
    LocalFileTimeToFileTime(&b, &c);
    say("%d", number(a) == number(c));
}
T(LocalFileTimeToFileTime) {
    FILETIME a = {0x12345678, 0x01dc0000}, b, c;
    say("%d", LocalFileTimeToFileTime(&a, &b));
    FileTimeToLocalFileTime(&b, &c);
    say("%d", number(a) == number(c));
}
T(DosDateTimeToFileTime) {
    FILETIME t;
    SYSTEMTIME s;
    say("%d", DosDateTimeToFileTime(44 << 9 | 2 << 5 | 29, 23 << 11 | 59 << 5 | 29, &t));
    FileTimeToSystemTime(&t, &s);
    date(&s);
    say_e("no such day", DosDateTimeToFileTime(0, 0, &t));
}

T(GetDateFormatW) {
    WCHAR w[100];
    SYSTEMTIME s = {2024, 2, 0, 9, 13, 5, 7, 0};
    LCID us = MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), 0), de = MAKELCID(MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), 0);
    int n = GetDateFormatW(us, DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE, &s, NULL, w, 100);
    say("%d %ls", n, w);
    n = GetDateFormatW(us, DATE_LONGDATE | LOCALE_NOUSEROVERRIDE, &s, NULL, w, 100);
    say("%d %ls", n, w);
    n = GetDateFormatW(de, DATE_LONGDATE | LOCALE_NOUSEROVERRIDE, &s, NULL, w, 100);
    say("%d %ls", n, w);
    n = GetDateFormatW(us, DATE_YEARMONTH | LOCALE_NOUSEROVERRIDE, &s, NULL, w, 100);
    say("%d %ls", n, w);
    n = GetDateFormatW(LOCALE_INVARIANT, 0, &s, L"yyyy'-'MM'-'dd ddd dddd d M MMM MMMM yy y gg", w, 100);
    say("%d %ls", n, w);
    say("length %d", GetDateFormatW(LOCALE_INVARIANT, 0, &s, L"yyyy", NULL, 0));
    say("today %d", GetDateFormatW(LOCALE_INVARIANT, 0, NULL, L"yyyyMMdd", w, 100));
    say_e("too small", GetDateFormatW(us, 0, &s, L"yyyy", w, 3));
    say_e("picture and flag", GetDateFormatW(us, DATE_LONGDATE, &s, L"yyyy", w, 100));
    s.wDay = 31;
    say_e("no such day", GetDateFormatW(us, 0, &s, L"yyyy", w, 100));
}
T(GetDateFormatEx) {
    WCHAR w[100];
    SYSTEMTIME s = {2024, 12, 0, 24, 13, 5, 7, 0};
    const WCHAR *all[] = {L"en-US", L"en-GB", L"de-DE", L"fr-FR", L"ja-JP", L"ru-RU", L""};
    for (int i = 0; i < 7; i++) {
        int n = GetDateFormatEx(all[i], DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE, &s, NULL, w, 100, NULL);
        say("%ls: %d %ls", all[i], n, w);
        n = GetDateFormatEx(all[i], DATE_LONGDATE | LOCALE_NOUSEROVERRIDE, &s, NULL, w, 100, NULL);
        say_bytes("long", w, n * 2);
    }
    say_e("no such place", GetDateFormatEx(L"xx-yy-zz-!!", 0, &s, L"yyyy", w, 100, NULL));
}

T(IsDBCSLeadByte) {
    say("%d %d", IsDBCSLeadByte(0x81), IsDBCSLeadByte('a'));
}
T(IsDBCSLeadByteEx) {
    say("%d %d %d %d", IsDBCSLeadByteEx(932, 0x81), IsDBCSLeadByteEx(932, 0xa1), IsDBCSLeadByteEx(936, 0x81), IsDBCSLeadByteEx(1252, 0x81));
    say_e("unknown", IsDBCSLeadByteEx(12345, 0x81));
}
T(GetSystemDefaultLCID) {
    LCID l = GetSystemDefaultLCID();
    say("%d %d", l != 0, LANGIDFROMLCID(l) == GetSystemDefaultLangID());
    say("known %d", IsValidLocale(l, LCID_INSTALLED));
}
T(GetUserGeoID) {
    WCHAR w[10], u[10];
    GEOID g = GetUserGeoID(GEOCLASS_NATION);
    int n = GetGeoInfoW(g, GEO_ISO2, w, 10, 0);
    say("%d %d", g != GEOID_NOT_AVAILABLE, n);
    n = GetUserDefaultGeoName(u, 10);
    say("%d %d", n, !wcscmp(w, u));
    say("region %d", GetUserGeoID(GEOCLASS_REGION));
}
T(GetGeoInfoW) {
    WCHAR w[100];
    int kinds[] = {GEO_ISO2, GEO_ISO3, GEO_NATION, GEO_LATITUDE, GEO_LONGITUDE};
    for (int i = 0; i < 5; i++) {
        int n = GetGeoInfoW(94, kinds[i], w, 100, 0);
        say("%d %ls", n, w);
    }
    int n = GetGeoInfoW(244, GEO_FRIENDLYNAME, w, 100, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US));
    say("%d %d", n > 0, wcslen(w) + 1 == n);
    say("length %d", GetGeoInfoW(94, GEO_ISO2, NULL, 0, 0));
    say_e("too small", GetGeoInfoW(94, GEO_ISO2, w, 2, 0));
    say_e("no such place", GetGeoInfoW(9999, GEO_ISO2, w, 100, 0));
}
T(VerSetConditionMask) {
    DWORDLONG m = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
    say("%llx", m);
    m = VerSetConditionMask(m, VER_MINORVERSION | VER_SERVICEPACKMAJOR, VER_LESS);
    say("%llx", m);
    OSVERSIONINFOEXW v = {sizeof v, 6, 1};
    say("%d", VerifyVersionInfoW(&v, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL)));
    v.dwMajorVersion = 99;
    say_e("later than this", VerifyVersionInfoW(&v, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL)));
}
T(GetProductInfo) {
    DWORD kind = 0;
    say("%d", GetProductInfo(10, 0, 0, 0, &kind));
    say("%d", kind != PRODUCT_UNDEFINED);
    say("%d", GetProductInfo(5, 0, 0, 0, &kind));
    say("before 6: %lx", kind);
}
T(AreFileApisANSI) {
    say("%d", AreFileApisANSI() != 0);
    SetFileApisToOEM();
    say("%d", AreFileApisANSI() != 0);
    SetFileApisToANSI();
    say("%d", AreFileApisANSI() != 0);
}
