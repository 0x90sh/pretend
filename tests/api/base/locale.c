#include "api.h"
#include "wide.h"

#define US MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT)
static const LCTYPE texts[] = {
    LOCALE_SLIST, LOCALE_SDECIMAL, LOCALE_STHOUSAND, LOCALE_SGROUPING, LOCALE_SNATIVEDIGITS, LOCALE_SCURRENCY, LOCALE_SINTLSYMBOL, LOCALE_SMONDECIMALSEP,
    LOCALE_SMONTHOUSANDSEP, LOCALE_SMONGROUPING, LOCALE_ICURRDIGITS, LOCALE_ICURRENCY, LOCALE_INEGCURR, LOCALE_SPOSITIVESIGN, LOCALE_SNEGATIVESIGN,
    LOCALE_SSHORTDATE, LOCALE_SLONGDATE, LOCALE_STIMEFORMAT, LOCALE_SSHORTTIME, LOCALE_SYEARMONTH, LOCALE_ICALENDARTYPE, LOCALE_IFIRSTDAYOFWEEK,
    LOCALE_IFIRSTWEEKOFYEAR, LOCALE_IMEASURE, LOCALE_IDIGITS, LOCALE_ILZERO, LOCALE_INEGNUMBER, LOCALE_IDEFAULTCODEPAGE, LOCALE_IDEFAULTANSICODEPAGE,
    LOCALE_SDAYNAME1, LOCALE_SDAYNAME7, LOCALE_SABBREVDAYNAME1, LOCALE_SMONTHNAME1, LOCALE_SMONTHNAME12, LOCALE_SABBREVMONTHNAME3, LOCALE_S1159, LOCALE_S2359,
    LOCALE_SISO639LANGNAME, LOCALE_SISO3166CTRYNAME, LOCALE_SENGLISHLANGUAGENAME, LOCALE_SENGLISHCOUNTRYNAME, LOCALE_SNATIVELANGUAGENAME,
    LOCALE_SNATIVECOUNTRYNAME, LOCALE_ILANGUAGE, LOCALE_ICOUNTRY, LOCALE_SNAME, LOCALE_SPARENT, LOCALE_SABBREVLANGNAME, LOCALE_SSCRIPTS, LOCALE_IREADINGLAYOUT,
    LOCALE_IPAPERSIZE, LOCALE_SENGCURRNAME, LOCALE_SNATIVECURRNAME, LOCALE_SNAN, LOCALE_SPOSINFINITY, LOCALE_IGEOID, LOCALE_SKEYBOARDSTOINSTALL,
};
T(GetLocaleInfoW) {
    static const WCHAR *const names[] = {L"en-US", L"de-DE", L"ja-JP", L"ar-SA", L"hi-IN"};
    for (int k = 0; k < _countof(names); k++) {
        LCID id = LocaleNameToLCID(names[k], 0);
        say_w("language", names[k]);
        for (int i = 0; i < _countof(texts); i++) {
            WCHAR w[128] = L"";
            char what[16];
            int n = GetLocaleInfoW(id, texts[i] | LOCALE_NOUSEROVERRIDE, w, 128);
            sprintf(what, "%lx %d", texts[i], n);
            say_w(what, w);
        }
    }
    DWORD n = 0;
    int len = GetLocaleInfoW(US, LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&n, 2);
    say("number %d %lu", len, n);
    say("size %d", GetLocaleInfoW(US, LOCALE_SENGLISHLANGUAGENAME, NULL, 0));
    WCHAR w[4];
    say_e("too small", GetLocaleInfoW(US, LOCALE_SENGLISHLANGUAGENAME, w, 4));
    say_e("no such thing", GetLocaleInfoW(US, 0xfff, w, 4));
    say_e("no such language", GetLocaleInfoW(0xeeee, LOCALE_SLIST, w, 4));
    say_e("NULL", GetLocaleInfoW(US, LOCALE_SLIST, NULL, 4));
}
T(GetLocaleInfoA) {
    char b[80];
    static const LCTYPE all[] = {LOCALE_SDECIMAL, LOCALE_SSHORTDATE, LOCALE_SCURRENCY, LOCALE_SENGLANGUAGE, LOCALE_IDEFAULTANSICODEPAGE};
    for (int i = 0; i < _countof(all); i++) {
        int n = GetLocaleInfoA(US, all[i] | LOCALE_NOUSEROVERRIDE, b, sizeof b);
        say("%d", n);
        say_a("text", b);
    }
    say("%d", GetLocaleInfoA(MAKELCID(MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), 0), LOCALE_SMONTHNAME3 | LOCALE_NOUSEROVERRIDE, b, sizeof b));
    say_a("march", b);
    say("size %d", GetLocaleInfoA(US, LOCALE_SENGLANGUAGE, NULL, 0));
    say_e("too small", GetLocaleInfoA(US, LOCALE_SENGLANGUAGE, b, 3));
    say_e("no such language", GetLocaleInfoA(0xeeee, LOCALE_SLIST, b, 3));
}
T(GetLocaleInfoEx) {
    WCHAR w[80];
    static const WCHAR *const names[] = {L"en-US", L"de-CH", L"zh-TW", L"fr", L"sr-Latn-RS", L"", L"EN-us", L"de-DE_phoneb"};
    for (int i = 0; i < _countof(names); i++) {
        w[0] = 0;
        say_w("language", names[i]);
        int n = GetLocaleInfoEx(names[i], LOCALE_SENGLISHDISPLAYNAME, w, 80);
        say("%d", n);
        say_w("  name", w);
        GetLocaleInfoEx(names[i], LOCALE_SNATIVEDISPLAYNAME, w, 80);
        say_w("  native", w);
        GetLocaleInfoEx(names[i], LOCALE_SNAME, w, 80);
        say_w("  short", w);
        DWORD k = 0;
        n = GetLocaleInfoEx(names[i], LOCALE_ILANGUAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&k, 2);
        say("  number %d %lx", n, k);
    }
    say("neutral %d", GetLocaleInfoEx(L"de", LOCALE_INEUTRAL | LOCALE_RETURN_NUMBER, w, 2));
    say("  %d", *(int *)w);
    LOCALESIGNATURE s = {0};
    say("signature %d", GetLocaleInfoEx(L"en-US", LOCALE_FONTSIGNATURE, (LPWSTR)&s, sizeof s / 2));
    say_bytes("  is", &s, sizeof s);
    say_e("unknown", GetLocaleInfoEx(L"xx-YY", LOCALE_SNAME, w, 80));
    say_e("wrong name", GetLocaleInfoEx(L"not a language", LOCALE_SNAME, w, 80));
    say("mine %d", GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, LOCALE_SNAME, w, 80) > 2);
}
T(IsValidLocale) {
    static const LCID all[] = {0x409, 0x407, 0x7f, 0x411, 0x7, 0, 0x400, 0x800, 0xeeee, 0x10407, 0x40409};
    for (int i = 0; i < _countof(all); i++) say("%lx: %d %d", all[i], IsValidLocale(all[i], LCID_INSTALLED), IsValidLocale(all[i], LCID_SUPPORTED));
}
static int count, us;
static DWORD sum;
static BOOL CALLBACK each_w(LPWSTR s) {
    count++, sum = sum * 31 + wcstoul(s, NULL, 16), us += !wcscmp(s, L"00000409");
    return TRUE;
}
static BOOL CALLBACK each_a(LPSTR s) {
    count++, sum = sum * 31 + strtoul(s, NULL, 16), us += !strcmp(s, "00000409");
    return TRUE;
}
static BOOL CALLBACK only_one(LPWSTR s) {
    count++;
    return FALSE;
}
T(EnumSystemLocalesW) {
    static const DWORD all[] = {LCID_INSTALLED, LCID_SUPPORTED, LCID_INSTALLED | LCID_ALTERNATE_SORTS, LCID_ALTERNATE_SORTS};
    for (int i = 0; i < _countof(all); i++) {
        count = us = sum = 0;
        BOOL ok = EnumSystemLocalesW(each_w, all[i]);
        say("%lx: %d, %d languages, english %d, sum %lx", all[i], ok, count, us, sum);
    }
    count = 0;
    BOOL ok = EnumSystemLocalesW(only_one, LCID_SUPPORTED);
    say("stopped %d after %d", ok, count);
    say_e("NULL", EnumSystemLocalesW(NULL, LCID_SUPPORTED));
    say_e("wrong flags", EnumSystemLocalesW(each_w, 0x100));
}
T(EnumSystemLocalesA) {
    count = us = sum = 0;
    BOOL ok = EnumSystemLocalesA(each_a, LCID_SUPPORTED);
    say("%d, %d languages, english %d, sum %lx", ok, count, us, sum);
    say_e("NULL", EnumSystemLocalesA(NULL, LCID_SUPPORTED));
}
T(GetThreadLocale) {
    say("the user's %d", GetThreadLocale() == GetUserDefaultLCID());
    SetThreadLocale(0x407);
    say("%lx", GetThreadLocale());
    SetThreadLocale(LOCALE_USER_DEFAULT);
    say("the user's %d", GetThreadLocale() == GetUserDefaultLCID());
}
T(SetThreadLocale) {
    say("%d", SetThreadLocale(0x411));
    say("%lx", GetThreadLocale());
    say_e("no such language", SetThreadLocale(0xeeee));
    say("still %lx", GetThreadLocale());
    say("system %d", SetThreadLocale(LOCALE_SYSTEM_DEFAULT));
    say("%d", GetThreadLocale() == GetSystemDefaultLCID());
    SetThreadLocale(LOCALE_USER_DEFAULT);
}
T(GetUserDefaultLCID) {
    LCID id = GetUserDefaultLCID();
    say("%d %d", IsValidLocale(id, LCID_INSTALLED), LANGIDFROMLCID(id) == GetUserDefaultLangID());
    say("%d", LocaleNameToLCID(LOCALE_NAME_USER_DEFAULT, 0) == id);
}
T(GetUserDefaultLangID) {
    say("%d %d", PRIMARYLANGID(GetUserDefaultLangID()) != 0, GetUserDefaultLangID() == LANGIDFROMLCID(ConvertDefaultLocale(LOCALE_USER_DEFAULT)));
}
T(GetSystemDefaultLangID) {
    say("%d %d", PRIMARYLANGID(GetSystemDefaultLangID()) != 0, GetSystemDefaultLangID() == LANGIDFROMLCID(GetSystemDefaultLCID()));
}
T(GetUserDefaultUILanguage) {
    WCHAR w[256];
    ULONG n = 0, size = 256;
    LANGID id = GetUserDefaultUILanguage();
    say("%d", IsValidLocale(id, LCID_INSTALLED));
    say("%d", GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &n, w, &size));
    say("the first of the list %d", n > 0 && wcstoul(w, NULL, 16) == id);
}
T(GetSystemDefaultUILanguage) {
    say("%d", IsValidLocale(GetSystemDefaultUILanguage(), LCID_INSTALLED));
}
T(GetUserDefaultLocaleName) {
    WCHAR w[LOCALE_NAME_MAX_LENGTH], a[LOCALE_NAME_MAX_LENGTH];
    int n = GetUserDefaultLocaleName(w, _countof(w));
    say("%d", n == (int)wcslen(w) + 1);
    LCIDToLocaleName(GetUserDefaultLCID(), a, _countof(a), 0);
    say("the same as by number %d", !wcscmp(a, w));
    say_e("too small", GetUserDefaultLocaleName(w, 2));
    say_e("NULL", GetUserDefaultLocaleName(NULL, 5));
}
T(LocaleNameToLCID) {
    static const WCHAR *const all[] = {L"en-US", L"de-DE", L"DE-de", L"de", L"", L"zh-Hans", L"zh-CN", L"de-DE_phoneb", L"es-ES_tradnl", L"en-DE", L"xx-YY", L"de_DE"};
    for (int i = 0; i < _countof(all); i++) {
        LCID id = LocaleNameToLCID(all[i], 0);
        say_w("name", all[i]);
        say("  %lx, neutral ones too %lx", id, LocaleNameToLCID(all[i], LOCALE_ALLOW_NEUTRAL_NAMES));
    }
    say_e("wrong name", LocaleNameToLCID(L"not a language", 0));
}
T(LCIDToLocaleName) {
    static const LCID all[] = {0x409, 0x407, 0x7f, 0x7, 0x804, 0x10407, 0xeeee, 0x40a};
    WCHAR w[LOCALE_NAME_MAX_LENGTH];
    for (int i = 0; i < _countof(all); i++) {
        w[0] = 0;
        SetLastError(0);
        int n = LCIDToLocaleName(all[i], w, _countof(w), 0);
        say("%lx: %d %lu", all[i], n, GetLastError());
        say_w("  name", w);
    }
    say("neutral %d", LCIDToLocaleName(0x7, w, _countof(w), LOCALE_ALLOW_NEUTRAL_NAMES));
    say_w("  name", w);
    say("size %d", LCIDToLocaleName(0x409, NULL, 0, 0));
    say_e("too small", LCIDToLocaleName(0x409, w, 3, 0));
}
T(ResolveLocaleName) {
    static const WCHAR *const all[] = {L"en-US", L"en", L"de-ZZ", L"en-XX", L"zh-Hant", L"", L"xx", L"sr", L"fr-FR-extra"};
    WCHAR w[LOCALE_NAME_MAX_LENGTH];
    for (int i = 0; i < _countof(all); i++) {
        w[0] = 0;
        SetLastError(0);
        int n = ResolveLocaleName(all[i], w, _countof(w));
        say_w("name", all[i]);
        say("  %d %lu", n, GetLastError());
        say_w("  gives", w);
    }
    say_e("wrong name", ResolveLocaleName(L"not a language", w, _countof(w)));
    say("size %d", ResolveLocaleName(L"en", NULL, 0));
    say_e("too small", ResolveLocaleName(L"en", w, 3));
}
