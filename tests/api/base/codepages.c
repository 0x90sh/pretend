#include "api.h"
#include "wide.h"

T(MultiByteToWideChar) {
    WCHAR w[32];
    int n = MultiByteToWideChar(CP_UTF8, 0, "Gr\xc3\xbc\xc3\x9f" "e \xe2\x82\xac \xf0\x9f\x98\x80", -1, w, 32);
    say("%d", n);
    say_wn("utf8", w, n);
    n = MultiByteToWideChar(1252, 0, "Gr\xfc\xdf" "e \x80", 7, w, 32);
    say("%d", n);
    say_wn("1252", w, n);
    n = MultiByteToWideChar(932, 0, "\x93\xfa\x96\x7b", 4, w, 32);
    say_wn("932", w, n);
    n = MultiByteToWideChar(437, MB_USEGLYPHCHARS, "\x01\x81\xe1", 3, w, 32);
    say_wn("437 glyphs", w, n);
    n = MultiByteToWideChar(1252, MB_COMPOSITE, "\xfc", 1, w, 32);
    say_wn("composite", w, n);
    say("size %d", MultiByteToWideChar(CP_UTF8, 0, "hello", -1, NULL, 0));
    say_e("too small", MultiByteToWideChar(CP_UTF8, 0, "hello", -1, w, 3));
    n = MultiByteToWideChar(CP_UTF8, 0, "a\xff\xc3(", 4, w, 32);
    say_wn("wrong bytes", w, n);
    say_e("wrong bytes, strict", MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "a\xff", 2, w, 32));
    say_e("no such page", MultiByteToWideChar(1, 0, "a", 1, w, 32));
    say_e("utf16 as page", MultiByteToWideChar(1200, 0, "a", 1, w, 32));
    say_e("length 0", MultiByteToWideChar(CP_UTF8, 0, "a", 0, w, 32));
    say_e("NULL", MultiByteToWideChar(CP_UTF8, 0, NULL, 1, w, 32));
    say_e("wrong flags", MultiByteToWideChar(CP_UTF8, MB_COMPOSITE, "a", 1, w, 32));
    say_e("same place", MultiByteToWideChar(1252, 0, (char *)w, 1, w, 32));
    say_e("size below 0", MultiByteToWideChar(1252, 0, "a", 1, w, -1));
    say("utf7 %d %x", MultiByteToWideChar(CP_UTF7, 0, "+AOQ-", 5, w, 32), w[0]);
}
T(WideCharToMultiByte) {
    char b[32] = {0};
    BOOL lost = 5;
    int n = WideCharToMultiByte(CP_UTF8, 0, L"Gr\xfc\xdf" L"e \x20ac \xd83d\xde00", -1, b, 32, NULL, NULL);
    say("%d", n);
    say_bytes("utf8", b, n);
    n = WideCharToMultiByte(1252, 0, L"a\x20ac\x4e2d", 3, b, 32, NULL, &lost);
    say("%d lost %d", n, lost);
    say_bytes("1252", b, n);
    n = WideCharToMultiByte(1252, 0, L"a\x4e2d", 2, b, 32, "_", &lost);
    say_bytes("own letter", b, n);
    n = WideCharToMultiByte(1252, 0, L"\x0100\x2260", 2, b, 32, NULL, &lost);
    say_bytes("nearly the same", b, n);
    n = WideCharToMultiByte(1252, WC_NO_BEST_FIT_CHARS, L"\x0100\x2260", 2, b, 32, NULL, &lost);
    say_bytes("only exact", b, n);
    n = WideCharToMultiByte(932, 0, L"\x65e5\x672c", 2, b, 32, NULL, NULL);
    say_bytes("932", b, n);
    n = WideCharToMultiByte(CP_UTF8, 0, L"a\xd83d" L"b", 3, b, 32, NULL, NULL);
    say_bytes("half a letter", b, n);
    say_e("half a letter, strict", WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, L"a\xd83d" L"b", 3, b, 32, NULL, NULL));
    say("size %d", WideCharToMultiByte(CP_UTF8, 0, L"\x20ac", -1, NULL, 0, NULL, NULL));
    say_e("too small", WideCharToMultiByte(CP_UTF8, 0, L"\x20ac", -1, b, 2, NULL, NULL));
    say_e("own letter in utf8", WideCharToMultiByte(CP_UTF8, 0, L"a", 1, b, 32, "_", NULL));
    say_e("no such page", WideCharToMultiByte(1, 0, L"a", 1, b, 32, NULL, NULL));
    say_e("length 0", WideCharToMultiByte(CP_UTF8, 0, L"a", 0, b, 32, NULL, NULL));
    say_e("NULL", WideCharToMultiByte(CP_UTF8, 0, NULL, 1, b, 32, NULL, NULL));
    n = WideCharToMultiByte(50220, 0, L"\x65e5", 1, b, 32, NULL, NULL);
    say_bytes("50220", b, n);
    n = WideCharToMultiByte(54936, 0, L"\x65e5\xe4", 2, b, 32, NULL, NULL);
    say_bytes("54936", b, n);
}
static void page(UINT cp) {
    CPINFO i = {0};
    if (!GetCPInfo(cp, &i)) {
        say("%u: error %lu", cp, GetLastError());
        return;
    }
    say("%u: size %u, unknown %02x %02x", cp, i.MaxCharSize, i.DefaultChar[0], i.DefaultChar[1]);
    say_bytes("  leading", i.LeadByte, 12);
}
T(GetCPInfo) {
    static const UINT all[] = {437, 850, 874, 932, 936, 949, 950, 1250, 1251, 1252, 1257, 1361, 10000, 20127, 28591, 50220, 54936, 65000, 65001, 1200, 1, 12345};
    for (int i = 0; i < _countof(all); i++) SetLastError(0), page(all[i]);
    say_e("NULL", GetCPInfo(1252, NULL));
    CPINFO i;
    say("own page %d %d", GetCPInfo(CP_ACP, &i), i.MaxCharSize > 0);
}
T(IsValidCodePage) {
    static const UINT all[] = {0, 1, 2, 3, 437, 708, 932, 1200, 1201, 1252, 12000, 28605, 50227, 54936, 65000, 65001, 65002};
    for (int i = 0; i < _countof(all); i++) say("%u: %d", all[i], IsValidCodePage(all[i]));
}
T(GetACP) {
    CPINFOEXA i = {0};
    DWORD n = 0;
    say("%d", IsValidCodePage(GetACP()));
    GetCPInfoExA(CP_ACP, 0, &i);
    say("the page of the system %d", i.CodePage == GetACP());
    GetLocaleInfoW(LOCALE_SYSTEM_DEFAULT, LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&n, 2);
    say("that of the system language %d", n == GetACP());
}
T(GetOEMCP) {
    CPINFOEXA i = {0};
    DWORD n = 0;
    say("%d", IsValidCodePage(GetOEMCP()));
    GetCPInfoExA(CP_OEMCP, 0, &i);
    say("the page of the system %d", i.CodePage == GetOEMCP());
    GetLocaleInfoW(LOCALE_SYSTEM_DEFAULT, LOCALE_IDEFAULTCODEPAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&n, 2);
    say("that of the system language %d", n == GetOEMCP());
}
T(GetStringTypeW) {
    static const WCHAR s[] = L"aZ5 \t.\xe4\x30a2\x4e2d\x5d0\x301";
    WORD t[16];
    for (DWORD k = CT_CTYPE1; k <= CT_CTYPE3; k <<= 1) {
        say("%d", GetStringTypeW(k, s, -1, t));
        for (int i = 0; i < _countof(s); i++) say("  %x: %x", s[i], t[i]);
    }
    say_e("no kind", GetStringTypeW(0, s, 1, t));
    say_e("two kinds", GetStringTypeW(3, s, 1, t));
    say_e("NULL", GetStringTypeW(CT_CTYPE1, NULL, 1, t));
    say_e("length 0", GetStringTypeW(CT_CTYPE1, s, 0, t));
}
T(GetStringTypeA) {
    WORD t[8] = {0};
    LCID us = MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT);
    say("%d", GetStringTypeA(us, CT_CTYPE1, "aB1 \xe4", 5, t));
    for (int i = 0; i < 5; i++) say("%x", t[i]);
    say_e("no kind", GetStringTypeA(us, 7, "a", 1, t));
    say_e("NULL", GetStringTypeA(us, CT_CTYPE1, NULL, 1, t));
}
#define US MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT)
#define TURKISH MAKELCID(MAKELANGID(LANG_TURKISH, SUBLANG_DEFAULT), SORT_DEFAULT)
#define JAPANESE MAKELCID(MAKELANGID(LANG_JAPANESE, SUBLANG_DEFAULT), SORT_DEFAULT)
#define GERMAN MAKELCID(MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), SORT_DEFAULT)
T(LCMapStringW) {
    WCHAR w[64];
    int n = LCMapStringW(US, LCMAP_UPPERCASE, L"stra\xdf" L"e \xe4i\x3c9", -1, w, 64);
    say("%d", n);
    say_w("upper", w);
    LCMapStringW(US, LCMAP_LOWERCASE, L"STRASSE \xc4I", -1, w, 64);
    say_w("lower", w);
    LCMapStringW(TURKISH, LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"title", -1, w, 64);
    say_w("turkish", w);
    LCMapStringW(US, LCMAP_TITLECASE, L"hello big world", -1, w, 64);
    say_w("title", w);
    LCMapStringW(JAPANESE, LCMAP_KATAKANA | LCMAP_HALFWIDTH, L"\x3042\x30a2", -1, w, 64);
    say_w("katakana", w);
    LCMapStringW(JAPANESE, LCMAP_FULLWIDTH, L"abc \xff71", -1, w, 64);
    say_w("wide", w);
    n = LCMapStringW(0x804, LCMAP_TRADITIONAL_CHINESE, L"\x56fd", -1, w, 64);
    say_w("traditional", w);
    BYTE key[128];
    n = LCMapStringW(US, LCMAP_SORTKEY, L"Hello", -1, (WCHAR *)key, sizeof key);
    say_bytes("key", key, n);
    n = LCMapStringW(US, LCMAP_SORTKEY | NORM_IGNORECASE, L"Hello", -1, (WCHAR *)key, sizeof key);
    say_bytes("key without case", key, n);
    say("size %d", LCMapStringW(US, LCMAP_UPPERCASE, L"abc", -1, NULL, 0));
    say_e("too small", LCMapStringW(US, LCMAP_UPPERCASE, L"abc", -1, w, 2));
    say_e("both cases", LCMapStringW(US, LCMAP_UPPERCASE | LCMAP_LOWERCASE, L"abc", -1, w, 64));
    say_e("NULL", LCMapStringW(US, LCMAP_UPPERCASE, NULL, -1, w, 64));
    wcscpy(w, L"same");
    say("in place %d", LCMapStringW(US, LCMAP_UPPERCASE, w, -1, w, 64));
    say_w("  gives", w);
    say_e("no such language", LCMapStringW(0xeeee, LCMAP_UPPERCASE, L"a", -1, w, 64));
}
T(LCMapStringA) {
    char b[32];
    say("%d", LCMapStringA(US, LCMAP_UPPERCASE, "hello \xe4", -1, b, 32));
    say_a("upper", b);
    say("size %d", LCMapStringA(US, LCMAP_LOWERCASE, "ABC", 3, NULL, 0));
    say_e("too small", LCMapStringA(US, LCMAP_LOWERCASE, "ABC", 3, b, 1));
    int n = LCMapStringA(US, LCMAP_SORTKEY, "a", -1, b, 32);
    say_bytes("key", b, n);
    say_e("no flags", LCMapStringA(US, 0, "a", -1, b, 32));
}
T(LCMapStringEx) {
    WCHAR w[64];
    say("%d", LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"abc", -1, w, 64, NULL, NULL, 0));
    say_w("upper", w);
    LCMapStringEx(L"tr-TR", LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, L"I", -1, w, 64, NULL, NULL, 0);
    say_w("turkish", w);
    LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, L"\xc4\x130", -1, w, 64, NULL, NULL, 0);
    say_w("no language", w);
    ULONG_PTR h[2] = {0}, i[2] = {0};
    say("%d", LCMapStringEx(L"en-US", LCMAP_HASH | NORM_IGNORECASE, L"Hello", -1, (WCHAR *)h, 4, NULL, NULL, 0));
    LCMapStringEx(L"en-US", LCMAP_HASH | NORM_IGNORECASE, L"hELLO", -1, (WCHAR *)i, 4, NULL, NULL, 0);
    say("hash %d %x", h[0] == i[0], (int)h[0]);
    NLSVERSIONINFOEX v = {sizeof v};
    say("version %d", GetNLSVersionEx(COMPARE_STRING, L"en-US", &v));
    say_e("no such language", LCMapStringEx(L"no-such-one", LCMAP_UPPERCASE, L"a", -1, w, 64, NULL, NULL, 0));
    say_e("wrong name", LCMapStringEx(L"!!", LCMAP_UPPERCASE, L"a", -1, w, 64, NULL, NULL, 0));
    say_e("reserved", LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"a", -1, w, 64, NULL, (void *)1, 0));
}
T(CompareStringW) {
    static const WCHAR *const all[][2] = {{L"a", L"B"}, {L"a", L"A"}, {L"co-op", L"coop"}, {L"\xe4", L"z"}, {L"\xe4", L"ae"}, {L"\xdf", L"ss"}, {L"file10", L"file9"}, {L"", L"a"}, {L"\x30a2", L"\x3042"}, {L"re\x301", L"r\xe9"}};
    static const DWORD how[] = {0, NORM_IGNORECASE, SORT_STRINGSORT, LINGUISTIC_IGNOREDIACRITIC, NORM_IGNOREKANATYPE, SORT_DIGITSASNUMBERS};
    for (int i = 0; i < _countof(all); i++) {
        int r[_countof(how)];
        for (int j = 0; j < _countof(how); j++) r[j] = CompareStringW(US, how[j], all[i][0], -1, all[i][1], -1);
        say("%d: %d %d %d %d %d %d", i, r[0], r[1], r[2], r[3], r[4], r[5]);
    }
    say("part %d", CompareStringW(US, 0, L"abc", 2, L"abd", 2));
    say("swedish %d german %d", CompareStringW(0x41d, 0, L"\xe4", 1, L"z", 1), CompareStringW(GERMAN, 0, L"\xe4", 1, L"z", 1));
    say_e("NULL", CompareStringW(US, 0, NULL, -1, L"a", -1));
    say_e("wrong flags", CompareStringW(US, 0x80, L"a", -1, L"a", -1));
    say_e("no such language", CompareStringW(0xeeee, 0, L"a", -1, L"a", -1));
}
T(CompareStringA) {
    say("%d %d %d", CompareStringA(US, 0, "abc", -1, "abd", -1), CompareStringA(US, NORM_IGNORECASE, "ABC", -1, "abc", -1), CompareStringA(US, 0, "b", 1, "a", 1));
    say("%d", CompareStringA(US, 0, "\xe4", 1, "b", 1));
    say_e("NULL", CompareStringA(US, 0, NULL, -1, "a", -1));
}
T(CompareStringEx) {
    say("%d", CompareStringEx(L"en-US", NORM_IGNORECASE, L"ABC", -1, L"abc", -1, NULL, NULL, 0));
    say("%d", CompareStringEx(L"de-DE", LINGUISTIC_IGNORECASE | LINGUISTIC_IGNOREDIACRITIC, L"M\xfcller", -1, L"muller", -1, NULL, NULL, 0));
    say("telephone book %d", CompareStringEx(L"de-DE_phoneb", 0, L"\xe4z", -1, L"af", -1, NULL, NULL, 0));
    say("no language %d", CompareStringEx(LOCALE_NAME_INVARIANT, 0, L"a", -1, L"B", -1, NULL, NULL, 0));
    say_e("wrong name", CompareStringEx(L"!!", 0, L"a", -1, L"a", -1, NULL, NULL, 0));
    say_e("NULL", CompareStringEx(L"en-US", 0, L"a", -1, NULL, -1, NULL, NULL, 0));
    say_e("reserved", CompareStringEx(L"en-US", 0, L"a", -1, L"a", -1, NULL, NULL, 1));
}
T(CompareStringOrdinal) {
    say("%d %d %d", CompareStringOrdinal(L"a", -1, L"A", -1, TRUE), CompareStringOrdinal(L"a", -1, L"A", -1, FALSE), CompareStringOrdinal(L"a", -1, L"b", -1, FALSE));
    say("%d %d", CompareStringOrdinal(L"\xe4", 1, L"\xc4", 1, TRUE), CompareStringOrdinal(L"abc", 2, L"ab", 2, FALSE));
    say_e("NULL", CompareStringOrdinal(NULL, -1, L"a", -1, FALSE));
    say_e("length", CompareStringOrdinal(L"a", -2, L"a", -1, FALSE));
}
T(lstrcmpW) {
    say("%d %d %d", lstrcmpW(L"a", L"b"), lstrcmpW(L"b", L"a"), lstrcmpW(L"a", L"a"));
    say("%d %d", lstrcmpW(L"a", L"A"), lstrcmpW(L"co-op", L"coop"));
    say("%d %d %d", lstrcmpW(NULL, L"a"), lstrcmpW(L"a", NULL), lstrcmpW(NULL, NULL));
}
T(lstrcmpiW) {
    say("%d %d %d", lstrcmpiW(L"a", L"B"), lstrcmpiW(L"\xe4", L"\xc4"), lstrcmpiW(L"a", L"A"));
    say("%d %d", lstrcmpiW(NULL, L"a"), lstrcmpiW(L"a", NULL));
}
T(lstrcmpA) {
    say("%d %d %d", lstrcmpA("a", "b"), lstrcmpA("b", "a"), lstrcmpA("a", "A"));
    say("%d", lstrcmpA(NULL, "a"));
}
T(lstrcmpiA) {
    say("%d %d %d", lstrcmpiA("a", "B"), lstrcmpiA("Hello", "hELLO"), lstrcmpiA("b", "A"));
    say("%d", lstrcmpiA("a", NULL));
}
