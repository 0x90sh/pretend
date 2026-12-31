// libs: shell32 advapi32
/* Unusual questions about text, dates, status codes, languages and paths. Every answer is printed. */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

ULONG NTAPI LsaNtStatusToWinError(LONG);

#define COUNT(a) (int)(sizeof(a) / sizeof *(a))
static WCHAR wide[256];
static char narrow[256];

static void letters(const char *what, int n) {
    DWORD error = n ? 0 : GetLastError();
    printf("%s: %d", what, n);
    for (int i = 0; i < n && i < 256; i++) printf(" %x", wide[i]);
    printf(" error %lu\n", error);
}

static void command_lines(void) {
    static const WCHAR *const lines[] = {
        L"tool \"a b\" c\\\\d \"e\\\"f\" \"\"\"g\"\" h\" i\\\\\\\"j",
        L"\"C:\\Some Folder\\x.exe\"next \"\" \t \"open end \\\\",
        L"  \"lead\"\"ing\" \"x\"\"\"y z\"\"\"\" \\\\\\\\\"k l\"",
        L"one\ttwo\nthree \"four\nfive\"six\"seven\" ",
    };
    for (int i = 0; i < COUNT(lines); i++) {
        int n = 0;
        WCHAR **v = CommandLineToArgvW(lines[i], &n);
        printf("line %d: %d", i, n);
        for (int k = 0; k < n; k++) printf(" <%ls>", v[k]);
        printf("\n");
        LocalFree(v);
    }
}

static void date(const char *what, BOOL ok, const SYSTEMTIME *t) {
    printf("  %s %d %u-%u-%u day %u %u:%02u:%02u.%03u\n", what, ok != 0, t->wYear, t->wMonth, t->wDay, t->wDayOfWeek,
           t->wHour, t->wMinute, t->wSecond, t->wMilliseconds);
}

static void dates(void) {
    // year, month, day of the week, day, hour, minute, second, millisecond
    static const SYSTEMTIME all[] = {
        {2024, 2, 0, 29, 23, 59, 59, 999}, {2023, 3, 0, 26, 2, 30, 0, 0}, {2023, 10, 0, 29, 2, 30, 0, 0},
        {2023, 10, 6, 29, 1, 15, 0, 1},    {1601, 1, 0, 1, 0, 0, 0, 0},   {1999, 12, 5, 31, 18, 20, 0, 0},
        {30827, 12, 0, 31, 23, 0, 0, 0},   {2100, 2, 0, 28, 20, 0, 0, 0}, {2023, 2, 0, 29, 1, 0, 0, 0},
        {2020, 13, 0, 1, 0, 0, 0, 0},      {2020, 6, 0, 1, 24, 0, 0, 0},  {1600, 6, 0, 1, 0, 0, 0, 0},
    };
    TIME_ZONE_INFORMATION zones[3] = {{-60}, {-345}, {180}};
    zones[0].StandardDate = (SYSTEMTIME){0, 10, 0, 5, 3};
    zones[0].DaylightDate = (SYSTEMTIME){0, 3, 0, 5, 2};
    zones[0].DaylightBias = -60;
    // south of the equator, and half an hour
    zones[2].StandardDate = (SYSTEMTIME){0, 2, 6, 3, 23, 59, 59, 999};
    zones[2].DaylightDate = (SYSTEMTIME){0, 10, 6, 1, 0};
    zones[2].DaylightBias = -30;
    for (int i = 0; i < COUNT(all); i++) {
        FILETIME f = {0};
        BOOL ok = SystemTimeToFileTime(&all[i], &f);
        printf("date %d: %d %08lx%08lx\n", i, ok != 0, f.dwHighDateTime, f.dwLowDateTime);
        for (int z = 0; z < 3; z++) {
            SYSTEMTIME there = {0}, back = {0};
            ok = SystemTimeToTzSpecificLocalTime(&zones[z], &all[i], &there);
            date("there", ok, &there);
            ok = TzSpecificLocalTimeToSystemTime(&zones[z], &all[i], &back);
            date("back", ok, &back);
        }
    }
}

static void codes(void) {
    static const DWORD more[] = {0, 0x103, 0x40000000, 0x80000005, 0x8000001a, 0xc0020001, 0xc0070005, 0xd0000022, 0x12345678};
    for (DWORD s = 0xc0000001; s < 0xc0000480; s += 13) printf("%lx=%lu ", s, LsaNtStatusToWinError(s));
    for (int i = 0; i < COUNT(more); i++) printf("%lx=%lu ", more[i], LsaNtStatusToWinError(more[i]));
    printf("\n");
}

static void code_pages(void) {
    static const UINT pages[] = {437, 850, 932, 936, 949, 1250, 1251, 1253, 1255, 28605, 54936, 65000, 65001, 12345};
    static const WCHAR text[] = L"Stra\xdf" L"e \x3a9 \x416 \x65e5\x672c \xd83d\xde00 \xfb01 \x20ac \xd800!";
    static const char bytes[] = "a\x82\xa0\x81 \xe9\xc3\xa9\xf0\x9f\x98\x80\xff+AGE-z";
    for (int i = 0; i < COUNT(pages); i++) {
        for (int strict = 0; strict < 2; strict++) {
            BOOL lost = FALSE;
            BOOL utf = pages[i] == 65000 || pages[i] == 65001;
            DWORD flags = !strict ? 0 : utf || pages[i] == 54936 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS;
            SetLastError(0);
            int n = WideCharToMultiByte(pages[i], flags, text, -1, narrow, sizeof narrow, NULL, utf ? NULL : &lost);
            printf("to %u strict %d: %d lost %d error %lu", pages[i], strict, n, lost, n ? 0 : GetLastError());
            for (int k = 0; k < n; k++) printf(" %02x", (unsigned char)narrow[k]);
            printf("\nfrom %u strict %d", pages[i], strict);
            SetLastError(0);
            letters("", MultiByteToWideChar(pages[i], strict ? MB_ERR_INVALID_CHARS : 0, bytes, -1, wide, 256));
        }
    }
}

static void languages(void) {
    static const WCHAR *const names[] = {L"tr-TR", L"el-GR", L"de-DE", L"lt-LT", L"az-Latn-AZ", L"ja-JP", L"zh-CN", L""};
    static const DWORD maps[] = {
        LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, LCMAP_UPPERCASE,
        LCMAP_TITLECASE, LCMAP_FULLWIDTH | LCMAP_KATAKANA, LCMAP_HALFWIDTH | LCMAP_HIRAGANA,
        LCMAP_TRADITIONAL_CHINESE, LCMAP_SIMPLIFIED_CHINESE, LCMAP_UPPERCASE | LCMAP_LOWERCASE,
    };
    static const DWORD folds[] = {MAP_FOLDDIGITS, MAP_EXPAND_LIGATURES, MAP_COMPOSITE, MAP_FOLDCZONE, MAP_PRECOMPOSED};
    static const WCHAR text[] = L"iI\x131\x130 \x3a3\x3c3\x3c2\x3ac \xdf\x1e9e \x1c6 \x30ab\x3042\xff76\xff9e A1 \x53f0\x81fa";
    static const WCHAR odd[] = L"\x661\xb2\x2167 \xfb03\x1c6\xc6 \xe9" L"e\x301 \x3392\xff21";
    for (int i = 0; i < COUNT(names); i++)
        for (int k = 0; k < COUNT(maps); k++) {
            printf("%ls %lx", names[i], maps[k]);
            SetLastError(0);
            letters("", LCMapStringEx(names[i], maps[k], text, -1, wide, 256, NULL, NULL, 0));
        }
    for (int i = 0; i < COUNT(folds); i++) {
        printf("fold %lx", folds[i]);
        SetLastError(0);
        letters("", FoldStringW(folds[i], odd, -1, wide, 256));
    }
    static const WCHAR *const pairs[][2] = {
        {L"stra\xdf" L"e", L"STRASSE"}, {L"\x131", L"I"}, {L"file10", L"file9"}, {L"co-op", L"coop"}, {L"re\x301sume\x301", L"r\xe9sum\xe9"},
        {L"\xe4", L"z"}, {L"", L"a"}, {L"\xd800", L"\xe000"},
    };
    for (int i = 0; i < COUNT(pairs); i++) {
        printf("pair %d: %d %d", i, CompareStringOrdinal(pairs[i][0], -1, pairs[i][1], -1, FALSE),
               CompareStringOrdinal(pairs[i][0], -1, pairs[i][1], -1, TRUE));
        static const DWORD how[] = {0, NORM_IGNORECASE, LINGUISTIC_IGNOREDIACRITIC, SORT_STRINGSORT, SORT_DIGITSASNUMBERS};
        for (int k = 0; k < COUNT(how); k++)
            printf(" %d %d", CompareStringEx(L"sv-SE", how[k], pairs[i][0], -1, pairs[i][1], -1, NULL, NULL, 0),
                   CompareStringEx(L"", how[k], pairs[i][0], -1, pairs[i][1], -1, NULL, NULL, 0));
        printf("\n");
    }
}

static void language_names(void) {
    static const WCHAR *const names[] = {
        L"en-US", L"DE-ch", L"sr-Latn-RS", L"zh-Hant-TW", L"zh-TW", L"es-ES_tradnl", L"es-ES", L"xx-YY", L"", L"tlh", L"en",
        L"no", L"nb-NO", L"iu-Cans-CA", L"en-DE", L"de-DE_phoneb", L"qps-ploc", L"en_US", L"mn-Mong-CN", L"a-very-long-name-that-is-none",
    };
    for (int i = 0; i < COUNT(names); i++) {
        SetLastError(0);
        LCID id = LocaleNameToLCID(names[i], 0);
        printf("%ls = %lx error %lu valid %d", names[i], id, id ? 0 : GetLastError(), IsValidLocaleName(names[i]));
        SetLastError(0);
        letters(" back", LCIDToLocaleName(id, wide, 256, 0));
        DWORD page = 77;
        int n = GetLocaleInfoEx(names[i], LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (WCHAR *)&page, 2);
        printf("  code page %d %lu", n, page);
        letters(" language", GetLocaleInfoEx(names[i], LOCALE_SISO639LANGNAME, wide, 256));
    }
}

static void messages(void) {
    static const WCHAR *const texts[] = {
        L"%1!-12s!|%2!08X!|%3!+d!|%%|%4!c!%n%r%t%0gone",
        L"%3!u! %1!*.*s! end", L"%2!5.3lu!%1!.2s!%b%.%!", L"plain 100%% %9", L"", L"%1!I64x!", L"line one\r\nline two\nthree",
    };
    DWORD_PTR args[] = {(DWORD_PTR)L"first", 48879, (DWORD_PTR)-5, L'q', 6, 7, 8, 9, 10};
    DWORD_PTR sized[] = {9, 3, (DWORD_PTR)L"abcdef", 42, 1, 2, 3, 4, 5};
    static const DWORD widths[] = {0, 20, FORMAT_MESSAGE_MAX_WIDTH_MASK};
    for (int i = 0; i < COUNT(texts); i++)
        for (int w = 0; w < COUNT(widths); w++) {
            DWORD how = FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY | widths[w];
            printf("message %d width %lx", i, widths[w]);
            SetLastError(0);
            letters("", FormatMessageW(how, texts[i], 0, 0, wide, 256, (va_list *)(i == 1 ? sized : args)));
            if (w == 0) {
                printf("message %d as it is", i);
                SetLastError(0);
                letters("", FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, texts[i], 0, 0, wide, 256, NULL));
            }
        }
}

static void paths(void) {
    static const WCHAR *const all[] = {
        L"C:\\a\\..\\b\\.\\c.txt", L"C:/x//y/", L"C:\\trail. . ", L"\\\\server\\share\\..\\..\\z", L"C:\\con", L"C:\\dir\\nul.txt",
        L"aux", L"COM1:", L"\\\\.\\pipe\\..\\a", L"\\\\?\\C:\\a\\..\\b", L"C:\\..\\..\\up", L"C:\\sp ace \\file .", L"\\\\.\\C:\\x\\.\\y",
        L"C:\\...\\d", L"//one/two/three/../four", L"C:\\a\\b\\..\\..\\..", L"\\\\?\\UNC\\s\\t\\..\\u", L"C:\\dir\\",
    };
    for (int i = 0; i < COUNT(all); i++) {
        WCHAR *part = NULL, tiny[3];
        DWORD need = GetFullPathNameW(all[i], 3, tiny, NULL);
        SetLastError(0);
        DWORD n = GetFullPathNameW(all[i], 256, wide, &part);
        printf("path <%ls> %lu <%ls> part %d small %lu\n", all[i], n, n ? wide : L"", part ? (int)(part - wide) : -1,
               need);
    }
}

int main(void) {
    command_lines();
    dates();
    codes();
    code_pages();
    languages();
    language_names();
    messages();
    paths();
    return 0;
}
