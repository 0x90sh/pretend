// Functions outside functions.txt that the same programs tend to call next.
// libs: normaliz
#include "api.h"
#include "wide.h"
#include <psapi.h>
#include <tlhelp32.h>

#define ME GetCurrentProcess()

T(GetCurrentThreadStackLimits) {
    ULONG_PTR low = 0, high = 0;
    GetCurrentThreadStackLimits(&low, &high);
    say("%d %d", (ULONG_PTR)&low > low && (ULONG_PTR)&low < high, high - low == 1 << 20);
}
T(GetActiveProcessorCount) {
    SYSTEM_INFO s;
    GetSystemInfo(&s);
    say("%d %d", GetActiveProcessorCount(0) == s.dwNumberOfProcessors, GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) >= s.dwNumberOfProcessors);
    say("%lu", GetActiveProcessorCount(7));
    say("groups %u, at most %d", GetActiveProcessorGroupCount(), GetMaximumProcessorCount(0) >= s.dwNumberOfProcessors);
}
T(GetNumaHighestNodeNumber) {
    ULONG n = 77;
    ULONGLONG mask = 0;
    UCHAR node = 9;
    say("%d %lu", GetNumaHighestNodeNumber(&n), n);
    BOOL ok = GetNumaNodeProcessorMask(0, &mask);
    say("%d %d", ok, mask != 0);
    say_e("no such node", GetNumaNodeProcessorMask(60, &mask));
    ok = GetNumaProcessorNode(0, &node);
    say("%d %u", ok, node);
    ok = GetNumaAvailableMemoryNode(0, &mask);
    say("%d %d", ok, mask > 1 << 20);
}
T(GetCurrentProcessorNumberEx) {
    PROCESSOR_NUMBER n = {9, 200, 9}, i;
    GetCurrentProcessorNumberEx(&n);
    say("%u %d %u", n.Group, n.Number < 64, n.Reserved);
    say("%d %u", GetThreadIdealProcessorEx(GetCurrentThread(), &i), i.Group);
}
T(GetProcessIoCounters) {
    IO_COUNTERS a, b;
    BOOL ok = GetProcessIoCounters(ME, &a);
    HANDLE f = CreateFileA("io.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD n;
    WriteFile(f, "0123456789", 10, &n, NULL);
    GetProcessIoCounters(ME, &b);
    say("%d writes %llu bytes %llu", ok, b.WriteOperationCount - a.WriteOperationCount, b.WriteTransferCount - a.WriteTransferCount);
    CloseHandle(f);
}
T(GetProcessWorkingSetSize) {
    SIZE_T least = 0, most = 0;
    say("%d", GetProcessWorkingSetSize(ME, &least, &most));
    say("%zu %zu", least, most);
    DWORD flags = 77;
    say("%d %lx", GetProcessWorkingSetSizeEx(ME, &least, &most, &flags), flags);
    say("%d", SetProcessWorkingSetSize(ME, 400 << 10, 2 << 20));
    GetProcessWorkingSetSize(ME, &least, &most);
    say("%zu %zu", least, most);
    say_e("most below least", SetProcessWorkingSetSize(ME, 2 << 20, 1 << 20));
    say("everything out %d", SetProcessWorkingSetSize(ME, (SIZE_T)-1, (SIZE_T)-1));
}
T(GetProcessPriorityBoost) {
    BOOL off = 7;
    say("%d", GetProcessPriorityBoost(ME, &off));
    say("%d", off);
    say("%d", SetProcessPriorityBoost(ME, TRUE));
    GetProcessPriorityBoost(ME, &off);
    say("%d", off);
    say("thread %d", GetThreadPriorityBoost(GetCurrentThread(), &off));
    say("%d", SetThreadPriorityBoost(GetCurrentThread(), TRUE));
    GetThreadPriorityBoost(GetCurrentThread(), &off);
    say("%d", off);
}
T(GetProcessShutdownParameters) {
    DWORD level = 0, flags = 9;
    say("%d", GetProcessShutdownParameters(&level, &flags));
    say("%lx %lx", level, flags);
    say("%d", SetProcessShutdownParameters(0x100, SHUTDOWN_NORETRY));
    GetProcessShutdownParameters(&level, &flags);
    say("%lx %lx", level, flags);
    say_e("too high", SetProcessShutdownParameters(0x4ff + 1, 0));
}
T(GetProcessVersion) {
    say("%lx %d", GetProcessVersion(0), GetProcessVersion(0) == GetProcessVersion(GetCurrentProcessId()));
    say_e("no process", GetProcessVersion(3));
}
T(GetProcessGroupAffinity) {
    USHORT n = 4, groups[4] = {7, 7, 7, 7};
    say("%d", GetProcessGroupAffinity(ME, &n, groups));
    say("%u %u", n, groups[0]);
    n = 0;
    say_e("no room", GetProcessGroupAffinity(ME, &n, groups));
    say("%u", n);
    GROUP_AFFINITY a;
    say("%d", GetThreadGroupAffinity(GetCurrentThread(), &a));
    say("%u %d", a.Group, a.Mask != 0);
}
T(GetSystemTimes) {
    ULARGE_INTEGER idle, kernel, user;
    say("%d", GetSystemTimes((FILETIME *)&idle, (FILETIME *)&kernel, (FILETIME *)&user));
    say("%d %d", kernel.QuadPart >= idle.QuadPart, user.QuadPart > 0);
    say("%d", GetSystemTimes(NULL, NULL, NULL));
}
T(GetSystemTimeAdjustment) {
    DWORD add = 0, step = 0;
    BOOL off = 7;
    say("%d", GetSystemTimeAdjustment(&add, &step, &off));
    say("%lu %d %d", step, add > 100000, off == 0 || off == 1);
}
T(GetPhysicallyInstalledSystemMemory) {
    ULONGLONG k = 0;
    MEMORYSTATUSEX m = {sizeof m};
    GlobalMemoryStatusEx(&m);
    say("%d", GetPhysicallyInstalledSystemMemory(&k));
    say("%d", k << 10 >= m.ullTotalPhys);
}
T(GetLargePageMinimum) {
    say("%zu", GetLargePageMinimum());
}
T(GetFirmwareType) {
    FIRMWARE_TYPE t = 9;
    say("%d", GetFirmwareType(&t));
    say("%d", t);
    BYTE b[64];
    say_e("a variable", GetFirmwareEnvironmentVariableA("BootOrder", "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", b, sizeof b));
}
T(GetSystemFirmwareTable) {
    UINT n = EnumSystemFirmwareTables('ACPI', NULL, 0);
    say("%d %d", n > 0, n % 4);
    n = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    BYTE *b = malloc(n);
    say("%d %d", n > 100, GetSystemFirmwareTable('RSMB', 0, b, n) == n);
    say("version %d", b[1] >= 2);
    say_e("no such kind", GetSystemFirmwareTable('XXXX', 0, b, n));
}
T(GetProcessDEPPolicy) {
    DWORD flags = 9;
    BOOL for_ever = 9;
    BOOL ok = GetProcessDEPPolicy(ME, &flags, &for_ever);
    say("%d %lu", ok, ok ? 0 : GetLastError());
    say("%lx %d", flags, for_ever);
    say("%d", GetSystemDEPPolicy() <= 3);
}
T(GetProcessMitigationPolicy) {
    DWORD v[2];
    static const int kinds[] = {ProcessDEPPolicy, ProcessDynamicCodePolicy, ProcessStrictHandleCheckPolicy, ProcessSystemCallDisablePolicy, ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy, ProcessFontDisablePolicy, ProcessImageLoadPolicy, ProcessChildProcessPolicy};
    for (int i = 0; i < _countof(kinds); i++) {
        v[0] = 0x7777;
        SetLastError(0);
        BOOL ok = GetProcessMitigationPolicy(ME, kinds[i], v, kinds[i] == ProcessDEPPolicy ? 8 : 4);
        say("%d: %d %lu, %lx", kinds[i], ok, GetLastError(), ok ? v[0] : 0);
    }
    say_e("wrong size", GetProcessMitigationPolicy(ME, ProcessASLRPolicy, v, 8));
}
T(SetProcessMitigationPolicy) {
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY p = {0};
    say("%d", SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &p, sizeof p));
    PROCESS_MITIGATION_FONT_DISABLE_POLICY f = {0};
    f.DisableNonSystemFonts = 1;
    say("%d", SetProcessMitigationPolicy(ProcessFontDisablePolicy, &f, sizeof f));
    f.Flags = 0;
    GetProcessMitigationPolicy(ME, ProcessFontDisablePolicy, &f, sizeof f);
    say("%lx", f.Flags);
    f.Flags = 0;
    say_e("back", SetProcessMitigationPolicy(ProcessFontDisablePolicy, &f, sizeof f));
}
T(GetProcessInformation) {
    APP_MEMORY_INFORMATION a;
    BOOL ok = GetProcessInformation(ME, ProcessAppMemoryInfo, &a, sizeof a);
    say("%d %d", ok, a.PrivateCommitUsage > 4096);
    PROCESS_POWER_THROTTLING_STATE t = {PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_EXECUTION_SPEED};
    say("%d", SetProcessInformation(ME, ProcessPowerThrottling, &t, sizeof t));
    MEMORY_PRIORITY_INFORMATION m = {0};
    ok = GetProcessInformation(ME, ProcessMemoryPriority, &m, sizeof m);
    say("%d %lu", ok, m.MemoryPriority);
    ok = GetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &m, sizeof m);
    say("%d %lu", ok, m.MemoryPriority);
    m.MemoryPriority = MEMORY_PRIORITY_LOW;
    say("%d", SetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &m, sizeof m));
    GetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &m, sizeof m);
    say("%lu", m.MemoryPriority);
    PROCESS_PROTECTION_LEVEL_INFORMATION l;
    ok = GetProcessInformation(ME, ProcessProtectionLevelInfo, &l, sizeof l);
    say("%d %lx", ok, l.ProtectionLevel);
    say_e("wrong size", GetProcessInformation(ME, ProcessMemoryPriority, &m, 2));
}
T(GetThreadDescription) {
    WCHAR *w = NULL;
    say("%lx", SetThreadDescription(GetCurrentThread(), L"worker \x263a"));
    say("%lx", GetThreadDescription(GetCurrentThread(), &w));
    say_w("name", w);
    LocalFree(w);
    SetThreadDescription(GetCurrentThread(), L"");
    GetThreadDescription(GetCurrentThread(), &w);
    say_w("name", w);
}
T(GetThreadIOPendingFlag) {
    BOOL p = 7;
    say("%d", GetThreadIOPendingFlag(GetCurrentThread(), &p));
    say("%d", p);
    say("%d", GetProcessIdOfThread(GetCurrentThread()) == GetCurrentProcessId());
}
T(GetThreadErrorMode) {
    DWORD was = 0;
    say("%lx", GetThreadErrorMode());
    say("%d", SetThreadErrorMode(SEM_FAILCRITICALERRORS, &was));
    say("%lx %lx", was, GetThreadErrorMode());
    SetThreadErrorMode(was, NULL);
    say_e("unknown bits", SetThreadErrorMode(0x7000, NULL));
}
T(CreateMemoryResourceNotification) {
    HANDLE h = CreateMemoryResourceNotification(LowMemoryResourceNotification);
    BOOL low = 7;
    say("%d", h != NULL);
    say("%d", QueryMemoryResourceNotification(h, &low));
    say("%d", low);
    CloseHandle(h);
    say_e("unknown kind", CreateMemoryResourceNotification(5) != NULL);
}
T(GetWriteWatch) {
    char *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    void *l[16];
    ULONG_PTR n = 16;
    DWORD size = 0;
    p[0] = p[0x3000] = p[0x3001] = 1;
    UINT r = GetWriteWatch(WRITE_WATCH_FLAG_RESET, p, 0x10000, l, &n, &size);
    say("%u %d %lu: %d", r, (int)n, size, l[1] == p + 0x3000);
    n = 16;
    r = GetWriteWatch(0, p, 0x10000, l, &n, &size);
    say("%u %d", r, (int)n);
    VirtualFree(p, 0, MEM_RELEASE);
}
T(DiscardVirtualMemory) {
    char *p = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    say("%lu", DiscardVirtualMemory(p, 0x4000));
    say("%lu", DiscardVirtualMemory(p + 1, 0x4000));
    DWORD r = OfferVirtualMemory(p, 0x4000, VmOfferPriorityLow);
    say("%lu", r);
    r = ReclaimVirtualMemory(p, 0x4000);
    say("%d", r == ERROR_SUCCESS || r == ERROR_BUSY);
    VirtualFree(p, 0, MEM_RELEASE);
}
T(CreateFiber) {
    void *me = ConvertThreadToFiber((void *)5);
    say("%d", me != NULL);
    say("%d", GetFiberData() == (void *)5);
    say("%d %d", IsThreadAFiber(), GetCurrentFiber() == me);
    say_e("again", ConvertThreadToFiber(NULL) != NULL);
    say("%d", ConvertFiberToThread());
    say("%d", IsThreadAFiber());
}
T(FlsGetValue2) {
    DWORD i = FlsAlloc(NULL);
    FlsSetValue(i, (void *)77);
    PVOID(WINAPI * get)(DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "FlsGetValue2");
    SetLastError(5);
    say("%d %lu", (int)(INT_PTR)get(i), GetLastError());
    say("%d %lu", (int)(INT_PTR)FlsGetValue(i), GetLastError());
    FlsFree(i);
}

T(GetPrivateProfileSectionA) {
    char path[MAX_PATH], b[200];
    GetFullPathNameA("next.ini", MAX_PATH, path, NULL);
    WritePrivateProfileStringA("one", "a", "1", path);
    WritePrivateProfileStringA("one", "b", " 'two' ", path);
    WritePrivateProfileStringA("two", "c", "-12abc", path);
    DWORD n = GetPrivateProfileSectionA("one", b, sizeof b, path);
    say_bytes("section", b, n + 1);
    n = GetPrivateProfileSectionNamesA(b, sizeof b, path);
    say_bytes("names", b, n + 1);
    n = GetPrivateProfileSectionNamesA(b, 6, path);
    say_bytes("little room", b, 6);
    say("%lu", n);
    say("%d", (int)GetPrivateProfileIntA("two", "c", 5, path));
    say("%d", (int)GetPrivateProfileIntA("two", "none", 5, path));
    say("%d", WritePrivateProfileSectionA("two", "x=1\0y=2\0", path));
    n = GetPrivateProfileSectionA("two", b, sizeof b, path);
    say_bytes("section", b, n + 1);
    struct {
        int a, b;
    } s = {0x1234, -5}, t = {0};
    say("%d", WritePrivateProfileStructA("s", "k", &s, sizeof s, path));
    GetPrivateProfileStringA("s", "k", "", b, sizeof b, path);
    say_a("struct", b);
    say("%d", GetPrivateProfileStructA("s", "k", &t, sizeof t, path));
    say("%x %d", t.a, t.b);
    WritePrivateProfileStringA("s", "k", "0011", path);
    say("%d", GetPrivateProfileStructA("s", "k", &t, sizeof t, path));
    DeleteFileA(path);
}
T(GetProfileStringA) {
    char b[50];
    say("%lu", GetProfileStringA("pdtest nowhere", "k", "default ", b, sizeof b));
    say_a("text", b);
    say("%u", GetProfileIntA("pdtest nowhere", "k", 42));
}

T(GetCalendarInfoEx) {
    WCHAR w[80];
    DWORD v = 0;
    static const CALID calendars[] = {CAL_GREGORIAN, CAL_GREGORIAN_US, CAL_JAPAN, CAL_TAIWAN, CAL_KOREA, CAL_HIJRI, CAL_THAI, CAL_HEBREW, CAL_UMALQURA};
    for (int i = 0; i < _countof(calendars); i++) {
        say("calendar %lu: %d", calendars[i], GetCalendarInfoEx(L"en-US", calendars[i], NULL, CAL_SCALNAME, w, 80, NULL));
        say_w("  name", w);
        GetCalendarInfoEx(L"en-US", calendars[i], NULL, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &v);
        say("  two digits up to %lu", v);
    }
    GetCalendarInfoW(0x411, CAL_JAPAN, CAL_SERASTRING, w, 80, NULL);
    say_w("era", w);
    say_e("no calendar", GetCalendarInfoEx(L"en-US", 77, NULL, CAL_SCALNAME, w, 80, NULL));
}
static int seen;
static BOOL CALLBACK calendar(WCHAR *w, CALID id, WCHAR *more, LPARAM p) {
    say("%lu", id);
    say_w("  is", w);
    return TRUE;
}
static BOOL CALLBACK format(WCHAR *w, LPARAM p) {
    say_w("format", w);
    return ++seen < 6;
}
static BOOL CALLBACK format2(WCHAR *w, CALID id, LPARAM p) {
    say_w("format", w);
    return ++seen < 12;
}
T(EnumCalendarInfoExEx) {
    say("%d", EnumCalendarInfoExEx(calendar, L"ja-JP", ENUM_ALL_CALENDARS, NULL, CAL_SCALNAME, 0));
    say("%d", EnumCalendarInfoExEx(calendar, L"th-TH", ENUM_ALL_CALENDARS, NULL, CAL_SCALNAME, 0));
}
T(EnumDateFormatsExEx) {
    seen = 0;
    say("%d", EnumDateFormatsExEx(format2, L"en-GB", DATE_SHORTDATE, 0));
    seen = 0;
    say("%d", EnumTimeFormatsEx(format, L"en-GB", 0, 0));
}
T(GetTimeZoneInformationForYear) {
    DYNAMIC_TIME_ZONE_INFORMATION d;
    TIME_ZONE_INFORMATION t;
    memset(&d, 0, sizeof d);
    wcscpy(d.TimeZoneKeyName, L"Pacific Standard Time");
    d.DynamicDaylightTimeDisabled = FALSE;
    static const USHORT years[] = {2000, 2006, 2007, 2024};
    for (int i = 0; i < _countof(years); i++) {
        say("%u: %d", years[i], GetTimeZoneInformationForYear(years[i], &d, &t));
        say("  %ld %ld %ld, %u.%u and %u.%u", t.Bias, t.StandardBias, t.DaylightBias, t.StandardDate.wMonth, t.StandardDate.wDay, t.DaylightDate.wMonth, t.DaylightDate.wDay);
    }
}
T(EnumDynamicTimeZoneInformation) {
    DYNAMIC_TIME_ZONE_INFORMATION d;
    int n = 0, tokyo = 0;
    HMODULE a = LoadLibraryA("advapi32");
    DWORD(WINAPI * next)(DWORD, DYNAMIC_TIME_ZONE_INFORMATION *) = (void *)GetProcAddress(a, "EnumDynamicTimeZoneInformation");
    while (!next(n, &d) && n < 1000) n++, tokyo |= !wcscmp(d.TimeZoneKeyName, L"Tokyo Standard Time") && d.Bias == -540;
    say("%d %d, end %lu", n > 100, tokyo, next(5000, &d));
}
T(GetNumberFormatEx) {
    WCHAR w[80];
    NUMBERFMTW f = {3, 0, 32, L",", L".", 1};
    static const WCHAR *l[] = {L"en-US", L"de-DE", L"hi-IN", L"fr-FR"};
    for (int i = 0; i < 4; i++) {
        GetNumberFormatEx(l[i], 0, L"-1234567.891", NULL, w, 80);
        say_w("number", w);
        GetCurrencyFormatEx(l[i], 0, L"-1234567.891", NULL, w, 80);
        say_w("money", w);
    }
    GetNumberFormatEx(L"en-US", 0, L"12345678.98765", &f, w, 80);
    say_w("own", w);
    say_e("not a number", GetNumberFormatEx(L"en-US", 0, L"12a", NULL, w, 80));
}
T(GetDurationFormatEx) {
    WCHAR w[80];
    say("%d", GetDurationFormatEx(L"en-US", 0, NULL, 36610000000ull, L"hh:mm:ss.ff", w, 80));
    say_w("time", w);
}
T(FindNLSStringEx) {
    int n = 0;
    say("%d", FindNLSStringEx(L"en-US", FIND_FROMSTART | LINGUISTIC_IGNORECASE, L"one TWO three", -1, L"two", -1, &n, NULL, NULL, 0));
    say("%d", n);
    say("%d", FindNLSStringEx(L"en-US", FIND_FROMEND | NORM_IGNORECASE, L"abab", -1, L"AB", -1, &n, NULL, NULL, 0));
    say("%d", FindNLSStringEx(L"en-US", FIND_STARTSWITH | NORM_IGNORENONSPACE, L"\xe4ther", -1, L"ath", -1, &n, NULL, NULL, 0));
    say("%d", FindStringOrdinal(FIND_FROMSTART, L"one TWO", -1, L"two", -1, TRUE));
}
T(NormalizeString) {
    WCHAR w[40];
    int n = NormalizeString(NormalizationD, L"\xe4\xfb01\xac00", 3, w, 40);
    say_wn("apart", w, n);
    n = NormalizeString(NormalizationKC, L"a\x308\xfb01\xff21", 4, w, 40);
    say_wn("together", w, n);
    say("%d %d", IsNormalizedString(NormalizationC, L"\xe4", 1), IsNormalizedString(NormalizationC, L"a\x308", 2));
    n = IdnToAscii(0, L"b\xfc" L"cher.example", -1, w, 40);
    say_w("name", w);
    n = IdnToUnicode(0, L"xn--bcher-kva.example", -1, w, 40);
    say_w("name", w);
}
T(FoldStringW) {
    WCHAR w[40];
    int n = FoldStringW(MAP_FOLDDIGITS, L"\x661\x662 3", -1, w, 40);
    say_wn("digits", w, n);
    n = FoldStringW(MAP_FOLDCZONE, L"\xff21\x2460", -1, w, 40);
    say_wn("forms", w, n);
    n = FoldStringW(MAP_EXPAND_LIGATURES, L"\xdf\xe6", -1, w, 40);
    say_wn("two letters", w, n);
}
static BOOL CALLBACK pages(char *s) {
    seen += !strcmp(s, "1252") + !strcmp(s, "437") + !strcmp(s, "65001") + !strcmp(s, "932");
    return TRUE;
}
T(EnumSystemCodePagesA) {
    seen = 0;
    say("%d", EnumSystemCodePagesA(pages, CP_INSTALLED));
    say("%d", seen);
}
static BOOL CALLBACK place(GEOID id) {
    seen += id == 244 || id == 94;
    return TRUE;
}
T(EnumSystemGeoID) {
    seen = 0;
    say("%d", EnumSystemGeoID(GEOCLASS_NATION, 0, place));
    say("%d", seen);
    WCHAR w[80];
    say("%d", GetGeoInfoEx(L"JP", GEO_ISO3, w, 80));
    say_w("short", w);
    say("%d", GetGeoInfoEx(L"JP", GEO_NATION, w, 80));
    say_w("number", w);
}
T(GetNLSVersionEx) {
    NLSVERSIONINFOEX v = {sizeof v};
    say("%d", GetNLSVersionEx(COMPARE_STRING, L"en-US", &v));
    say("%d", v.dwNLSVersion > 0x60000);
    say("%d", IsNLSDefinedString(COMPARE_STRING, 0, (NLSVERSIONINFO *)&v, L"abc", 3));
}
T(GetSystemPreferredUILanguages) {
    WCHAR w[400];
    ULONG n = 0, size = 400;
    say("%d", GetSystemPreferredUILanguages(MUI_LANGUAGE_NAME, &n, w, &size));
    say("%d %d %d", n > 0, w[2] == '-', wcslen(w) + 2 <= size);
    size = 400;
    say("%d", GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &n, w, &size));
    say("%d %d", n > 0, wcslen(w) == 4);
    size = 400;
    say("%d", GetProcessPreferredUILanguages(MUI_LANGUAGE_NAME, &n, w, &size));
    say("%d", n > 0);
    say("%d", GetThreadUILanguage() == GetUserDefaultUILanguage());
    say("%x", SetThreadUILanguage(0x409));
    say("%x", GetThreadUILanguage());
}
T(GetStringScripts) {
    WCHAR w[80];
    say("%d", GetStringScripts(0, L"abc \x431\x432 \x3042", -1, w, 80));
    say_w("scripts", w);
    say("%d", VerifyScripts(0, L"Latn;", -1, L"Latn;Cyrl;", -1));
}

static BOOL CALLBACK kind(HMODULE m, WCHAR *t, LONG_PTR p) {
    IS_INTRESOURCE(t) ? say("type %d", (int)(INT_PTR)t) : say_w("type", t);
    return TRUE;
}
static BOOL CALLBACK name(HMODULE m, const WCHAR *t, WCHAR *n, LONG_PTR p) {
    IS_INTRESOURCE(n) ? say("  %d", (int)(INT_PTR)n) : say_w("  name", n);
    return TRUE;
}
static BOOL CALLBACK language(HMODULE m, const WCHAR *t, const WCHAR *n, WORD l, LONG_PTR p) {
    say("    language %x", l);
    return TRUE;
}
T(UpdateResourceW) {
    char me[MAX_PATH];
    GetModuleFileNameA(NULL, me, MAX_PATH);
    CopyFileA(me, "next_res.exe", FALSE);
    HANDLE h = BeginUpdateResourceW(L"next_res.exe", TRUE);
    say("%d", h != NULL);
    say("%d", UpdateResourceW(h, RT_RCDATA, L"SECOND", 0x407, "hello", 5));
    say("%d", UpdateResourceW(h, RT_RCDATA, MAKEINTRESOURCEW(7), 0x409, "seven", 5));
    say("%d", UpdateResourceW(h, L"OWN", MAKEINTRESOURCEW(1), 0, "x", 1));
    say("%d", UpdateResourceW(h, L"OWN", MAKEINTRESOURCEW(1), 0x409, "yz", 2));
    say("%d", EndUpdateResourceW(h, FALSE));
    HMODULE m = LoadLibraryExW(L"next_res.exe", NULL, LOAD_LIBRARY_AS_DATAFILE);
    say("%d", EnumResourceTypesW(m, kind, 0));
    say("%d", EnumResourceNamesExW(m, RT_RCDATA, name, 0, 0, 0));
    say("%d", EnumResourceLanguagesExW(m, L"OWN", MAKEINTRESOURCEW(1), language, 0, RESOURCE_ENUM_LN, 0));
    HRSRC r = FindResourceExW(m, RT_RCDATA, L"second", 0x407);
    say_bytes("bytes", LockResource(LoadResource(m, r)), SizeofResource(m, r));
    FreeLibrary(m);
    DWORD type = 9;
    say("still a program %d", GetBinaryTypeA("next_res.exe", &type));
    say("%d", type == (sizeof(void *) == 8 ? SCS_64BIT_BINARY : SCS_32BIT_BINARY));
    DeleteFileA("next_res.exe");
    say_e("no file", BeginUpdateResourceW(L"next_none.exe", FALSE) != NULL);
}
T(CheckNameLegalDOS8Dot3A) {
    char b[20];
    BOOL spaces = 7, legal = 7;
    static const char *l[] = {"FILE.TXT", "file.txt", "A B.TXT", "LONGERNAME.TXT", "A.B.C", ".X"};
    for (int i = 0; i < _countof(l); i++) {
        BOOL ok = CheckNameLegalDOS8Dot3A(l[i], b, sizeof b, &spaces, &legal);
        say("%s: %d %d %d", l[i], ok, spaces, legal);
    }
}
T(GetCompressedFileSizeA) {
    HANDLE f = CreateFileA("size.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n, high = 9;
    WriteFile(f, "0123456789", 10, &n, NULL);
    CloseHandle(f);
    n = GetCompressedFileSizeA("size.txt", &high);
    say("%lu %lu", n, high);
    say_e("no file", GetCompressedFileSizeA("none.txt", &high) != INVALID_FILE_SIZE);
    DeleteFileA("size.txt");
}
T(FindFirstStreamW) {
    HANDLE f = CreateFileA("streams.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(f, "abc", 3, &n, NULL);
    CloseHandle(f);
    f = CreateFileA("streams.txt:more", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    say("%d", f != INVALID_HANDLE_VALUE);
    WriteFile(f, "0123456789", 10, &n, NULL);
    CloseHandle(f);
    WIN32_FIND_STREAM_DATA d;
    HANDLE h = FindFirstStreamW(L"streams.txt", FindStreamInfoStandard, &d, 0);
    say("%d", h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    do say_w("stream", d.cStreamName), say("%lld", d.StreamSize.QuadPart);
    while (FindNextStreamW(h, &d));
    say("end %lu", GetLastError());
    FindClose(h);
    DeleteFileA("streams.txt");
}
T(CreateMailslotA) {
    HANDLE s = CreateMailslotA("\\\\.\\mailslot\\pdtest", 100, 0, NULL);
    say("%d", s != INVALID_HANDLE_VALUE);
    HANDLE c = CreateFileA("\\\\.\\mailslot\\pdtest", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0, most, next, count, wait;
    char b[100];
    WriteFile(c, "first", 5, &n, NULL);
    WriteFile(c, "second", 6, &n, NULL);
    say("%d", GetMailslotInfo(s, &most, &next, &count, &wait));
    say("%lu %lu %lu %lu", most, next, count, wait);
    ReadFile(s, b, sizeof b, &n, NULL);
    say("%lu %.5s", n, b);
    static char big[101];
    say_e("too long", WriteFile(c, big, sizeof big, &n, NULL));
    CloseHandle(c), CloseHandle(s);
}
T(Heap32ListFirst) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, GetCurrentProcessId());
    HEAPLIST32 l = {sizeof l};
    HEAPENTRY32 e = {sizeof e};
    say("%d", Heap32ListFirst(s, &l));
    say("%d %d", l.th32ProcessID == GetCurrentProcessId(), l.dwFlags == HF32_DEFAULT);
    say("%d", Heap32First(&e, l.th32ProcessID, l.th32HeapID));
    int n = 1;
    while (n < 50 && Heap32Next(&e)) n++;
    say("%d", n > 10);
    CloseHandle(s);
}
T(VerLanguageNameA) {
    char b[80];
    say("%d", VerLanguageNameA(0x409, b, sizeof b) > 5);
    say("%d", VerLanguageNameA(0x409, NULL, 0) > 5);
}
