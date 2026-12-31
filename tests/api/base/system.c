// libs: shcore user32 powrprof
#include "api.h"
#include <powerbase.h>
#include <shellscalingapi.h>
#include "wide.h"

T(GetSystemInfo) {
    SYSTEM_INFO i;
    memset(&i, 0xcc, sizeof i);
    GetSystemInfo(&i);
    say("page %lu granularity %lu", i.dwPageSize, i.dwAllocationGranularity);
    say("architecture %u type %lu", i.wProcessorArchitecture, i.dwProcessorType);
    say("from %llx to %llx", (ULONGLONG)(ULONG_PTR)i.lpMinimumApplicationAddress, (ULONGLONG)(ULONG_PTR)i.lpMaximumApplicationAddress);
    int bits = 0;
    for (DWORD_PTR m = i.dwActiveProcessorMask; m; m &= m - 1) bits++;
    say("processors %d, mask fits %d", i.dwNumberOfProcessors > 0, bits == (int)i.dwNumberOfProcessors);
    say("level %d", i.wProcessorLevel > 0);
}
T(GetNativeSystemInfo) {
    SYSTEM_INFO i, own;
    GetSystemInfo(&own);
    GetNativeSystemInfo(&i);
    say("architecture %u type %lu page %lu", i.wProcessorArchitecture, i.dwProcessorType, i.dwPageSize);
    say("to %llx", (ULONGLONG)(ULONG_PTR)i.lpMaximumApplicationAddress);
    say("the same processors %d", i.dwNumberOfProcessors == own.dwNumberOfProcessors);
}
T(GetVersion) {
    // 6.2 without a manifest that names a newer version
    say("%lx", GetVersion());
}
T(GetVersionExW) {
    OSVERSIONINFOEXW v = {sizeof v};
    say("%d", GetVersionExW((OSVERSIONINFOW *)&v));
    say("%lu.%lu.%lu platform %lu", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, v.dwPlatformId);
    say("pack %u.%u, workstation %d", v.wServicePackMajor, v.wServicePackMinor, v.wProductType == VER_NT_WORKSTATION);
    say_w("text", v.szCSDVersion);
    v.dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);
    say("%d", GetVersionExW((OSVERSIONINFOW *)&v));
    v.dwOSVersionInfoSize = 5;
    say_e("wrong size", GetVersionExW((OSVERSIONINFOW *)&v));
}
T(GetVersionExA) {
    OSVERSIONINFOEXA v = {sizeof v};
    say("%d", GetVersionExA((OSVERSIONINFOA *)&v));
    say("%lu.%lu.%lu platform %lu \"%s\"", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, v.dwPlatformId, v.szCSDVersion);
    v.dwOSVersionInfoSize = 5;
    say_e("wrong size", GetVersionExA((OSVERSIONINFOA *)&v));
}
T(VerifyVersionInfoW) {
    static const struct { DWORD major, minor; BYTE how; } all[] = {{6, 1, VER_GREATER_EQUAL}, {6, 2, VER_EQUAL}, {6, 3, VER_GREATER_EQUAL}, {10, 0, VER_GREATER_EQUAL}, {5, 1, VER_LESS}, {6, 3, VER_LESS}};
    for (int i = 0; i < _countof(all); i++) {
        OSVERSIONINFOEXW v = {sizeof v, all[i].major, all[i].minor};
        DWORDLONG m = VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, all[i].how), VER_MINORVERSION, all[i].how);
        SetLastError(0);
        BOOL ok = VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m);
        say("%lu.%lu: %d, error %lu", all[i].major, all[i].minor, ok, GetLastError());
    }
    OSVERSIONINFOEXW v = {sizeof v};
    v.dwPlatformId = VER_PLATFORM_WIN32_NT;
    say("windows nt %d", VerifyVersionInfoW(&v, VER_PLATFORMID, VerSetConditionMask(0, VER_PLATFORMID, VER_EQUAL)));
    say_e("nothing asked", VerifyVersionInfoW(&v, 0, 0));
}
T(GlobalMemoryStatusEx) {
    MEMORYSTATUSEX m = {sizeof m};
    say("%d", GlobalMemoryStatusEx(&m));
    say("%d %d %d", m.ullTotalPhys > 1 << 30, m.ullAvailPhys <= m.ullTotalPhys, m.ullTotalPageFile >= m.ullTotalPhys);
    say("load %d", abs((int)(100 - m.ullAvailPhys * 100 / m.ullTotalPhys) - (int)m.dwMemoryLoad) <= 1);
    say("addresses %llx, free %d, %llu", m.ullTotalVirtual, m.ullAvailVirtual < m.ullTotalVirtual, m.ullAvailExtendedVirtual);
    m.dwLength = 5;
    say_e("wrong size", GlobalMemoryStatusEx(&m));
}
T(GlobalMemoryStatus) {
    MEMORYSTATUS m;
    memset(&m, 0, sizeof m);
    GlobalMemoryStatus(&m);
    say("%d %d", m.dwLength == sizeof m, m.dwMemoryLoad <= 100);
    say("%d %d", m.dwTotalPhys > 1 << 29, m.dwAvailPhys <= m.dwTotalPhys);
    say("%llx", (ULONGLONG)m.dwTotalVirtual);
}
T(GetLogicalProcessorInformation) {
    DWORD n = 0;
    say_e("no room", GetLogicalProcessorInformation(NULL, &n));
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION *l = calloc(1, n);
    say("%d", n % sizeof *l == 0);
    say("%d", GetLogicalProcessorInformation(l, &n));
    ULONG_PTR cores = 0, packages = 0, own, all;
    int caches[4] = {0}, nodes = 0, twice = 0;
    for (DWORD i = 0; i < n / sizeof *l; i++) {
        if (l[i].Relationship == RelationProcessorCore) twice |= (cores & l[i].ProcessorMask) != 0, cores |= l[i].ProcessorMask;
        if (l[i].Relationship == RelationProcessorPackage) packages |= l[i].ProcessorMask;
        if (l[i].Relationship == RelationNumaNode) nodes++;
        if (l[i].Relationship == RelationCache && l[i].Cache.Level < 4) caches[l[i].Cache.Level]++;
    }
    GetProcessAffinityMask(GetCurrentProcess(), &own, &all);
    say("cores %d, packages %d, nodes %d, twice %d", cores == all, packages == all, nodes > 0, twice);
    say("caches %d %d", caches[1] > 0, caches[2] > 0);
    say_e("nowhere", GetLogicalProcessorInformation(NULL, NULL));
}
T(GetLogicalProcessorInformationEx) {
    static const LOGICAL_PROCESSOR_RELATIONSHIP all[] = {RelationProcessorCore, RelationNumaNode, RelationCache, RelationProcessorPackage, RelationGroup, RelationAll};
    for (int k = 0; k < _countof(all); k++) {
        DWORD n = 0, seen = 0;
        say_e("no room", GetLogicalProcessorInformationEx(all[k], NULL, &n));
        BYTE *b = calloc(1, n);
        BOOL ok = GetLogicalProcessorInformationEx(all[k], (void *)b, &n);
        KAFFINITY mask = 0;
        for (BYTE *p = b; p < b + n; p += ((SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *)p)->Size) {
            SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *i = (void *)p;
            seen |= 1 << i->Relationship;
            if (i->Relationship == RelationProcessorCore) mask |= i->Processor.GroupMask[0].Mask;
            if (i->Relationship == RelationGroup) mask |= i->Group.GroupInfo[0].ActiveProcessorMask;
        }
        ULONG_PTR own, system;
        GetProcessAffinityMask(GetCurrentProcess(), &own, &system);
        say("%d: %d, kinds %lx, all processors %d", all[k], ok, seen & 0x1f, mask == system);
    }
    DWORD n = 0;
    say_e("unknown kind", GetLogicalProcessorInformationEx(77, NULL, &n));
}
T(GetComputerNameW) {
    WCHAR w[64], k[64];
    DWORD n = 64, m = 64, one = 1;
    say("%d", GetComputerNameW(w, &n));
    say("%d %d", n == wcslen(w), n > 0 && n <= MAX_COMPUTERNAME_LENGTH);
    say_e("too small", GetComputerNameW(k, &one));
    say("needs %d", one == n + 1);
    say("%d", GetComputerNameExW(ComputerNameNetBIOS, k, &m) && !wcscmp(w, k));
}
T(GetComputerNameA) {
    char b[64];
    DWORD n = 64;
    say("%d", GetComputerNameA(b, &n));
    say("%d", n == strlen(b));
    n = 2;
    say_e("too small", GetComputerNameA(b, &n));
}
T(GetComputerNameExW) {
    for (int i = 0; i < ComputerNameMax; i++) {
        WCHAR w[300] = L"";
        DWORD n = 0, m = 300;
        SetLastError(0);
        GetComputerNameExW(i, NULL, &n);
        DWORD e = GetLastError();
        BOOL ok = GetComputerNameExW(i, w, &m);
        say("%d: %d, error %lu, sizes %d", i, ok, e, n == m + 1 && m == wcslen(w));
    }
    DWORD n = 300;
    WCHAR w[300];
    say_e("unknown kind", GetComputerNameExW(99, w, &n));
}
T(GetSystemPowerStatus) {
    SYSTEM_POWER_STATUS s;
    memset(&s, 0xcc, sizeof s);
    say("%d", GetSystemPowerStatus(&s));
    say("%d %d %d", s.ACLineStatus <= 1 || s.ACLineStatus == 255, s.BatteryLifePercent <= 100 || s.BatteryLifePercent == 255, s.SystemStatusFlag <= 1);
    say("without a battery nothing is left to say %d", !(s.BatteryFlag & 128) || (s.BatteryLifeTime == (DWORD)-1 && s.BatteryLifePercent == 255));
}
typedef struct { ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState; } POWER_OF_ONE;
T(CallNtPowerInformation) {
    SYSTEM_POWER_CAPABILITIES c;
    memset(&c, 0, sizeof c);
    say("capabilities %lx", CallNtPowerInformation(SystemPowerCapabilities, NULL, 0, &c, sizeof c));
    say("too small %lx", CallNtPowerInformation(SystemPowerCapabilities, NULL, 0, &c, 4));
    SYSTEM_BATTERY_STATE b;
    say("battery %lx", CallNtPowerInformation(SystemBatteryState, NULL, 0, &b, sizeof b));
    SYSTEM_INFO s;
    GetSystemInfo(&s);
    POWER_OF_ONE *p = calloc(256, sizeof *p);
    say("processors %lx", CallNtPowerInformation(ProcessorInformation, NULL, 0, p, 256 * sizeof *p));
    say("%d %d %d", p[0].Number == 0, p[0].MaxMhz > 100, p[0].CurrentMhz > 100 && p[0].CurrentMhz <= p[0].MaxMhz * 2);
    say("the last one %d", p[s.dwNumberOfProcessors - 1].MaxMhz > 100);
    say("too small %lx", CallNtPowerInformation(ProcessorInformation, NULL, 0, p, 4));
    ULONGLONG t = 0;
    say("last wake %lx", CallNtPowerInformation(LastWakeTime, NULL, 0, &t, sizeof t));
    ULONG e = 0;
    say("execution state %lx", CallNtPowerInformation(SystemExecutionState, NULL, 0, &e, sizeof e));
    SYSTEM_POWER_POLICY y;
    say("policy %lx", CallNtPowerInformation(SystemPowerPolicyCurrent, NULL, 0, &y, sizeof y));
    say("input where none belongs %lx", CallNtPowerInformation(SystemBatteryState, &e, 4, &b, sizeof b));
    say("unknown %lx", CallNtPowerInformation(200, NULL, 0, &e, sizeof e));
}
T(GetCurrentProcessorNumber) {
    ULONG_PTR own, all;
    GetProcessAffinityMask(GetCurrentProcess(), &own, &all);
    say("%d", (int)(own >> GetCurrentProcessorNumber() & 1));
    ULONG_PTR last = own;
    while (last & (last - 1)) last &= last - 1;
    ULONG_PTR was = SetThreadAffinityMask(GetCurrentThread(), last);
    say("sent to the last one %d", (ULONG_PTR)1 << GetCurrentProcessorNumber() == last);
    SetThreadAffinityMask(GetCurrentThread(), was);
}
T(WTSGetActiveConsoleSessionId) {
    DWORD own = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &own);
    say("%d %d", WTSGetActiveConsoleSessionId() != 0xffffffff, own > 0);
}
T(GetDpiForMonitor) {
    HMONITOR m = MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
    UINT x = 0, y = 0;
    HRESULT r = GetDpiForMonitor(m, MDT_EFFECTIVE_DPI, &x, &y);
    say("%lx %u %u", r, x, y);
    r = GetDpiForMonitor(m, MDT_ANGULAR_DPI, &x, &y);
    say("angular %lx %d", r, x == y && x > 0);
    r = GetDpiForMonitor(m, MDT_RAW_DPI, &x, &y);
    say("raw %d", r == S_OK ? x > 0 : r == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
    say("no monitor %lx", GetDpiForMonitor((HMONITOR)0x4444, MDT_EFFECTIVE_DPI, &x, &y));
    say("nowhere %lx", GetDpiForMonitor(m, MDT_EFFECTIVE_DPI, NULL, &y));
    say("unknown kind %lx", GetDpiForMonitor(m, 9, &x, &y));
}
T(QueryDosDeviceW) {
    WCHAR w[1024];
    DWORD n = QueryDosDeviceW(L"C:", w, 1024);
    say("%d %d ends twice %d", n > 0, !_wcsnicmp(w, L"\\Device\\", 8), n == wcslen(w) + 2);
    n = QueryDosDeviceW(L"NUL", w, 1024);
    say("%lu", n);
    say_w("nul", w);
    say_e("not there", QueryDosDeviceW(L"PDNONE:", w, 1024));
    say_e("too small", QueryDosDeviceW(L"NUL", w, 3));
    WCHAR *all = calloc(65536, 2);
    n = QueryDosDeviceW(NULL, all, 65536);
    int nul = 0, c = 0;
    for (WCHAR *p = all; *p; p += wcslen(p) + 1) nul += !_wcsicmp(p, L"NUL"), c += !_wcsicmp(p, L"C:");
    say("list %d: nul %d c %d", n > 0, nul, c);
    say_e("list too small", QueryDosDeviceW(NULL, w, 10));
}
T(Beep) {
    say_e("silence", Beep(0, 0));
}
T(SetCommTimeouts) {
    COMMTIMEOUTS t = {50, 0, 50, 0, 50};
    say_e("no port", SetCommTimeouts((HANDLE)0x4444, &t));
    HANDLE f = CreateFileA("comm.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    say_e("a file", SetCommTimeouts(f, &t));
    CloseHandle(f);
    f = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    say_e("nul", SetCommTimeouts(f, &t));
    CloseHandle(f);
}
T(ClearCommError) {
    COMSTAT s;
    DWORD e = 0;
    say_e("no port", ClearCommError((HANDLE)0x4444, &e, &s));
    HANDLE f = CreateFileA("comm.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    say_e("a file", ClearCommError(f, &e, &s));
    CloseHandle(f);
}
