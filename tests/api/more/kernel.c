// libs: psapi
#define PSAPI_VERSION 1
#include "api.h"
#include "base/wide.h"
#include <psapi.h>
#include <tlhelp32.h>
#include <appmodel.h>

T(GetComputerNameExA) {
    char name[300], old[300];
    DWORD n = 0, m = sizeof old;
    say_e("how long", GetComputerNameExA(ComputerNameNetBIOS, NULL, &n));
    DWORD need = n;
    n = sizeof name;
    say("%d", GetComputerNameExA(ComputerNameNetBIOS, name, &n));
    say("%d %d", n == strlen(name), need == n + 1);
    GetComputerNameA(old, &m);
    say("as the old call %d", !strcmp(name, old));
    n = 1;
    say_e("too small", GetComputerNameExA(ComputerNameNetBIOS, name, &n));
    say("%d", n == need);
    n = sizeof name;
    BOOL ok = GetComputerNameExA(ComputerNamePhysicalDnsHostname, name, &n);
    m = sizeof old;
    BOOL full = GetComputerNameExA(ComputerNamePhysicalDnsFullyQualified, old, &m);
    say("host %d %d, whole name begins with it %d", ok, n == strlen(name), full && m >= n && !strncmp(name, old, n));
    n = sizeof name;
    say_e("no such name", GetComputerNameExA(ComputerNameMax, name, &n));
    say_e("no size", GetComputerNameExA(ComputerNameNetBIOS, name, NULL));
}
T(GetCurrencyFormatEx) {
    WCHAR w[40] = L"";
    int n = GetCurrencyFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.891", NULL, w, 40);
    say("%d", n), say_w("dollars", w);
    n = GetCurrencyFormatEx(L"de-DE", LOCALE_NOUSEROVERRIDE, L"1234567.891", NULL, w, 40);
    say("%d", n), say_w("euros", w);
    CURRENCYFMTW f = {3, 1, 3, L",", L"'", 1, 3, L"Fr"};
    n = GetCurrencyFormatEx(L"en-US", 0, L"-9876543.21", &f, w, 40);
    say("%d", n), say_w("own way", w);
    f.PositiveOrder = 0, f.LeadingZero = 0, f.Grouping = 32;
    GetCurrencyFormatEx(L"en-US", 0, L"123456789", &f, w, 40), say_w("groups of 3 and 2", w);
    GetCurrencyFormatEx(L"en-US", 0, L"0.5", &f, w, 40), say_w("no zero in front", w);
    say("how long %d", GetCurrencyFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"5", NULL, NULL, 0));
    say_e("too small", GetCurrencyFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"5", NULL, w, 3));
    say_e("not a number", GetCurrencyFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"5,5", NULL, w, 40));
    say_e("a way and a flag", GetCurrencyFormatEx(L"en-US", LOCALE_NOUSEROVERRIDE, L"5", &f, w, 40));
    say_e("no such place", GetCurrencyFormatEx(L"xx-nowhere-1", 0, L"5", NULL, w, 40));
}
T(GetProcessHandleCount) {
    DWORD a = 0, b = 0, c = 0;
    HANDLE e[3];
    say("%d", GetProcessHandleCount(GetCurrentProcess(), &a));
    for (int i = 0; i < 3; i++) e[i] = CreateEventA(NULL, FALSE, FALSE, NULL);
    GetProcessHandleCount(GetCurrentProcess(), &b);
    for (int i = 0; i < 3; i++) CloseHandle(e[i]);
    GetProcessHandleCount(GetCurrentProcess(), &c);
    say("some %d, three more %d, back %d", a > 0, b == a + 3, c == a);
    HANDLE weak = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    say_e("no right to ask", GetProcessHandleCount(weak, &b));
    CloseHandle(weak);
    say_e("no process", GetProcessHandleCount(NULL, &b));
}
T(GetMaximumProcessorGroupCount) {
    WORD n = GetMaximumProcessorGroupCount();
    DWORD all = 0;
    for (WORD i = 0; i < n; i++) all += GetMaximumProcessorCount(i);
    say("%d, active ones fit %d", n >= 1, GetActiveProcessorGroupCount() <= n);
    say("together %d", all == GetMaximumProcessorCount(ALL_PROCESSOR_GROUPS));
    say_e("one group further", GetMaximumProcessorCount(n));
}
static const WCHAR *settings(void) {
    static WCHAR path[MAX_PATH];
    static const char text[] = "; note\r\n[first]\r\nplain=42\r\nminus=-5\r\nhex=0x1f\r\ntail= 12abc\r\nword=abc\r\nempty=\r\n"
                               "quoted=\"77\"\r\nhuge=4294967297\r\n[ second one ]\r\nplain=7\r\n[third]\r\n";
    DWORD n;
    GetFullPathNameW(L"pd-set.ini", MAX_PATH, path, NULL);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, text, sizeof text - 1, &n, NULL);
    CloseHandle(h);
    return path;
}
T(GetPrivateProfileIntW) {
    const WCHAR *p = settings();
    static const WCHAR *const keys[] = {L"plain", L"PLAIN", L"minus", L"hex", L"tail", L"word", L"empty", L"quoted", L"huge", L"missing"};
    for (int i = 0; i < _countof(keys); i++) say("%ls %d", keys[i], (int)GetPrivateProfileIntW(L"first", keys[i], 99, p));
    say("other section %d", (int)GetPrivateProfileIntW(L"second one", L"plain", 99, p));
    say("no section %d", (int)GetPrivateProfileIntW(L"nothing", L"plain", -3, p));
    DeleteFileW(p);
    SetLastError(0);
    int n = GetPrivateProfileIntW(L"first", L"plain", 99, p);
    say("no file %d, error %lu", n, GetLastError());
}
T(GetPrivateProfileSectionNamesW) {
    const WCHAR *p = settings();
    WCHAR w[64];
    memset(w, 0xcc, sizeof w);
    DWORD n = GetPrivateProfileSectionNamesW(w, 64, p);
    say("%lu", n), say_wn("names", w, n + 1);
    memset(w, 0xcc, sizeof w);
    n = GetPrivateProfileSectionNamesW(w, 10, p);
    say("too small %lu, error %lu", n, GetLastError()), say_wn("names", w, 10);
    DeleteFileW(p);
    SetLastError(0);
    n = GetPrivateProfileSectionNamesW(w, 64, p);
    say("no file %lu %x, error %lu", n, w[0], GetLastError());
}
T(EnumProcessModules) {
    HMODULE m[256] = {0};
    DWORD n = 0, one = 0;
    say("%d", EnumProcessModules(GetCurrentProcess(), m, sizeof m, &n));
    int k32 = 0, twice = 0;
    for (DWORD i = 0; i < n / sizeof *m; i++) k32 += m[i] == GetModuleHandleA("kernel32"), twice += i && m[i] == m[0];
    say("more than three %d, whole ones %d", n > 3 * sizeof *m, n % sizeof *m == 0);
    say("the program first %d, then ntdll %d, kernel32 %d, twice %d", m[0] == GetModuleHandleA(NULL), m[1] == GetModuleHandleA("ntdll"), k32, twice);
    memset(m, 0, sizeof m);
    say("room for one %d", EnumProcessModules(GetCurrentProcess(), m, sizeof *m, &one));
    say("says how many %d, gives one %d", one == n, m[0] && !m[1]);
    say("room for none %d", EnumProcessModules(GetCurrentProcess(), NULL, 0, &one));
    say("says how many %d", one == n);
    say_e("no process", EnumProcessModules(NULL, m, sizeof m, &n));
    say_e("no count", EnumProcessModules(GetCurrentProcess(), m, sizeof m, NULL));
}
T(Module32Next) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    MODULEENTRY32 e = {sizeof e};
    char me[MAX_PATH];
    GetModuleFileNameA(NULL, me, MAX_PATH);
    BOOL ok = Module32First(s, &e);
    say("%d, the program %d", ok, !_stricmp(e.szExePath, me));
    int n = 0, right = 0, k32 = 0;
    SetLastError(0);
    while (Module32Next(s, &e)) n++, right += GetModuleHandleA(e.szModule) == e.hModule && e.modBaseAddr == (BYTE *)e.hModule && e.modBaseSize, k32 += !_stricmp(e.szModule, "kernel32.dll");
    say("end, error %lu", GetLastError());
    say("more than two %d, all right %d, kernel32 %d", n > 2, right == n, k32);
    say_e("behind the end", Module32Next(s, &e));
    Module32First(s, &e);
    e.dwSize = 20;
    say_e("wrong size", Module32Next(s, &e));
    CloseHandle(s);
    e.dwSize = sizeof e;
    say_e("no list", Module32Next(NULL, &e));
}
T(GetCPInfoExW) {
    static const UINT pages[] = {1252, 932, 437, 65001, 1200, 12345};
    CPINFOEXW c;
    for (int i = 0; i < _countof(pages); i++) {
        memset(&c, 0xcc, sizeof c);
        SetLastError(0);
        if (!GetCPInfoExW(pages[i], 0, &c)) {
            say("%u: error %lu", pages[i], GetLastError());
            continue;
        }
        say("%u: up to %u bytes, %02x%02x, %x, page %u, name begins with it %d", pages[i], c.MaxCharSize, c.DefaultChar[0], c.DefaultChar[1], c.UnicodeDefaultChar, c.CodePage, _wtoi(c.CodePageName) == (int)pages[i]);
        say_bytes("  first bytes", c.LeadByte, 6);
    }
    BOOL ok = GetCPInfoExW(CP_ACP, 0, &c);
    say("the PC's own %d %d", ok, c.CodePage == GetACP());
    say_e("a flag", GetCPInfoExW(1252, 1, &c));
    say_e("no room", GetCPInfoExW(1252, 0, NULL));
}
