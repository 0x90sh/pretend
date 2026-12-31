#include "api.h"
#include "wide.h"

T(GetCommandLineW) {
    WCHAR *w = GetCommandLineW();
    say("%d %d", wcsstr(w, L"environment.exe") != NULL, w == GetCommandLineW());
}
T(GetCommandLineA) {
    char *a = GetCommandLineA(), b[1024];
    say("%d %d", strstr(a, "environment.exe") != NULL, a == GetCommandLineA());
    WideCharToMultiByte(CP_ACP, 0, GetCommandLineW(), -1, b, sizeof b, NULL, NULL);
    say("the same text %d", !strcmp(a, b));
}
static int find_w(const WCHAR *all, const WCHAR *what) {
    for (; *all; all += wcslen(all) + 1)
        if (!wcscmp(all, what)) return 1;
    return 0;
}
static int find_a(const char *all, const char *what) {
    for (; *all; all += strlen(all) + 1)
        if (!strcmp(all, what)) return 1;
    return 0;
}
T(GetEnvironmentStringsW) {
    SetEnvironmentVariableW(L"PdTest", L"one = two");
    WCHAR *all = GetEnvironmentStringsW();
    int n = 0;
    for (WCHAR *p = all; *p; p += wcslen(p) + 1) n++;
    say("%d there %d", n > 5, find_w(all, L"PdTest=one = two"));
    say("a copy %d", all != GetEnvironmentStringsW());
    say("%d", FreeEnvironmentStringsW(all));
    SetEnvironmentVariableW(L"PdTest", NULL);
}
T(FreeEnvironmentStringsW) {
    say("%d", FreeEnvironmentStringsW(GetEnvironmentStringsW()));
}
#undef GetEnvironmentStrings
LPCH WINAPI GetEnvironmentStrings(void);
T(GetEnvironmentStrings) {
    SetEnvironmentVariableA("PdTest", "\xe4 5");
    char *all = GetEnvironmentStrings();
    say("%d %d", all != NULL, find_a(all, "PdTest=\xe4 5") || find_a(all, "PdTest=\x84 5"));
    say("%d", FreeEnvironmentStringsA(all));
    SetEnvironmentVariableA("PdTest", NULL);
}
T(FreeEnvironmentStringsA) {
    say("%d", FreeEnvironmentStringsA(GetEnvironmentStrings()));
}
T(GetEnvironmentVariableW) {
    WCHAR w[64] = L"xx";
    SetEnvironmentVariableW(L"PdTest", L"value");
    say("%lu", GetEnvironmentVariableW(L"PDTEST", w, 64));
    say_w("text", w);
    say("size %lu", GetEnvironmentVariableW(L"PdTest", NULL, 0));
    wcscpy(w, L"xx");
    say("too small %lu", GetEnvironmentVariableW(L"PdTest", w, 5));
    say_w("  text", w);
    say_e("not there", GetEnvironmentVariableW(L"PdNothing", w, 64));
    SetEnvironmentVariableW(L"PdTest", L"");
    SetLastError(5);
    DWORD n = GetEnvironmentVariableW(L"PdTest", w, 64);
    say("empty %lu error %lu", n, GetLastError());
    say_e("NULL", GetEnvironmentVariableW(NULL, w, 64));
    say("always there %d %d", GetEnvironmentVariableW(L"SystemRoot", w, 64) > 0, GetEnvironmentVariableW(L"Path", NULL, 0) > 0);
    SetEnvironmentVariableW(L"PdTest", NULL);
}
T(GetEnvironmentVariableA) {
    char b[64] = "xx";
    SetEnvironmentVariableA("PdTest", "value");
    say("%lu", GetEnvironmentVariableA("pdtest", b, 64));
    say_a("text", b);
    say("size %lu", GetEnvironmentVariableA("PdTest", NULL, 0));
    say("too small %lu", GetEnvironmentVariableA("PdTest", b, 3));
    say_e("not there", GetEnvironmentVariableA("PdNothing", b, 64));
    SetEnvironmentVariableA("PdTest", NULL);
}
T(SetEnvironmentVariableW) {
    WCHAR w[64];
    say("%d", SetEnvironmentVariableW(L"PdTest", L"1"));
    say("change %d", SetEnvironmentVariableW(L"PDTEST", L"22"));
    say("%lu", GetEnvironmentVariableW(L"PdTest", w, 64));
    say("away %d", SetEnvironmentVariableW(L"PdTest", NULL));
    say_e("again", SetEnvironmentVariableW(L"PdTest", NULL));
    say_e("gone", GetEnvironmentVariableW(L"PdTest", w, 64));
    say_e("empty name", SetEnvironmentVariableW(L"", L"x"));
    say_e("= in the name", SetEnvironmentVariableW(L"a=b", L"x"));
    WCHAR *big = malloc(80000);
    for (int i = 0; i < 40000; i++) big[i] = 'a';
    big[32766] = 0;
    say_e("long", SetEnvironmentVariableW(L"PdLong", big));
    say("%lu", GetEnvironmentVariableW(L"PdLong", NULL, 0));
    big[32766] = 'a', big[39999] = 0;
    say_e("too long", SetEnvironmentVariableW(L"PdLong", big));
    SetEnvironmentVariableW(L"PdLong", NULL);
}
T(SetEnvironmentVariableA) {
    char b[8];
    say("%d", SetEnvironmentVariableA("PdTest", "abc"));
    say("%lu", GetEnvironmentVariableA("PdTest", b, 8));
    say("%s", b);
    say("%d", SetEnvironmentVariableA("PdTest", NULL));
    say_e("empty name", SetEnvironmentVariableA("", "x"));
}
T(ExpandEnvironmentStringsW) {
    WCHAR w[64] = L"xx";
    SetEnvironmentVariableW(L"PdTest", L"value");
    say("%lu", ExpandEnvironmentStringsW(L"a %PdTest% %PdNothing% %% %b", w, 64));
    say_w("text", w);
    say("size %lu", ExpandEnvironmentStringsW(L"%pdtest%", NULL, 0));
    wcscpy(w, L"xx");
    say("too small %lu", ExpandEnvironmentStringsW(L"%pdtest%", w, 3));
    say_e("NULL", ExpandEnvironmentStringsW(NULL, w, 3));
    SetEnvironmentVariableW(L"PdTest", NULL);
}
T(ExpandEnvironmentStringsA) {
    char b[64] = "xx";
    SetEnvironmentVariableA("PdTest", "value");
    say("%lu", ExpandEnvironmentStringsA("<%PdTest%>", b, 64));
    say_a("text", b);
    say("size %d", ExpandEnvironmentStringsA("%pdtest%", NULL, 0) >= 6);
    SetEnvironmentVariableA("PdTest", NULL);
}
T(GetStartupInfoW) {
    STARTUPINFOW s;
    memset(&s, 0xcc, sizeof s);
    GetStartupInfoW(&s);
    say("%d reserved %d %d", s.cb == sizeof s, s.lpReserved == NULL || !*s.lpReserved, s.cbReserved2);
    say("std handles %d", (s.dwFlags & STARTF_USESTDHANDLES) && s.hStdOutput == GetStdHandle(STD_OUTPUT_HANDLE));
    say("title %d", s.lpTitle != NULL);
}
T(GetStartupInfoA) {
    STARTUPINFOA s;
    memset(&s, 0xcc, sizeof s);
    GetStartupInfoA(&s);
    say("%d %d", s.cb == sizeof s, s.cbReserved2);
    say("std handles %d", (s.dwFlags & STARTF_USESTDHANDLES) != 0);
}
T(GetStdHandle) {
    say("%d", GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == FILE_TYPE_PIPE);
    say_e("unknown", GetStdHandle(5) != INVALID_HANDLE_VALUE);
    say("different %d", GetStdHandle(STD_INPUT_HANDLE) != GetStdHandle(STD_OUTPUT_HANDLE));
}
T(SetStdHandle) {
    HANDLE was = GetStdHandle(STD_ERROR_HANDLE);
    say("%d", SetStdHandle(STD_ERROR_HANDLE, (HANDLE)0x1234));
    say("%d", GetStdHandle(STD_ERROR_HANDLE) == (HANDLE)0x1234);
    say("%d", SetStdHandle(STD_ERROR_HANDLE, was));
    say_e("unknown", SetStdHandle(3, was));
}
T(GlobalAddAtomW) {
    say_e("before the first window", GlobalAddAtomW(L"pd test atom"));
    say("%d", LoadLibraryA("user32.dll") != NULL);
    ATOM a = GlobalAddAtomW(L"pd test atom"), b = GlobalAddAtomW(L"PD TEST atom");
    WCHAR w[32];
    say("%d the same %d", a >= 0xc000, a == b);
    say("%u", GlobalGetAtomNameW(a, w, 32));
    say_w("name", w);
    say("number %x", GlobalAddAtomW(L"#1234"));
    say("%x", GlobalAddAtomW((LPCWSTR)0x55));
    say_e("empty", GlobalAddAtomW(L""));
    WCHAR big[300];
    for (int i = 0; i < 299; i++) big[i] = 'x';
    big[299] = 0;
    say_e("too long", GlobalAddAtomW(big));
    GlobalDeleteAtom(a), GlobalDeleteAtom(b);
}
T(GlobalFindAtomW) {
    LoadLibraryA("user32.dll");
    ATOM a = GlobalAddAtomW(L"pd test atom");
    say("%d", GlobalFindAtomW(L"pd TEST atom") == a);
    GlobalDeleteAtom(a);
    say_e("gone", GlobalFindAtomW(L"pd test atom"));
}
T(GlobalDeleteAtom) {
    LoadLibraryA("user32.dll");
    ATOM a = GlobalAddAtomW(L"pd test atom");
    GlobalAddAtomW(L"pd test atom");
    say("%u", GlobalDeleteAtom(a));
    say("still there %d", GlobalFindAtomW(L"pd test atom") == a);
    say("%u", GlobalDeleteAtom(a));
    say("gone %d", GlobalFindAtomW(L"pd test atom") == 0);
    SetLastError(0);
    ATOM r = GlobalDeleteAtom(a);
    say("again %d, error %lu", r == a, GetLastError());
    SetLastError(0);
    say("a number %u", GlobalDeleteAtom(0x55));
}
static WCHAR ini[MAX_PATH];
static const WCHAR *file(void) {
    GetFullPathNameW(L"test.ini", MAX_PATH, ini, NULL);
    HANDLE f = CreateFileW(ini, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    static const char text[] = "; note\r\n[one]\r\na=1\r\n b = two words \r\nq=\"in quotes\"\r\nempty=\r\n;c=5\r\nno equals\r\n[Two]\r\nx=0x10\r\ny=-7z\r\na=last\r\n";
    DWORD n;
    WriteFile(f, text, sizeof text - 1, &n, NULL);
    CloseHandle(f);
    return ini;
}
static void content(void) {
    char b[600] = "";
    DWORD n = 0;
    HANDLE f = CreateFileW(ini, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, b, sizeof b - 1, &n, NULL);
    CloseHandle(f);
    b[n] = 0;
    say_a("file", b);
}
static void get(const WCHAR *section, const WCHAR *key, const WCHAR *other, DWORD size) {
    WCHAR w[200];
    memset(w, 0, sizeof w);
    SetLastError(0);
    DWORD n = GetPrivateProfileStringW(section, key, other, w, size, ini);
    say("%lu error %lu", n, GetLastError());
    say_wn("  text", w, n + 2);
}
T(GetPrivateProfileStringW) {
    file();
    get(L"one", L"a", L"-", 200);
    get(L"ONE", L"B", L"-", 200);
    get(L"one", L"q", L"-", 200);
    get(L"one", L"empty", L"-", 200);
    get(L"one", L"c", L"none ", 200);
    get(L"Two", L"a", NULL, 200);
    get(L"none", L"a", NULL, 200);
    get(L"one", L"b", L"-", 5);
    get(L"one", NULL, L"-", 200);
    get(L"one", NULL, L"-", 8);
    get(NULL, NULL, L"-", 200);
    say("number %u %d %u", GetPrivateProfileIntW(L"Two", L"x", 5, ini), GetPrivateProfileIntW(L"Two", L"y", 5, ini), GetPrivateProfileIntW(L"Two", L"z", 5, ini));
    WCHAR w[8];
    say("no file %lu", GetPrivateProfileStringW(L"a", L"b", L"other", w, 8, L"C:\\nowhere\\no.ini"));
    say_w("  text", w);
    DeleteFileW(ini);
}
T(GetPrivateProfileStringA) {
    char b[64], p[MAX_PATH];
    file();
    GetFullPathNameA("test.ini", MAX_PATH, p, NULL);
    say("%lu", GetPrivateProfileStringA("one", "b", "-", b, 64, p));
    say_a("text", b);
    say("%lu", GetPrivateProfileStringA("one", "zz", "other", b, 64, p));
    say_a("text", b);
    say("%lu", GetPrivateProfileStringA(NULL, NULL, NULL, b, 64, p));
    say_bytes("sections", b, 9);
    DeleteFileA(p);
}
T(WritePrivateProfileStringW) {
    file();
    say("change %d", WritePrivateProfileStringW(L"one", L"A", L"new", ini));
    say("add %d", WritePrivateProfileStringW(L"one", L"new", L" x ", ini));
    say("section %d", WritePrivateProfileStringW(L"three", L"k", L"v", ini));
    content();
    say("key away %d", WritePrivateProfileStringW(L"one", L"q", NULL, ini));
    say("section away %d", WritePrivateProfileStringW(L"Two", NULL, NULL, ini));
    content();
    say_e("no section", WritePrivateProfileStringW(NULL, L"a", L"b", ini));
    say_e("no folder", WritePrivateProfileStringW(L"a", L"a", L"b", L"C:\\nowhere\\no.ini"));
    DeleteFileW(ini);
    say("new file %d", WritePrivateProfileStringW(L"a", L"b", L"c", ini));
    content();
    DeleteFileW(ini);
}
T(GetProfileStringW) {
    WCHAR w[32];
    say("%lu", GetProfileStringW(L"pd no section", L"nothing", L"other", w, 32));
    say_w("text", w);
    say("too small %lu", GetProfileStringW(L"pd no section", L"nothing", L"other", w, 3));
    say_w("text", w);
}
