#include "base/files.h"
#include <psapi.h>

static WCHAR w[600], w2[600];
static char a[600], a2[600];

T(GetCurrentDirectoryW) {
    DWORD n = GetCurrentDirectoryW(600, w);
    say("%d, a disk %d, no line at the end %d", n == wcslen(w), w[1] == ':', w[n - 1] != '\\');
    say("too small: %d", GetCurrentDirectoryW(3, w2) == n + 1);
    say("just too small: %d, just enough: %d", GetCurrentDirectoryW(n, w2) == n + 1, GetCurrentDirectoryW(n + 1, w2) == n);
    say("only the length: %d", GetCurrentDirectoryW(0, NULL) == n + 1);
}
T(GetCurrentDirectoryA) {
    DWORD n = GetCurrentDirectoryA(600, a);
    say("%d", n == strlen(a));
    say("too small: %d", GetCurrentDirectoryA(3, a2) == n + 1);
    say("only the length: %d", GetCurrentDirectoryA(0, NULL) == n + 1);
}
T(SetCurrentDirectoryW) {
    GetCurrentDirectoryW(600, w);
    CreateDirectoryA("dir", NULL);
    say_e("inside", SetCurrentDirectoryW(L"dir\\"));
    GetCurrentDirectoryW(600, w2);
    say("%ls", w2 + wcslen(w));
    put("a.txt", "x");
    say_e("folder in use", RemoveDirectoryW(w2));
    say_e("a file", SetCurrentDirectoryW(L"a.txt"));
    drop("a.txt");
    say_e("not there", SetCurrentDirectoryW(L"nowhere"));
    say_e("up", SetCurrentDirectoryW(L".."));
    GetCurrentDirectoryW(600, w2);
    say("back: %d", !wcscmp(w, w2));
    say_e("empty", SetCurrentDirectoryW(L""));
    drop("dir");
}
T(SetCurrentDirectoryA) {
    GetCurrentDirectoryA(600, a);
    say_e("disk", SetCurrentDirectoryA("C:\\"));
    GetCurrentDirectoryA(600, a2);
    say("%s", a2);
    say_e("not there", SetCurrentDirectoryA("nowhere"));
    say_e("back", SetCurrentDirectoryA(a));
}
T(GetFullPathNameW) {
    const WCHAR *all[] = {L"C:\\a\\..\\b\\.\\c.txt", L"c:/x//y/", L"\\\\server\\share\\..\\x", L"C:\\a. .", L"C:\\a\\...\\b", L"C:\\..\\..\\x", L"\\\\?\\C:\\a\\..\\b", L"\\\\.\\C:\\a\\..", L"C:\\aux", L"nul", L"C:\\a\\com1.txt", L"C:\\ a\\b "};
    WCHAR *name;
    for (int i = 0; i < 12; i++) {
        DWORD n = GetFullPathNameW(all[i], 600, w, &name);
        say("%ls: %lu %ls, %ls", all[i], n, w, name ? name : L"none");
    }
    DWORD n = GetFullPathNameW(L"x.txt", 600, w, &name);
    GetCurrentDirectoryW(600, w2);
    say("here: %d, %ls", n == wcslen(w2) + 6 && !wcsncmp(w, w2, wcslen(w2)), name);
    say("too small: %lu", GetFullPathNameW(L"C:\\abc", 6, w, NULL));
    say("just enough: %lu", GetFullPathNameW(L"C:\\abc", 7, w, NULL));
    say_e("empty", GetFullPathNameW(L"", 600, w, NULL));
}
T(GetFullPathNameA) {
    char *name;
    DWORD n = GetFullPathNameA("C:\\a\\..\\b.txt", 600, a, &name);
    say("%lu %s %s", n, a, name);
    say("too small: %lu", GetFullPathNameA("C:\\abc", 3, a, NULL));
    n = GetFullPathNameA("C:\\a\\", 600, a, &name);
    say("folder: %lu, name %d", n, name == NULL);
    say_e("empty", GetFullPathNameA("", 600, a, NULL));
}
T(GetLongPathNameW) {
    DWORD n = GetLongPathNameW(L"c:\\WINDOWS\\system32\\KERNEL32.DLL", w, 600);
    say("%lu %ls", n, wcslwr(w));
    n = GetLongPathNameW(L"C:\\PROGRA~1", w, 600);
    say("%lu %ls", n, w);
    say("too small: %lu", GetLongPathNameW(L"C:\\Windows", w, 5));
    say_e("not there", GetLongPathNameW(L"C:\\nowhere\\x", w, 600));
    put("LongName.txt", "x");
    n = GetLongPathNameW(L"longname.TXT", w, 600);
    say("%lu %ls", n, w);
    drop("LongName.txt");
}
T(GetShortPathNameW) {
    DWORD n = GetShortPathNameW(L"C:\\Program Files", w, 600);
    say("%lu %ls", n, w);
    n = GetShortPathNameW(L"C:\\Windows\\System32", w, 600);
    say("%lu %ls", n, wcslwr(w));
    say("too small: %lu", GetShortPathNameW(L"C:\\Windows", w, 5));
    say_e("not there", GetShortPathNameW(L"C:\\nowhere\\x", w, 600));
}
T(GetTempPathW) {
    DWORD n = GetTempPathW(600, w);
    say("%d, line at the end %d", n == wcslen(w), w[n - 1] == '\\');
    say("a folder: %lx", GetFileAttributesW(w) & 0x10);
    say("too small: %d", GetTempPathW(4, w2) == n + 1);
}
T(GetTempPathA) {
    DWORD n = GetTempPathA(600, a);
    say("%d, line at the end %d", n == strlen(a), a[n - 1] == '\\');
    say("too small: %d", GetTempPathA(4, a2) == n + 1);
}
T(GetTempFileNameW) {
    say("%x %ls", GetTempFileNameW(L".", L"pre", 0x1234, w), w);
    say_e("not made", GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES);
    say("%x %ls", GetTempFileNameW(L"C:\\x\\", L"longer", 0x12345, w), w);
    UINT n = GetTempFileNameW(L".", L"p", 0, w);
    swprintf(w2, 600, L".\\p%x.tmp", n);
    say("%d, made: %d", !_wcsicmp(w, w2), GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES);
    DeleteFileW(w);
    say_e("no folder", GetTempFileNameW(L"nowhere", L"p", 0, w));
}
T(GetTempFileNameA) {
    say("%x %s", GetTempFileNameA(".", "abc", 77, a), a);
    UINT n = GetTempFileNameA(".", "", 0, a);
    say("made: %d", n && DeleteFileA(a));
    say_e("no folder", GetTempFileNameA("nowhere", "p", 0, a));
}
T(SearchPathW) {
    WCHAR *name = NULL;
    DWORD n = SearchPathW(NULL, L"kernel32.dll", NULL, 600, w, &name);
    say("%lu %ls", n, name ? wcslwr(w) : L"");
    n = SearchPathW(NULL, L"kernel32", L".dll", 600, w, &name);
    say("%lu %ls", n, name ? wcslwr(name) : L"");
    n = SearchPathW(L"C:\\Windows", L"notepad.exe", NULL, 600, w, &name);
    say("%lu %ls", n, wcslwr(w));
    say("too small: %lu", SearchPathW(L"C:\\Windows", L"notepad.exe", NULL, 5, w, &name));
    say_e("not there", SearchPathW(NULL, L"nothing.xyz", NULL, 600, w, NULL));
    put("here.txt", "x");
    n = SearchPathW(NULL, L"here.txt", NULL, 600, w, &name);
    say("in this folder: %ls", n ? name : L"no");
    drop("here.txt");
}
T(GetSystemDirectoryW) {
    UINT n = GetSystemDirectoryW(w, 600);
    say("%u %ls", n, wcslwr(w));
    say("too small: %u", GetSystemDirectoryW(w, 5));
}
T(GetSystemDirectoryA) {
    UINT n = GetSystemDirectoryA(a, 600);
    say("%u %s", n, strlwr(a));
    say("too small: %u, NULL %u", GetSystemDirectoryA(a, 19), GetSystemDirectoryA(NULL, 0));
}
T(GetWindowsDirectoryW) {
    UINT n = GetWindowsDirectoryW(w, 600);
    say("%u %ls", n, wcslwr(w));
    say("too small: %u", GetWindowsDirectoryW(w, 10));
}
T(GetWindowsDirectoryA) {
    UINT n = GetWindowsDirectoryA(a, 600);
    say("%u %s", n, strlwr(a));
    say("too small: %u", GetWindowsDirectoryA(a, 10));
}
T(GetSystemWindowsDirectoryW) {
    UINT n = GetSystemWindowsDirectoryW(w, 600);
    say("%u %ls", n, wcslwr(w));
    say("too small: %u", GetSystemWindowsDirectoryW(w, 10));
}
T(GetModuleFileNameW) {
    DWORD n = GetModuleFileNameW(NULL, w, 600);
    say("%d %ls", n == wcslen(w), wcsrchr(w, '\\'));
    SetLastError(0);
    DWORD k = GetModuleFileNameW(NULL, w2, 8);
    say("too small: %lu, %d letters, error %lu", k, (int)wcslen(w2), GetLastError());
    n = GetModuleFileNameW(GetModuleHandleA("kernel32"), w, 600);
    say("%lu %ls", n, wcslwr(w));
    say_e("no module", GetModuleFileNameW((HMODULE)16, w, 600));
}
T(GetModuleFileNameA) {
    DWORD n = GetModuleFileNameA(NULL, a, 600);
    say("%d %s", n == strlen(a), strrchr(a, '\\'));
    SetLastError(0);
    n = GetModuleFileNameA(GetModuleHandleA("ntdll"), a, 11);
    say("too small: %lu, %s, error %lu", n, strlwr(a), GetLastError());
}
T(K32GetModuleFileNameExW) {
    DWORD n = K32GetModuleFileNameExW(GetCurrentProcess(), NULL, w, 600);
    GetModuleFileNameW(NULL, w2, 600);
    say("%d %d", n == wcslen(w), !_wcsicmp(w, w2));
    n = K32GetModuleFileNameExW(GetCurrentProcess(), GetModuleHandleA("ntdll"), w, 600);
    say("%lu %ls", n, wcslwr(w));
    say("too small: %lu", K32GetModuleFileNameExW(GetCurrentProcess(), GetModuleHandleA("ntdll"), w, 6));
    say_e("no module", K32GetModuleFileNameExW(GetCurrentProcess(), (HMODULE)16, w, 600));
    say_e("no process", K32GetModuleFileNameExW(NULL, NULL, w, 600));
}
T(SetDllDirectoryW) {
    say_e("set", SetDllDirectoryW(L"C:\\Windows\\Fonts"));
    DWORD n = GetDllDirectoryW(600, w);
    say("%lu %ls", n, w);
    say_e("no list", SetDllDirectoryW(L"C:\\a;C:\\b"));
    say_e("back", SetDllDirectoryW(NULL));
    say("%lu", GetDllDirectoryW(600, w));
    say_e("without this folder", SetDllDirectoryW(L""));
    SetDllDirectoryW(NULL);
}
T(SetDefaultDllDirectories) {
    say_e("nothing", SetDefaultDllDirectories(0));
    say_e("unknown", SetDefaultDllDirectories(0x10));
    say_e("only system32", SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32));
    say("%d", LoadLibraryA("version.dll") != NULL);
    say_e("usual", SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS));
}
