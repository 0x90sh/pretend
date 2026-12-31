/* Calls system functions and branches on their results, for `trace library` and `trace expects`. */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#pragma comment(lib, "advapi32")
int main(void) {
    char name[64];
    DWORD n = 64, type, size = 4, value = 0;
    HKEY key;
    MEMORY_BASIC_INFORMATION area;
    HANDLE f = CreateFileW(L"C:\\nothing\\here.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) puts("no file");
    GetComputerNameA(name, &n);
    if (!strcmp(name, "SANDBOX")) puts("a sandbox");
    if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &key)) {
        RegQueryValueExA(key, "CurrentMajorVersionNumber", 0, &type, (BYTE *)&value, &size);
        RegCloseKey(key);
    }
    if (value < 10) puts("old");
    VirtualQuery(main, &area, sizeof area);
    if (area.Protect == PAGE_EXECUTE_READWRITE) puts("changed");
    if (!GetVolumeInformationW(L"C:\\", 0, 0, &n, 0, 0, 0, 0)) puts("no drive");
    Sleep(5);
    return 0;
}
#else
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
int main(void) {
    struct stat st;
    time_t at = 1700000000;
    char *lang;
    int f = open("/nothing/here.txt", O_RDONLY | O_CLOEXEC);
    if (f < 0) puts("no file");
    setenv("PLACE", "SANDBOX", 1);
    lang = getenv("PLACE");
    if (lang && !strcmp(lang, "sandbox")) puts("a sandbox");
    if (stat("/etc/passwd", &st) == 0 && st.st_size > 100000) puts("many users");
    if (gmtime(&at)->tm_year < 100) puts("old");
    usleep(5);
    return 0;
}
#endif
