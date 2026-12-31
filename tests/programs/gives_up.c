#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#endif

int main(void) {
#ifdef _WIN32
    HKEY key;
    if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Some Maker\\Tool", 0, KEY_READ, &key)) return 0;
    if (fopen("C:\\Program Files\\Some Maker\\tool.lic", "r")) return 0;
#else
    if (fopen("/etc/tool.conf", "r") || fopen("/opt/tool/tool.lic", "r")) return 0;
#endif
    return 3;
}
