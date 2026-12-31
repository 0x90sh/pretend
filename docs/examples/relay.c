/* A program that waits: for a file, a value in the registry and one day of the month. Only then it shows its message. */
#include <windows.h>
#include <stdio.h>
static unsigned char box[] = {0x13,0x02,0x0a,0x4b,0x18,0x0e,0x08,0x19,0x0e,0x1f,0x4b,0x06,0x0e,0x0e,0x1f,0x02,0x05,0x0c,0x4b,0x0a,0x1f,0x4b,0x05,0x04,0x04,0x05,0x00};
int main(int argc, char **argv) {
    SYSTEMTIME t; HKEY k; DWORD v = 0, n = 4; int i;
    HANDLE f = CreateFileA("C:\\ProgramData\\relay.cfg", GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) { puts("no configuration"); return 2; }
    CloseHandle(f);
    if (!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Relay", 0, KEY_READ, &k)) RegQueryValueExA(k, "Level", 0, 0, (BYTE *)&v, &n);
    if (v != 7) { puts("not enabled"); return 3; }
    GetLocalTime(&t);
    if (t.wDay != 13) { puts("nothing today"); return 0; }
    for (i = 0; box[i]; i++) box[i] ^= 0x6b;
    puts((char *)box);
    return 1;
}
