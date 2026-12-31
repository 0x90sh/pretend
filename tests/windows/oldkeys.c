// Registry virtualization: what a legacy program writes to HKLM\Software goes to the VirtualStore of
// the user. Only runs emulated, since the copies would stay on a real system.
// only: 32
// libs: advapi32
// act: wait
// says: a new key: 0, new
// says: a value: 0, read back 7
// says: found again 0, value 7
// says: in the copy 7
// says: the 64 bit part has it 2
// says: a value of the system 0, now "mine" 0
// says: before and after: 1 value more, the own first
// says: taken away 0, now as before: yes
// says: one of the system goes 5, one that is not there 2
// says: listed below Software: 1 time
// says: what belongs to Windows: 5 5 5
// says: only for reading: 5
// says: a key inside 0, its value 9, in the copy 9
// says: gone 0, then 2
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define COPY "Software\\Classes\\VirtualStore\\MACHINE\\SOFTWARE\\WOW6432Node\\"
#define WINDOWS "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define THERE "Software\\Microsoft\\Internet Explorer"

static DWORD number(HKEY root, const char *path, const char *name, REGSAM view) {
    HKEY k;
    DWORD v = 0, n = 4;
    if (RegOpenKeyExA(root, path, 0, KEY_READ | view, &k)) return 0xffffffff;
    if (RegQueryValueExA(k, name, 0, 0, (BYTE *)&v, &n)) v = 0xfffffffe;
    RegCloseKey(k);
    return v;
}
static LSTATUS set(HKEY k, const char *name, DWORD v) { return RegSetValueExA(k, name, 0, REG_DWORD, (BYTE *)&v, 4); }
static DWORD values(HKEY k) {
    DWORD n = 0;
    RegQueryInfoKeyA(k, 0, 0, 0, 0, 0, 0, &n, 0, 0, 0, 0);
    return n;
}

int main(void) {
    HKEY k, k2;
    DWORD how = 0, n;
    char text[256], before[256] = "";
    LSTATUS r = RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\pdtest", 0, 0, 0, KEY_ALL_ACCESS, 0, &k, &how);
    printf("a new key: %ld, %s\n", r, how == REG_CREATED_NEW_KEY ? "new" : "old");
    r = set(k, "number", 7);
    printf("a value: %ld, read back %lu\n", r, number(HKEY_LOCAL_MACHINE, "Software\\pdtest", "number", 0));
    RegCloseKey(k);
    r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\PDTEST", 0, KEY_ALL_ACCESS, &k);
    RegCloseKey(k);
    printf("found again %ld, value %lu\n", r, number(HKEY_LOCAL_MACHINE, "Software\\pdtest", "NUMBER", 0));
    printf("in the copy %lu\n", number(HKEY_CURRENT_USER, COPY "pdtest", "number", 0));
    printf("the 64 bit part has it %ld\n", RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\pdtest", 0, KEY_READ | KEY_WOW64_64KEY, &k));

    r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, THERE, 0, KEY_ALL_ACCESS, &k);
    n = sizeof before;
    RegQueryValueExA(k, "Version", 0, 0, (BYTE *)before, &n);
    DWORD first = values(k);
    LSTATUS s = RegSetValueExA(k, "Version", 0, REG_SZ, (BYTE *)"mine", 5);
    n = sizeof text;
    RegQueryValueExA(k, "Version", 0, 0, (BYTE *)text, &n);
    printf("a value of the system %ld, now \"%s\" %ld\n", r, text, s);
    set(k, "pdtest", 1);
    int own = 0;
    for (DWORD i = 0; i < values(k); i++) {
        char name[100];
        DWORD len = sizeof name;
        n = sizeof text;
        if (!RegEnumValueA(k, i, name, &len, 0, 0, (BYTE *)text, &n) && !strcmp(name, "Version")) own = !strcmp(text, "mine");
    }
    printf("before and after: %lu value more, the %s first\n", values(k) - first, own ? "own" : "other");
    r = RegDeleteValueA(k, "Version");
    n = sizeof text;
    RegQueryValueExA(k, "Version", 0, 0, (BYTE *)text, &n);
    printf("taken away %ld, now as before: %s\n", r, *before && !strcmp(text, before) ? "yes" : "no");
    r = RegDeleteValueA(k, "Version");
    printf("one of the system goes %ld, one that is not there %ld\n", r, RegDeleteValueA(k, "none"));
    RegDeleteValueA(k, "pdtest");
    RegCloseKey(k);

    int times = 0;
    RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ, &k);
    for (DWORD i = 0; n = sizeof text, !RegEnumKeyExA(k, i, text, &n, 0, 0, 0, 0); i++) times += !_stricmp(text, "pdtest");
    RegCloseKey(k);
    printf("listed below Software: %d time\n", times);

    LSTATUS a = RegOpenKeyExA(HKEY_LOCAL_MACHINE, WINDOWS, 0, KEY_ALL_ACCESS, &k);
    LSTATUS b = RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\.pdtest", 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    printf("what belongs to Windows: %ld %ld %ld\n", a, b, RegCreateKeyExA(HKEY_LOCAL_MACHINE, "System\\pdtest", 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0));
    RegOpenKeyExA(HKEY_LOCAL_MACHINE, THERE, 0, KEY_READ, &k);
    printf("only for reading: %ld\n", set(k, "pdtest", 1));
    RegCloseKey(k);

    r = RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\pdtest\\one\\two", 0, 0, 0, KEY_ALL_ACCESS, 0, &k2, 0);
    set(k2, "number", 9);
    RegCloseKey(k2);
    printf("a key inside %ld, its value %lu,", r, number(HKEY_LOCAL_MACHINE, "Software\\pdtest\\one\\two", "number", 0));
    printf(" in the copy %lu\n", number(HKEY_CURRENT_USER, COPY "pdtest\\one\\two", "number", 0));
    RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ, &k);
    r = RegDeleteTreeA(k, "pdtest");
    RegCloseKey(k);
    printf("gone %ld, then %ld\n", r, RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\pdtest", 0, KEY_READ, &k));
    return 0;
}
