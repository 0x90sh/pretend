// libs: advapi32
#include <windows.h>
#include <stdio.h>

#define TOP L"Software\\pd-test"
static void say(const char *what, LSTATUS r) { printf("%s: %ld\n", what, r); }

int main(void) {
    HKEY k, s, t;
    DWORD how = 0, kind = 0, n = 0;
    RegDeleteTreeW(HKEY_CURRENT_USER, TOP);
    say("open missing", RegOpenKeyExW(HKEY_CURRENT_USER, TOP, 0, KEY_READ, &k));
    say("create", RegCreateKeyExW(HKEY_CURRENT_USER, TOP, 0, L"class", 0, KEY_ALL_ACCESS, NULL, &k, &how));
    printf("how %lu\n", how);
    RegCreateKeyExW(HKEY_CURRENT_USER, TOP, 0, NULL, 0, KEY_READ, NULL, &s, &how);
    printf("how %lu\n", how);
    say("write without right", RegSetValueExW(s, L"x", 0, REG_SZ, (BYTE *)L"x", 4));
    RegCloseKey(s);
    say("text", RegSetValueExW(k, L"Text", 0, REG_SZ, (BYTE *)L"some text", 20));
    DWORD v = 0x12345678;
    ULONGLONG q = 0x1122334455667788;
    RegSetValueExW(k, L"Number", 0, REG_DWORD, (BYTE *)&v, 4);
    RegSetValueExW(k, L"Big", 0, REG_QWORD, (BYTE *)&q, 8);
    RegSetValueExW(k, L"Expand", 0, REG_EXPAND_SZ, (BYTE *)L"%SystemDrive%\\x", 32);
    RegSetValueExW(k, L"Many", 0, REG_MULTI_SZ, (BYTE *)L"a\0bc\0", 12);
    RegSetValueExW(k, NULL, 0, REG_SZ, (BYTE *)L"default", 16);
    RegSetValueExW(k, L"Empty", 0, REG_BINARY, NULL, 0);
    wchar_t b[100];
    n = 4;
    say("too small", RegQueryValueExW(k, L"text", NULL, &kind, (BYTE *)b, &n));
    printf("needs %lu kind %lu\n", n, kind);
    n = sizeof b;
    say("read", RegQueryValueExW(k, L"TEXT", NULL, &kind, (BYTE *)b, &n));
    printf("%ls %lu %lu\n", b, n, kind);
    n = sizeof b;
    say("size only", RegQueryValueExW(k, L"Big", NULL, &kind, NULL, &n));
    printf("%lu %lu\n", n, kind);
    say("missing", RegQueryValueExW(k, L"none", NULL, &kind, NULL, &n));
    n = sizeof b;
    say("get expanded", RegGetValueW(k, NULL, L"Expand", RRF_RT_REG_SZ, &kind, b, &n));
    printf("%ls %lu %lu\n", b, n, kind);
    n = 4;
    say("wrong kind", RegGetValueW(k, NULL, L"Number", RRF_RT_REG_SZ, NULL, b, &n));
    for (int i = 0;; i++) {
        wchar_t name[50];
        BYTE d[100];
        DWORD ln = 50, ld = 100;
        LSTATUS r = RegEnumValueW(k, i, name, &ln, NULL, &kind, d, &ld);
        if (r) {
            printf("end %ld\n", r);
            break;
        }
        printf("%d [%ls] kind %lu len %lu first %d\n", i, name, kind, ld, ld ? d[0] : -1);
    }
    const wchar_t *subs[] = {L"zeta", L"Alpha", L"beta\\deep"};
    for (int i = 0; i < 3; i++) {
        RegCreateKeyW(k, subs[i], &s);
        RegCloseKey(s);
    }
    for (int i = 0;; i++) {
        DWORD ln = 100;
        LSTATUS r = RegEnumKeyExW(k, i, b, &ln, NULL, NULL, NULL, NULL);
        if (r) {
            printf("end %ld\n", r);
            break;
        }
        printf("%d %ls %lu\n", i, b, ln);
    }
    DWORD subs_n, max_sub, values, max_name, max_data, class_n = 100;
    say("info", RegQueryInfoKeyW(k, b, &class_n, NULL, &subs_n, &max_sub, NULL, &values, &max_name, &max_data, NULL, NULL));
    printf("%ls %lu %lu %lu %lu %lu\n", b, subs_n, max_sub, values, max_name, max_data);
    say("delete with children", RegDeleteKeyW(k, L"beta"));
    say("delete value", RegDeleteValueW(k, L"Text"));
    say("delete again", RegDeleteValueW(k, L"Text"));
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    say("notify", RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME, e, TRUE));
    printf("before %lu\n", WaitForSingleObject(e, 0));
    RegOpenKeyExW(k, L"beta", 0, KEY_WRITE, &t);
    RegSetValueExW(t, L"new", 0, REG_DWORD, (BYTE *)&v, 4);
    printf("after %lu\n", WaitForSingleObject(e, 1000));
    say("rename", RegRenameKey(k, L"zeta", L"omega"));
    say("open renamed", RegOpenKeyExW(k, L"omega", 0, KEY_READ, &s));
    RegCloseKey(s);
    say("delete open", RegDeleteTreeW(k, L"beta"));
    say("use deleted", RegSetValueExW(t, L"new", 0, REG_DWORD, (BYTE *)&v, 4));
    RegCloseKey(t);
    RegCloseKey(k);
    say("delete tree", RegDeleteTreeW(HKEY_CURRENT_USER, TOP));
    say("gone", RegOpenKeyExW(HKEY_CURRENT_USER, TOP, 0, KEY_READ, &k));
    say("machine", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k));
    n = sizeof b;
    say("root", RegQueryValueExW(k, L"SystemRoot", NULL, &kind, (BYTE *)b, &n));
    printf("%ls\n", b);
    RegCloseKey(k);
    // only opened, and below a key that is not virtualized: a new key would stay in the VirtualStore
    // of the user
    say("machine write", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_SET_VALUE, &k));
    say("classes", RegOpenKeyExW(HKEY_CLASSES_ROOT, L".txt", 0, KEY_READ, &k));
    RegCloseKey(k);
    say("bad handle", RegCloseKey((HKEY)0x7770));
    return 0;
}
