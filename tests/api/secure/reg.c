// libs: advapi32
#include "api.h"

static char home_a[64];
static WCHAR home_w[64];
static HKEY fresh(void) {
    HKEY k = NULL;
    sprintf(home_a, "Software\\pdtest\\reg%d", (int)sizeof(void *) * 8);
    swprintf(home_w, 64, L"%hs", home_a);
    RegDeleteTreeA(HKEY_CURRENT_USER, home_a);
    RegCreateKeyExA(HKEY_CURRENT_USER, home_a, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    return k;
}
static void done(HKEY k) {
    RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, home_a);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\pdtest");
}

T(RegCloseKey) {
    HKEY k = fresh();
    say("%ld", RegCloseKey(k));
    say("again %ld, none %ld", RegCloseKey(k), RegCloseKey(NULL));
    say("root %ld", RegCloseKey(HKEY_CURRENT_USER));
    say("still there %ld", RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k));
    RegCloseKey(k);
    done(fresh());
}
T(RegOpenKeyExW) {
    HKEY k = fresh(), o = (HKEY)5;
    say("%ld", RegOpenKeyExW(HKEY_CURRENT_USER, home_w, 0, KEY_READ, &o));
    say("write to a key that was opened for reading %ld", RegSetValueExW(o, L"x", 0, REG_SZ, (BYTE *)L"a", 4));
    RegCloseKey(o);
    o = (HKEY)5;
    say("%ld", RegOpenKeyExW(k, L"not there", 0, KEY_READ, &o));
    say("out %d", o == NULL);
    say("empty name %ld", RegOpenKeyExW(k, L"", 0, KEY_READ, &o));
    say("another one %d", o && o != k);
    RegCloseKey(o);
    say("no name %ld", RegOpenKeyExW(k, NULL, 0, KEY_READ, &o));
    RegCloseKey(o);
    say("no place %ld", RegOpenKeyExW(k, L"", 0, KEY_READ, NULL));
    say("bad root %ld", RegOpenKeyExW((HKEY)0x1234, L"a", 0, KEY_READ, &o));
    say("slash in front %ld", RegOpenKeyExW(HKEY_CURRENT_USER, L"\\Software", 0, KEY_READ, &o));
    say("slash behind %ld", RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\", 0, KEY_READ, &o));
    RegCloseKey(o);
    say("both views at once %ld", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ | KEY_WOW64_32KEY | KEY_WOW64_64KEY, &o));
    say("machine %ld", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &o));
    RegCloseKey(o);
    say("%ld", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip", 0, KEY_READ, &o));
    RegCloseKey(o);
    done(k);
}
T(RegOpenKeyExA) {
    HKEY k = fresh(), o = NULL;
    say("%ld", RegOpenKeyExA(HKEY_CURRENT_USER, home_a, 0, KEY_READ, &o));
    RegCloseKey(o);
    say("%ld", RegOpenKeyExA(k, "nothing\\below", 0, KEY_READ, &o));
    say("%ld", RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_QUERY_VALUE, &o));
    RegCloseKey(o);
    say("%ld", RegOpenKeyExA(HKEY_CLASSES_ROOT, "CLSID", 0, KEY_READ, &o));
    RegCloseKey(o);
    say("no rights asked %ld", RegOpenKeyExA(HKEY_CURRENT_USER, home_a, 0, 0, &o));
    DWORD n = 0;
    say("then nothing works %ld", RegQueryInfoKeyA(o, 0, 0, 0, &n, 0, 0, 0, 0, 0, 0, 0));
    RegCloseKey(o);
    done(k);
}
T(RegCreateKeyExW) {
    HKEY k = fresh(), o = NULL, p = NULL;
    DWORD how = 0;
    say("%ld", RegCreateKeyExW(k, L"one\\two\\three", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &o, &how));
    say("new %lu", how);
    say("%ld", RegCreateKeyExW(k, L"ONE\\Two", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &p, &how));
    say("old %lu", how);
    RegCloseKey(o), RegCloseKey(p);
    say("volatile %ld", RegCreateKeyExW(k, L"short", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &o, &how));
    say("a lasting one below %ld", RegCreateKeyExW(o, L"below", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &p, NULL));
    RegCloseKey(o);
    say("empty %ld", RegCreateKeyExW(k, L"", 0, NULL, 0, KEY_READ, NULL, &o, &how));
    RegCloseKey(o);
    say("no name %ld", RegCreateKeyExW(k, NULL, 0, NULL, 0, KEY_READ, NULL, &o, &how));
    say("no place %ld", RegCreateKeyExW(k, L"x", 0, NULL, 0, KEY_READ, NULL, NULL, &how));
    say("reserved %ld", RegCreateKeyExW(k, L"x", 1, NULL, 0, KEY_READ, NULL, &o, &how));
    WCHAR big[300];
    for (int i = 0; i < 299; i++) big[i] = 'a';
    big[255] = 0;
    say("255 letters %ld", RegCreateKeyExW(k, big, 0, NULL, 0, KEY_READ, NULL, &o, &how));
    RegCloseKey(o);
    big[255] = 'a', big[256] = 0;
    say("256 letters %ld", RegCreateKeyExW(k, big, 0, NULL, 0, KEY_READ, NULL, &o, &how));
    say("under the roots %ld", RegCreateKeyExW(HKEY_USERS, L"pdtest", 0, NULL, 0, KEY_READ, NULL, &o, &how));
    WCHAR cls[20] = {0};
    DWORD n = 20;
    RegCreateKeyExW(k, L"class", 0, L"My Class", 0, KEY_ALL_ACCESS, NULL, &o, &how);
    say("class %ld", RegQueryInfoKeyW(o, cls, &n, 0, 0, 0, 0, 0, 0, 0, 0, 0));
    say("%ls %lu", cls, n);
    RegCloseKey(o);
    done(k);
}
T(RegCreateKeyExA) {
    HKEY k = fresh(), o = NULL;
    DWORD how = 0;
    say("%ld", RegCreateKeyExA(k, "one", 0, "", 0, KEY_ALL_ACCESS, NULL, &o, &how));
    say("new %lu", how);
    RegCloseKey(o);
    say("%ld", RegCreateKeyExA(k, "One", 0, "", 0, KEY_ALL_ACCESS, NULL, &o, &how));
    say("old %lu", how);
    RegCloseKey(o);
    say("%ld", RegCreateKeyExA(k, "with/slash", 0, NULL, 0, KEY_WRITE, NULL, &o, NULL));
    RegCloseKey(o);
    say("option %ld", RegCreateKeyExA(k, "x", 0, NULL, 0x4000, KEY_WRITE, NULL, &o, NULL));
    say("access %ld", RegCreateKeyExA(k, "x", 0, NULL, 0, GENERIC_ALL, NULL, &o, NULL));
    RegCloseKey(o);
    done(k);
}
T(RegSetValueExW) {
    HKEY k = fresh();
    DWORD d = 0x11223344, type = 0, n;
    BYTE b[64];
    say("%ld", RegSetValueExW(k, L"text", 0, REG_SZ, (BYTE *)L"hello", 12));
    say("%ld", RegSetValueExW(k, L"number", 0, REG_DWORD, (BYTE *)&d, 4));
    say("%ld", RegSetValueExW(k, L"", 0, REG_SZ, (BYTE *)L"default", 16));
    say("%ld", RegSetValueExW(k, NULL, 0, REG_SZ, (BYTE *)L"again", 12));
    n = sizeof b;
    say("%ld", RegQueryValueExW(k, NULL, NULL, &type, b, &n));
    say("%lu %ls", n, (WCHAR *)b);
    say("empty %ld", RegSetValueExW(k, L"empty", 0, REG_BINARY, NULL, 0));
    n = sizeof b;
    say("%ld", RegQueryValueExW(k, L"empty", NULL, &type, b, &n));
    say("%lu %lu", type, n);
    say("nothing with a size %ld", RegSetValueExW(k, L"bad", 0, REG_BINARY, NULL, 4));
    say("reserved %ld", RegSetValueExW(k, L"bad", 7, REG_DWORD, (BYTE *)&d, 4));
    say("other type %ld", RegSetValueExW(k, L"odd", 0, 0x1234, (BYTE *)&d, 4));
    n = sizeof b;
    say("%ld", RegQueryValueExW(k, L"odd", NULL, &type, b, &n));
    say("%lx %lu", type, n);
    say("number of 3 bytes %ld", RegSetValueExW(k, L"three", 0, REG_DWORD, (BYTE *)&d, 3));
    n = sizeof b;
    say("%ld", RegQueryValueExW(k, L"three", NULL, &type, b, &n));
    say("%lu %lu", type, n);
    say("no zero at the end %ld", RegSetValueExW(k, L"text", 0, REG_SZ, (BYTE *)L"hello", 10));
    n = sizeof b;
    say("%ld", RegQueryValueExW(k, L"text", NULL, &type, b, &n));
    say("%lu", n);
    done(k);
}
T(RegSetValueExA) {
    HKEY k = fresh();
    DWORD type, n = 64;
    WCHAR w[32];
    char a[64];
    say("%ld", RegSetValueExA(k, "text", 0, REG_SZ, (BYTE *)"hello", 6));
    say("%ld", RegQueryValueExW(k, L"text", 0, &type, (BYTE *)w, &n));
    say("%lu %lu %ls", type, n, w);
    say("%ld", RegSetValueExA(k, "short", 0, REG_SZ, (BYTE *)"hello", 3));
    n = 64;
    say("%ld", RegQueryValueExW(k, L"short", 0, &type, (BYTE *)w, &n));
    say("%lu", n);
    n = 64;
    say("%ld", RegQueryValueExA(k, "short", 0, &type, (BYTE *)a, &n));
    say("%lu %.3s", n, a);
    say("%ld", RegSetValueExA(k, "many", 0, REG_MULTI_SZ, (BYTE *)"a\0bc\0", 6));
    n = 64;
    RegQueryValueExW(k, L"many", 0, &type, (BYTE *)w, &n);
    say_bytes("many", w, n);
    say("binary %ld", RegSetValueExA(k, "bin", 0, REG_BINARY, (BYTE *)"\1\2\3", 3));
    n = 64;
    RegQueryValueExW(k, L"bin", 0, &type, (BYTE *)w, &n);
    say_bytes("bin", w, n);
    done(k);
}
T(RegQueryValueExW) {
    HKEY k = fresh();
    DWORD type = 9, n = 4;
    WCHAR w[16] = {0};
    RegSetValueExW(k, L"text", 0, REG_EXPAND_SZ, (BYTE *)L"%TEMP%", 14);
    say("too small %ld", RegQueryValueExW(k, L"text", 0, &type, (BYTE *)w, &n));
    say("%lu %lu", type, n);
    n = 0;
    say("size only %ld", RegQueryValueExW(k, L"text", 0, NULL, NULL, &n));
    say("%lu", n);
    n = 32;
    say("%ld", RegQueryValueExW(k, L"TEXT", 0, &type, (BYTE *)w, &n));
    say("%lu %ls", n, w);
    n = 32, type = 9;
    say("not there %ld", RegQueryValueExW(k, L"nothing", 0, &type, (BYTE *)w, &n));
    say("%lu %lu", type, n);
    say("place without size %ld", RegQueryValueExW(k, L"text", 0, &type, (BYTE *)w, NULL));
    say("reserved %ld", RegQueryValueExW(k, L"text", &type, &type, (BYTE *)w, &n));
    say("only there %ld", RegQueryValueExW(k, L"text", 0, NULL, NULL, NULL));
    done(k);
}
T(RegQueryValueExA) {
    HKEY k = fresh(), v;
    DWORD type = 0, n = 64;
    char a[64] = {0};
    RegSetValueExW(k, L"text", 0, REG_SZ, (BYTE *)L"gr\u00fc\u00df", 10);
    say("%ld", RegQueryValueExA(k, "text", 0, &type, (BYTE *)a, &n));
    say("%lu %lu", type, n);
    say_bytes("letters", a, n);
    n = 3;
    say("too small %ld", RegQueryValueExA(k, "text", 0, &type, (BYTE *)a, &n));
    say("%lu", n);
    n = 0;
    say("size only %ld", RegQueryValueExA(k, "text", 0, NULL, NULL, &n));
    say("%lu", n);
    n = 64;
    say("%ld", RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &v));
    say("version %ld", RegQueryValueExA(v, "CurrentVersion", 0, &type, (BYTE *)a, &n));
    say("%s", a);
    RegCloseKey(v);
    done(k);
}
T(RegGetValueW) {
    HKEY k = fresh();
    DWORD type = 0, n, d = 77;
    WCHAR w[64];
    RegSetValueExW(k, L"text", 0, REG_SZ, (BYTE *)L"hello", 10);
    RegSetValueExW(k, L"path", 0, REG_EXPAND_SZ, (BYTE *)L"%SystemDrive%\\x", 32);
    RegSetValueExW(k, L"number", 0, REG_DWORD, (BYTE *)&d, 4);
    n = sizeof w;
    say("%ld", RegGetValueW(k, NULL, L"text", RRF_RT_REG_SZ, &type, w, &n));
    say("%lu %lu %ls", type, n, w);
    n = sizeof w;
    say("%ld", RegGetValueW(HKEY_CURRENT_USER, home_w, L"path", RRF_RT_REG_SZ, &type, w, &n));
    say("%lu %lu %ls", type, n, w);
    n = sizeof w;
    say("%ld", RegGetValueW(k, NULL, L"path", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &type, w, &n));
    say("%lu %lu %ls", type, n, w);
    say("%ld", RegGetValueW(k, NULL, L"path", RRF_RT_REG_EXPAND_SZ, &type, w, &n));
    n = sizeof w;
    say("wrong type %ld", RegGetValueW(k, NULL, L"number", RRF_RT_REG_SZ, &type, w, &n));
    n = 4, d = 0;
    say("%ld", RegGetValueW(k, NULL, L"number", RRF_RT_DWORD, NULL, &d, &n));
    say("%lu", d);
    n = 2;
    say("too small %ld", RegGetValueW(k, NULL, L"number", RRF_RT_DWORD | RRF_ZEROONFAILURE, NULL, &d, &n));
    say("%lu", n);
    say("not there %ld", RegGetValueW(k, L"none", L"number", RRF_RT_ANY, NULL, NULL, NULL));
    n = 0;
    say("size %ld", RegGetValueW(k, NULL, L"text", RRF_RT_ANY, NULL, NULL, &n));
    say("%lu", n);
    done(k);
}
T(RegEnumKeyExW) {
    HKEY k = fresh(), o;
    const WCHAR *names[] = {L"beta", L"Alpha", L"gamma ray"};
    for (int i = 0; i < 3; i++) RegCreateKeyExW(k, names[i], 0, i ? NULL : L"cls", 0, KEY_READ, NULL, &o, NULL), RegCloseKey(o);
    WCHAR w[32], c[8];
    for (DWORD i = 0, r = 0; !r; i++) {
        DWORD n = 32, m = 8;
        FILETIME t = {0};
        c[0] = 0;
        r = RegEnumKeyExW(k, i, w, &n, NULL, c, &m, &t);
        say("%lu: %ld %ls %lu [%ls] %d", i, r, r ? L"" : w, n, r ? L"" : c, t.dwHighDateTime != 0);
    }
    DWORD n = 4;
    say("room without the zero %ld", RegEnumKeyExW(k, 1, w, &n, NULL, NULL, NULL, NULL));
    say("%lu", n);
    n = 5;
    say("just enough %ld", RegEnumKeyExW(k, 1, w, &n, NULL, NULL, NULL, NULL));
    say("%lu", n);
    done(k);
}
T(RegEnumKeyExA) {
    HKEY k = fresh(), o;
    RegCreateKeyExA(k, "beta", 0, NULL, 0, KEY_READ, NULL, &o, NULL), RegCloseKey(o);
    RegCreateKeyExA(k, "alpha", 0, NULL, 0, KEY_READ, NULL, &o, NULL), RegCloseKey(o);
    char a[32];
    for (DWORD i = 0; i < 3; i++) {
        DWORD n = 32;
        a[0] = 0;
        say("%ld", RegEnumKeyExA(k, i, a, &n, NULL, NULL, NULL, NULL));
        say("%s %lu", a, n);
    }
    DWORD n = 3;
    say("too small %ld", RegEnumKeyExA(k, 0, a, &n, NULL, NULL, NULL, NULL));
    done(k);
}
T(RegEnumKeyW) {
    HKEY k = fresh(), o;
    RegCreateKeyExA(k, "beta", 0, NULL, 0, KEY_READ, NULL, &o, NULL), RegCloseKey(o);
    WCHAR w[32] = {0};
    say("%ld", RegEnumKeyW(k, 0, w, 32));
    say("%ls", w);
    say("%ld", RegEnumKeyW(k, 1, w, 32));
    say("too small %ld", RegEnumKeyW(k, 0, w, 3));
    done(k);
}
T(RegEnumValueW) {
    HKEY k = fresh();
    DWORD d = 5;
    RegSetValueExW(k, L"second", 0, REG_DWORD, (BYTE *)&d, 4);
    RegSetValueExW(k, L"A", 0, REG_SZ, (BYTE *)L"xy", 6);
    RegSetValueExW(k, NULL, 0, REG_SZ, (BYTE *)L"d", 4);
    for (DWORD i = 0; i < 4; i++) {
        WCHAR w[16] = {0};
        BYTE b[16] = {0};
        DWORD n = 16, m = 16, t = 99;
        LONG r = RegEnumValueW(k, i, w, &n, NULL, &t, b, &m);
        say("%lu: %ld [%ls] %lu type %lu size %lu", i, r, w, n, t, m);
        if (!r) say_bytes("data", b, m);
    }
    WCHAR w[16];
    DWORD n = 3, m = 1;
    BYTE b[4];
    say("name too small %ld", RegEnumValueW(k, 0, w, &n, NULL, NULL, NULL, NULL));
    n = 16;
    say("data too small %ld", RegEnumValueW(k, 0, w, &n, NULL, NULL, b, &m));
    say("%lu", m);
    done(k);
}
T(RegEnumValueA) {
    HKEY k = fresh();
    RegSetValueExA(k, "first", 0, REG_SZ, (BYTE *)"xyz", 4);
    char a[16] = {0}, b[16] = {0};
    DWORD n = 16, m = 16, t = 0;
    say("%ld", RegEnumValueA(k, 0, a, &n, NULL, &t, (BYTE *)b, &m));
    say("%s %lu %lu %s %lu", a, n, t, b, m);
    n = 16;
    say("%ld", RegEnumValueA(k, 1, a, &n, NULL, &t, (BYTE *)b, &m));
    n = 5;
    say("too small %ld", RegEnumValueA(k, 0, a, &n, NULL, NULL, NULL, NULL));
    done(k);
}
T(RegQueryInfoKeyW) {
    HKEY k = fresh(), o;
    DWORD keys = 9, key = 9, cls = 9, values = 9, name = 9, data = 9, sec = 0;
    FILETIME t = {0};
    say("%ld", RegQueryInfoKeyW(k, NULL, NULL, NULL, &keys, &key, &cls, &values, &name, &data, &sec, &t));
    say("empty %lu %lu %lu %lu %lu %lu", keys, key, cls, values, name, data);
    RegCreateKeyExW(k, L"four", 0, L"abc", 0, KEY_READ, NULL, &o, NULL), RegCloseKey(o);
    RegCreateKeyExW(k, L"longer one", 0, NULL, 0, KEY_READ, NULL, &o, NULL), RegCloseKey(o);
    RegSetValueExW(k, L"value", 0, REG_SZ, (BYTE *)L"hello", 12);
    say("%ld", RegQueryInfoKeyW(k, NULL, NULL, NULL, &keys, &key, &cls, &values, &name, &data, &sec, &t));
    say("%lu %lu %lu %lu %lu %lu", keys, key, cls, values, name, data);
    say("security %d time %d", sec > 40 && sec < 1000, t.dwHighDateTime > 0x1d00000);
    say("bad %ld", RegQueryInfoKeyW((HKEY)0x44, NULL, NULL, NULL, &keys, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    done(k);
}
T(RegQueryInfoKeyA) {
    HKEY k = fresh(), o;
    char c[8] = {0};
    DWORD n = 8, keys = 0, key = 0, values = 0, name = 0, data = 0;
    RegCreateKeyExA(k, "four", 0, "abc", 0, KEY_READ, NULL, &o, NULL);
    RegSetValueExA(k, "value", 0, REG_SZ, (BYTE *)"hello", 6);
    say("%ld", RegQueryInfoKeyA(k, NULL, NULL, NULL, &keys, &key, NULL, &values, &name, &data, NULL, NULL));
    say("%lu %lu %lu %lu %lu", keys, key, values, name, data);
    say("%ld", RegQueryInfoKeyA(o, c, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    say("%s %lu", c, n);
    n = 2;
    say("too small %ld", RegQueryInfoKeyA(o, c, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    RegCloseKey(o);
    done(k);
}
T(RegDeleteValueW) {
    HKEY k = fresh(), o;
    RegSetValueExW(k, L"v", 0, REG_SZ, (BYTE *)L"x", 4);
    RegSetValueExW(k, NULL, 0, REG_SZ, (BYTE *)L"x", 4);
    say("%ld", RegDeleteValueW(k, L"V"));
    say("%ld", RegDeleteValueW(k, L"v"));
    say("default %ld", RegDeleteValueW(k, NULL));
    say("%ld", RegDeleteValueW(k, L""));
    RegOpenKeyExW(k, L"", 0, KEY_READ, &o);
    say("no right %ld", RegDeleteValueW(o, L"v"));
    RegCloseKey(o);
    done(k);
}
T(RegDeleteValueA) {
    HKEY k = fresh();
    RegSetValueExA(k, "v", 0, REG_SZ, (BYTE *)"x", 2);
    say("%ld", RegDeleteValueA(k, "v"));
    say("%ld", RegDeleteValueA(k, "v"));
    done(k);
}
T(RegDeleteKeyW) {
    HKEY k = fresh(), o, p;
    DWORD n;
    RegCreateKeyExW(k, L"a\\b", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &o, NULL);
    say("has one below %ld", RegDeleteKeyW(k, L"a"));
    say("below %ld", RegDeleteKeyW(k, L"a\\b"));
    say("open but deleted %ld", RegSetValueExW(o, L"x", 0, REG_SZ, (BYTE *)L"a", 4));
    say("query %ld", RegQueryInfoKeyW(o, 0, 0, 0, &n, 0, 0, 0, 0, 0, 0, 0));
    say("open below %ld", RegOpenKeyExW(o, L"x", 0, KEY_READ, &p));
    say("close %ld", RegCloseKey(o));
    say("%ld", RegDeleteKeyW(k, L"a"));
    say("%ld", RegDeleteKeyW(k, L"a"));
    say("no name %ld", RegDeleteKeyW(k, NULL));
    done(k);
}
T(RegDeleteKeyA) {
    HKEY k = fresh(), o;
    RegCreateKeyExA(k, "a", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &o, NULL), RegCloseKey(o);
    say("%ld", RegDeleteKeyA(k, "a"));
    say("%ld", RegDeleteKeyA(k, "a"));
    say("%ld", RegDeleteKeyA(HKEY_CURRENT_USER, home_a));
    done(k);
}
T(RegDeleteKeyExW) {
    HKEY k = fresh(), o;
    RegCreateKeyExA(k, "a", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &o, NULL), RegCloseKey(o);
    say("%ld", RegDeleteKeyExW(k, L"a", KEY_WOW64_64KEY, 0));
    say("%ld", RegDeleteKeyExW(k, L"a", KEY_WOW64_32KEY, 0));
    say("reserved %ld", RegDeleteKeyExW(k, L"a", 0, 1));
    done(k);
}
T(RegFlushKey) {
    HKEY k = fresh();
    say("%ld", RegFlushKey(k));
    say("%ld", RegFlushKey((HKEY)0x4444));
    done(k);
}
T(RegNotifyChangeKeyValue) {
    HKEY k = fresh(), o;
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    say("%ld", RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, e, TRUE));
    say("before %lu", WaitForSingleObject(e, 0));
    RegSetValueExA(k, "v", 0, REG_SZ, (BYTE *)"x", 2);
    say("a value %lu", WaitForSingleObject(e, 1000));
    RegSetValueExA(k, "v", 0, REG_SZ, (BYTE *)"y", 2);
    say("only once %lu", WaitForSingleObject(e, 50));
    RegCreateKeyExA(k, "a", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &o, NULL);
    say("%ld", RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, e, TRUE));
    RegSetValueExA(o, "v", 0, REG_SZ, (BYTE *)"x", 2);
    say("below %lu", WaitForSingleObject(e, 1000));
    say("%ld", RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_NAME, e, TRUE));
    RegCloseKey(o);
    RegDeleteKeyA(k, "a");
    say("deleted %lu", WaitForSingleObject(e, 1000));
    say("no event %ld", RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_NAME, NULL, TRUE));
    say("%ld", RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_NAME, e, TRUE));
    RegCloseKey(k);
    say("closed %lu", WaitForSingleObject(e, 1000));
    CloseHandle(e);
    done(fresh());
}
