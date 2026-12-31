// libs: advapi32
#include <windows.h>
#include <stdio.h>
#include <string.h>
static char ini[MAX_PATH];
static void dump(const char *t, DWORD n) {
    printf("%lu:", n);
    for (DWORD i = 0; i <= n; i++) t[i] ? putchar(t[i]) : putchar('|');
    printf("\n");
}
static void show(void) {
    char t[2000];
    DWORD n = 0;
    HANDLE h = CreateFileA(ini, GENERIC_READ, 7, 0, OPEN_EXISTING, 0, 0);
    ReadFile(h, t, sizeof t, &n, 0);
    CloseHandle(h);
    printf("file of %lu:\n", n);
    for (DWORD i = 0; i < n; i++) t[i] == '\r' ? printf("$") : putchar(t[i]);
}
int main(void) {
    char t[500], name[MAX_PATH];
    GetTempPathA(MAX_PATH, ini);
    strcat(ini, "pd-settings.ini");
    DeleteFileA(ini);
    printf("write %d\n", WritePrivateProfileStringA("one", "a", "1", ini));
    printf("write %d\n", WritePrivateProfileStringA("one", "b", " two words ", ini));
    printf("write %d\n", WritePrivateProfileStringA("two", "a", "\"in quotes\"", ini));
    show();
    printf("change %d\n", WritePrivateProfileStringA("ONE", "A", "0x1f", ini));
    dump(t, GetPrivateProfileStringA("one", "a", "none", t, sizeof t, ini));
    dump(t, GetPrivateProfileStringA("one", "b", "none", t, sizeof t, ini));
    dump(t, GetPrivateProfileStringA("two", "a", "none", t, sizeof t, ini));
    dump(t, GetPrivateProfileStringA("two", "z", "none ", t, sizeof t, ini));
    dump(t, GetPrivateProfileStringA("one", 0, "none", t, sizeof t, ini));
    dump(t, GetPrivateProfileStringA(0, 0, "none", t, sizeof t, ini));
    dump(t, GetPrivateProfileStringA("one", "b", "none", t, 5, ini));
    dump(t, GetPrivateProfileSectionA("one", t, sizeof t, ini));
    dump(t, GetPrivateProfileSectionNamesA(t, sizeof t, ini));
    printf("number %u %u\n", GetPrivateProfileIntA("one", "a", 7, ini), GetPrivateProfileIntA("one", "q", 7, ini));
    printf("section %d\n", WritePrivateProfileSectionA("three", "x=1\0y=2\0", ini));
    struct { int a, b; } s = {5, 6}, back = {0};
    printf("bytes %d\n", WritePrivateProfileStructA("four", "s", &s, sizeof s, ini));
    printf("back %d", GetPrivateProfileStructA("four", "s", &back, sizeof back, ini)); printf(" %d %d\n", back.a, back.b);
    printf("away %d\n", WritePrivateProfileStringA("one", "b", 0, ini));
    printf("away %d\n", WritePrivateProfileStringA("two", 0, 0, ini));
    show();
    SetLastError(0);
    printf("flush %d", WritePrivateProfileStringA(0, 0, 0, ini)); printf(" %lu\n", GetLastError());
    DeleteFileA(ini);
    SetLastError(0);
    DWORD n = GetPrivateProfileStringA("one", "a", "none", t, sizeof t, ini), e = GetLastError();
    printf("no file: %lu %s %lu\n", n, t, e);
    n = GetProfileStringA("pd no such part", "x", "default", name, sizeof name);
    printf("win.ini: %lu %s\n", n, name);
    const char *in[][3] = {{"mci extensions", "wav", "win.ini"}, {"MCI32", "waveaudio", "system.ini"}, {"boot", "shell", "System.ini"},
        {"mci32", "waveaudio", "C:\\Windows\\system.ini"}, {"386enh", "woafont", "system.ini"}, {"mci32", 0, "system.ini"}};
    for (int i = 0; i < 6; i++) {
        GetPrivateProfileStringA(in[i][0], in[i][1], "none", t, sizeof t, in[i][2]);
        printf("%s %s: %s\n", in[i][2], in[i][0], t);
    }
    return 0;
}
