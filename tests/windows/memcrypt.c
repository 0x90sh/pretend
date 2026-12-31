// libs: crypt32 advapi32
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    const char *names[] = {"same process", "cross process", "same logon"};
    if (argc > 1) {
        for (int f = 0; f < 3; f++) {
            unsigned char b[32];
            for (int i = 0; i < 32; i++) { unsigned v; sscanf(argv[1] + f * 64 + i * 2, "%2x", &v); b[i] = (unsigned char)v; }
            BOOL ok = CryptUnprotectMemory(b, 32, f);
            printf("  %s in the child: %d %d\n", names[f], ok, !memcmp(b, "a secret of 32 bytes, no more!!!", 32));
        }
        return 0;
    }
    char me[MAX_PATH], line[600] = "";
    GetModuleFileNameA(0, me, MAX_PATH);
    sprintf(line, "\"%s\" ", me);
    for (int f = 0; f < 3; f++) {
        unsigned char a[32], b[32];
        memcpy(a, "a secret of 32 bytes, no more!!!", 32);
        memcpy(b, a, 32);
        BOOL ok = CryptProtectMemory(a, 32, f), more = CryptProtectMemory(b, 32, f);
        printf("%s: %d %d, changed %d, the same again %d, halves alike %d\n", names[f], ok, more, memcmp(a, "a secret of 32 bytes, no more!!!", 32) != 0, !memcmp(a, b, 32), !memcmp(a, a + 16, 16));
        for (int i = 0; i < 32; i++) sprintf(line + strlen(line), "%02x", a[i]);
        ok = CryptUnprotectMemory(a, 32, f);
        printf("  back: %d %.32s\n", ok, a);
        ok = CryptUnprotectMemory(b, 16, f);
        printf("  the first half: %d %d\n", ok, !memcmp(b, "a secret of 32 b", 16));
    }
    char c[20] = {0};
    SetLastError(0);
    BOOL ok = CryptProtectMemory(c, 15, 0);
    printf("15 bytes: %d %lx\n", ok, GetLastError());
    ok = CryptProtectMemory(c, 8, 0);
    printf("8 bytes: %d %lx\n", ok, ok ? 0 : GetLastError());
    ok = CryptProtectMemory(c, 0, 0);
    printf("none: %d %lx\n", ok, ok ? 0 : GetLastError());
    ok = CryptProtectMemory(c, 16, 7);
    printf("wrong flag: %d %lx\n", ok, ok ? 0 : GetLastError());
    fflush(stdout);
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    CreateProcessA(0, line, 0, 0, TRUE, 0, 0, 0, &si, &pi);
    WaitForSingleObject(pi.hProcess, INFINITE);
    return 0;
}
