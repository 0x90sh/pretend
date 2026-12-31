// libs: secur32 advapi32
#define SECURITY_WIN32
#include <stdio.h>
#include <windows.h>
#include <security.h>

int main(void) {
    for (int form = 0; form < 13; form++) {
        WCHAR w[300];
        ULONG n = 300;
        SetLastError(0);
        int r = GetUserNameExW(form, w, &n);
        printf("form %d: %d %lu, length %d\n", form, r, GetLastError(), r && n == wcslen(w));
    }
    WCHAR w[300];
    ULONG n = 2;
    int r = GetUserNameExW(NameSamCompatible, w, &n);
    printf("small buffer: %d %lu\n", r, GetLastError());
    n = 300;
    GetUserNameExW(NameSamCompatible, w, &n);
    WCHAR own[300];
    n = 300;
    r = GetUserNameW(own, &n);
    printf("only the name: %d, last part of the other %d, length %d\n", r, !wcscmp(wcsrchr(w, L'\\') + 1, own), n == wcslen(own) + 1);
    n = 1;
    SetLastError(0);
    r = GetUserNameW(w, &n);
    printf("small buffer: %d %lu, length %d\n", r, GetLastError(), n == wcslen(own) + 1);
    char a[300];
    n = 300;
    r = GetUserNameA(a, &n);
    printf("in bytes: %d, length %d\n", r, n == strlen(a) + 1);
    return 0;
}
