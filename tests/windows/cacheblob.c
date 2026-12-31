// libs: wininet
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
typedef DWORD(WINAPI *Get)(PCWSTR, DWORD *, FILETIME *, FILETIME *, FILETIME *, BYTE **, DWORD *);
typedef DWORD(WINAPI *Put)(PCWSTR, DWORD, FILETIME, FILETIME, const BYTE *, DWORD);
typedef DWORD(WINAPI *Which)(PCWSTR *, DWORD, BOOL *);

int main(void) {
    HMODULE m = LoadLibraryA("wininet");
    Get get = (Get)GetProcAddress(m, "GetUrlCacheEntryBinaryBlob");
    Put put = (Put)GetProcAddress(m, "CommitUrlCacheEntryBinaryBlob");
    Which which = (Which)GetProcAddress(m, "UrlCacheCheckEntriesExist");
    PCWSTR url = L"http://pdtest.invalid/blob", urls[] = {url, L"http://pdtest.invalid/none"};
    for (int round = 0; round < 3; round++) {
        DWORD kind = 7, size = 7;
        FILETIME ends = {7, 7}, read = {7, 7}, changed = {7, 7}, a = {1000, 30000000}, b = {2000, 29000000};
        BYTE *p = (BYTE *)7;
        DWORD e = get(url, &kind, &ends, &read, &changed, &p, &size);
        printf("get %lu: kind %lx, %lu bytes", e, e ? 0 : kind, e ? 0 : size);
        if (!e) {
            printf(", ends %lu %lu, read %d, changed %lu %lu", ends.dwLowDateTime, ends.dwHighDateTime, read.dwHighDateTime > 30000000,
                changed.dwLowDateTime, changed.dwHighDateTime);
            printf(", %.*s", p ? (int)size : 0, p ? (char *)p : "");
        }
        printf("\n");
        BOOL there[2] = {5, 5};
        e = which(urls, 2, there);
        printf("which %lu: %d %d\n", e, there[0], there[1]);
        if (round == 0) printf("put %lu\n", put(url, NORMAL_CACHE_ENTRY, a, b, (const BYTE *)"some bytes", 10));
        if (round == 1) printf("delete %d\n", DeleteUrlCacheEntryW(url));
    }
    return 0;
}
