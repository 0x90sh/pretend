// Emulator only: modifies the WinINet cache of the user.
// libs: wininet
// says: 1 1 1 1
// says: make 1 0
// says: find 1 0
// says:   pdtest pdtest: 0
// says: end 259
// says: page 1 1
// says: drop 1 0
// says: after 0 2
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
int main(void) {
    HMODULE m = LoadLibraryA("wininet");
    BOOL(WINAPI * make)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, void *, DWORD *) = (void *)GetProcAddress(m, "CreateUrlCacheContainerW");
    BOOL(WINAPI * drop)(LPCWSTR, DWORD) = (void *)GetProcAddress(m, "DeleteUrlCacheContainerW");
    HANDLE(WINAPI * first)(DWORD *, void *, DWORD *, DWORD) = (void *)GetProcAddress(m, "FindFirstUrlCacheContainerW");
    BOOL(WINAPI * next)(HANDLE, void *, DWORD *) = (void *)GetProcAddress(m, "FindNextUrlCacheContainerW");
    printf("%d %d %d %d\n", !!make, !!drop, !!first, !!next);
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    wcscat(dir, L"pdtestplace");
    CreateDirectoryW(dir, 0);
    SetLastError(0);
    BOOL ok = make(L"pdtest", L"pdtest:", dir, 1234, 0, 0, 0, 0);
    printf("make %d %lu\n", ok, GetLastError());
    static char buf[8192];
    DWORD size = sizeof buf, mod = 0;
    HANDLE h = first(&mod, buf, &size, 0);
    printf("find %d %lu\n", !!h, h ? 0 : GetLastError());
    while (h) {
        struct { DWORD size; LPWSTR name, prefix, path; } *c = (void *)buf;
        if (!wcscmp(c->name, L"pdtest")) printf("  %ls %ls %d\n", c->name, c->prefix, wcsstr(c->path, L"pdtestplace") != 0);
        size = sizeof buf;
        if (!next(h, buf, &size)) {
            printf("end %lu\n", GetLastError());
            break;
        }
    }
    printf("page %d", CommitUrlCacheEntryW(L"pdtest:one", 0, (FILETIME){0}, (FILETIME){0}, NORMAL_CACHE_ENTRY, 0, 0, 0, 0));
    size = sizeof buf;
    printf(" %d\n", GetUrlCacheEntryInfoW(L"pdtest:one", (void *)buf, &size));
    ok = drop(L"pdtest", 0);
    printf("drop %d %lu\n", ok, ok ? 0 : GetLastError());
    size = sizeof buf;
    ok = GetUrlCacheEntryInfoW(L"pdtest:one", (void *)buf, &size);
    printf("after %d %lu\n", ok, ok ? 0 : GetLastError());
    RemoveDirectoryW(dir);
    return 0;
}
