// Emulator only: clears the WinINet cache and cookies of the user.
// libs: wininet
// says: look: pdtest:a pdtest:b pdtest:c, error 259
// says: nothing of this kind: error 259
// says: group 1, entries 1
// says: groups: 1, error 259
// says: attributes 1, flags 0, type 0
// says: with the group: 1 0
// says: look: pdtest:a pdtest:c, error 259
// says: again: 0, error 2
// says: config 1, quota yes, used yes
// says: space 1
// says: look: pdtest:c, error 259
// says: cookie set 1
// says: child: pdlast=1, error 0, entry 1
// says: child took both
// says: cookie: , error 259, entry 0
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wininet.h>

static void put(const char *url, DWORD kind) {
    char f[MAX_PATH];
    DWORD n;
    FILETIME none = {0};
    if (!CreateUrlCacheEntryA(url, 5, "txt", f, 0)) printf("create: error %lu\n", GetLastError());
    HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, "hello", 5, &n, NULL);
    CloseHandle(h);
    if (!CommitUrlCacheEntryA(url, f, none, none, kind, NULL, 0, "txt", NULL)) printf("commit: error %lu\n", GetLastError());
}
static union {
    INTERNET_CACHE_ENTRY_INFOA i;
    char b[4096];
} at;
static int there(const char *url) {
    DWORD n = sizeof at;
    return GetUrlCacheEntryInfoA(url, &at.i, &n);
}
static void look(const char *what, const char *pattern) {
    DWORD n = sizeof at;
    HANDLE h = FindFirstUrlCacheEntryA(pattern, &at.i, &n);
    printf("%s:", what);
    if (h) {
        do printf(" %s", at.i.lpszSourceUrlName), n = sizeof at;
        while (FindNextUrlCacheEntryA(h, &at.i, &n));
        printf(",");
    }
    printf(" error %lu\n", GetLastError());
    if (h) FindCloseUrlCache(h);
}
static void cookie(const char *who, const char *entry) {
    char b[256] = "";
    DWORD n = sizeof b, e = 0;
    if (!InternetGetCookieA("http://pdtest.example/", NULL, b, &n)) e = GetLastError();
    printf("%s: %s, error %lu, entry %d\n", who, b, e, there(entry));
    fflush(stdout);
}

int main(int n, char **v) {
    if (n > 1) {
        cookie("child", "pdtest:c");
        DeleteUrlCacheEntryA("pdtest:c");
        InternetSetCookieA("http://pdtest.example/", "pdlast", "1; expires=Fri, 01-Jan-2016 00:00:00 GMT");
        printf("child took both\n");
        return 0;
    }
    put("pdtest:a", NORMAL_CACHE_ENTRY), put("pdtest:b", NORMAL_CACHE_ENTRY), put("pdtest:c", STICKY_CACHE_ENTRY | NORMAL_CACHE_ENTRY);
    look("look", NULL);
    look("nothing of this kind", "visited:");

    GROUPID g = CreateUrlCacheGroup(0, NULL), found = 0;
    printf("group %d, entries %d\n", g != 0, SetUrlCacheEntryGroupA("pdtest:b", INTERNET_CACHE_GROUP_ADD, g, NULL, 0, NULL));
    SetUrlCacheEntryGroupA("pdtest:c", INTERNET_CACHE_GROUP_ADD, g, NULL, 0, NULL);
    SetUrlCacheEntryGroupA("pdtest:c", INTERNET_CACHE_GROUP_REMOVE, g, NULL, 0, NULL);
    HANDLE h = FindFirstUrlCacheGroup(0, CACHEGROUP_SEARCH_ALL, NULL, 0, &found, NULL);
    int same = h && found == g;
    while (h && FindNextUrlCacheGroup(h, &found, NULL)) same++;
    printf("groups: %d, error %lu\n", same, GetLastError());
    FindCloseUrlCache(h);
    INTERNET_CACHE_GROUP_INFOA info;
    DWORD size = sizeof info;
    memset(&info, 0xcc, sizeof info);
    printf("attributes %d, ", GetUrlCacheGroupAttributeA(g, 0, CACHEGROUP_ATTRIBUTE_BASIC, &info, &size, NULL));
    printf("flags %lx, type %lx\n", info.dwGroupFlags, info.dwGroupType);
    int gone = DeleteUrlCacheGroup(g, CACHEGROUP_FLAG_FLUSHURL_ONDELETE, NULL);
    printf("with the group: %d %d\n", gone, there("pdtest:b"));
    look("look", NULL);
    gone = DeleteUrlCacheGroup(g, 0, NULL);
    printf("again: %d, error %lu\n", gone, GetLastError());

    // INTERNET_CACHE_CONFIG_INFOA is missing from some headers: the quota is the third field, the
    // usage follows the path
    HMODULE lib = GetModuleHandleA("wininet");
    static DWORD c[76] = {sizeof c};
    size = sizeof c;
    gone = ((BOOL(WINAPI *)(void *, DWORD *, DWORD))GetProcAddress(lib, "GetUrlCacheConfigInfoA"))(c, &size, 0x24);
    printf("config %d, quota %s, used %s\n", gone, c[2] > 1024 ? "yes" : "no", c[73] < 100 ? "yes" : "no");
    printf("space %d\n", ((BOOL(WINAPI *)(char *, DWORD, DWORD))GetProcAddress(lib, "FreeUrlCacheSpaceA"))(NULL, 100, 0));
    look("look", NULL);

    printf("cookie set %d\n", InternetSetCookieA("http://pdtest.example/", "pdlast", "1; expires=Fri, 01-Jan-2100 00:00:00 GMT"));
    fflush(stdout);
    char line[MAX_PATH + 8];
    sprintf(line, "\"%s\" child", v[0]);
    STARTUPINFOA s = {sizeof s};
    PROCESS_INFORMATION p;
    if (!CreateProcessA(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &s, &p)) return printf("no child: %lu\n", GetLastError());
    WaitForSingleObject(p.hProcess, INFINITE);
    cookie("cookie", "pdtest:c");
    return 0;
}
