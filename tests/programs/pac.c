#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#pragma comment(lib, "winhttp.lib")

int main(int n, char **v) {
    WCHAR script[300], url[300];
    WINHTTP_AUTOPROXY_OPTIONS o = {WINHTTP_AUTOPROXY_CONFIG_URL};
    WINHTTP_PROXY_INFO p = {0};
    if (n < 3) return 1;
    swprintf(script, 300, L"%hs", v[1]), swprintf(url, 300, L"%hs", v[2]);
    o.lpszAutoConfigUrl = script;
    HINTERNET h = WinHttpOpen(L"pac", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    BOOL ok = WinHttpGetProxyForUrl(h, url, &o, &p);
    printf("%d %lu, kind %lu, %ls\n", ok, ok ? 0 : GetLastError(), p.dwAccessType, p.lpszProxy ? p.lpszProxy : L"none");
    return 0;
}
