#define COBJMACROS
#include <stdio.h>
#include <windows.h>
#include <msxml.h>
#include <urlmon.h>
#include <wininet.h>
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

static void script(const char *url) {
    CLSID c;
    IXMLHttpRequest *x = NULL;
    VARIANT none = {VT_EMPTY}, no = {VT_BOOL};
    WCHAR w[200];
    BSTR text = NULL;
    long status = 0;
    CoInitialize(NULL);
    CLSIDFromProgID(L"MSXML2.XMLHTTP", &c);
    if (CoCreateInstance(&c, NULL, CLSCTX_ALL, &IID_IXMLHttpRequest, (void **)&x)) return;
    MultiByteToWideChar(CP_ACP, 0, url, -1, w, 200);
    IXMLHttpRequest_open(x, SysAllocString(L"GET"), SysAllocString(w), no, none, none);
    HRESULT r = IXMLHttpRequest_send(x, none);
    IXMLHttpRequest_get_status(x, &status);
    IXMLHttpRequest_get_responseText(x, &text);
    printf("script: %lx %ld [%ls]\n", r, status, text ? text : L"");
}
int main(int n, char **v) {
    for (int i = 1; i < n; i++) {
        char file[40], b[200] = "", cookie[200] = "";
        DWORD k = 0;
        sprintf(file, "loaded%d.bin", i);
        HRESULT r = URLDownloadToFileA(NULL, v[i], file, 0, NULL);
        HANDLE h = CreateFileA(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) ReadFile(h, b, sizeof b - 1, &k, NULL), CloseHandle(h);
        k = sizeof cookie;
        InternetGetCookieA(v[i], NULL, cookie, &k);
        printf("%s: %lx [%s] cookies [%s]\n", v[i], r, b, cookie);
    }
    script(v[1]);
    return 0;
}
