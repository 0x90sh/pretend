// web winhttp|wininet|async HOST: requests pages through the HTTP APIs of Windows and prints one
// line per step.
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "user32.lib")

// winhttp.h and wininet.h cannot be included together
typedef void *HINTERNET;
HINTERNET WINAPI InternetOpenA(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
HINTERNET WINAPI InternetConnectA(HINTERNET, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
HINTERNET WINAPI HttpOpenRequestA(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
BOOL WINAPI HttpSendRequestA(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
BOOL WINAPI HttpQueryInfoA(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
BOOL WINAPI InternetReadFile(HINTERNET, LPVOID, DWORD, LPDWORD);
BOOL WINAPI InternetSetOptionA(HINTERNET, DWORD, LPVOID, DWORD);
BOOL WINAPI InternetQueryOptionA(HINTERNET, DWORD, LPVOID, LPDWORD);
BOOL WINAPI InternetCloseHandle(HINTERNET);
HINTERNET WINAPI InternetOpenUrlA(HINTERNET, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
BOOL WINAPI InternetGetCookieA(LPCSTR, LPCSTR, LPSTR, LPDWORD);

static const char *host;
static WCHAR wide[200];

static void winhttp(HINTERNET s, const WCHAR *verb, const WCHAR *path, const char *body, int secure) {
    HINTERNET c = WinHttpConnect(s, wide, secure ? 443 : 80, 0), r = WinHttpOpenRequest(c, verb, path, NULL, NULL, NULL, secure ? WINHTTP_FLAG_SECURE : 0);
    DWORD status = 0, n = sizeof status, all = 0, len = body ? (DWORD)strlen(body) : 0;
    char text[400] = "";
    WCHAR url[300] = L"";
    printf("%ls %ls: ", verb, path);
    if (!wcscmp(path, L"/slow")) WinHttpSetTimeouts(r, 1000, 1000, 1000, 700);
    if (!wcscmp(path, L"/secret")) WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"ada", L"pass", NULL);
    ULONGLONG t = GetTickCount64();
    if (!WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, (void *)body, len, len, 0) || !WinHttpReceiveResponse(r, NULL)) {
        printf("error %lu after %s\n", GetLastError(), GetTickCount64() - t < 600 ? "no time" : GetTickCount64() - t < 5000 ? "a while" : "long");
    } else {
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &n, NULL);
        while (WinHttpReadData(r, text + all, sizeof text - 1 - all, &n) && n) all += n;
        n = sizeof url;
        WinHttpQueryOption(r, WINHTTP_OPTION_URL, url, &n);
        printf("%lu \"%s\" from %ls\n", status, text, url);
    }
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
}
static int by_winhttp(void) {
    HINTERNET s = WinHttpOpen(L"pd web", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    winhttp(s, L"GET", L"/", NULL, 0);
    winhttp(s, L"GET", L"/", NULL, 1);
    winhttp(s, L"GET", L"/moved", NULL, 0);
    winhttp(s, L"GET", L"/upwards", NULL, 0);
    winhttp(s, L"GET", L"/downwards", NULL, 1);
    winhttp(s, L"POST", L"/after", "a=1", 0);
    winhttp(s, L"GET", L"/chunks", NULL, 0);
    winhttp(s, L"GET", L"/chunks", NULL, 1);
    winhttp(s, L"GET", L"/cookie", NULL, 0);
    winhttp(s, L"GET", L"/cookies", NULL, 0);
    winhttp(s, L"POST", L"/echo", "some words", 1);
    winhttp(s, L"GET", L"/secret", NULL, 0);
    winhttp(s, L"GET", L"/no", NULL, 0);
    winhttp(s, L"GET", L"/slow", NULL, 0);
    winhttp(s, L"GET", L"/cut", NULL, 0);
    return WinHttpCloseHandle(s) ? 0 : 1;
}

enum { RELOAD = 0x80000000, NO_REDIRECT = 0x200000, SECURE = 0x800000, KEEP = 0x400000, NO_CACHE = 0x4000000 };
static void wininet(HINTERNET s, const char *verb, const char *path, const char *body, DWORD flags) {
    HINTERNET c = InternetConnectA(s, host, flags & SECURE ? 443 : 80, "ada", "pass", 3, 0, 0);
    HINTERNET r = HttpOpenRequestA(c, verb, path, NULL, NULL, NULL, flags | RELOAD | NO_CACHE | KEEP, 0);
    DWORD status = 0, n = sizeof status, all = 0, ms = 700;
    char text[400] = "", url[300] = "";
    printf("%s %s: ", verb, path);
    // INTERNET_OPTION_RECEIVE_TIMEOUT
    if (!strcmp(path, "/slow")) InternetSetOptionA(r, 6, &ms, sizeof ms);
    if (!HttpSendRequestA(r, "X-Own: 1\r\n", -1, (void *)body, body ? (DWORD)strlen(body) : 0)) {
        printf("error %lu\n", GetLastError());
    } else {
        HttpQueryInfoA(r, 19 | 0x20000000, &status, &n, NULL);
        while (InternetReadFile(r, text + all, sizeof text - 1 - all, &n) && n) all += n;
        n = sizeof url;
        InternetQueryOptionA(r, 34, url, &n);
        printf("%lu \"%s\" from %s\n", status, text, url);
    }
    InternetCloseHandle(r);
    InternetCloseHandle(c);
}
static int by_wininet(void) {
    HINTERNET s = InternetOpenA("pd web", 1, NULL, NULL, 0);
    wininet(s, "GET", "/", NULL, 0);
    wininet(s, "GET", "/", NULL, SECURE);
    wininet(s, "GET", "/moved", NULL, 0);
    wininet(s, "GET", "/moved", NULL, NO_REDIRECT);
    wininet(s, "GET", "/upwards", NULL, 0);
    wininet(s, "POST", "/after", "a=1", 0);
    wininet(s, "GET", "/chunks", NULL, 0);
    wininet(s, "GET", "/chunks", NULL, SECURE);
    wininet(s, "GET", "/cookie", NULL, 0);
    wininet(s, "GET", "/cookies", NULL, 0);
    char url[300], got[200] = "";
    DWORD n = sizeof got;
    sprintf(url, "http://%s/", host);
    BOOL ok = InternetGetCookieA(url, NULL, got, &n);
    printf("cookies here: %d %s\n", ok, got);
    wininet(s, "POST", "/echo", "some words", SECURE);
    wininet(s, "GET", "/secret", NULL, 0);
    wininet(s, "GET", "/no", NULL, 0);
    wininet(s, "GET", "/slow", NULL, 0);
    HINTERNET u = InternetOpenUrlA(s, url, NULL, 0, RELOAD, 0);
    char text[100] = "";
    printf("open url: %d %d ", u != NULL, InternetReadFile(u, text, 99, &n));
    printf("%s\n", text);
    InternetCloseHandle(u);
    return InternetCloseHandle(s) ? 0 : 1;
}

static HANDLE done;
static char big[3000];
static DWORD got;
static void CALLBACK news(HINTERNET h, DWORD_PTR context, DWORD what, void *info, DWORD len) {
    DWORD n = sizeof n, status = 0;
    switch (what) {
    case WINHTTP_CALLBACK_STATUS_RESOLVING_NAME: printf("resolving\n"); break;
    case WINHTTP_CALLBACK_STATUS_NAME_RESOLVED: printf("resolved\n"); break;
    case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER: printf("connected\n"); break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_SENT: printf("sent\n"); break;
    case WINHTTP_CALLBACK_STATUS_REDIRECT: printf("redirect to %ls\n", (WCHAR *)info); break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        printf("send complete\n");
        WinHttpReceiveResponse(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        WinHttpQueryHeaders(h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &n, NULL);
        printf("headers, status %lu, context %d\n", status, (int)context);
        WinHttpReadData(h, big, sizeof big - 1, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        if (len) {
            got += len;
            WinHttpReadData(h, big + got, sizeof big - 1 - got, NULL);
            break;
        }
        printf("read \"%s\"\n", big);
        SetEvent(done);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        printf("error %lu in %d\n", ((WINHTTP_ASYNC_RESULT *)info)->dwError, (int)((WINHTTP_ASYNC_RESULT *)info)->dwResult);
        SetEvent(done);
        break;
    }
}
static void later(HINTERNET s, const WCHAR *path, int port) {
    memset(big, 0, sizeof big);
    got = 0;
    HINTERNET c = WinHttpConnect(s, wide, (WORD)port, 0), r = WinHttpOpenRequest(c, NULL, path, NULL, NULL, NULL, port == 443 ? WINHTTP_FLAG_SECURE : 0);
    printf("%ls %d\n", path, port);
    if (WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 7)) WaitForSingleObject(done, 20000);
    else printf("error %lu\n", GetLastError());
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
}
static int by_callback(void) {
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"pd web", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    WinHttpSetStatusCallback(s, news, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    later(s, L"/moved", 80);
    later(s, L"/chunks", 443);
    wcscpy(wide, L"127.0.0.1");
    later(s, L"/", 80);
    return WinHttpCloseHandle(s) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    host = argv[2];
    MultiByteToWideChar(CP_ACP, 0, host, -1, wide, 200);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(argv[1], "winhttp")) return by_winhttp();
    if (!strcmp(argv[1], "wininet")) return by_wininet();
    return by_callback();
}
