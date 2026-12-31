#include "web.h"
#include <wininet.h>
#pragma comment(lib, "wininet.lib")

#define QUIET (INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_COOKIES | INTERNET_FLAG_NO_UI)

static HINTERNET session(void) {
    static HINTERNET s;
    if (!s) s = InternetOpenW(L"pdtest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    return s;
}
static HINTERNET host(void) {
    static HINTERNET c;
    if (!c) c = InternetConnectW(session(), L"127.0.0.1", (INTERNET_PORT)web(), NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    return c;
}
static HINTERNET request(const wchar_t *verb, const wchar_t *path, DWORD flags) { return HttpOpenRequestW(host(), verb, path, NULL, NULL, NULL, QUIET | flags, 0); }
static DWORD status(HINTERNET r) {
    DWORD v = 0, n = 4;
    HttpQueryInfoW(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &v, &n, NULL);
    return v;
}
static void body(HINTERNET r) {
    char b[4096];
    DWORD n, all = 0;
    while (all < sizeof b - 1 && InternetReadFile(r, b + all, sizeof b - 1 - all, &n) && n) all += n;
    b[all] = 0;
    for (char *l = strtok(b, "\n"); l; l = strtok(NULL, "\n")) say("| %s", l);
}
static void ask(HINTERNET r) {
    SetLastError(0);
    if (HttpSendRequestW(r, NULL, 0, NULL, 0)) {
        say("status %lu", status(r));
        body(r);
    } else say("error %lu", GetLastError());
    InternetCloseHandle(r);
}

T(InternetOpenW) {
    HINTERNET s;
    say_e("direct", s = InternetOpenW(L"pdtest", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0));
    DWORD v = 0, n = 4;
    say_e("kind", InternetQueryOptionW(s, INTERNET_OPTION_HANDLE_TYPE, &v, &n));
    say("%lu %lu", v, n);
    wchar_t name[32];
    n = sizeof name;
    say_e("agent", InternetQueryOptionW(s, INTERNET_OPTION_USER_AGENT, name, &n));
    say("%ls %lu", name, n);
    say_e("close", InternetCloseHandle(s));
    say_e("no name", s = InternetOpenW(NULL, INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, INTERNET_FLAG_ASYNC));
    InternetCloseHandle(s);
    say_e("proxy", s = InternetOpenW(L"x", INTERNET_OPEN_TYPE_PROXY, L"127.0.0.1:9", L"<local>", 0));
    InternetCloseHandle(s);
    say_e("proxy without a name", InternetOpenW(L"x", INTERNET_OPEN_TYPE_PROXY, NULL, NULL, 0));
    say_e("kind 77", InternetOpenW(L"x", 77, NULL, NULL, 0));
}
T(InternetCloseHandle) {
    HINTERNET s = InternetOpenW(L"x", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), c = InternetConnectW(s, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    say_e("connection", InternetCloseHandle(c));
    say_e("again", InternetCloseHandle(c));
    say_e("session", InternetCloseHandle(s));
    say_e("null", InternetCloseHandle(NULL));
    say_e("nonsense", InternetCloseHandle((HINTERNET)77));
}
T(InternetConnectW) {
    HINTERNET c;
    say_e("connect", c = InternetConnectW(session(), L"somewhere.invalid", INTERNET_INVALID_PORT_NUMBER, L"me", L"pw", INTERNET_SERVICE_HTTP, 0, 0));
    DWORD v = 0, n = 4;
    InternetQueryOptionW(c, INTERNET_OPTION_HANDLE_TYPE, &v, &n);
    say("%lu", v);
    wchar_t b[64];
    n = sizeof b;
    say_e("user", InternetQueryOptionW(c, INTERNET_OPTION_USERNAME, b, &n));
    say("%ls", b);
    InternetCloseHandle(c);
    say_e("no name", InternetConnectW(session(), NULL, 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0));
    say_e("empty", InternetConnectW(session(), L"", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0));
    say_e("service", InternetConnectW(session(), L"x", 80, NULL, NULL, 77, 0, 0));
    say_e("no session", InternetConnectW(NULL, L"x", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0));
    say_e("wrong handle", InternetConnectW(host(), L"x", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0));
}
T(HttpOpenRequestW) {
    say("GET without more");
    ask(HttpOpenRequestW(host(), NULL, NULL, NULL, NULL, NULL, QUIET, 0));
    const wchar_t *types[] = {L"text/*", L"application/json", NULL};
    say("with everything");
    ask(HttpOpenRequestW(host(), L"PUT", L"/a b/c?q=1", L"HTTP/1.0", L"http://from.here/", types, QUIET, 0));
    say("no connection kept");
    ask(HttpOpenRequestW(host(), L"GET", L"/", NULL, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_COOKIES | INTERNET_FLAG_PRAGMA_NOCACHE | INTERNET_FLAG_KEEP_CONNECTION, 0));
    say_e("no connection", HttpOpenRequestW(session(), L"GET", L"/", NULL, NULL, NULL, 0, 0));
    say_e("null", HttpOpenRequestW(NULL, L"GET", L"/", NULL, NULL, NULL, 0, 0));
}
T(HttpSendRequestW) {
    HINTERNET r = request(L"POST", L"/post", 0);
    char data[] = "a=1&b=2";
    say_e("send", HttpSendRequestW(r, L"Content-Type: application/x-www-form-urlencoded\r\nX-One: 1", (DWORD)-1, data, 7));
    body(r);
    InternetCloseHandle(r);
    const wchar_t *all[] = {L"/moved", L"/round", L"/keep307", L"/none", L"/auth", L"/open", L"/hangup", L"/chunks"};
    for (int i = 0; i < _countof(all); i++) {
        say("%ls", all[i]);
        ask(request(L"GET", all[i], 0));
    }
    say("POST /moved");
    ask(request(L"POST", L"/moved", 0));
    say("no redirects");
    ask(request(L"GET", L"/moved", INTERNET_FLAG_NO_AUTO_REDIRECT));
    r = request(L"GET", L"/", 0);
    say_e("bad header", HttpSendRequestW(r, L"nonsense", (DWORD)-1, NULL, 0));
    InternetCloseHandle(r);
    SOCKET l = at_home(SOCK_STREAM);
    int port = port_of(l);
    closesocket(l);
    HINTERNET c = InternetConnectW(session(), L"127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    r = HttpOpenRequestW(c, L"GET", L"/", NULL, NULL, NULL, QUIET, 0);
    say_e("nobody", HttpSendRequestW(r, NULL, 0, NULL, 0));
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    say_e("no request", HttpSendRequestW(NULL, NULL, 0, NULL, 0));
}
T(InternetReadFile) {
    HINTERNET r = request(L"GET", L"/big", 0);
    static char b[1 << 16];
    DWORD n = 0, all = 0;
    HttpSendRequestW(r, NULL, 0, NULL, 0);
    say_e("small", InternetReadFile(r, b, 3, &n));
    say("%lu", n);
    say_bytes("first", b, 3);
    for (all = n; InternetReadFile(r, b, sizeof b, &n) && n;) all += n;
    say("%lu", all);
    say_e("after the end", InternetReadFile(r, b, sizeof b, &n));
    say("%lu", n);
    InternetCloseHandle(r);
    r = request(L"GET", L"/hello", 0);
    say_e("too early", InternetReadFile(r, b, 3, &n));
    HttpSendRequestW(r, NULL, 0, NULL, 0);
    say_e("available", InternetQueryDataAvailable(r, &n, 0, 0));
    say("%lu", n);
    InternetCloseHandle(r);
    say_e("null", InternetReadFile(NULL, b, 3, &n));
}
T(HttpQueryInfoW) {
    HINTERNET r = request(L"GET", L"/hello", 0);
    wchar_t b[512];
    DWORD n = sizeof b, i = 0, v;
    HttpSendRequestW(r, NULL, 0, NULL, 0);
    say_e("all", HttpQueryInfoW(r, HTTP_QUERY_RAW_HEADERS_CRLF, b, &n, NULL));
    say("%lu", n);
    for (wchar_t *l = b, *e; *l && (e = wcsstr(l, L"\r\n")); l = e + 2) say("| %.*ls", (int)(e - l), l);
    n = sizeof b;
    say_e("status text", HttpQueryInfoW(r, HTTP_QUERY_STATUS_TEXT, b, &n, NULL));
    say("%ls %lu", b, n);
    for (int k = 0; k < 3; k++) {
        n = sizeof b;
        wcscpy(b, L"x-two");
        say_e("by name", HttpQueryInfoW(r, HTTP_QUERY_CUSTOM, b, &n, &i));
        say("%ls %lu", b, i);
    }
    n = 0;
    say_e("size", HttpQueryInfoW(r, HTTP_QUERY_CONTENT_TYPE, NULL, &n, NULL));
    say("%lu", n);
    n = sizeof v;
    say_e("number", HttpQueryInfoW(r, HTTP_QUERY_CONTENT_LENGTH | HTTP_QUERY_FLAG_NUMBER, &v, &n, NULL));
    say("%lu", v);
    SYSTEMTIME t;
    n = sizeof t;
    say_e("time", HttpQueryInfoW(r, HTTP_QUERY_LAST_MODIFIED | HTTP_QUERY_FLAG_SYSTEMTIME, &t, &n, NULL));
    say("%d-%d-%d %d:%d:%d %d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wDayOfWeek);
    n = sizeof b;
    say_e("missing", HttpQueryInfoW(r, HTTP_QUERY_LOCATION, b, &n, NULL));
    n = sizeof b;
    say_e("what was asked", HttpQueryInfoW(r, HTTP_QUERY_USER_AGENT | HTTP_QUERY_FLAG_REQUEST_HEADERS, b, &n, NULL));
    say("%ls", b);
    InternetCloseHandle(r);
}
T(InternetSetOptionW) {
    HINTERNET r = request(L"GET", L"/slow", 0);
    DWORD v = 500, n = 4, t = GetTickCount();
    say_e("receive", InternetSetOptionW(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &v, 4));
    v = 0;
    say_e("query", InternetQueryOptionW(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &v, &n));
    say("%lu", v);
    ask(r);
    t = GetTickCount() - t;
    say("in time %d", t > 400 && t < 2500);
    r = request(L"GET", L"/auth", 0);
    say_e("user", InternetSetOptionW(r, INTERNET_OPTION_USERNAME, L"user", 4));
    say_e("password", InternetSetOptionW(r, INTERNET_OPTION_PASSWORD, L"secret", 6));
    ask(r);
    r = request(L"GET", L"/", 0);
    v = 0;
    say_e("connect", InternetSetOptionW(r, INTERNET_OPTION_CONNECT_TIMEOUT, &(DWORD){1000}, 4));
    say_e("flags", InternetQueryOptionW(r, INTERNET_OPTION_SECURITY_FLAGS, &v, &n));
    say("%lx", v);
    say_e("short", InternetSetOptionW(r, INTERNET_OPTION_CONNECT_TIMEOUT, &v, 2));
    say_e("unknown", InternetSetOptionW(r, 9999, &v, 4));
    say_e("read only", InternetSetOptionW(r, INTERNET_OPTION_HANDLE_TYPE, &v, 4));
    INTERNET_PROXY_INFO p = {INTERNET_OPEN_TYPE_DIRECT};
    say_e("proxy", InternetSetOptionW(session(), INTERNET_OPTION_PROXY, &p, sizeof p));
    say_e("null handle", InternetSetOptionW((HINTERNET)77, INTERNET_OPTION_CONNECT_TIMEOUT, &v, 4));
    InternetCloseHandle(r);
}
static void crack(const wchar_t *u, DWORD flags) {
    URL_COMPONENTSW c = {sizeof c};
    wchar_t scheme[16], name[64], user[16], pass[16], path[64], extra[64];
    c.lpszScheme = scheme, c.dwSchemeLength = 16;
    c.lpszHostName = name, c.dwHostNameLength = 64;
    c.lpszUserName = user, c.dwUserNameLength = 16;
    c.lpszPassword = pass, c.dwPasswordLength = 16;
    c.lpszUrlPath = path, c.dwUrlPathLength = 64;
    c.lpszExtraInfo = extra, c.dwExtraInfoLength = 64;
    if (InternetCrackUrlW(u, 0, flags, &c)) say("%ls (%d) %ls %d '%ls' '%ls' '%ls' '%ls' %lu", scheme, c.nScheme, name, c.nPort, user, pass, path, extra, c.dwUrlPathLength);
    else say("error %lu", GetLastError());
}
T(InternetCrackUrlW) {
    crack(L"http://user:pw@host.example:8080/a/b%20c?x=1&y=2#frag", 0);
    crack(L"https://host", 0);
    crack(L"HTTPS://Host/%41%20b?c%20d", ICU_DECODE);
    crack(L"http://host/a b", ICU_ESCAPE);
    crack(L"http://[::1]:81/", 0);
    crack(L"ftp://host/x", 0);
    crack(L"file:///c:/a/b", 0);
    crack(L"mailto:me@there", 0);
    crack(L"host/x", 0);
    crack(L"http://", 0);
    crack(L"", 0);
    URL_COMPONENTSW c = {sizeof c};
    c.dwHostNameLength = c.dwUrlPathLength = c.dwExtraInfoLength = c.dwSchemeLength = 1;
    const wchar_t *u = L"https://a.b/c/d?e";
    say_e("pointers", InternetCrackUrlW(u, 0, 0, &c));
    say("%d %d %d %d", (int)(c.lpszHostName - u), c.dwHostNameLength, (int)(c.lpszUrlPath - u), c.dwUrlPathLength);
    say("%.*ls %d", c.dwExtraInfoLength, c.lpszExtraInfo, c.nPort);
    wchar_t tiny[2];
    memset(&c, 0, sizeof c);
    c.dwStructSize = sizeof c;
    c.lpszHostName = tiny, c.dwHostNameLength = 2;
    say_e("small", InternetCrackUrlW(u, 0, 0, &c));
    say("%lu", c.dwHostNameLength);
}
