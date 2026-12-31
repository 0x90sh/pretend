#include "web.h"
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")

static HINTERNET session(void) {
    static HINTERNET s;
    if (!s) s = WinHttpOpen(L"pdtest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    return s;
}
static HINTERNET host(void) {
    static HINTERNET c;
    if (!c) c = WinHttpConnect(session(), L"127.0.0.1", (INTERNET_PORT)web(), 0);
    return c;
}
static HINTERNET request(const wchar_t *verb, const wchar_t *path) { return WinHttpOpenRequest(host(), verb, path, NULL, NULL, NULL, 0); }
static DWORD status(HINTERNET r) {
    DWORD v = 0, n = 4;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &v, &n, NULL);
    return v;
}
static void body(HINTERNET r) {
    char b[4096];
    DWORD n, all = 0;
    while (all < sizeof b - 1 && WinHttpReadData(r, b + all, sizeof b - 1 - all, &n) && n) all += n;
    b[all] = 0;
    for (char *l = strtok(b, "\n"); l; l = strtok(NULL, "\n")) say("| %s", l);
}
static BOOL go(HINTERNET r) { return WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL); }
static void ask(HINTERNET r) {
    SetLastError(0);
    if (go(r)) {
        say("status %lu", status(r));
        body(r);
    } else say("error %lu", GetLastError());
    WinHttpCloseHandle(r);
}

T(WinHttpOpen) {
    HINTERNET s;
    say_e("plain", s = WinHttpOpen(L"pdtest", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0));
    DWORD v = 0, n = sizeof v;
    say_e("kind", WinHttpQueryOption(s, WINHTTP_OPTION_HANDLE_TYPE, &v, &n));
    say("%lu %lu", v, n);
    wchar_t name[32];
    n = sizeof name;
    say_e("agent", WinHttpQueryOption(s, WINHTTP_OPTION_USER_AGENT, name, &n));
    say("%ls %lu", name, n);
    WinHttpCloseHandle(s);
    say_e("without a name", s = WinHttpOpen(NULL, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC));
    WinHttpCloseHandle(s);
    say_e("automatic", s = WinHttpOpen(NULL, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, NULL, NULL, 0));
    WinHttpCloseHandle(s);
    say_e("named", s = WinHttpOpen(L"x", WINHTTP_ACCESS_TYPE_NAMED_PROXY, L"127.0.0.1:9", L"<local>", 0));
    WinHttpCloseHandle(s);
    say_e("named without a name", WinHttpOpen(L"x", WINHTTP_ACCESS_TYPE_NAMED_PROXY, NULL, NULL, 0));
    say_e("kind 77", WinHttpOpen(L"x", 77, NULL, NULL, 0));
}
T(WinHttpCloseHandle) {
    HINTERNET s = WinHttpOpen(L"x", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0), c = WinHttpConnect(s, L"127.0.0.1", 80, 0);
    say_e("connection", WinHttpCloseHandle(c));
    say_e("again", WinHttpCloseHandle(c));
    say_e("session", WinHttpCloseHandle(s));
    say_e("null", WinHttpCloseHandle(NULL));
    say_e("nonsense", WinHttpCloseHandle((HINTERNET)77));
}
T(WinHttpConnect) {
    HINTERNET c;
    say_e("connect", c = WinHttpConnect(session(), L"somewhere.invalid", 0, 0));
    WinHttpCloseHandle(c);
    say_e("no name", WinHttpConnect(session(), NULL, 80, 0));
    say_e("empty", WinHttpConnect(session(), L"", 80, 0));
    say_e("bad name", WinHttpConnect(session(), L"a b", 80, 0));
    say_e("reserved", WinHttpConnect(session(), L"x", 80, 1));
    say_e("no session", WinHttpConnect(NULL, L"x", 80, 0));
    say_e("wrong handle", WinHttpConnect(host(), L"x", 80, 0));
}
T(WinHttpOpenRequest) {
    say("GET without more");
    ask(request(NULL, NULL));
    say("with everything");
    const wchar_t *types[] = {L"text/*", L"application/json", NULL};
    ask(WinHttpOpenRequest(host(), L"PUT", L"/a b/\x00e4?q=1#x", L"HTTP/1.0", L"http://from.here/", types, 0));
    say("escaped");
    ask(WinHttpOpenRequest(host(), L"get", L"/a b/%41?q=\x00e4", NULL, NULL, NULL, WINHTTP_FLAG_ESCAPE_PERCENT));
    say("refresh");
    ask(WinHttpOpenRequest(host(), L"GET", L"nothing/before", NULL, NULL, NULL, WINHTTP_FLAG_REFRESH));
    say_e("no connection", WinHttpOpenRequest(session(), L"GET", L"/", NULL, NULL, NULL, 0));
    say_e("version", WinHttpOpenRequest(host(), L"GET", L"/", L"HTTX", NULL, NULL, 0));
}
T(WinHttpSendRequest) {
    HINTERNET r = request(L"POST", L"/post");
    char data[] = "a=1&b=2";
    say_e("send", WinHttpSendRequest(r, L"Content-Type: application/x-www-form-urlencoded\r\nX-One: 1", (DWORD)-1, data, 7, 7, 0));
    WinHttpReceiveResponse(r, NULL);
    body(r);
    say("the same again");
    say_e("send", WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0));
    WinHttpReceiveResponse(r, NULL);
    body(r);
    WinHttpCloseHandle(r);
    r = request(L"GET", L"/");
    say_e("bad header", WinHttpSendRequest(r, L"nonsense", (DWORD)-1, NULL, 0, 0, 0));
    WinHttpCloseHandle(r);
    SOCKET l = at_home(SOCK_STREAM);
    int port = port_of(l);
    closesocket(l);
    HINTERNET c = WinHttpConnect(session(), L"127.0.0.1", (INTERNET_PORT)port, 0);
    r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
    say_e("nobody", WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0));
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    c = WinHttpConnect(session(), L"localhost", (INTERNET_PORT)web(), 0);
    say("by name");
    ask(WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0));
    WinHttpCloseHandle(c);
    say_e("no request", WinHttpSendRequest(NULL, NULL, 0, NULL, 0, 0, 0));
}
T(WinHttpReceiveResponse) {
    HINTERNET r = request(L"GET", L"/hello");
    say_e("too early", WinHttpReceiveResponse(r, NULL));
    WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0);
    say_e("receive", WinHttpReceiveResponse(r, NULL));
    say("%lu", status(r));
    WinHttpCloseHandle(r);
    const wchar_t *all[] = {L"/moved", L"/round", L"/keep307", L"/none", L"/auth", L"/open", L"/junk", L"/hangup", L"/chunks"};
    for (int i = 0; i < _countof(all); i++) {
        say("%ls", all[i]);
        ask(request(L"GET", all[i]));
    }
    say("POST /moved");
    ask(request(L"POST", L"/moved"));
    say("no redirects");
    r = request(L"GET", L"/moved");
    DWORD off = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &off, 4);
    ask(r);
}
T(WinHttpReadData) {
    HINTERNET r = request(L"GET", L"/big");
    static char b[1 << 16];
    DWORD n = 0, all = 0;
    go(r);
    say_e("small", WinHttpReadData(r, b, 3, &n));
    say("%lu", n);
    say_bytes("first", b, 3);
    for (all = n; WinHttpReadData(r, b, sizeof b, &n) && n;) all += n;
    say("%lu", all);
    say_e("after the end", WinHttpReadData(r, b, sizeof b, &n));
    say("%lu", n);
    WinHttpCloseHandle(r);
    r = request(L"GET", L"/hello");
    say_e("too early", WinHttpReadData(r, b, 3, &n));
    WinHttpCloseHandle(r);
    r = request(L"GET", L"/chunks");
    go(r);
    body(r);
    WinHttpCloseHandle(r);
}
T(WinHttpQueryDataAvailable) {
    HINTERNET r = request(L"GET", L"/hello");
    go(r);
    DWORD n = 9;
    char b[16];
    say_e("some", WinHttpQueryDataAvailable(r, &n));
    say("%lu", n);
    WinHttpReadData(r, b, 5, &n);
    say_e("end", WinHttpQueryDataAvailable(r, &n));
    say("%lu", n);
    WinHttpCloseHandle(r);
    say_e("null", WinHttpQueryDataAvailable(NULL, &n));
}
T(WinHttpQueryHeaders) {
    HINTERNET r = request(L"GET", L"/hello");
    wchar_t b[512];
    DWORD n = sizeof b, i = 0, v;
    say_e("too early", WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE, NULL, b, &n, NULL));
    go(r);
    n = sizeof b;
    say_e("all", WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS_CRLF, NULL, b, &n, NULL));
    say("%lu", n);
    for (wchar_t *l = wcstok(b, L"\r\n", &(wchar_t *){0}), *x; l; l = x) {
        say("| %ls", l);
        x = wcschr(l, 0) + 1;
        while (*x == '\n' || *x == '\r') x++;
        if (!*x || x >= b + n / 2) break;
        wchar_t *e = wcschr(x, '\r');
        if (!e) break;
        *e = 0;
    }
    n = sizeof b;
    say_e("status text", WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_TEXT, WINHTTP_HEADER_NAME_BY_INDEX, b, &n, NULL));
    say("%ls %lu", b, n);
    n = sizeof b;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_VERSION, NULL, b, &n, NULL);
    say("%ls", b);
    for (int k = 0; k < 3; k++) {
        n = sizeof b;
        say_e("by name", WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"x-two", b, &n, &i));
        say("%ls %lu", b, i);
    }
    n = 0;
    say_e("size", WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_TYPE, NULL, NULL, &n, NULL));
    say("%lu", n);
    n = sizeof v;
    say_e("number", WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, NULL, &v, &n, NULL));
    say("%lu", v);
    SYSTEMTIME t;
    n = sizeof t;
    say_e("time", WinHttpQueryHeaders(r, WINHTTP_QUERY_LAST_MODIFIED | WINHTTP_QUERY_FLAG_SYSTEMTIME, NULL, &t, &n, NULL));
    say("%d-%d-%d %d:%d:%d %d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wDayOfWeek);
    n = sizeof b;
    say_e("missing", WinHttpQueryHeaders(r, WINHTTP_QUERY_LOCATION, NULL, b, &n, NULL));
    n = sizeof v;
    say_e("no number", WinHttpQueryHeaders(r, WINHTTP_QUERY_SERVER | WINHTTP_QUERY_FLAG_NUMBER, NULL, &v, &n, NULL));
    n = sizeof b;
    say_e("what was asked", WinHttpQueryHeaders(r, WINHTTP_QUERY_USER_AGENT | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, NULL, b, &n, NULL));
    say("%ls", b);
    WinHttpCloseHandle(r);
}
T(WinHttpAddRequestHeaders) {
    HINTERNET r = request(L"GET", L"/");
    say_e("add", WinHttpAddRequestHeaders(r, L"X-A: 1\r\nX-B: 2\r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD));
    say_e("new only", WinHttpAddRequestHeaders(r, L"X-A: 3", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD_IF_NEW));
    say_e("replace", WinHttpAddRequestHeaders(r, L"X-B: 4", (DWORD)-1, WINHTTP_ADDREQ_FLAG_REPLACE));
    say_e("together", WinHttpAddRequestHeaders(r, L"X-A: 5", (DWORD)-1, WINHTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA));
    say_e("remove", WinHttpAddRequestHeaders(r, L"X-C:", (DWORD)-1, WINHTTP_ADDREQ_FLAG_REPLACE));
    say_e("length", WinHttpAddRequestHeaders(r, L"X-D: 6789", 7, WINHTTP_ADDREQ_FLAG_ADD));
    say_e("agent", WinHttpAddRequestHeaders(r, L"User-Agent: other", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE));
    say_e("nonsense", WinHttpAddRequestHeaders(r, L"nonsense", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD));
    say_e("null", WinHttpAddRequestHeaders(r, NULL, 0, WINHTTP_ADDREQ_FLAG_ADD));
    ask(r);
}
T(WinHttpWriteData) {
    HINTERNET r = request(L"POST", L"/up");
    DWORD n = 0;
    say_e("too early", WinHttpWriteData(r, "x", 1, &n));
    say_e("send", WinHttpSendRequest(r, NULL, 0, "ab", 2, 6, 0));
    say_e("write", WinHttpWriteData(r, "cd", 2, &n));
    say("%lu", n);
    say_e("write", WinHttpWriteData(r, "ef", 2, &n));
    say_e("receive", WinHttpReceiveResponse(r, NULL));
    body(r);
    WinHttpCloseHandle(r);
}
T(WinHttpSetTimeouts) {
    HINTERNET r = request(L"GET", L"/slow");
    say_e("set", WinHttpSetTimeouts(r, 1000, 1000, 1000, 500));
    DWORD v = 0, n = 4, t = GetTickCount();
    WinHttpQueryOption(r, WINHTTP_OPTION_RECEIVE_TIMEOUT, &v, &n);
    say("%lu", v);
    ask(r);
    t = GetTickCount() - t;
    say("in time %d", t > 400 && t < 2500);
    r = request(L"GET", L"/");
    WinHttpQueryOption(r, WINHTTP_OPTION_RECEIVE_TIMEOUT, &v, &n);
    say("receive %lu", v);
    WinHttpQueryOption(r, WINHTTP_OPTION_CONNECT_TIMEOUT, &v, &n);
    say("connect %lu", v);
    WinHttpQueryOption(r, WINHTTP_OPTION_RESOLVE_TIMEOUT, &v, &n);
    say("resolve %lu", v);
    say_e("negative", WinHttpSetTimeouts(r, -2, 0, 0, 0));
    WinHttpCloseHandle(r);
    say_e("null", WinHttpSetTimeouts(NULL, 0, 0, 0, 0));
}
T(WinHttpSetOption) {
    HINTERNET r = request(L"GET", L"/auth");
    say_e("user", WinHttpSetOption(r, WINHTTP_OPTION_USERNAME, L"user", 4));
    say_e("password", WinHttpSetOption(r, WINHTTP_OPTION_PASSWORD, L"secret", 6));
    say_e("credentials", WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"user", L"secret", NULL));
    ask(r);
    r = request(L"GET", L"/moved");
    DWORD v = WINHTTP_OPTION_REDIRECT_POLICY_NEVER, n = 4;
    say_e("redirects", WinHttpSetOption(r, WINHTTP_OPTION_REDIRECT_POLICY, &v, 4));
    ask(r);
    r = request(L"GET", L"/");
    v = 0x3300;
    say_e("secure", WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &v, 4));
    say_e("protocols", WinHttpSetOption(session(), WINHTTP_OPTION_SECURE_PROTOCOLS, &(DWORD){WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2}, 4));
    say_e("unpack", WinHttpSetOption(r, WINHTTP_OPTION_DECOMPRESSION, &(DWORD){WINHTTP_DECOMPRESSION_FLAG_ALL}, 4));
    say_e("short", WinHttpSetOption(r, WINHTTP_OPTION_CONNECT_TIMEOUT, &v, 2));
    say_e("unknown", WinHttpSetOption(r, 9999, &v, 4));
    say_e("read only", WinHttpSetOption(r, WINHTTP_OPTION_HANDLE_TYPE, &v, 4));
    ask(r);
    r = request(L"GET", L"/hello");
    go(r);
    wchar_t url[128];
    n = sizeof url;
    say_e("url", WinHttpQueryOption(r, WINHTTP_OPTION_URL, url, &n));
    say("%d", !wcsncmp(url, L"http://127.0.0.1:", 17) && wcsstr(url, L"/hello"));
    WinHttpCloseHandle(r);
    say("cookies");
    ask(request(L"GET", L"/cookie"));
    ask(request(L"GET", L"/echo"));
}

static HANDLE over;
static char got[64];
static DWORD got_n;
static void CALLBACK news(HINTERNET r, DWORD_PTR x, DWORD what, void *p, DWORD n) {
    switch (what) {
#define N(w)                                                                                       \
    case WINHTTP_CALLBACK_STATUS_##w:                                                              \
        say(#w " %d", (int)x);                                                                     \
        break;
        N(RESOLVING_NAME)
        N(NAME_RESOLVED)
        N(CONNECTING_TO_SERVER)
        N(CONNECTED_TO_SERVER)
        N(SENDING_REQUEST)
        N(REQUEST_SENT)
        N(RECEIVING_RESPONSE)
        N(RESPONSE_RECEIVED)
        N(CLOSING_CONNECTION)
        N(CONNECTION_CLOSED)
        N(HANDLE_CREATED)
        N(REDIRECT)
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        say("HANDLE_CLOSING %d", (int)x);
        SetEvent(over);
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        say("SENDREQUEST_COMPLETE");
        WinHttpReceiveResponse(r, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        say("HEADERS_AVAILABLE %lu", status(r));
        WinHttpQueryDataAvailable(r, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
        say("DATA_AVAILABLE %lu %lu", *(DWORD *)p, n);
        WinHttpReadData(r, got, *(DWORD *)p, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        say("READ_COMPLETE %lu %.*s", n, (int)n, got);
        got_n = n;
        SetEvent(over);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        say("REQUEST_ERROR %lu %lu", (DWORD)((WINHTTP_ASYNC_RESULT *)p)->dwResult, ((WINHTTP_ASYNC_RESULT *)p)->dwError);
        SetEvent(over);
        break;
    default: say("%lx", what);
    }
}
T(WinHttpSetStatusCallback) {
    over = CreateEventA(NULL, 0, 0, NULL);
    HINTERNET s = WinHttpOpen(L"pdtest", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    say("%d", WinHttpSetStatusCallback(s, news, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES | WINHTTP_CALLBACK_FLAG_REDIRECT, 0) == NULL);
    DWORD_PTR x = 5;
    WinHttpSetOption(s, WINHTTP_OPTION_CONTEXT_VALUE, &x, sizeof x);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", (INTERNET_PORT)web(), 0);
    HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/moved", NULL, NULL, NULL, 0);
    say_e("send", WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 9));
    say("%lu", WaitForSingleObject(over, 10000));
    say("%d", WinHttpSetStatusCallback(r, news, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0) == news);
    WinHttpCloseHandle(r);
    say("%lu", WaitForSingleObject(over, 10000));
    r = WinHttpOpenRequest(c, L"GET", L"/slow", NULL, NULL, NULL, 0);
    WinHttpSetTimeouts(r, 300, 300, 300, 300);
    WinHttpSetStatusCallback(r, news, WINHTTP_CALLBACK_FLAG_REQUEST_ERROR | WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE, 0);
    say_e("slow", WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 9));
    say("%lu", WaitForSingleObject(over, 10000));
    WinHttpSetStatusCallback(r, NULL, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    WinHttpCloseHandle(r);
    WinHttpSetStatusCallback(c, NULL, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    WinHttpCloseHandle(c);
    WinHttpSetStatusCallback(s, NULL, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    WinHttpCloseHandle(s);
    say("%d", WinHttpSetStatusCallback(NULL, news, 0, 0) == WINHTTP_INVALID_STATUS_CALLBACK);
}
static void crack(const wchar_t *u, DWORD flags) {
    URL_COMPONENTS c = {sizeof c};
    wchar_t scheme[16], name[64], user[16], pass[16], path[64], extra[64];
    c.lpszScheme = scheme, c.dwSchemeLength = 16;
    c.lpszHostName = name, c.dwHostNameLength = 64;
    c.lpszUserName = user, c.dwUserNameLength = 16;
    c.lpszPassword = pass, c.dwPasswordLength = 16;
    c.lpszUrlPath = path, c.dwUrlPathLength = 64;
    c.lpszExtraInfo = extra, c.dwExtraInfoLength = 64;
    if (WinHttpCrackUrl(u, 0, flags, &c)) say("%ls (%d) %ls %d '%ls' '%ls' '%ls' '%ls' %lu", scheme, c.nScheme, name, c.nPort, user, pass, path, extra, c.dwUrlPathLength);
    else say("error %lu", GetLastError());
}
T(WinHttpCrackUrl) {
    crack(L"http://user:pw@host.example:8080/a/b%20c?x=1&y=2#frag", 0);
    crack(L"https://host", 0);
    crack(L"HTTPS://Host/%41%20b?c%20d", ICU_DECODE);
    crack(L"http://host/a b", ICU_ESCAPE);
    crack(L"http://[::1]:81/", 0);
    crack(L"ftp://host/x", 0);
    crack(L"host/x", 0);
    crack(L"http://", 0);
    crack(L"", 0);
    URL_COMPONENTS c = {sizeof c};
    c.dwHostNameLength = c.dwUrlPathLength = c.dwExtraInfoLength = c.dwSchemeLength = (DWORD)-1;
    const wchar_t *u = L"https://a.b/c/d?e";
    say_e("pointers", WinHttpCrackUrl(u, 0, 0, &c));
    say("%d %d %d %d", (int)(c.lpszHostName - u), c.dwHostNameLength, (int)(c.lpszUrlPath - u), c.dwUrlPathLength);
    say("%.*ls %d", c.dwExtraInfoLength, c.lpszExtraInfo, c.nPort);
    wchar_t tiny[2];
    memset(&c, 0, sizeof c);
    c.dwStructSize = sizeof c;
    c.lpszHostName = tiny, c.dwHostNameLength = 2;
    say_e("small", WinHttpCrackUrl(u, 0, 0, &c));
    say("%lu", c.dwHostNameLength);
    c.dwStructSize = 3;
    say_e("size", WinHttpCrackUrl(u, 0, 0, &c));
}
T(WinHttpGetIEProxyConfigForCurrentUser) {
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG c;
    memset(&c, 0xcc, sizeof c);
    say_e("get", WinHttpGetIEProxyConfigForCurrentUser(&c));
    say("%d", c.fAutoDetect == 0 || c.fAutoDetect == 1);
    if (c.lpszAutoConfigUrl) GlobalFree(c.lpszAutoConfigUrl);
    if (c.lpszProxy) GlobalFree(c.lpszProxy);
    if (c.lpszProxyBypass) GlobalFree(c.lpszProxyBypass);
    say_e("null", WinHttpGetIEProxyConfigForCurrentUser(NULL));
}
T(WinHttpGetProxyForUrl) {
    WINHTTP_AUTOPROXY_OPTIONS o = {0};
    WINHTTP_PROXY_INFO p = {0};
    say_e("nothing chosen", WinHttpGetProxyForUrl(session(), L"http://a.example/", &o, &p));
    o.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
    say_e("no address", WinHttpGetProxyForUrl(session(), L"http://a.example/", &o, &p));
    wchar_t u[64];
    swprintf(u, 64, L"http://127.0.0.1:%d/none", web());
    o.lpszAutoConfigUrl = u;
    say_e("no script there", WinHttpGetProxyForUrl(session(), L"http://a.example/", &o, &p));
    say_e("null", WinHttpGetProxyForUrl(session(), NULL, &o, &p));
    say_e("no session", WinHttpGetProxyForUrl(NULL, L"http://a.example/", &o, &p));
}
