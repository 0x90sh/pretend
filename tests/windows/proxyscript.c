// libs: winhttp ws2_32
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>

static SOCKET listener;
static int port, status = 200, length = 1;
static const char *script;
static HANDLE told;
static DWORD result;

static DWORD WINAPI serve(void *p) {
    static char in[4000], out[1100000];
    SOCKET s;
    while ((s = accept(listener, NULL, NULL)) != INVALID_SOCKET) {
        if (recv(s, in, sizeof in, 0) > 0) {
            int n = sprintf(out, "HTTP/1.1 %d Word\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nConnection: close\r\n", status);
            int all = (int)strlen(script), half = all / 2;
            if (length == 1) n += sprintf(out + n, "Content-Length: %d\r\n", all);
            if (length == 2) n += sprintf(out + n, "Transfer-Encoding: chunked\r\n\r\n%x\r\n%.*s\r\n%x\r\n%s\r\n0\r\n\r\n", half, half, script, all - half, script + half);
            else n += sprintf(out + n, "\r\n%s", script);
            send(s, out, n / 2, 0), Sleep(20), send(s, out + n / 2, n - n / 2, 0), shutdown(s, SD_SEND);
            while (recv(s, in, sizeof in, 0) > 0) {}
        }
        closesocket(s);
    }
    return 0;
}
static void CALLBACK news(HINTERNET h, DWORD_PTR c, DWORD what, void *info, DWORD n) {
    if (what == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) result = ((WINHTTP_ASYNC_RESULT *)info)->dwError, SetEvent(told);
    if (what == WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE) result = 0, SetEvent(told);
}
static void ask(HINTERNET h, const char *what, const char *body, const WCHAR *url) {
    static int count;
    WCHAR where[80];
    HINTERNET p;
    WINHTTP_AUTOPROXY_OPTIONS o = {WINHTTP_AUTOPROXY_CONFIG_URL};
    WINHTTP_PROXY_RESULT r = {0};
    swprintf(where, 80, L"http://127.0.0.1:%d/%d-%lu.pac", port, count++, GetTickCount());
    o.lpszAutoConfigUrl = where;
    script = body;
    WinHttpCreateProxyResolver(h, &p);
    DWORD e = WinHttpGetProxyForUrlEx(p, url, &o, 1);
    if (e == ERROR_IO_PENDING) e = WaitForSingleObject(told, 20000) ? 1 : result;
    if (!e) e = WinHttpGetProxyResult(p, &r);
    printf("%s: %lu", what, e);
    for (DWORD i = 0; !e && i < r.cEntries; i++) {
        WINHTTP_PROXY_RESULT_ENTRY *x = &r.pEntries[i];
        printf(" [%d %d %d %ls:%d]", x->fProxy, x->fBypass, x->ProxyScheme, x->pwszProxy ? x->pwszProxy : L"", x->ProxyPort);
    }
    printf("\n");
    if (!e) WinHttpFreeProxyResult(&r);
    WinHttpCloseHandle(p);
}
#define SAYS(x) "function FindProxyForURL(url, host) { return " x "; }"
int main(void) {
    WSADATA w;
    struct sockaddr_in a = {AF_INET};
    int n = sizeof a;
    static const WCHAR url[] = L"http://www.a.invalid/path/x?y=z";
    WSAStartup(0x202, &w);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    bind(listener, (void *)&a, sizeof a), listen(listener, 5), getsockname(listener, (void *)&a, &n);
    port = ntohs(a.sin_port);
    told = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, serve, NULL, 0, NULL);
    HINTERNET h = WinHttpOpen(L"pd", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    WinHttpSetStatusCallback(h, news, WINHTTP_CALLBACK_FLAG_REQUEST_ERROR | WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE, 0);

    ask(h, "direct", SAYS("'DIRECT'"), url);
    ask(h, "nothing", SAYS("''"), url);
    ask(h, "null", SAYS("null"), url);
    ask(h, "two", SAYS("'PROXY p.invalid:81; PROXY q.invalid:82'"), url);
    ask(h, "no port", SAYS("'PROXY p.invalid'"), url);
    ask(h, "kinds", SAYS("'HTTP a.invalid:1; HTTPS b.invalid:2; SOCKS c.invalid:3; SOCKS5 d.invalid:4'"), url);
    ask(h, "kinds without a port", SAYS("'HTTPS b.invalid; SOCKS c.invalid; DIRECT'"), url);
    ask(h, "odd word", SAYS("'HELLO a.invalid:1'"), url);
    ask(h, "small letters", SAYS("'proxy p.invalid:81;direct'"), url);
    static const char *const places[] = {
        "DIRECT; PROXY a:1", "PROXY a:1; DIRECT; PROXY b:1", "PROXY a:1; PROXY :5; PROXY b:1", "PROXY a,PROXY b", "PROXY", ";", "PROXY a:99999", "PROXY a:-1", "PROXY a:x", "PROXY a:0", "SOCKS a:0", "PROXY a b:1",
        "PROXY http://a:1", "PROXY [::1]:3", "PROXY [1]:1", "PROXY a:1; PROXY [1.2.3.4]:1",
    };
    for (int i = 0; i < sizeof places / sizeof *places; i++) {
        static char body[300];
        sprintf(body, "function FindProxyForURL(url, host) { return '%s'; }", places[i]);
        ask(h, places[i], body, url);
    }
    ask(h, "what it is given", SAYS("url == 'http://www.a.invalid/path/x?y=z' && host == 'www.a.invalid' ? 'PROXY yes:1' : 'PROXY no:1'"), url);
    ask(h, "of a secure address", SAYS("'PROXY ' + (url == 'https://www.a.invalid/' ? 'cut' : 'whole') + ':1'"), L"https://www.a.invalid/path/x?y=z");
    ask(h, "a longer one", "// near\nvar near = ['.a.invalid', '.b.invalid'];\nfunction FindProxyForURL(url, host) {\n  if (isPlainHostName(host)) return 'DIRECT';\n  for (var i = 0; i < near.length; i++) {\n    if (dnsDomainIs(host, near[i])) return 'PROXY p' + i + '.invalid:' + (80 + i);\n  }\n  return 'DIRECT';\n}\n", L"http://x.b.invalid/");
    ask(h, "names", SAYS("shExpMatch(host, '*.a.*') && !shExpMatch(host, 'b*') && dnsDomainLevels(host) == 2 && localHostOrDomainIs('www', host) ? 'PROXY yes:1' : 'PROXY no:1'"), url);
    ask(h, "addresses", SAYS("isInNet('10.1.2.3', '10.1.0.0', '255.255.0.0') && !isInNet('10.2.2.3', '10.1.0.0', '255.255.0.0') && !isResolvable('no.invalid') ? 'PROXY yes:1' : 'PROXY no:1'"), url);
    static const char *const more[] = {
        "weekdayRange('SUN', 'SAT')", "weekdayRange('SAT', 'FRI')", "timeRange(0, 23)", "timeRange(0, 24)", "timeRange(0, 0, 23, 59)", "timeRange(0, 0, 0, 23, 59, 59)",
        "timeRange(0, 0, 0, 23, 59, 59, 'GMT')", "dateRange('JAN', 'DEC')", "dateRange(1, 31)", "dateRange(2000, 2090)", "dateRange('JAN', 2000, 'DEC', 2090)",
        "dateRange(1, 'JAN', 31, 'DEC')", "dateRange(1, 'JAN', 2000, 31, 'DEC', 2090)", "dateRange(1, 'JAN', 2000)", "isInNet('no.invalid', '10.0.0.0', '255.0.0.0')",
        "shExpMatch('abc', 'a?c')", "shExpMatch('ABC', 'abc')", "shExpMatch('a.b', 'a*.*b')", "dnsDomainIs('WWW.A.TEST', '.a.test')", "dnsDomainIs('a.test', 'a.test')",
        "dnsDomainIs('xa.test', 'a.test')", "localHostOrDomainIs('www.a.test', 'www.a.test')", "localHostOrDomainIs('www.b.test', 'www.a.test')", "isPlainHostName('a.b')",
        "dnsResolve('no.invalid') === null", "typeof dnsResolve('no.invalid')", "dnsResolve('127.0.0.1')", "typeof myIpAddress()", "dnsDomainLevels('a.b.c')", "typeof isInNetEx",
        "typeof dnsResolveEx('no.invalid')", "isResolvableEx('127.0.0.1')", "isInNetEx('10.1.2.3', '10.1.0.0/16')", "typeof alert", "typeof getClientVersion", "typeof FindProxyForURL",
        "[3, 1, 2].sort().join('')", "typeof ActiveXObject", "typeof window", "'10' == 10", "'10' === 10", "parseInt('12px')", "'abcdef'.substr(-3, 2)",
    };
    for (int i = 0; i < sizeof more / sizeof *more; i++) {
        static char body[600];
        sprintf(body, "function FindProxyForURL(url, host) { var v; try { v = '' + (%s); } catch (e) { v = 'error'; } return 'PROXY ' + v + ':1'; }", more[i]);
        ask(h, more[i], body, url);
    }
    ask(h, "a number", SAYS("5"), url);
    ask(h, "wrong words", "function FindProxyForURL(url, host) { return 'DIRECT' ", url);
    ask(h, "no such name", SAYS("nobody(host)"), url);
    ask(h, "no such function", "function other() { return 'DIRECT'; }", url);
    ask(h, "empty", "", url);
    static const char *const odd[] = {
        "var a = [1]; a.push(a); a.push(2); v = '' + a", "var a = []; a.push(a); v = a == ''", "var a = [1]; a.push(a); v = a.join('-')", "var a = 1; for (var i = 0; i < 1000; i++) a = [a]; v = '' + a",
        "v = (function f(n) { return n ? f(n - 1) : 'deep' })(200)", "v = [undefined, null, 3, 'b', 10].sort().join()", "v = [,1].length", "v = 'abc'.charAt(-1) + 'abc'.charAt(1)", "v = 'q'.a",
        "v = typeof arguments", "try { throw 'thrown' } catch (e) { v = e }",
    };
    for (int i = 0; i < sizeof odd / sizeof *odd; i++) {
        static char body[600];
        sprintf(body, "function FindProxyForURL(url, host) { var v; %s; return 'PROXY x' + ('' + v).split(',').join('c').split('-').join('d') + ':1'; }", odd[i]);
        ask(h, odd[i], body, url);
    }
    static const int sizes[] = {500000, 1048000, 1049000};
    for (int i = 0; i < 3; i++) {
        static char body[1050000], what[40];
        int n = sprintf(body, SAYS("'PROXY long:1'") "\n//");
        memset(body + n, 'x', sizes[i] - n), body[sizes[i]] = 0;
        sprintf(what, "%d bytes", sizes[i]), ask(h, what, body, url);
    }
    length = 2;
    ask(h, "in pieces", SAYS("'PROXY p.invalid:81'"), url);
    length = 0;
    ask(h, "without a length", SAYS("'PROXY p.invalid:81'"), url);
    length = 1, status = 404;
    ask(h, "not found", SAYS("'PROXY p.invalid:81'"), url);

    WinHttpCloseHandle(h);
    closesocket(listener);
    WaitForSingleObject(t, 5000);
    return 0;
}
