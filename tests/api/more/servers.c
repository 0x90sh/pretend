// wldap32, winhttp and wininet functions that need a server. The servers run in this program on
// 127.0.0.1.
// libs: ws2_32 wldap32 winhttp
#include "api.h"
#include "base/wide.h"
#include <winldap.h>
#include <winhttp.h>

static SOCKET listener, talk;
static int port;
static HANDLE serve(LPTHREAD_START_ROUTINE f) {
    WSADATA d;
    SOCKADDR_IN a = {AF_INET};
    int n = sizeof a;
    WSAStartup(MAKEWORD(2, 2), &d);
    listener = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(listener, (SOCKADDR *)&a, sizeof a), listen(listener, 5);
    getsockname(listener, (SOCKADDR *)&a, &n);
    port = ntohs(a.sin_port);
    return CreateThread(NULL, 0, f, NULL, 0, NULL);
}
static void over(HANDLE t) {
    closesocket(listener), closesocket(talk);
    say("server ended %lx", WaitForSingleObject(t, 5000));
    CloseHandle(t);
    WSACleanup();
}

static int put(BYTE *to, BYTE op, BYTE id, const char *body, int n) {
    BYTE head[] = {0x30, (BYTE)(5 + n), 2, 1, id, op, (BYTE)n};
    memcpy(to, head, 7), memcpy(to + 7, body, n);
    return 7 + n;
}
static DWORD WINAPI directory(void *p) {
    static const char yes[] = "\x0a\x01\0\x04\0\x04", one[] = "\x04\x0c" "cn=one,dc=pd0\x0d\x30\x0b\x04\x02" "cn1\x05\x04\x03" "one", two[] = "\x04\x0c" "cn=two,dc=pd0";
    SOCKET s = talk = accept(listener, NULL, NULL);
    BYTE in[2000], out[300];
    int have = 0, got;
    while (s != INVALID_SOCKET && (got = recv(s, (char *)in + have, sizeof in - have, 0)) > 0) {
        have += got;
        // LDAP message: 30 length 02 01 id, then the operation. The length may use the long form.
        for (;;) {
            int head = have > 1 && in[1] & 0x80 ? 2 + (in[1] & 0x7f) : 2, size = 0;
            if (have < head) break;
            if (head == 2) size = in[1];
            else for (int i = 2; i < head; i++) size = size << 8 | in[i];
            if (have < head + size) break;
            BYTE id = in[head + 2], op = in[head + 3];
            int n = 0;
            if (op == 0x60) n = put(out, 0x61, id, yes, 7);
            if (op == 0x63) n = put(out, 0x64, id, one, sizeof one - 1), n += put(out + n, 0x64, id, two, sizeof two), n += put(out + n, 0x65, id, yes, 7);
            if (n) send(s, (char *)out, n, 0);
            memmove(in, in + head + size, have -= head + size);
        }
    }
    closesocket(s);
    return 0;
}
static LDAP *joined(HANDLE *t, LDAPMessage **found) {
    ULONG three = 3;
    static struct l_timeval most = {5, 0};
    *t = serve(directory);
    LDAP *l = ldap_initA("127.0.0.1", port);
    ldap_set_option(l, LDAP_OPT_PROTOCOL_VERSION, &three);
    say("connected %lx", ldap_connect(l, &most));
    say("known %lx", ldap_simple_bind_sA(l, NULL, NULL));
    say("found %lx", ldap_search_ext_sA(l, "dc=pd", LDAP_SCOPE_SUBTREE, "(objectClass=*)", NULL, 0, NULL, NULL, &most, 0, found));
    return l;
}
T(ldap_init) {
    ULONG v = 0;
    LDAP *l = ldap_initA("127.0.0.1", 390);
    ULONG r = ldap_get_option(l, LDAP_OPT_PROTOCOL_VERSION, &v);
    say("%d, %lx, version %lu", l != NULL, r, v);
    char *host = NULL;
    r = ldap_get_option(l, LDAP_OPT_HOST_NAME, &host);
    say("%lx, host %s", r, host ? host : "none");
    say("ended %lx", ldap_unbind(l));
    HANDLE t = serve(directory);
    int gone = port;
    over(t);
    struct l_timeval most = {5, 0};
    l = ldap_initA("127.0.0.1", gone);
    say("%d", l != NULL);
    say("nobody there %lx", ldap_connect(l, &most));
    ldap_unbind(l);
}
T(ldap_first_entry) {
    HANDLE t;
    LDAPMessage *m = NULL;
    LDAP *l = joined(&t, &m);
    LDAPMessage *a = ldap_first_entry(l, m), *b = ldap_next_entry(l, a);
    say("%lu entries, first %d, second %d, another one %d", ldap_count_entries(l, m), a != NULL, b != NULL, a != b);
    say("no third one %d", ldap_next_entry(l, b) == NULL);
    char **v = ldap_get_valuesA(l, a, "cn");
    say("its cn %s", v ? v[0] : "none");
    ldap_value_freeA(v);
    say("again the same %d", ldap_first_entry(l, m) == a);
    ldap_msgfree(m);
    SetLastError(0);
    a = ldap_first_entry(l, NULL);
    say("in nothing %d, error %lx", a != NULL, LdapGetLastError());
    ldap_unbind(l);
    over(t);
}
T(ldap_get_dn) {
    HANDLE t;
    LDAPMessage *m = NULL;
    LDAP *l = joined(&t, &m);
    LDAPMessage *a = ldap_first_entry(l, m);
    char *s = ldap_get_dnA(l, a);
    WCHAR *w = ldap_get_dnW(l, ldap_next_entry(l, a));
    say("%s", s ? s : "none"), say_w("the other one", w);
    ldap_memfreeA(s), ldap_memfreeW(w);
    ldap_msgfree(m);
    s = ldap_get_dnA(l, NULL);
    say("of nothing %d, error %lx", s != NULL, LdapGetLastError());
    ldap_unbind(l);
    over(t);
}

static DWORD WINAPI way(void *p) {
    static const char body[] = "function FindProxyForURL(url, host) { return host == 'one.invalid' ? 'PROXY 127.0.0.1:8080; DIRECT' : 'DIRECT'; }";
    char in[4000], out[600];
    SOCKET s;
    while ((s = accept(listener, NULL, NULL)) != INVALID_SOCKET) {
        if (recv(s, in, sizeof in, 0) > 0) {
            int n = sprintf(out, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", (int)sizeof body - 1, body);
            send(s, out, n, 0), shutdown(s, SD_SEND);
            while (recv(s, in, sizeof in, 0) > 0) {}
        }
        closesocket(s);
    }
    talk = INVALID_SOCKET;
    return 0;
}
static HANDLE told;
static DWORD result;
static void CALLBACK news(HINTERNET h, DWORD_PTR p, DWORD what, void *info, DWORD n) {
    if (what == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) result = ((WINHTTP_ASYNC_RESULT *)info)->dwError, SetEvent(told);
    if (what == WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE) result = 0, SetEvent(told);
}
T(WinHttpGetProxyResult) {
    HANDLE t = serve(way);
    WCHAR where[80];
    static const WCHAR *const all[] = {L"http://one.invalid/", L"http://two.invalid/"};
    WINHTTP_AUTOPROXY_OPTIONS o = {WINHTTP_AUTOPROXY_CONFIG_URL};
    WINHTTP_PROXY_RESULT r = {0};
    HINTERNET h = WinHttpOpen(L"pd", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC), p = NULL;
    told = CreateEventA(NULL, FALSE, FALSE, NULL);
    swprintf(where, 80, L"http://127.0.0.1:%d/proxy.pac", port);
    o.lpszAutoConfigUrl = where;
    WinHttpSetStatusCallback(h, news, WINHTTP_CALLBACK_FLAG_REQUEST_ERROR | WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE, 0);
    for (int i = 0; i < 2; i++) {
        say("resolver %lu", WinHttpCreateProxyResolver(h, &p));
        if (i == 0) say("too early %lu", WinHttpGetProxyResult(p, &r));
        say("asked %lu", WinHttpGetProxyForUrlEx(p, all[i], &o, 1));
        DWORD w = WaitForSingleObject(told, 15000);
        say("answer %lx %lu", w, result);
        memset(&r, 0, sizeof r);
        DWORD e = WinHttpGetProxyResult(p, &r);
        say("%lu, %lu ways", e, r.cEntries);
        for (DWORD k = 0; !e && k < r.cEntries; k++) say("  proxy %d, kind %d, port %d, skip %d", r.pEntries[k].fProxy, r.pEntries[k].ProxyScheme, r.pEntries[k].ProxyPort, r.pEntries[k].fBypass), say_w("  host", r.pEntries[k].pwszProxy);
        if (!e) WinHttpFreeProxyResult(&r);
        WinHttpCloseHandle(p);
    }
    say("no resolver %lu, the session %lu", WinHttpGetProxyResult(NULL, &r), WinHttpGetProxyResult(h, &r));
    WinHttpCloseHandle(h);
    CloseHandle(told);
    over(t);
}
