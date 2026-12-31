#pragma once
#include "net.h"

static int web_port;
static volatile LONG web_asked;

static void put(SOCKET s, const char *t) { send(s, t, (int)strlen(t), 0); }
static void web_echo(SOCKET s, const char *head, const char *body, int n) {
    char out[8192], *o = out;
    const char *l = head;
    while (*l && *l != '\r') {
        const char *e = strstr(l, "\r\n");
        if (!_strnicmp(l, "Host:", 5)) o += sprintf(o, "Host: %s\n", strchr(l + 5, ':') ? "with port" : "bare");
        else o += sprintf(o, "%.*s\n", (int)(e - l), l);
        l = e + 2;
    }
    o += sprintf(o, "[%.*s]", n, body);
    char h[128];
    sprintf(h, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", (int)(o - out));
    put(s, h);
    send(s, out, (int)(o - out), 0);
}
static DWORD WINAPI web_one(void *x) {
    SOCKET s = (SOCKET)x;
    static const char big[8192] = {1, 2, 3};
    char b[16384], path[256], method[16];
    int have = 0, k;
    for (;;) {
        char *end;
        b[have] = 0;
        while (!(end = strstr(b, "\r\n\r\n"))) {
            if ((k = recv(s, b + have, (int)sizeof b - 1 - have, 0)) <= 0) goto out;
            b[have += k] = 0;
        }
        end += 4;
        const char *l = strstr(b, "Content-Length: ");
        int n = l && l < end ? atoi(l + 16) : 0;
        while (b + have < end + n) {
            if ((k = recv(s, b + have, (int)sizeof b - 1 - have, 0)) <= 0) goto out;
            b[have += k] = 0;
        }
        sscanf(b, "%15s %255s", method, path);
        if (!strncmp(path, "http://", 7)) memmove(path, strchr(path + 7, '/'), strlen(strchr(path + 7, '/')) + 1);
        if (!strcmp(path, "/hello")) put(s, "HTTP/1.1 200 OK\r\nServer: small\r\nContent-Type: text/plain\r\nX-Two: a\r\nX-Two: b\r\nLast-Modified: Tue, 03 Feb 2026 04:05:06 GMT\r\nContent-Length: 5\r\n\r\nhello");
        else if (!strcmp(path, "/chunks")) {
            put(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n");
            Sleep(30);
            put(s, "8;x=y\r\n, second\r\n0\r\n\r\n");
        } else if (!strcmp(path, "/moved")) put(s, "HTTP/1.1 302 Found\r\nLocation: /hello\r\nContent-Length: 4\r\n\r\ngone");
        else if (!strcmp(path, "/round")) put(s, "HTTP/1.1 302 Found\r\nLocation: /round\r\nContent-Length: 0\r\n\r\n");
        else if (!strcmp(path, "/keep307")) put(s, "HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo\r\nContent-Length: 0\r\n\r\n");
        else if (!strcmp(path, "/cookie")) put(s, "HTTP/1.1 200 OK\r\nSet-Cookie: taste=sweet; path=/\r\nContent-Length: 2\r\n\r\nok");
        else if (!strcmp(path, "/none")) put(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\n\r\nno such");
        else if (!strcmp(path, "/auth")) put(s, strstr(b, "Authorization: Basic dXNlcjpzZWNyZXQ=") ? "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nwelcome" : "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"home\"\r\nContent-Length: 3\r\n\r\nwho");
        else if (!strcmp(path, "/slow")) {
            Sleep(3000);
            put(s, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow");
        } else if (!strcmp(path, "/big")) {
            put(s, "HTTP/1.1 200 OK\r\nContent-Length: 819200\r\n\r\n");
            for (int i = 0; i < 100; i++) send(s, big, sizeof big, 0);
        } else if (!strcmp(path, "/open")) {
            put(s, "HTTP/1.0 200 OK\r\n\r\nuntil the end");
            break;
        } else if (!strcmp(path, "/junk")) {
            put(s, "this is no answer\r\n\r\n");
            break;
        } else if (!strcmp(path, "/hangup")) break;
        else if (!strncmp(path, "/pdtest/plain", 13)) put(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nsome text");
        else if (!strncmp(path, "/pdtest/counted", 15) || !strcmp(path, "/pdtest/never")) {
            char t[256];
            sprintf(t, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: %s\r\nContent-Length: 6\r\n\r\nasked%ld", path[8] == 'c' ? "max-age=600" : "no-store", InterlockedIncrement(&web_asked) % 10);
            put(s, t);
        } else if (!strcmp(path, "/pdtest/tagged")) {
            put(s, strstr(b, "If-None-Match: \"one\"") ? "HTTP/1.1 304 Not Modified\r\nETag: \"one\"\r\n\r\n" : "HTTP/1.1 200 OK\r\nETag: \"one\"\r\nCache-Control: no-cache\r\nLast-Modified: Tue, 03 Feb 2026 04:05:06 GMT\r\nContent-Length: 6\r\n\r\ntagged");
        } else if (!strcmp(path, "/pdtest/moved")) put(s, "HTTP/1.1 302 Found\r\nLocation: /pdtest/plain.txt\r\nContent-Length: 0\r\n\r\n");
        else if (!strcmp(path, "/pdtest/none")) put(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\n\r\nno such");
        else if (!strncmp(path, "/pdtest/two", 11)) put(s, "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"given.bin\"\r\nContent-Length: 5\r\n\r\nwords");
        else if (!strcmp(path, "/pdtest/gives")) {
            char t[256];
            SYSTEMTIME now;
            GetSystemTime(&now);
            sprintf(t, "HTTP/1.1 200 OK\r\nSet-Cookie: pdserver=5; path=/pdtest; expires=Fri, 01-Jan-%d 00:00:00 GMT\r\nContent-Length: 2\r\n\r\nok", now.wYear + 2);
            put(s, t);
        } else if (!strcmp(path, "/pdtest/hears")) {
            char t[512], *c = strstr(b, "Cookie: "), *e = c ? strstr(c, "\r\n") : NULL;
            sprintf(t, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%.*s", e ? (int)(e - c) : 4, e ? (int)(e - c) : 4, e ? c : "none");
            put(s, t);
        } else if (!strcmp(path, "/pdtest/big")) {
            put(s, "HTTP/1.1 200 OK\r\nContent-Length: 819200\r\n\r\n");
            for (int i = 0; i < 100; i++) send(s, big, sizeof big, 0);
        }
        else web_echo(s, b, end, n);
        have -= (int)(end + n - b);
        memmove(b, end + n, have);
    }
out:
    shutdown(s, SD_SEND);
    while (recv(s, b, sizeof b, 0) > 0) {}
    closesocket(s);
    return 0;
}
static DWORD WINAPI web_all(void *x) {
    SOCKET s;
    while ((s = accept((SOCKET)x, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, web_one, (void *)s, 0, NULL));
    return 0;
}
static int web(void) {
    if (web_port) return web_port;
    SOCKET l = at_home(SOCK_STREAM);
    web_port = port_of(l);
    CloseHandle(CreateThread(NULL, 0, web_all, (void *)l, 0, NULL));
    return web_port;
}
