#pragma once
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include "../api.h"
#include <ws2tcpip.h>

#pragma comment(lib, "ws2_32.lib")

static void start(void) {
    static int on;
    WSADATA d;
    if (!on++) WSAStartup(MAKEWORD(2, 2), &d);
}
static struct sockaddr_in here(int port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
static int port_of(SOCKET s) {
    struct sockaddr_in a = {0};
    int n = sizeof a;
    getsockname(s, (void *)&a, &n);
    return ntohs(a.sin_port);
}
static SOCKET at_home(int kind) {
    start();
    SOCKET s = socket(AF_INET, kind, 0);
    struct sockaddr_in a = here(0);
    bind(s, (void *)&a, sizeof a);
    if (kind == SOCK_STREAM) listen(s, 5);
    return s;
}
static void pair(SOCKET p[2]) {
    SOCKET l = at_home(SOCK_STREAM);
    struct sockaddr_in a = here(port_of(l));
    p[0] = socket(AF_INET, SOCK_STREAM, 0);
    connect(p[0], (void *)&a, sizeof a);
    p[1] = accept(l, NULL, NULL);
    closesocket(l);
}
static void close_pair(SOCKET p[2]) {
    closesocket(p[0]);
    closesocket(p[1]);
}
static void say_r(const char *what, INT_PTR r) {
    int e = WSAGetLastError();
    if (r == SOCKET_ERROR) say("%s: error %d", what, e);
    else say("%s: %d", what, (int)r);
}
