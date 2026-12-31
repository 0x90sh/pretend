#include "net.h"
#include <mswsock.h>

T(socket) {
    start();
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    say("%d %d", s != INVALID_SOCKET, (int)(s & 3));
    DWORD f = 0;
    GetHandleInformation((HANDLE)s, &f);
    say("inherited %lu type %lu", f, GetFileType((HANDLE)s));
    closesocket(s);
    const int all[][3] = {{AF_INET, SOCK_DGRAM, 0}, {AF_INET6, SOCK_STREAM, 0}, {AF_INET6, SOCK_DGRAM, IPPROTO_UDP}, {AF_INET, SOCK_STREAM, IPPROTO_UDP},
                          {99, SOCK_STREAM, 0}, {AF_INET, 77, 0}, {AF_INET, 0, 0}, {AF_UNSPEC, SOCK_STREAM, 0}, {AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP}, {AF_INET, SOCK_STREAM, 199}};
    for (int i = 0; i < _countof(all); i++) {
        s = socket(all[i][0], all[i][1], all[i][2]);
        say("%d %d %d: %d", all[i][0], all[i][1], all[i][2], s == INVALID_SOCKET ? WSAGetLastError() : 0);
        closesocket(s);
    }
}
T(closesocket) {
    SOCKET p[2];
    pair(p);
    char b[8];
    say_r("close", closesocket(p[0]));
    say_r("again", closesocket(p[0]));
    say_r("other side", recv(p[1], b, 8, 0));
    say_r("close", closesocket(p[1]));
    HANDLE e = CreateEventA(NULL, 0, 0, NULL);
    say_r("no socket", closesocket((SOCKET)e));
    CloseHandle(e);
    pair(p);
    send(p[1], "unread", 6, 0);
    struct linger hard = {1, 0};
    setsockopt(p[0], SOL_SOCKET, SO_LINGER, (char *)&hard, sizeof hard);
    closesocket(p[0]);
    Sleep(50);
    say_r("reset", recv(p[1], b, 8, 0));
    closesocket(p[1]);
}
T(bind) {
    start();
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = here(0);
    say_r("bind", bind(s, (void *)&a, sizeof a));
    say("port %d", port_of(s) != 0);
    say_r("again", bind(s, (void *)&a, sizeof a));
    a = here(port_of(s));
    say_r("same port", bind(t, (void *)&a, sizeof a));
    BOOL on = 1;
    setsockopt(t, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on);
    say_r("shared", bind(t, (void *)&a, sizeof a));
    closesocket(t);
    t = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_addr.s_addr = 0x04030201;
    say_r("not ours", bind(t, (void *)&a, sizeof a));
    a = here(0);
    say_r("short", bind(t, (void *)&a, 8));
    a.sin_family = 99;
    say_r("family", bind(t, (void *)&a, sizeof a));
    say_r("none", bind(t, NULL, sizeof a));
    closesocket(t);
    closesocket(s);
    say_r("closed", bind(s, (void *)&a, sizeof a));
}
T(listen) {
    start();
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = here(0);
    say_r("without a port", listen(s, 5));
    bind(s, (void *)&a, sizeof a);
    BOOL on;
    int n = sizeof on;
    getsockopt(s, SOL_SOCKET, SO_ACCEPTCONN, (char *)&on, &n);
    say("listening %d", on);
    say_r("listen", listen(s, SOMAXCONN));
    getsockopt(s, SOL_SOCKET, SO_ACCEPTCONN, (char *)&on, &n);
    say("listening %d", on);
    say_r("again", listen(s, 1));
    bind(u, (void *)&a, sizeof a);
    say_r("packets", listen(u, 5));
    closesocket(s);
    closesocket(u);
    SOCKET p[2];
    pair(p);
    say_r("connected", listen(p[0], 5));
    close_pair(p);
}
T(accept) {
    SOCKET l = at_home(SOCK_STREAM), s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = here(port_of(l)), from = {0};
    int n = sizeof from;
    u_long on = 1, off = 0;
    ioctlsocket(l, FIONBIO, &on);
    say_r("nobody", accept(l, NULL, NULL) == INVALID_SOCKET ? -1 : 0);
    ioctlsocket(l, FIONBIO, &off);
    connect(s, (void *)&a, sizeof a);
    SOCKET c = accept(l, (void *)&from, &n);
    say("%d %d %d %d", c != INVALID_SOCKET, n, from.sin_family, ntohs(from.sin_port) == port_of(s));
    say("%s %d", inet_ntoa(from.sin_addr), port_of(c) == port_of(l));
    say_r("no listener", accept(s, NULL, NULL) == INVALID_SOCKET ? -1 : 0);
    n = 3;
    connect(s, (void *)&a, sizeof a);
    closesocket(c);
    closesocket(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    connect(s, (void *)&a, sizeof a);
    say_r("short", accept(l, (void *)&from, &n) == INVALID_SOCKET ? -1 : 0);
    closesocket(s);
    closesocket(l);
}
T(connect) {
    SOCKET l = at_home(SOCK_STREAM), s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = here(port_of(l));
    say_r("connect", connect(s, (void *)&a, sizeof a));
    say_r("again", connect(s, (void *)&a, sizeof a));
    closesocket(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    say_r("short", connect(s, (void *)&a, 4));
    a.sin_family = AF_INET6;
    say_r("family", connect(s, (void *)&a, sizeof a));
    a = here(0);
    say_r("port 0", connect(s, (void *)&a, sizeof a));
    a = here(port_of(l));
    closesocket(l);
    DWORD t = GetTickCount();
    say_r("nobody", connect(s, (void *)&a, sizeof a));
    t = GetTickCount() - t;
    say("took its time %d", t > 1000 && t < 5000);
    closesocket(s);
    l = at_home(SOCK_STREAM);
    a = here(port_of(l));
    s = socket(AF_INET, SOCK_STREAM, 0);
    u_long on = 1;
    ioctlsocket(s, FIONBIO, &on);
    say_r("not waiting", connect(s, (void *)&a, sizeof a));
    fd_set w;
    FD_ZERO(&w);
    FD_SET(s, &w);
    struct timeval tv = {3, 0};
    say_r("select", select(0, NULL, &w, NULL, &tv));
    say_r("again", connect(s, (void *)&a, sizeof a));
    closesocket(s);
    closesocket(l);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    say_r("packets", connect(s, (void *)&a, sizeof a));
    struct sockaddr_in p;
    int n = sizeof p;
    say_r("peer", getpeername(s, (void *)&p, &n));
    say("%d", p.sin_port == a.sin_port);
    closesocket(s);
}
T(getsockname) {
    start();
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    int n = sizeof a;
    say_r("unbound", getsockname(s, (void *)&a, &n));
    a = here(0);
    bind(s, (void *)&a, sizeof a);
    memset(&a, 0xcc, sizeof a);
    n = 100;
    say_r("bound", getsockname(s, (void *)&a, &n));
    say("%d %d %s %d", n, a.sin_family, inet_ntoa(a.sin_addr), a.sin_port != 0);
    say_bytes("rest", a.sin_zero, 8);
    n = 8;
    say_r("short", getsockname(s, (void *)&a, &n));
    say("%d", n);
    say_r("none", getsockname(s, NULL, &n));
    closesocket(s);
}
T(getpeername) {
    SOCKET p[2];
    pair(p);
    struct sockaddr_in a;
    int n = sizeof a;
    say_r("peer", getpeername(p[0], (void *)&a, &n));
    say("%d %s %d", n, inet_ntoa(a.sin_addr), ntohs(a.sin_port) == port_of(p[1]));
    n = 2;
    say_r("short", getpeername(p[0], (void *)&a, &n));
    closesocket(p[1]);
    n = sizeof a;
    say_r("after the end", getpeername(p[0], (void *)&a, &n));
    closesocket(p[0]);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    say_r("nobody", getpeername(s, (void *)&a, &n));
    closesocket(s);
}
T(send) {
    SOCKET p[2];
    pair(p);
    char b[64] = "", *big = calloc(1, 1 << 20);
    say_r("send", send(p[0], "hello", 5, 0));
    say_r("empty", send(p[0], "", 0, 0));
    say_r("recv", recv(p[1], b, sizeof b, 0));
    say("%s", b);
    say_r("urgent", send(p[0], "!", 1, MSG_OOB));
    say_r("flags", send(p[0], "x", 1, 0x4000));
    say_r("null", send(p[0], NULL, 5, 0));
    u_long on = 1;
    ioctlsocket(p[0], FIONBIO, &on);
    int all = 0, r;
    while ((r = send(p[0], big, 1 << 16, 0)) > 0 && all < 64 << 20) all += r;
    say("full %d %d", r, WSAGetLastError());
    closesocket(p[1]);
    Sleep(50);
    r = send(p[0], big, 100, 0);
    if (r > 0) r = send(p[0], big, 100, 0);
    say("other side gone %d %d", r, WSAGetLastError());
    closesocket(p[0]);
    say_r("closed", send(p[0], "x", 1, 0));
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    say_r("not connected", send(s, "x", 1, 0));
    closesocket(s);
    free(big);
}
static DWORD WINAPI late(void *s) {
    Sleep(100);
    send((SOCKET)s, "late", 4, 0);
    return 0;
}
T(recv) {
    SOCKET p[2];
    pair(p);
    char b[64] = "";
    send(p[0], "abcdef", 6, 0);
    say_r("peek", recv(p[1], b, 3, MSG_PEEK));
    say_r("recv", recv(p[1], b, 4, 0));
    say("%.4s", b);
    say_r("rest", recv(p[1], b, sizeof b, 0));
    CloseHandle(CreateThread(NULL, 0, late, (void *)p[0], 0, NULL));
    say_r("waits", recv(p[1], b, sizeof b, 0));
    say("%.4s", b);
    DWORD ms = 100;
    setsockopt(p[1], SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    say_r("limit", recv(p[1], b, sizeof b, 0));
    u_long on = 1;
    ioctlsocket(p[0], FIONBIO, &on);
    say_r("nothing", recv(p[0], b, sizeof b, 0));
    say_r("no room", recv(p[0], b, 0, 0));
    say_r("null", recv(p[0], NULL, 5, 0));
    shutdown(p[1], SD_SEND);
    Sleep(20);
    say_r("end", recv(p[0], b, sizeof b, 0));
    say_r("end again", recv(p[0], b, sizeof b, 0));
    close_pair(p);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    say_r("not connected", recv(s, b, sizeof b, 0));
    closesocket(s);
}
T(shutdown) {
    SOCKET p[2];
    pair(p);
    char b[8];
    say_r("send", shutdown(p[0], SD_SEND));
    say_r("again", shutdown(p[0], SD_SEND));
    say_r("send after it", send(p[0], "x", 1, 0));
    say_r("end", recv(p[1], b, 8, 0));
    say_r("other way", send(p[1], "yes", 3, 0));
    say_r("recv", recv(p[0], b, 8, 0));
    say_r("how", shutdown(p[0], 7));
    say_r("receive", shutdown(p[0], SD_RECEIVE));
    say_r("recv after it", recv(p[0], b, 8, 0));
    close_pair(p);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    say_r("not connected", shutdown(s, SD_BOTH));
    closesocket(s);
}
T(ioctlsocket) {
    SOCKET p[2];
    pair(p);
    u_long n = 9;
    say_r("waiting", ioctlsocket(p[0], FIONREAD, &n));
    say("%lu", n);
    send(p[1], "1234567", 7, 0);
    Sleep(20);
    ioctlsocket(p[0], FIONREAD, &n);
    say("%lu", n);
    n = 1;
    say_r("urgent", ioctlsocket(p[0], SIOCATMARK, &n));
    say("%lu", n);
    n = 1;
    say_r("not waiting", ioctlsocket(p[0], FIONBIO, &n));
    say_r("unknown", ioctlsocket(p[0], 0x12345678, &n));
    say_r("null", ioctlsocket(p[0], FIONBIO, NULL));
    close_pair(p);
}
static void option(SOCKET s, int level, int name, const char *what) {
    int v[16], n = sizeof v;
    memset(v, 0xcc, sizeof v);
    int r = getsockopt(s, level, name, (char *)v, &n);
    if (r) say("%s: error %d", what, WSAGetLastError());
    else say("%s: %d bytes %x", what, n, n == 1 ? v[0] & 255 : n == 2 ? v[0] & 0xffff : v[0]);
}
T(getsockopt) {
    start();
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
#define O(s, l, n) option(s, l, n, #s " " #n)
    O(s, SOL_SOCKET, SO_TYPE);
    O(u, SOL_SOCKET, SO_TYPE);
    O(s, SOL_SOCKET, SO_ERROR);
    O(s, SOL_SOCKET, SO_RCVBUF);
    O(s, SOL_SOCKET, SO_SNDBUF);
    O(u, SOL_SOCKET, SO_RCVBUF);
    O(s, SOL_SOCKET, SO_REUSEADDR);
    O(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE);
    O(s, SOL_SOCKET, SO_KEEPALIVE);
    O(s, SOL_SOCKET, SO_LINGER);
    O(s, SOL_SOCKET, SO_DONTLINGER);
    O(s, SOL_SOCKET, SO_OOBINLINE);
    O(s, SOL_SOCKET, SO_RCVTIMEO);
    O(s, SOL_SOCKET, SO_SNDTIMEO);
    O(s, SOL_SOCKET, SO_BROADCAST);
    O(u, SOL_SOCKET, SO_BROADCAST);
    O(u, SOL_SOCKET, SO_MAX_MSG_SIZE);
    O(s, SOL_SOCKET, SO_CONNECT_TIME);
    O(s, IPPROTO_TCP, TCP_NODELAY);
    O(s, IPPROTO_TCP, TCP_KEEPIDLE);
    O(s, IPPROTO_TCP, TCP_KEEPINTVL);
    O(s, IPPROTO_TCP, TCP_KEEPCNT);
    O(s, IPPROTO_TCP, TCP_MAXRT);
    O(s, IPPROTO_IP, IP_TTL);
    O(s, IPPROTO_IP, IP_TOS);
    O(s, IPPROTO_IP, IP_DONTFRAGMENT);
    O(u, IPPROTO_IP, IP_MULTICAST_TTL);
    O(u, IPPROTO_IP, IP_MULTICAST_LOOP);
    O(u, IPPROTO_IP, IP_MULTICAST_IF);
    O(u, IPPROTO_IP, IP_PKTINFO);
    O(s, SOL_SOCKET, 0x7777);
    O(s, 77, 1);
    WSAPROTOCOL_INFOA info;
    int n = sizeof info;
    say_r("protocol", getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOA, (char *)&info, &n));
    say("%d %d %d %d", n, info.iAddressFamily, info.iSocketType, info.iProtocol);
    int one = 0;
    n = 1;
    say_r("short", getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&one, &n));
    closesocket(u);
    closesocket(s);
    s = socket(AF_INET6, SOCK_STREAM, 0);
    O(s, IPPROTO_IPV6, IPV6_V6ONLY);
    O(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    closesocket(s);
}
static void set(SOCKET s, int level, int name, int v, const char *what) {
    int r = setsockopt(s, level, name, (char *)&v, sizeof v);
    say("%s: %d", what, r ? WSAGetLastError() : 0);
    option(s, level, name, "  now");
}
T(setsockopt) {
    start();
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
#define S(s, l, n, v) set(s, l, n, v, #s " " #n)
    S(s, SOL_SOCKET, SO_RCVBUF, 4000);
    S(s, SOL_SOCKET, SO_SNDBUF, 0);
    S(s, SOL_SOCKET, SO_KEEPALIVE, 1);
    S(s, SOL_SOCKET, SO_RCVTIMEO, 1500);
    S(s, SOL_SOCKET, SO_REUSEADDR, 1);
    S(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
    S(s, SOL_SOCKET, SO_BROADCAST, 1);
    S(u, SOL_SOCKET, SO_BROADCAST, 1);
    S(s, SOL_SOCKET, SO_DONTLINGER, 0);
    S(s, SOL_SOCKET, SO_TYPE, 1);
    S(s, IPPROTO_TCP, TCP_NODELAY, 1);
    S(s, IPPROTO_TCP, TCP_KEEPIDLE, 60);
    S(s, IPPROTO_IP, IP_TTL, 5);
    S(s, IPPROTO_IP, IP_TTL, 300);
    S(s, IPPROTO_IP, IP_TOS, 0x10);
    S(u, IPPROTO_IP, IP_DONTFRAGMENT, 1);
    S(u, IPPROTO_IP, IP_MULTICAST_TTL, 4);
    S(s, SOL_SOCKET, 0x7777, 1);
    struct linger l = {1, 30};
    say_r("linger", setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l));
    O(s, SOL_SOCKET, SO_LINGER);
    say_r("linger short", setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, 2));
    struct ip_mreq m;
    m.imr_multiaddr.s_addr = inet_addr("239.1.2.3");
    m.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    struct sockaddr_in a = here(0);
    bind(u, (void *)&a, sizeof a);
    say_r("join", setsockopt(u, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&m, sizeof m));
    say_r("join again", setsockopt(u, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&m, sizeof m));
    say_r("leave", setsockopt(u, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&m, sizeof m));
    say_r("leave again", setsockopt(u, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&m, sizeof m));
    say_r("null", setsockopt(s, SOL_SOCKET, SO_RCVBUF, NULL, 4));
    closesocket(s);
    closesocket(u);
    say_r("closed", setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&l, 4));
}
T(select) {
    SOCKET p[2];
    pair(p);
    fd_set r, w, e;
    struct timeval none = {0, 0}, some = {0, 50000};
#define SETS                                                                                       \
    r.fd_count = w.fd_count = e.fd_count = 1;                                                      \
    r.fd_array[0] = w.fd_array[0] = e.fd_array[0] = p[0]
    SETS;
    say_r("write", select(0, &r, &w, &e, &none));
    say("%u %u %u", r.fd_count, w.fd_count, e.fd_count);
    SETS;
    DWORD t = GetTickCount();
    say_r("time", select(0, &r, NULL, NULL, &some));
    say("%d %u", GetTickCount() - t >= 31, r.fd_count);
    send(p[1], "x", 1, 0);
    SETS;
    say_r("read", select(0, &r, NULL, &e, NULL));
    say("%u %u", r.fd_count, e.fd_count);
    say_r("no sets", select(0, NULL, NULL, NULL, &none));
    FD_ZERO(&r);
    say_r("empty", select(0, &r, NULL, NULL, &none));
    closesocket(p[1]);
    char b[4];
    recv(p[0], b, 4, 0);
    SETS;
    say_r("end", select(0, &r, NULL, NULL, NULL));
    closesocket(p[0]);
    SETS;
    say_r("closed", select(0, &r, NULL, NULL, &none));
    some.tv_sec = -1;
    pair(p);
    SETS;
    say_r("negative", select(0, &r, NULL, NULL, &some));
    close_pair(p);
}
T(__WSAFDIsSet) {
    start();
    SOCKET a = socket(AF_INET, SOCK_STREAM, 0), b = socket(AF_INET, SOCK_STREAM, 0);
    fd_set f;
    FD_ZERO(&f);
    FD_SET(a, &f);
    say("%d %d", __WSAFDIsSet(a, &f), __WSAFDIsSet(b, &f));
    FD_SET(b, &f);
    FD_CLR(a, &f);
    say("%d %d", __WSAFDIsSet(a, &f), __WSAFDIsSet(b, &f));
    closesocket(a);
    closesocket(b);
}
