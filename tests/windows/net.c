// libs: ws2_32 mswsock
#define _WIN32_WINNT 0x0A00
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>

static int err(void) { return WSAGetLastError(); }
static void say(const char *what, INT_PTR r) { printf("%s %d %d\n", what, (int)r, err()); }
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
    int r = getsockname(s, (void *)&a, &n);
    printf("name %d len %d family %d %s port %s\n", r, n, a.sin_family, inet_ntoa(a.sin_addr), a.sin_port ? "yes" : "no");
    return ntohs(a.sin_port);
}
static SOCKET listener(int *port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = here(0);
    printf("bind %d\n", bind(s, (void *)&a, sizeof a));
    printf("listen %d\n", listen(s, 5));
    *port = port_of(s);
    return s;
}

static DWORD WINAPI echo(void *x) {
    SOCKET l = (SOCKET)x;
    struct sockaddr_in a;
    int n = sizeof a;
    SOCKET s = accept(l, (void *)&a, &n);
    char b[4096];
    int k, all = 0;
    while ((k = recv(s, b, sizeof b, 0)) > 0) {
        all += k;
        for (int i = 0; i < k; i++)
            b[i] ^= 0x20;
        send(s, b, k, 0);
    }
    closesocket(s);
    return all;
}

static void blocking(void) {
    puts("-- blocking");
    int port;
    SOCKET l = listener(&port);
    HANDLE t = CreateThread(NULL, 0, echo, (void *)l, 0, NULL);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = here(port), p;
    int n = sizeof p;
    printf("connect %d\n", connect(s, (void *)&a, sizeof a));
    printf("peer %d same port %d\n", getpeername(s, (void *)&p, &n), p.sin_port == a.sin_port);
    port_of(s);
    printf("send %d\n", send(s, "HELLO world", 11, 0));
    char b[8192] = {0};
    printf("recv %d ", recv(s, b, 5, MSG_WAITALL));
    printf("%s\n", b);
    memset(b, 0, 16);
    printf("peek %d ", recv(s, b, 4, MSG_PEEK));
    printf("%.4s\n", b);
    u_long left = 0;
    ioctlsocket(s, FIONREAD, &left);
    printf("waiting %lu\n", left);
    printf("recv %d ", recv(s, b, sizeof b, 0));
    printf("%.6s\n", b);
    static char big[100000];
    for (int i = 0; i < sizeof big; i++)
        big[i] = (char)(i * 7);
    int out = 0, in = 0, bad = 0;
    while (in < sizeof big) {
        if (out < sizeof big)
            out += send(s, big + out, min(3000, (int)sizeof big - out), 0);
        int k = recv(s, b, sizeof b, 0);
        if (k <= 0)
            break;
        for (int i = 0; i < k; i++)
            bad += b[i] != (char)(big[in + i] ^ 0x20);
        in += k;
    }
    printf("%d out, %d in, %d wrong\n", out, in, bad);
    printf("shutdown %d\n", shutdown(s, SD_SEND));
    say("send after it", send(s, "x", 1, 0));
    printf("end %d\n", recv(s, b, sizeof b, 0));
    WaitForSingleObject(t, INFINITE);
    DWORD code;
    GetExitCodeThread(t, &code);
    printf("the other side got %lu\n", code);
    printf("close %d\n", closesocket(s));
    say("again", closesocket(s));
    closesocket(l);
}

static void waits(void) {
    puts("-- select");
    int port;
    SOCKET l = listener(&port);
    u_long on = 1;
    ioctlsocket(l, FIONBIO, &on);
    say("accept", accept(l, NULL, NULL) == INVALID_SOCKET);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    ioctlsocket(s, FIONBIO, &on);
    struct sockaddr_in a = here(port);
    say("connect", connect(s, (void *)&a, sizeof a));
    fd_set r, w, e;
    struct timeval tv = {2, 0};
    FD_ZERO(&r);
    FD_ZERO(&w);
    FD_ZERO(&e);
    FD_SET(l, &r);
    FD_SET(s, &w);
    FD_SET(s, &e);
    int n = select(0, &r, NULL, NULL, &tv);
    printf("select %d %d\n", n, FD_ISSET(l, &r));
    n = select(0, NULL, &w, &e, &tv);
    printf("select %d %d %d\n", n, FD_ISSET(s, &w), FD_ISSET(s, &e));
    SOCKET c = accept(l, NULL, NULL);
    printf("accepted %d\n", c != INVALID_SOCKET);
    char b[16];
    say("nothing there", recv(s, b, 16, 0));
    tv.tv_sec = 0, tv.tv_usec = 20000;
    FD_ZERO(&r);
    FD_SET(s, &r);
    printf("select %d\n", select(0, &r, NULL, NULL, &tv));
    printf("inherited: %d ", recv(c, b, 16, 0));
    printf("%d\n", err());
    send(c, "abc", 3, 0);
    FD_ZERO(&r);
    FD_SET(s, &r);
    tv.tv_sec = 2;
    printf("select %d\n", select(0, &r, NULL, NULL, &tv));
    WSAPOLLFD p[2] = {{s, POLLIN | POLLOUT, 0}, {l, POLLIN, 0}};
    n = WSAPoll(p, 2, 1000);
    printf("poll %d %x %x\n", n, p[0].revents, p[1].revents);
    printf("recv %d\n", recv(s, b, 16, 0));
    closesocket(c);
    FD_ZERO(&r);
    FD_SET(s, &r);
    printf("select %d ", select(0, &r, NULL, NULL, &tv));
    printf("end %d\n", recv(s, b, 16, 0));
    closesocket(s);
    closesocket(l);
}

static void events(void) {
    puts("-- events");
    int port;
    SOCKET l = listener(&port);
    WSAEVENT a = WSACreateEvent(), b = WSACreateEvent();
    printf("select %d\n", WSAEventSelect(l, a, FD_ACCEPT | FD_CLOSE));
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    WSAEventSelect(s, b, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE);
    struct sockaddr_in to = here(port);
    say("connect", connect(s, (void *)&to, sizeof to));
    printf("wait %lu\n", WSAWaitForMultipleEvents(1, &a, TRUE, 2000, FALSE));
    WSANETWORKEVENTS e;
    WSAEnumNetworkEvents(l, a, &e);
    printf("listener %lx %d\n", e.lNetworkEvents, e.iErrorCode[FD_ACCEPT_BIT]);
    SOCKET c = accept(l, NULL, NULL);
    printf("wait %lu\n", WSAWaitForMultipleEvents(1, &b, TRUE, 2000, FALSE));
    Sleep(20);
    WSAEnumNetworkEvents(s, b, &e);
    printf("client %lx %d\n", e.lNetworkEvents, e.iErrorCode[FD_CONNECT_BIT]);
    printf("wait %lx\n", WSAWaitForMultipleEvents(1, &b, TRUE, 0, FALSE));
    WSAEventSelect(c, NULL, 0);
    u_long off = 0;
    ioctlsocket(c, FIONBIO, &off);
    send(c, "12345", 5, 0);
    printf("wait %lu\n", WSAWaitForMultipleEvents(1, &b, TRUE, 2000, FALSE));
    WSAEnumNetworkEvents(s, b, &e);
    char d[16];
    printf("client %lx ", e.lNetworkEvents);
    printf("recv %d ", recv(s, d, 2, 0));
    WSAEnumNetworkEvents(s, b, &e);
    printf("again %lx ", e.lNetworkEvents);
    printf("recv %d\n", recv(s, d, 16, 0));
    closesocket(c);
    printf("wait %lu\n", WSAWaitForMultipleEvents(1, &b, TRUE, 2000, FALSE));
    WSAEnumNetworkEvents(s, b, &e);
    printf("client %lx %d\n", e.lNetworkEvents, e.iErrorCode[FD_CLOSE_BIT]);
    closesocket(s);
    closesocket(l);
}

static void CALLBACK done(DWORD e, DWORD n, WSAOVERLAPPED *o, DWORD f) { printf("routine: error %lu, %lu bytes, flags %lx\n", e, n, f); }

static void overlapped(void) {
    puts("-- overlapped");
    int port;
    SOCKET l = listener(&port), s = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED), c = socket(AF_INET, SOCK_STREAM, 0);
    HANDLE q = CreateIoCompletionPort((HANDLE)l, NULL, 1, 0);
    CreateIoCompletionPort((HANDLE)s, q, 2, 0);
    GUID g = WSAID_CONNECTEX, h = WSAID_ACCEPTEX, k = WSAID_DISCONNECTEX, j = WSAID_GETACCEPTEXSOCKADDRS;
    LPFN_CONNECTEX connect_ex;
    LPFN_ACCEPTEX accept_ex;
    LPFN_DISCONNECTEX disconnect_ex;
    LPFN_GETACCEPTEXSOCKADDRS addresses;
    DWORD n, flags = 0;
    printf("ConnectEx %d\n", WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &connect_ex, sizeof connect_ex, &n, NULL, NULL));
    printf("AcceptEx %d\n", WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &h, sizeof h, &accept_ex, sizeof accept_ex, &n, NULL, NULL));
    printf("DisconnectEx %d\n", WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &k, sizeof k, &disconnect_ex, sizeof disconnect_ex, &n, NULL, NULL));
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &j, sizeof j, &addresses, sizeof addresses, &n, NULL, NULL);
    static char room[256];
    OVERLAPPED oa = {0}, oc = {0}, or = {0}, ow = {0}, *o;
    n = 0;
    say("accept", accept_ex(l, c, room, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &oa));
    struct sockaddr_in a = here(0), to = here(port);
    bind(s, (void *)&a, sizeof a);
    BOOL r = connect_ex(s, (void *)&to, sizeof to, NULL, 0, NULL, &oc);
    printf("connect %d %d\n", r, r ? 0 : err());
    ULONG_PTR key = 0;
    for (int i = 0, seen = 0; i < 2; i++) {
        BOOL ok = GetQueuedCompletionStatus(q, &n, &key, &o, 2000);
        seen |= (int)key;
        printf("%s", ok && n == 0 && o == (key == 1 ? &oa : &oc) ? "" : "bad packet\n");
        if (i)
            printf("both came %d\n", seen);
    }
    printf("context %d ", setsockopt(c, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l));
    printf("%d\n", setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0));
    struct sockaddr *la = NULL, *ra = NULL;
    int ln = 0, rn = 0;
    addresses(room, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &la, &ln, &ra, &rn);
    printf("addresses %d %d %s\n", ln, rn, ra ? inet_ntoa(((struct sockaddr_in *)ra)->sin_addr) : "-");
    char d[64] = {0}, e[64] = {0};
    WSABUF b = {sizeof d, d}, two[2] = {{4, "wxyz"}, {3, "123"}}, x = {sizeof e, e};
    printf("recv %d ", WSARecv(s, &b, 1, NULL, &flags, &or, NULL));
    printf("%d\n", err());
    printf("send %d", WSASend(c, two, 2, &n, 0, NULL, NULL));
    printf(" %lu\n", n);
    printf("got %d ", GetQueuedCompletionStatus(q, &n, &key, &o, 2000));
    printf("%lu key %d %s\n", n, (int)key, d);
    ow.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    b.buf = "back", b.len = 4;
    printf("send %d\n", WSASend(s, &b, 1, &n, 0, &ow, NULL));
    printf("result %d ", WSAGetOverlappedResult(s, &ow, &n, TRUE, &flags));
    printf("%lu\n", n);
    memset(&or, 0, sizeof or);
    printf("recv %d ", WSARecv(c, &x, 1, NULL, &flags, &or, done));
    printf("sleep %lu %s\n", SleepEx(1000, TRUE), e);
    memset(&or, 0, sizeof or);
    printf("recv %d ", WSARecv(c, &x, 1, NULL, &flags, &or, done));
    printf("%d\n", err());
    printf("cancel %d\n", CancelIoEx((HANDLE)c, &or));
    printf("sleep %lu\n", SleepEx(1000, TRUE));
    closesocket(c);
    closesocket(s);
    closesocket(l);
}

static void packets(void) {
    puts("-- packets");
    SOCKET a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in x = here(0), y;
    bind(a, (void *)&x, sizeof x);
    x = here(port_of(a));
    printf("send %d\n", sendto(b, "one", 3, 0, (void *)&x, sizeof x));
    printf("send %d\n", sendto(b, "second", 6, 0, (void *)&x, sizeof x));
    char d[16] = {0};
    int n = sizeof y;
    printf("got %d ", recvfrom(a, d, 16, 0, (void *)&y, &n));
    printf("%s from %s %d\n", d, inet_ntoa(y.sin_addr), n);
    printf("too long %d ", recvfrom(a, d, 2, 0, NULL, NULL));
    printf("%d %.2s\n", err(), d);
    int ms = 50;
    setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    printf("timeout %d ", recvfrom(a, d, 16, 0, NULL, NULL));
    printf("%d\n", err());
    printf("connect %d\n", connect(b, (void *)&x, sizeof x));
    printf("send %d\n", send(b, "three", 5, 0));
    memset(d, 0, sizeof d);
    printf("got %d ", recv(a, d, 16, 0));
    printf("%s\n", d);
    closesocket(a);
    closesocket(b);
}

static void options(void) {
    puts("-- options and errors");
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    int v, n;
    struct { int level, name; const char *text; } all[] = {
        {SOL_SOCKET, SO_TYPE, "type"}, {SOL_SOCKET, SO_ERROR, "error"}, {SOL_SOCKET, SO_RCVBUF, "receive"}, {SOL_SOCKET, SO_SNDBUF, "send"},
        {SOL_SOCKET, SO_REUSEADDR, "reuse"}, {SOL_SOCKET, SO_KEEPALIVE, "keep"}, {SOL_SOCKET, SO_ACCEPTCONN, "listens"}, {SOL_SOCKET, SO_BROADCAST, "broadcast"},
        {SOL_SOCKET, SO_LINGER, "linger"}, {SOL_SOCKET, SO_EXCLUSIVEADDRUSE, "exclusive"}, {IPPROTO_TCP, TCP_NODELAY, "nodelay"}, {IPPROTO_IP, IP_TTL, "ttl"}, {SOL_SOCKET, 0x7777, "none"}};
    for (int i = 0; i < _countof(all); i++) {
        v = 0, n = 4;
        int r = getsockopt(s, all[i].level, all[i].name, (char *)&v, &n);
        printf("%s %d %d", all[i].text, r, r ? err() : v);
        v = 1;
        r = setsockopt(s, all[i].level, all[i].name, (char *)&v, 4);
        printf(", set %d\n", r ? err() : 0);
    }
    v = 0, n = 4;
    getsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&v, &n);
    printf("nodelay %d len %d\n", v, n);
    char b[4];
    say("not connected: recv", recv(s, b, 4, 0));
    say("not connected: send", send(s, b, 4, 0));
    struct sockaddr_in a = {0};
    n = sizeof a;
    printf("no name %d ", getsockname(s, (void *)&a, &n));
    printf("%d\n", err());
    printf("no peer %d ", getpeername(s, (void *)&a, &n));
    printf("%d\n", err());
    say("listen before bind", listen(s, 1));
    int port;
    SOCKET l = listener(&port);
    a = here(port);
    SOCKET t = socket(AF_INET, SOCK_STREAM, 0);
    say("port taken", bind(t, (void *)&a, sizeof a));
    closesocket(l);
    printf("refused %d ", connect(t, (void *)&a, sizeof a));
    printf("%d\n", err());
    v = 0, n = 4;
    getsockopt(t, SOL_SOCKET, SO_ERROR, (char *)&v, &n);
    printf("error %d\n", v);
    say("no such family", socket(77, SOCK_STREAM, 0) == INVALID_SOCKET);
    say("no such kind", socket(AF_INET, 9, 0) == INVALID_SOCKET);
    say("wrong pair", socket(AF_INET, SOCK_STREAM, IPPROTO_UDP) == INVALID_SOCKET);
    say("not a socket", send((SOCKET)GetStdHandle(STD_OUTPUT_HANDLE), b, 1, 0));
    closesocket(s);
    closesocket(t);
    SOCKET six = socket(AF_INET6, SOCK_STREAM, 0);
    v = 0, n = 4;
    printf("six %d ", getsockopt(six, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v, &n));
    printf("only %d\n", v & 0xff);
    struct sockaddr_in6 a6 = {AF_INET6};
    a6.sin6_addr = in6addr_loopback;
    printf("bind %d ", bind(six, (void *)&a6, sizeof a6));
    printf("listen %d\n", listen(six, 1));
    n = sizeof a6;
    getsockname(six, (void *)&a6, &n);
    SOCKET c6 = socket(AF_INET6, SOCK_STREAM, 0);
    printf("connect %d\n", connect(c6, (void *)&a6, n));
    SOCKET d6 = accept(six, NULL, NULL);
    printf("send %d ", send(c6, "six", 3, 0));
    printf("recv %d\n", recv(d6, b, 4, 0));
    closesocket(c6), closesocket(d6), closesocket(six);
}

static void names(void) {
    puts("-- names");
    char t[64], host[64], serv[32];
    struct sockaddr_in a = here(80);
    DWORD n = sizeof t;
    printf("text %d ", WSAAddressToStringA((void *)&a, sizeof a, NULL, t, &n));
    printf("%s %lu\n", t, n);
    int k = sizeof a;
    printf("address %d ", WSAStringToAddressA("10.1.2.3:99", AF_INET, NULL, (void *)&a, &k));
    printf("%s %d\n", inet_ntop(AF_INET, &a.sin_addr, t, sizeof t), ntohs(a.sin_port));
    printf("numbers %d ", getnameinfo((void *)&a, sizeof a, host, sizeof host, serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV));
    printf("%s %s\n", host, serv);
    struct addrinfo hint = {0}, *r = NULL;
    hint.ai_family = AF_INET, hint.ai_socktype = SOCK_STREAM;
    printf("localhost %d ", getaddrinfo("localhost", "http", &hint, &r));
    printf("%s %d\n", r ? inet_ntoa(((struct sockaddr_in *)r->ai_addr)->sin_addr) : "-", r ? ntohs(((struct sockaddr_in *)r->ai_addr)->sin_port) : 0);
    hint.ai_flags = AI_NUMERICHOST;
    r = NULL;
    printf("number %d ", getaddrinfo("1.2.3.4", "5", &hint, &r));
    printf("%s\n", r ? inet_ntoa(((struct sockaddr_in *)r->ai_addr)->sin_addr) : "-");
    printf("not a number %d\n", getaddrinfo("x.y", NULL, &hint, &r));
    printf("inet_addr %lx %lx\n", inet_addr("1.2.3"), inet_addr("1.2.3.4.5"));
    struct servent *s = getservbyname("https", "tcp");
    printf("https %d\n", s ? ntohs(s->s_port) : 0);
    struct protoent *p = getprotobyname("udp");
    printf("udp %d\n", p ? p->p_proto : -1);
    char me[64];
    gethostname(me, sizeof me);
    struct hostent *h = gethostbyname(me);
    printf("own name %d %d\n", h != NULL, h ? h->h_length : 0);
    n = 64;
    printf("computer %d %d\n", GetComputerNameA(t, &n), _strnicmp(t, me, n) == 0);
}

int main(void) {
    WSADATA w;
    setvbuf(stdout, NULL, _IONBF, 0);
    say("socket before start", socket(AF_INET, SOCK_STREAM, 0) == INVALID_SOCKET);
    printf("start %d", WSAStartup(MAKEWORD(2, 2), &w));
    printf(" %x %x %s, %s, %d\n", w.wVersion, w.wHighVersion, w.szDescription, w.szSystemStatus, w.iMaxSockets);
    names();
    blocking();
    waits();
    events();
    overlapped();
    packets();
    options();
    printf("end %d\n", WSACleanup());
    say("again", WSACleanup());
    return 0;
}
