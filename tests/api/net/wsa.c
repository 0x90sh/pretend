#include "net.h"
#include <mstcpip.h>
#include <mswsock.h>

static struct sockaddr_in name_of(SOCKET s) { return here(port_of(s)); }

T(sendto) {
    SOCKET a = at_home(SOCK_DGRAM), b = at_home(SOCK_DGRAM);
    struct sockaddr_in to = name_of(b);
    char *big = calloc(1, 70000);
    say_r("send", sendto(a, "hello", 5, 0, (void *)&to, sizeof to));
    say_r("empty", sendto(a, "", 0, 0, (void *)&to, sizeof to));
    say_r("large", sendto(a, big, 65507, 0, (void *)&to, sizeof to));
    say_r("too large", sendto(a, big, 65508, 0, (void *)&to, sizeof to));
    say_r("short address", sendto(a, "x", 1, 0, (void *)&to, 5));
    say_r("no address", sendto(a, "x", 1, 0, NULL, 0));
    to.sin_addr.s_addr = INADDR_BROADCAST;
    say_r("everybody", sendto(a, "x", 1, 0, (void *)&to, sizeof to));
    to = here(0);
    say_r("port 0", sendto(a, "x", 1, 0, (void *)&to, sizeof to));
    SOCKET fresh = socket(AF_INET, SOCK_DGRAM, 0);
    to = name_of(b);
    say_r("fresh", sendto(fresh, "x", 1, 0, (void *)&to, sizeof to));
    struct sockaddr_in me;
    int n = sizeof me;
    say_r("has a name now", getsockname(fresh, (void *)&me, &n));
    say("%s %d", inet_ntoa(me.sin_addr), me.sin_port != 0);
    closesocket(fresh);
    closesocket(a);
    closesocket(b);
    SOCKET p[2];
    pair(p);
    say_r("stream", sendto(p[0], "abc", 3, 0, (void *)&to, sizeof to));
    close_pair(p);
    free(big);
}
T(recvfrom) {
    SOCKET a = at_home(SOCK_DGRAM), b = at_home(SOCK_DGRAM);
    struct sockaddr_in to = name_of(b), from = {0};
    int n = sizeof from;
    char x[64] = "";
    sendto(a, "hello", 5, 0, (void *)&to, sizeof to);
    sendto(a, "second", 6, 0, (void *)&to, sizeof to);
    sendto(a, "third", 5, 0, (void *)&to, sizeof to);
    say_r("peek", recvfrom(b, x, sizeof x, MSG_PEEK, NULL, NULL));
    say_r("recv", recvfrom(b, x, sizeof x, 0, (void *)&from, &n));
    say("%s %d %d %s", x, n, ntohs(from.sin_port) == port_of(a), inet_ntoa(from.sin_addr));
    say_r("too short", recvfrom(b, x, 3, 0, (void *)&from, &n));
    say("%.6s", x);
    n = 4;
    say_r("short address", recvfrom(b, x, sizeof x, 0, (void *)&from, &n));
    u_long on = 1;
    ioctlsocket(b, FIONBIO, &on);
    n = sizeof from;
    say_r("nothing", recvfrom(b, x, sizeof x, 0, (void *)&from, &n));
    closesocket(a);
    sendto(b, "x", 1, 0, (void *)&from, sizeof from);
    Sleep(50);
    say_r("nobody there", recvfrom(b, x, sizeof x, 0, (void *)&from, &n));
    closesocket(b);
    SOCKET fresh = socket(AF_INET, SOCK_DGRAM, 0);
    say_r("no name", recvfrom(fresh, x, sizeof x, 0, NULL, NULL));
    closesocket(fresh);
}
T(WSASocketW) {
    start();
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    DWORD f = 9;
    say("%d", s != INVALID_SOCKET);
    GetHandleInformation((HANDLE)s, &f);
    say("%lu", f);
    WSAPROTOCOL_INFOW info;
    int n = sizeof info;
    say_r("info", getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&info, &n));
    say("%d %d %lx", wcsstr(info.szProtocol, L"Tcpip") != NULL, info.iVersion, info.dwServiceFlags1);
    closesocket(s);
    s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
    n = sizeof f;
    say_r("from info", getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&f, &n));
    say("%lu", f);
    closesocket(s);
    say_r("bad flags", WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, 0x4000) == INVALID_SOCKET ? -1 : 0);
    say_r("bad kind", WSASocketW(AF_INET, 9, 0, NULL, 0, 0) == INVALID_SOCKET ? -1 : 0);
}
T(WSASend) {
    SOCKET p[2];
    pair(p);
    WSABUF two[2] = {{3, "abc"}, {4, "defg"}};
    DWORD n = 0;
    char b[32] = "";
    say_r("send", WSASend(p[0], two, 2, &n, 0, NULL, NULL));
    say("%lu", n);
    say_r("recv", recv(p[1], b, 32, 0));
    say("%s", b);
    WSAOVERLAPPED o = {0};
    o.hEvent = CreateEventA(NULL, 1, 0, NULL);
    say_r("overlapped", WSASend(p[0], two, 1, NULL, 0, &o, NULL));
    say("%lu", WaitForSingleObject(o.hEvent, 1000));
    say("%lu %lu", (DWORD)o.Internal, (DWORD)o.InternalHigh);
    say_r("no length", WSASend(p[0], two, 1, NULL, 0, NULL, NULL));
    say_r("no buffers", WSASend(p[0], NULL, 1, &n, 0, NULL, NULL));
    say_r("none", WSASend(p[0], two, 0, &n, 0, NULL, NULL));
    CloseHandle(o.hEvent);
    close_pair(p);
    say_r("closed", WSASend(p[0], two, 1, &n, 0, NULL, NULL));
}
static DWORD done_n, done_e, done_flags;
static void CALLBACK done(DWORD e, DWORD n, LPWSAOVERLAPPED o, DWORD flags) {
    done_e = e, done_n = n, done_flags = flags;
    say("called %lu %lu %lu %d", e, n, flags, o != NULL);
}
T(WSARecv) {
    SOCKET p[2];
    pair(p);
    char x[4] = "", y[32] = "";
    WSABUF two[2] = {{3, x}, {sizeof y, y}};
    DWORD n = 0, f = 0;
    send(p[1], "abcdefg", 7, 0);
    say_r("recv", WSARecv(p[0], two, 2, &n, &f, NULL, NULL));
    say("%lu %lu %.3s %s", n, f, x, y);
    WSAOVERLAPPED o = {0};
    o.hEvent = CreateEventA(NULL, 1, 0, NULL);
    f = 0;
    say_r("later", WSARecv(p[0], two, 1, NULL, &f, &o, NULL));
    say("%lu %lx", WaitForSingleObject(o.hEvent, 20), (DWORD)o.Internal);
    send(p[1], "xyz", 3, 0);
    say("%lu", WaitForSingleObject(o.hEvent, 1000));
    say("%lu %lu %.3s", (DWORD)o.Internal, (DWORD)o.InternalHigh, x);
    CloseHandle(o.hEvent);
    memset(&o, 0, sizeof o);
    f = 0;
    say_r("with a routine", WSARecv(p[0], two, 1, NULL, &f, &o, done));
    send(p[1], "hi", 2, 0);
    say("%lu", SleepEx(1000, TRUE));
    HANDLE port = CreateIoCompletionPort((HANDLE)p[0], NULL, 77, 0);
    memset(&o, 0, sizeof o);
    f = 0;
    say_r("to a port", WSARecv(p[0], two, 1, NULL, &f, &o, NULL));
    send(p[1], "qq", 2, 0);
    ULONG_PTR key = 0;
    OVERLAPPED *which = NULL;
    say("%d", GetQueuedCompletionStatus(port, &n, &key, &which, 1000));
    say("%lu %d %d", n, (int)key, which == &o);
    memset(&o, 0, sizeof o);
    f = 0;
    WSARecv(p[0], two, 1, NULL, &f, &o, NULL);
    say("cancel %d", CancelIoEx((HANDLE)p[0], &o));
    say("%d", GetQueuedCompletionStatus(port, &n, &key, &which, 1000));
    say("%lu %lu", GetLastError(), n);
    closesocket(p[1]);
    f = 0, n = 5;
    memset(&o, 0, sizeof o);
    say_r("end", WSARecv(p[0], two, 1, &n, &f, &o, NULL));
    say("%d", GetQueuedCompletionStatus(port, &n, &key, &which, 1000));
    say("%lu", n);
    say_r("no flags", WSARecv(p[0], two, 1, &n, NULL, NULL, NULL));
    closesocket(p[0]);
    CloseHandle(port);
}
T(WSASendTo) {
    SOCKET a = at_home(SOCK_DGRAM), b = at_home(SOCK_DGRAM);
    struct sockaddr_in to = name_of(b);
    WSABUF two[2] = {{3, "abc"}, {4, "defg"}};
    DWORD n = 0;
    char x[32] = "";
    say_r("send", WSASendTo(a, two, 2, &n, 0, (void *)&to, sizeof to, NULL, NULL));
    say("%lu", n);
    say_r("one packet", recv(b, x, 32, 0));
    say("%s", x);
    WSAOVERLAPPED o = {0};
    say_r("overlapped", WSASendTo(a, two, 1, NULL, 0, (void *)&to, sizeof to, &o, done));
    say("%lu", SleepEx(1000, TRUE));
    say_r("no address", WSASendTo(a, two, 1, &n, 0, NULL, 0, NULL, NULL));
    say_r("short address", WSASendTo(a, two, 1, &n, 0, (void *)&to, 3, NULL, NULL));
    closesocket(a);
    closesocket(b);
}
T(WSARecvFrom) {
    SOCKET a = at_home(SOCK_DGRAM), b = at_home(SOCK_DGRAM);
    struct sockaddr_in to = name_of(b), from = {0};
    int len = sizeof from;
    char x[4], y[4];
    WSABUF two[2] = {{4, x}, {4, y}};
    DWORD n = 0, f = 0;
    sendto(a, "abcdefg", 7, 0, (void *)&to, sizeof to);
    say_r("recv", WSARecvFrom(b, two, 2, &n, &f, (void *)&from, &len, NULL, NULL));
    say("%lu %lx %.4s %.3s %d %d", n, f, x, y, len, ntohs(from.sin_port) == port_of(a));
    sendto(a, "0123456789", 10, 0, (void *)&to, sizeof to);
    f = 0;
    say_r("too long", WSARecvFrom(b, two, 2, &n, &f, (void *)&from, &len, NULL, NULL));
    say("%lu %lx %.4s", n, f, x);
    WSAOVERLAPPED o = {0};
    memset(&from, 0, sizeof from);
    f = 0;
    say_r("later", WSARecvFrom(b, two, 2, NULL, &f, (void *)&from, &len, &o, done));
    sendto(a, "zz", 2, 0, (void *)&to, sizeof to);
    say("%lu", SleepEx(1000, TRUE));
    say("%.2s %d", x, ntohs(from.sin_port) == port_of(a));
    f = MSG_PEEK;
    sendto(a, "pp", 2, 0, (void *)&to, sizeof to);
    say_r("peek", WSARecvFrom(b, two, 1, &n, &f, NULL, NULL, NULL, NULL));
    say("%lu %lx", n, f);
    closesocket(a);
    closesocket(b);
}
T(WSAIoctl) {
    SOCKET p[2];
    pair(p);
    DWORD n = 0, on = 1, v = 7;
    LPFN_CONNECTEX f = NULL;
    GUID id = WSAID_CONNECTEX, wrong = {1};
    say_r("extension", WSAIoctl(p[0], SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof id, &f, sizeof f, &n, NULL, NULL));
    say("%d %d", f != NULL, n == sizeof f);
    say_r("unknown extension", WSAIoctl(p[0], SIO_GET_EXTENSION_FUNCTION_POINTER, &wrong, sizeof wrong, &f, sizeof f, &n, NULL, NULL));
    struct tcp_keepalive k = {1, 5000, 1000};
    say_r("keepalive", WSAIoctl(p[0], SIO_KEEPALIVE_VALS, &k, sizeof k, NULL, 0, &n, NULL, NULL));
    say_r("not waiting", WSAIoctl(p[0], FIONBIO, &on, sizeof on, NULL, 0, &n, NULL, NULL));
    say_r("waiting", WSAIoctl(p[0], FIONREAD, NULL, 0, &v, sizeof v, &n, NULL, NULL));
    say("%lu %lu", v, n);
    say_r("fast", WSAIoctl(p[0], SIO_LOOPBACK_FAST_PATH, &on, sizeof on, NULL, 0, &n, NULL, NULL));
    say_r("unknown", WSAIoctl(p[0], 0x12345, &on, sizeof on, NULL, 0, &n, NULL, NULL));
    say_r("null", WSAIoctl(p[0], FIONREAD, NULL, 0, NULL, 0, &n, NULL, NULL));
    close_pair(p);
    SOCKET u = at_home(SOCK_DGRAM);
    BOOL off = 0;
    say_r("reset", WSAIoctl(u, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &n, NULL, NULL));
    INTERFACE_INFO all[64];
    say_r("cards", WSAIoctl(u, SIO_GET_INTERFACE_LIST, NULL, 0, all, sizeof all, &n, NULL, NULL));
    int own = 0;
    for (DWORD i = 0; i < n / sizeof *all; i++)
        if (all[i].iiAddress.AddressIn.sin_addr.s_addr == here(0).sin_addr.s_addr) {
            own++;
            say("%lx %s", all[i].iiFlags, inet_ntoa(all[i].iiNetmask.AddressIn.sin_addr));
        }
    say("%d %d", own, (int)(n % sizeof *all));
    char room[4096];
    say_r("addresses", WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, room, sizeof room, &n, NULL, NULL));
    say("%d", ((SOCKET_ADDRESS_LIST *)room)->iAddressCount > 0);
    struct sockaddr_in to = here(80), via = {0};
    say_r("way", WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &to, sizeof to, &via, sizeof via, &n, NULL, NULL));
    say("%s %lu", inet_ntoa(via.sin_addr), n);
    closesocket(u);
}
static const char *bits(long e) {
    static char b[128];
    b[0] = 0;
    const char *all[] = {"read ", "write ", "oob ", "accept ", "connect ", "close "};
    for (int i = 0; i < 6; i++)
        if (e >> i & 1) strcat(b, all[i]);
    return b;
}
T(WSAEventSelect) {
    SOCKET l = at_home(SOCK_STREAM), s = socket(AF_INET, SOCK_STREAM, 0);
    WSAEVENT a = WSACreateEvent(), b = WSACreateEvent();
    struct sockaddr_in to = here(port_of(l));
    WSANETWORKEVENTS n;
    say_r("listener", WSAEventSelect(l, a, FD_ACCEPT | FD_CLOSE));
    say_r("client", WSAEventSelect(s, b, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE));
    say_r("connect", connect(s, (void *)&to, sizeof to));
    say("%lu", WSAWaitForMultipleEvents(1, &a, 0, 3000, 0));
    WSAEnumNetworkEvents(l, a, &n);
    say("%s%d", bits(n.lNetworkEvents), n.iErrorCode[FD_ACCEPT_BIT]);
    say("%lu", WSAWaitForMultipleEvents(1, &b, 0, 3000, 0));
    WSAEnumNetworkEvents(s, b, &n);
    say("%s%d", bits(n.lNetworkEvents), n.iErrorCode[FD_CONNECT_BIT]);
    SOCKET c = accept(l, NULL, NULL);
    char x[8];
    say_r("does not wait", recv(c, x, 8, 0));
    WSAEventSelect(c, NULL, 0);
    u_long off = 0;
    say_r("waits again", ioctlsocket(c, FIONBIO, &off));
    say_r("still chosen", ioctlsocket(s, FIONBIO, &off));
    send(c, "abc", 3, 0);
    say("%lu", WSAWaitForMultipleEvents(1, &b, 0, 3000, 0));
    closesocket(c);
    Sleep(50);
    WSAEnumNetworkEvents(s, b, &n);
    say("%s", bits(n.lNetworkEvents));
    say_r("bad", WSAEventSelect(12344, b, FD_READ));
    closesocket(s);
    closesocket(l);
    WSACloseEvent(a);
    WSACloseEvent(b);
}
T(WSAEnumNetworkEvents) {
    SOCKET p[2];
    pair(p);
    WSAEVENT e = WSACreateEvent();
    WSANETWORKEVENTS n;
    WSAEventSelect(p[0], e, FD_READ | FD_WRITE | FD_CLOSE);
    say_r("enum", WSAEnumNetworkEvents(p[0], e, &n));
    say("%s", bits(n.lNetworkEvents));
    say_r("again", WSAEnumNetworkEvents(p[0], e, &n));
    say("%s", bits(n.lNetworkEvents));
    send(p[1], "abc", 3, 0);
    say("%lu", WaitForSingleObject(e, 1000));
    say_r("keeps the event", WSAEnumNetworkEvents(p[0], NULL, &n));
    say("%s%d", bits(n.lNetworkEvents), WaitForSingleObject(e, 0) == WAIT_OBJECT_0);
    char x[1];
    recv(p[0], x, 1, 0);
    WSAEnumNetworkEvents(p[0], e, &n);
    say("more: %s", bits(n.lNetworkEvents));
    say_r("null", WSAEnumNetworkEvents(p[0], e, NULL));
    say_r("bad", WSAEnumNetworkEvents(4, e, &n));
    close_pair(p);
    WSACloseEvent(e);
}
T(WSACreateEvent) {
    start();
    WSAEVENT e = WSACreateEvent();
    say("%d %lu", e != WSA_INVALID_EVENT, WaitForSingleObject(e, 0));
    SetEvent(e);
    say("%lu %lu", WaitForSingleObject(e, 0), WaitForSingleObject(e, 0));
    WSACloseEvent(e);
}
T(WSACloseEvent) {
    start();
    WSAEVENT e = WSACreateEvent();
    say("%d", WSACloseEvent(e));
    say_r("again", WSACloseEvent(e) ? 1 : -1);
}
T(WSASetEvent) {
    start();
    WSAEVENT e = WSACreateEvent();
    say("%d", WSASetEvent(e));
    say("%lu", WaitForSingleObject(e, 0));
    WSACloseEvent(e);
    say_r("closed", WSASetEvent(e) ? 1 : -1);
}
T(WSAResetEvent) {
    start();
    WSAEVENT e = WSACreateEvent();
    WSASetEvent(e);
    say("%d", WSAResetEvent(e));
    say("%lu", WaitForSingleObject(e, 0));
    WSACloseEvent(e);
    say_r("closed", WSAResetEvent(e) ? 1 : -1);
}
T(WSAWaitForMultipleEvents) {
    start();
    WSAEVENT e[2] = {WSACreateEvent(), WSACreateEvent()};
    say("%lu", WSAWaitForMultipleEvents(2, e, FALSE, 0, FALSE));
    WSASetEvent(e[1]);
    say("%lu", WSAWaitForMultipleEvents(2, e, FALSE, 1000, FALSE));
    say("%lu", WSAWaitForMultipleEvents(2, e, TRUE, 10, FALSE));
    WSASetEvent(e[0]);
    say("%lu", WSAWaitForMultipleEvents(2, e, TRUE, 10, FALSE));
    say_r("none", (int)WSAWaitForMultipleEvents(0, e, TRUE, 10, FALSE));
    say_r("65", (int)WSAWaitForMultipleEvents(65, e, TRUE, 10, FALSE));
    WSACloseEvent(e[0]);
    say_r("closed", (int)WSAWaitForMultipleEvents(1, e, TRUE, 10, FALSE));
    WSACloseEvent(e[1]);
}
T(WSAGetOverlappedResult) {
    SOCKET p[2];
    pair(p);
    char x[8];
    WSABUF b = {8, x};
    DWORD n = 9, f = 0;
    WSAOVERLAPPED o = {0};
    o.hEvent = WSACreateEvent();
    WSARecv(p[0], &b, 1, NULL, &f, &o, NULL);
    say_r("not yet", WSAGetOverlappedResult(p[0], &o, &n, FALSE, &f) ? 1 : -1);
    send(p[1], "abc", 3, 0);
    say_r("waits", WSAGetOverlappedResult(p[0], &o, &n, TRUE, &f) ? 1 : -1);
    say("%lu %lu", n, f);
    WSAResetEvent(o.hEvent);
    WSARecv(p[0], &b, 1, NULL, &f, &o, NULL);
    CancelIoEx((HANDLE)p[0], &o);
    say_r("cancelled", WSAGetOverlappedResult(p[0], &o, &n, TRUE, &f) ? 1 : -1);
    WSAResetEvent(o.hEvent);
    WSARecv(p[0], &b, 1, NULL, &f, &o, NULL);
    struct linger hard = {1, 0};
    setsockopt(p[1], SOL_SOCKET, SO_LINGER, (char *)&hard, sizeof hard);
    closesocket(p[1]);
    say_r("reset", WSAGetOverlappedResult(p[0], &o, &n, TRUE, &f) ? 1 : -1);
    WSACloseEvent(o.hEvent);
    closesocket(p[0]);
}
T(WSADuplicateSocketW) {
    SOCKET p[2];
    pair(p);
    WSAPROTOCOL_INFOW i;
    memset(&i, 0, sizeof i);
    say_r("duplicate", WSADuplicateSocketW(p[0], GetCurrentProcessId(), &i));
    say("%d %d %d", i.iAddressFamily, i.iSocketType, i.iProtocol);
    SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &i, 0, WSA_FLAG_OVERLAPPED);
    say("%d %d", s != INVALID_SOCKET, s != p[0]);
    say("%d", port_of(s) == port_of(p[0]));
    closesocket(p[0]);
    say_r("send", send(s, "still", 5, 0));
    char b[8] = "";
    say_r("recv", recv(p[1], b, 8, 0));
    say("%s", b);
    closesocket(s);
    say_r("end", recv(p[1], b, 8, 0));
    say_r("no process", WSADuplicateSocketW(p[1], 3, &i));
    say_r("null", WSADuplicateSocketW(p[1], GetCurrentProcessId(), NULL));
    closesocket(p[1]);
    say_r("closed", WSADuplicateSocketW(p[1], GetCurrentProcessId(), &i));
}
