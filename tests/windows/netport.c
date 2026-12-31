// libs: ws2_32 mswsock
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>

static HANDLE port;
static void drain(const char *what) {
    OVERLAPPED *o;
    ULONG_PTR k;
    DWORD n;
    for (int i = 0; i < 9; i++) {
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(port, &n, &k, &o, 300);
        if (!o) break;
        printf("  %s: told key %d, %lu bytes, ok %d, error %lu, event %d\n", what, (int)k, n, ok, ok ? 0 : GetLastError(), o->hEvent != NULL);
    }
}
static SOCKET make(int key, int modes) {
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CreateIoCompletionPort((HANDLE)s, port, key, 0);
    if (modes) printf("modes %d\n", SetFileCompletionNotificationModes((HANDLE)s, (UCHAR)modes));
    return s;
}
static void round_trip(int modes) {
    struct sockaddr_in a = {AF_INET}, any = {AF_INET};
    int len = sizeof a;
    DWORD n = 0;
    char room[200], b[20] = {0};
    OVERLAPPED oa = {0}, oc = {0}, os = {0}, or = {0};
    a.sin_addr.s_addr = any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    printf("with modes %d\n", modes);
    SOCKET l = make(1, modes), c = make(2, modes), s = make(3, modes), c2 = make(4, modes), s2 = make(5, modes);
    bind(l, (struct sockaddr *)&a, sizeof a);
    getsockname(l, (struct sockaddr *)&a, &len);
    listen(l, 5);
    LPFN_CONNECTEX connect_ex;
    LPFN_ACCEPTEX accept_ex;
    GUID g = WSAID_CONNECTEX, h = WSAID_ACCEPTEX;
    WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &connect_ex, sizeof connect_ex, &n, NULL, NULL);
    WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &h, sizeof h, &accept_ex, sizeof accept_ex, &n, NULL, NULL);
    bind(c, (struct sockaddr *)&any, sizeof any);
    int r = connect_ex(c, (struct sockaddr *)&a, sizeof a, NULL, 0, &n, &oc);
    printf("connect %d error %d\n", r, WSAGetLastError());
    drain("connect");
    n = 77;
    WSASetLastError(0);
    r = accept_ex(l, s, room, 0, 40, 40, &n, &oa);
    printf("accept one that waits %d error %d bytes %lu\n", r, WSAGetLastError(), n);
    drain("accept");
    printf("update %d %d\n", setsockopt(s, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l), setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0));
    WSABUF w = {5, "hello"}, x = {20, b};
    DWORD flags = 0;
    WSASetLastError(0);
    r = WSASend(c, &w, 1, &n, 0, &os, NULL);
    printf("send %d error %d bytes %lu\n", r, WSAGetLastError(), n);
    drain("send");
    WSASetLastError(0);
    r = WSARecv(s, &x, 1, &n, &flags, &or, NULL);
    printf("receive what is there %d error %d bytes %lu\n", r, WSAGetLastError(), n);
    drain("receive");
    memset(&or, 0, sizeof or);
    WSASetLastError(0);
    r = WSARecv(s, &x, 1, &n, &flags, &or, NULL);
    printf("receive nothing yet %d error %d\n", r, WSAGetLastError());
    send(c, "later", 5, 0);
    drain("receive");
    memset(&or, 0, sizeof or);
    HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
    or.hEvent = (HANDLE)((size_t)e | 1);
    send(c, "quiet", 5, 0);
    WSASetLastError(0);
    r = WSARecv(s, &x, 1, &n, &flags, &or, NULL);
    printf("receive with the port left out %d error %d, event %lu\n", r, WSAGetLastError(), WaitForSingleObject(e, 1000));
    drain("receive");
    memset(&oa, 0, sizeof oa);
    memset(&oc, 0, sizeof oc);
    WSASetLastError(0);
    r = accept_ex(l, s2, room, 50, 40, 40, &n, &oa);
    printf("accept before %d error %d\n", r, WSAGetLastError());
    bind(c2, (struct sockaddr *)&any, sizeof any);
    WSASetLastError(0);
    r = connect_ex(c2, (struct sockaddr *)&a, sizeof a, "first", 5, &n, &oc);
    printf("connect with data %d error %d\n", r, WSAGetLastError());
    int seen = 0;
    for (int i = 0; i < 2; i++) {
        OVERLAPPED *o;
        ULONG_PTR k = 0;
        BOOL ok = GetQueuedCompletionStatus(port, &n, &k, &o, 2000);
        if (ok && n == 5) seen |= 1 << k;
    }
    printf("both %x %.5s\n", seen, room);
    memset(&or, 0, sizeof or);
    WSARecv(s, &x, 1, &n, &flags, &or, NULL);
    printf("cancel %d\n", CancelIoEx((HANDLE)s, &or));
    drain("cancelled");
    memset(&or, 0, sizeof or);
    WSARecv(s, &x, 1, &n, &flags, &or, NULL);
    shutdown(c, SD_SEND);
    drain("the end");
    closesocket(l);
    SOCKET d = make(6, modes);
    bind(d, (struct sockaddr *)&any, sizeof any);
    memset(&oc, 0, sizeof oc);
    WSASetLastError(0);
    r = connect_ex(d, (struct sockaddr *)&a, sizeof a, NULL, 0, &n, &oc);
    printf("connect to nobody %d error %d\n", r, WSAGetLastError());
    for (int i = 0; i < 12; i++) if (HasOverlappedIoCompleted(&oc)) break; else Sleep(300);
    drain("nobody");
    closesocket(c); closesocket(s); closesocket(c2); closesocket(s2); closesocket(d);
}
int main(void) {
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    round_trip(0);
    round_trip(3);
    return 0;
}
