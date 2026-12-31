#include "net.h"

T(WSAStartup) {
    WSADATA d;
    memset(&d, 0xcc, sizeof d);
    say("%d", WSAStartup(MAKEWORD(2, 2), &d));
    say("%x %x '%s' '%s' %u %u", d.wVersion, d.wHighVersion, d.szDescription, d.szSystemStatus, d.iMaxSockets, d.iMaxUdpDg);
    say("%d", WSAStartup(MAKEWORD(1, 1), &d));
    say("%x %x %u %u", d.wVersion, d.wHighVersion, d.iMaxSockets, d.iMaxUdpDg);
    say("%d", WSAStartup(MAKEWORD(3, 7), &d));
    say("%x", d.wVersion);
    say("%d", WSAStartup(0, &d));
    say("%d", WSAStartup(MAKEWORD(2, 2), NULL));
    WSACleanup();
    WSACleanup();
    WSACleanup();
}
T(WSACleanup) {
    WSADATA d;
    while (WSACleanup() == 0) {}
    say("%d", WSAGetLastError());
    say("%d", socket(AF_INET, SOCK_STREAM, 0) == INVALID_SOCKET);
    say("%d", WSAGetLastError());
    WSAStartup(MAKEWORD(2, 2), &d);
    WSAStartup(MAKEWORD(2, 2), &d);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    say("%d", WSACleanup());
    say_r("close", closesocket(s));
    say("%d", WSACleanup());
    say_r("one too many", WSACleanup());
    WSAStartup(MAKEWORD(2, 2), &d);
}
T(WSAGetLastError) {
    start();
    WSASetLastError(0);
    say("%d", WSAGetLastError());
    closesocket(12345);
    say("%d %lu", WSAGetLastError(), GetLastError());
    SetLastError(5);
    say("%d", WSAGetLastError());
}
T(WSASetLastError) {
    WSASetLastError(WSAEWOULDBLOCK);
    say("%d %lu", WSAGetLastError(), GetLastError());
    WSASetLastError(0);
    say("%d", WSAGetLastError());
}
T(htons) { say("%x %x %x", htons(0x1234), htons(80), htons(0)); }
T(ntohs) { say("%x %x", ntohs(0x1234), ntohs(0x5000)); }
T(htonl) { say("%lx %lx", htonl(0x12345678), htonl(INADDR_LOOPBACK)); }
T(ntohl) { say("%lx", ntohl(0x0100007f)); }
T(inet_addr) {
    const char *all[] = {"127.0.0.1", "1.2", "1.2.3", "0x7f.1", "010.1.1.1", "4294967295", "255.255.255.255", "256.1.1.1", "1.2.3.4.5",
                         "", " ", "1.2.3.4 ", "1.2.3.4 x", "1.2.3.4x", "abc", "0", "1..2"};
    for (int i = 0; i < _countof(all); i++) say("'%s' %08lx", all[i], inet_addr(all[i]));
}
T(inet_ntoa) {
    struct in_addr a;
    a.s_addr = 0x0201a8c0;
    char *x = inet_ntoa(a);
    say("%s", x);
    a.s_addr = 0xffffffff;
    say("%s", inet_ntoa(a));
    say("%d", x == inet_ntoa(a));
}
T(inet_ntop) {
    start();
    char b[64];
    unsigned char v6[16] = {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1}, v4[4] = {10, 0, 0, 255};
    unsigned char mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}, none[16] = {0};
    say("%s", inet_ntop(AF_INET, v4, b, sizeof b));
    say("%s", inet_ntop(AF_INET6, v6, b, sizeof b));
    say("%s", inet_ntop(AF_INET6, mapped, b, sizeof b));
    say("%s", inet_ntop(AF_INET6, none, b, sizeof b));
    WSASetLastError(0);
    say("%d", inet_ntop(AF_INET, v4, b, 5) == NULL);
    say("%d", WSAGetLastError());
    say("%d", inet_ntop(AF_INET6, v6, b, 10) == NULL);
    say("%d", WSAGetLastError());
    say("%d", inet_ntop(99, v4, b, sizeof b) == NULL);
    say("%d", WSAGetLastError());
}
T(inet_pton) {
    start();
    unsigned char b[16];
    const char *v4[] = {"127.0.0.1", "1.2.3", "1.2.3.256", "", "01.2.3.4", "1.2.3.4 "};
    const char *v6[] = {"::1", "2001:db8::1:0:0:1", "::ffff:1.2.3.4", "1::2::3", "fe80::1%3", "[::1]", ":", "1.2.3.4"};
    for (int i = 0; i < _countof(v4); i++) {
        memset(b, 0, 16);
        int r = inet_pton(AF_INET, v4[i], b);
        say("'%s' %d %02x%02x%02x%02x", v4[i], r, b[0], b[1], b[2], b[3]);
    }
    for (int i = 0; i < _countof(v6); i++) {
        memset(b, 0, 16);
        int r = inet_pton(AF_INET6, v6[i], b);
        say("'%s' %d", v6[i], r);
        if (r == 1) say_bytes("is", b, 16);
    }
    say_r("family", inet_pton(99, "1.2.3.4", b));
    say_r("no text", inet_pton(AF_INET, NULL, b));
}
T(gethostname) {
    start();
    char b[256], c[64], tiny[2];
    DWORD n = sizeof c;
    say("%d", gethostname(b, sizeof b));
    GetComputerNameExA(ComputerNameDnsHostname, c, &n);
    say("%d", _stricmp(b, c));
    say_r("short", gethostname(tiny, sizeof tiny));
    say_r("none", gethostname(NULL, 10));
}
static void say_host(const char *what, struct hostent *h) {
    if (!h) {
        say("%s: none, error %d", what, WSAGetLastError());
        return;
    }
    int n = 0;
    while (h->h_addr_list[n]) n++;
    say("%s: type %d length %d addresses %s", what, h->h_addrtype, h->h_length, n ? "yes" : "no");
}
T(gethostbyname) {
    start();
    struct hostent *h = gethostbyname("localhost");
    say_host("localhost", h);
    say_bytes("address", h->h_addr_list[0], 4);
    h = gethostbyname("10.1.2.3");
    say_host("number", h);
    say("%s %d", h->h_name, h->h_aliases[0] == NULL);
    say_bytes("address", h->h_addr_list[0], 4);
    say_host("this PC", gethostbyname(""));
    char me[256], first[256] = "", far1[300];
    gethostname(me, sizeof me);
    h = gethostbyname(me);
    say_host("this PC by name", h);
    say("%d", h && !_strnicmp(h->h_name, me, strlen(me)));
    if (h) strcpy(first, h->h_name);
    h = gethostbyname(NULL);
    say("none given: %d", h && !_stricmp(h->h_name, first));
    memset(far1, 'a', 299);
    far1[299] = 0;
    say_host("too long", gethostbyname(far1));
}
T(gethostbyaddr) {
    start();
    unsigned char me[4] = {127, 0, 0, 1};
    struct hostent *h = gethostbyaddr((char *)me, 4, AF_INET);
    say_host("own", h);
    if (h) say_bytes("address", h->h_addr_list[0], 4);
    say_host("short", gethostbyaddr((char *)me, 3, AF_INET));
    say_host("family", gethostbyaddr((char *)me, 4, 99));
    say_host("none", gethostbyaddr(NULL, 4, AF_INET));
}
static void say_serv(struct servent *s) {
    if (s) say("%s %d %s %s", s->s_name, ntohs(s->s_port), s->s_proto, s->s_aliases[0] ? s->s_aliases[0] : "-");
    else say("none, error %d", WSAGetLastError());
}
T(getservbyname) {
    start();
    say_serv(getservbyname("http", "tcp"));
    say_serv(getservbyname("HTTP", NULL));
    say_serv(getservbyname("domain", "udp"));
    say_serv(getservbyname("www", "tcp"));
    say_serv(getservbyname("nothing", "tcp"));
    say_serv(getservbyname("http", "xyz"));
    say_serv(getservbyname(NULL, NULL));
}
T(getservbyport) {
    start();
    say_serv(getservbyport(htons(443), "tcp"));
    say_serv(getservbyport(htons(21), NULL));
    say_serv(getservbyport(htons(25), "tcp"));
    say_serv(getservbyport(htons(64999), "tcp"));
}
static void say_info(const char *what, int r, struct addrinfo *a) {
    if (r) {
        say("%s: %d", what, r);
        return;
    }
    say("%s:", what);
    for (; a; a = a->ai_next) {
        char b[64] = "";
        int port = 0;
        if (a->ai_family == AF_INET) {
            struct sockaddr_in *s = (void *)a->ai_addr;
            inet_ntop(AF_INET, &s->sin_addr, b, sizeof b);
            port = ntohs(s->sin_port);
        } else {
            struct sockaddr_in6 *s = (void *)a->ai_addr;
            inet_ntop(AF_INET6, &s->sin6_addr, b, sizeof b);
            port = ntohs(s->sin6_port);
        }
        say("  flags %x family %d kind %d protocol %d length %d name %s %s:%d", a->ai_flags, a->ai_family, a->ai_socktype, a->ai_protocol,
            (int)a->ai_addrlen, a->ai_canonname ? a->ai_canonname : "-", b, port);
    }
}
T(getaddrinfo) {
    start();
    struct addrinfo want = {0}, *r = NULL;
    say_info("numbers", getaddrinfo("1.2.3.4", "80", NULL, &r), r);
    want.ai_family = AF_INET;
    want.ai_socktype = SOCK_STREAM;
    say_info("localhost", getaddrinfo("localhost", "http", &want, &r), r);
    want.ai_flags = AI_PASSIVE;
    say_info("passive", getaddrinfo(NULL, "8080", &want, &r), r);
    want.ai_flags = 0;
    want.ai_family = AF_UNSPEC;
    say_info("own", getaddrinfo(NULL, "8080", &want, &r), r);
    say_info("localhost in both", getaddrinfo("localhost", "8080", &want, &r), r);
    want.ai_flags = AI_NUMERICHOST | AI_CANONNAME;
    say_info("numeric", getaddrinfo("::1", NULL, &want, &r), r);
    say_info("no number", getaddrinfo("example.org", NULL, &want, &r), r);
    want.ai_flags = AI_NUMERICSERV;
    say_info("no port", getaddrinfo("127.0.0.1", "http", &want, &r), r);
    want.ai_flags = 0;
    say_info("no service", getaddrinfo("127.0.0.1", "nothing", &want, &r), r);
    say_info("nothing", getaddrinfo(NULL, NULL, &want, &r), r);
    want.ai_flags = AI_CANONNAME;
    say_info("name without host", getaddrinfo(NULL, "80", &want, &r), r);
    want.ai_flags = 0;
    want.ai_family = 77;
    say_info("family", getaddrinfo("127.0.0.1", "80", &want, &r), r);
    want.ai_family = AF_INET6;
    say_info("wrong family", getaddrinfo("127.0.0.1", "80", &want, &r), r);
    want.ai_flags = AI_V4MAPPED;
    say_info("mapped", getaddrinfo("127.0.0.1", "80", &want, &r), r);
    want.ai_flags = 0;
    want.ai_family = AF_INET;
    want.ai_socktype = 77;
    say_info("kind", getaddrinfo("127.0.0.1", "80", &want, &r), r);
    want.ai_socktype = SOCK_DGRAM;
    want.ai_protocol = IPPROTO_TCP;
    say_info("kind and protocol", getaddrinfo("127.0.0.1", "80", &want, &r), r);
}
T(freeaddrinfo) {
    start();
    struct addrinfo *r = NULL;
    say("%d", getaddrinfo("127.0.0.1", NULL, NULL, &r));
    freeaddrinfo(r);
    freeaddrinfo(NULL);
    say("%d", getaddrinfo("127.0.0.1", NULL, NULL, &r));
    freeaddrinfo(r);
}
T(getnameinfo) {
    start();
    struct sockaddr_in a = here(80);
    struct sockaddr_in6 six = {AF_INET6, htons(443)};
    six.sin6_addr.u.Byte[0] = 0xfe;
    six.sin6_addr.u.Byte[1] = 0x80;
    six.sin6_addr.u.Byte[15] = 9;
    char h[NI_MAXHOST] = "", s[NI_MAXSERV] = "";
    say("%d", getnameinfo((void *)&a, sizeof a, h, sizeof h, s, sizeof s, NI_NUMERICHOST | NI_NUMERICSERV));
    say("%s %s", h, s);
    say("%d", getnameinfo((void *)&a, sizeof a, h, sizeof h, s, sizeof s, NI_NUMERICHOST));
    say("%s %s", h, s);
    say("%d", getnameinfo((void *)&six, sizeof six, h, sizeof h, s, sizeof s, NI_NUMERICHOST));
    say("%s %s", h, s);
    six.sin6_scope_id = 0x7777;
    say("%d", getnameinfo((void *)&six, sizeof six, h, sizeof h, NULL, 0, NI_NUMERICHOST));
    say("%s", h);
    say("short host %d", getnameinfo((void *)&a, sizeof a, h, 3, s, sizeof s, NI_NUMERICHOST));
    say("short service %d", getnameinfo((void *)&a, sizeof a, h, sizeof h, s, 2, NI_NUMERICHOST));
    say("nothing %d", getnameinfo((void *)&a, sizeof a, NULL, 0, NULL, 0, 0));
    say("short address %d", getnameinfo((void *)&a, 5, h, sizeof h, NULL, 0, NI_NUMERICHOST));
    say("name %d", getnameinfo((void *)&a, sizeof a, h, sizeof h, NULL, 0, 0));
    say("%d", h[0] != 0);
    a.sin_port = htons(53);
    say("%d", getnameinfo((void *)&a, sizeof a, NULL, 0, s, sizeof s, NI_DGRAM));
    say("%s", s);
    a.sin_port = htons(64999);
    say("%d", getnameinfo((void *)&a, sizeof a, NULL, 0, s, sizeof s, 0));
    say("%s", s);
    a.sin_family = 99;
    say("family %d", getnameinfo((void *)&a, sizeof a, h, sizeof h, NULL, 0, NI_NUMERICHOST));
}
