#include "t.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>

static int look(int fd, int ev) {
    struct pollfd p = {fd, ev, 0};
    int r = poll(&p, 1, 0);
    return r < 0 ? r : p.revents;
}
static struct sockaddr_in local(int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return a;
}
static int port_of(int s) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    getsockname(s, (void *)&a, &n);
    return ntohs(a.sin_port);
}
#define A(a) (struct sockaddr *)&(a), sizeof(a)

static void tcp(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = local(0), b;
    socklen_t n = sizeof b;
    T(listen(-1, 5));
    T(accept(l, NULL, NULL));
    T(setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, 4));
    T(bind(l, A(a)));
    T(bind(l, A(a)));
    int port = port_of(l);
    T(port > 1024);
    T(listen(l, 2));
    T(look(l, POLLIN));
    int c = socket(AF_INET, SOCK_STREAM, 0);
    T(look(c, POLLIN | POLLOUT));
    T(send(c, "x", 1, MSG_NOSIGNAL));
    T(recv(c, &one, 1, 0));
    T(shutdown(c, SHUT_WR));
    a = local(port);
    T(connect(c, A(a)));
    T(send(c, "x", 1, MSG_NOSIGNAL));
    close(accept(l, NULL, NULL));
    close(c);
    c = socket(AF_INET, SOCK_STREAM, 0);
    T(getpeername(c, (void *)&b, &n));
    a = local(port);
    T(connect(c, A(a)));
    T(connect(c, A(a)));
    T(look(l, POLLIN));
    int s = accept(l, (void *)&b, &n);
    T(s > 0);
    T(n);
    T(ntohs(b.sin_port) == port_of(c));
    T(ntohl(b.sin_addr.s_addr) == INADDR_LOOPBACK);
    n = sizeof b;
    T(getpeername(c, (void *)&b, &n));
    T(ntohs(b.sin_port) == port);
    T(send(c, "hello", 5, 0));
    T(look(s, POLLIN | POLLOUT));
    char x[100] = {0};
    T(recv(s, x, 3, MSG_PEEK));
    T(recv(s, x, 2, 0));
    T(ioctl(s, FIONREAD, &one));
    T(one);
    T(recv(s, x, 100, MSG_WAITALL | MSG_DONTWAIT));
    T(recv(s, x, 100, MSG_DONTWAIT));
    T(sendto(s, "with address", 12, 0, A(a)));
    n = sizeof b;
    T(recvfrom(c, x, 100, 0, (void *)&b, &n));
    puts(x);
    T(n);
    T(recv(c, x, 5, MSG_DONTWAIT | MSG_TRUNC));
    T(shutdown(c, SHUT_WR));
    T(look(s, POLLIN | POLLRDHUP));
    T(recv(s, x, 100, 0));
    T(send(s, "still", 5, 0));
    T(recv(c, x, 100, 0));
    T(send(c, "no", 2, MSG_NOSIGNAL));
    T(shutdown(s, SHUT_RDWR));
    T(look(c, POLLIN | POLLOUT | POLLRDHUP));
    T(recv(c, x, 100, 0));
    close(s);
    close(c);
    // closing with unread data resets the connection
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, A(a));
    s = accept4(l, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    T((fcntl(s, F_GETFL) & O_NONBLOCK) != 0);
    T(fcntl(s, F_GETFD));
    T(recv(s, x, 1, 0));
    send(c, "abc", 3, 0);
    nap(5);
    close(s);
    nap(5);
    T(look(c, POLLIN));
    T(recv(c, x, 10, 0));
    T(recv(c, x, 10, 0));
    T(send(c, "x", 1, MSG_NOSIGNAL));
    close(c);
    close(l);
    c = socket(AF_INET, SOCK_STREAM, 0);
    T(connect(c, A(a)));
    close(c);
    c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int r = connect(c, A(a));
    printf("%d %d\n", r, errno == EINPROGRESS || errno == ECONNREFUSED);
    close(c);
    a.sin_family = 77;
    c = socket(AF_INET, SOCK_STREAM, 0);
    T(connect(c, A(a)));
    T(connect(c, (void *)&a, 3));
    close(c);
}

static void later(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = local(0);
    bind(l, A(a));
    listen(l, 5);
    a = local(port_of(l));
    int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int r = connect(c, A(a));
    printf("connect %d %s\n", r, r ? strerror(errno) : "");
    struct pollfd p = {c, POLLOUT, 0};
    T(poll(&p, 1, 1000));
    T(p.revents);
    int e = 5;
    socklen_t n = 4;
    T(getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &n));
    T(e);
    T(connect(c, A(a)));
    int s = accept(l, NULL, NULL);
    static char big[1 << 16];
    long all = 0, k;
    while ((k = send(c, big, sizeof big, 0)) > 0)
        all += k;
    printf("full %d %s\n", all > 100000, strerror(errno));
    T(look(c, POLLOUT));
    long got = 0;
    while (got < all && (k = recv(s, big, sizeof big, 0)) > 0)
        got += k;
    T(got == all);
    nap(5);
    T(look(c, POLLOUT));
    struct timeval t = {0, 20000};
    T(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t));
    long m = ms();
    T(recv(s, big, 1, 0));
    T(ms() - m >= 19);
    close(c);
    close(s);
    close(l);
}

static void *echo(void *x) {
    int s = (long)x;
    char b[1000];
    long n;
    while ((n = recv(s, b, sizeof b, 0)) > 0)
        for (long i = 0; i < n;)
            i += send(s, b + i, n - i, 0);
    close(s);
    return NULL;
}
static void server(void) {
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), one = 1;
    struct sockaddr_in a = local(0);
    bind(l, A(a));
    listen(l, 50);
    a = local(port_of(l));
    fflush(stdout);
    for (int i = 0; i < 5; i++)
        if (!fork()) {
            close(l);
            int bad = 0;
            for (int k = 0; k < 4; k++) {
                int c = socket(AF_INET, SOCK_STREAM, 0);
                bad += connect(c, A(a)) != 0;
                setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, 4);
                for (int j = 0; j < 20; j++) {
                    char x[300], y[300];
                    memset(x, i * 50 + j, 300);
                    send(c, x, 300, 0);
                    bad += recv(c, y, 300, MSG_WAITALL) != 300 || memcmp(x, y, 300);
                }
                close(c);
            }
            _exit(bad);
        }
    int e = epoll_create1(0), ended = 0, came = 0;
    struct epoll_event v = {EPOLLIN, {.fd = l}};
    epoll_ctl(e, EPOLL_CTL_ADD, l, &v);
    long bytes = 0;
    while (ended < 20) {
        struct epoll_event w[10];
        int n = epoll_wait(e, w, 10, 5000);
        if (n <= 0)
            break;
        for (int i = 0; i < n; i++) {
            int f = w[i].data.fd;
            if (f == l) {
                int s;
                while ((s = accept4(l, NULL, NULL, SOCK_NONBLOCK)) >= 0) {
                    v = (struct epoll_event){EPOLLIN | EPOLLET | EPOLLRDHUP, {.fd = s}};
                    epoll_ctl(e, EPOLL_CTL_ADD, s, &v);
                    came++;
                }
                continue;
            }
            char b[4096];
            long k;
            while ((k = recv(f, b, sizeof b, 0)) > 0)
                bytes += k, send(f, b, k, 0);
            if (k == 0)
                close(f), ended++;
        }
    }
    printf("came %d ended %d bytes %ld\n", came, ended, bytes);
    int s, sum = 0;
    while (wait(&s) > 0)
        sum += WEXITSTATUS(s);
    printf("mistakes %d\n", sum);
    close(e);
    close(l);
    l = socket(AF_INET, SOCK_STREAM, 0);
    a = local(0);
    bind(l, A(a));
    listen(l, 5);
    a = local(port_of(l));
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, A(a));
    pthread_t t;
    pthread_create(&t, NULL, echo, (void *)(long)accept(l, NULL, NULL));
    static char big[300000], back[300000];
    for (int i = 0; i < 300000; i++)
        big[i] = i * 13;
    long sent = 0, got = 0;
    fcntl(c, F_SETFL, O_NONBLOCK);
    while (got < 300000) {
        long k = sent < 300000 ? send(c, big + sent, 300000 - sent, 0) : 0;
        if (k > 0)
            sent += k;
        struct pollfd p = {c, POLLIN | (sent < 300000 ? POLLOUT : 0), 0};
        poll(&p, 1, 1000);
        k = recv(c, back + got, 300000 - got, 0);
        if (k > 0)
            got += k;
    }
    printf("echo %ld %d\n", got, memcmp(big, back, 300000));
    close(c);
    pthread_join(t, NULL);
    close(l);
}

static void udp(void) {
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in x = local(0), y = local(0), f;
    socklen_t n = sizeof f;
    bind(a, A(x));
    x = local(port_of(a));
    T(sendto(b, "one", 3, 0, A(x)));
    T(sendto(b, "second", 6, 0, A(x)));
    T(sendto(b, "", 0, 0, A(x)));
    T(send(b, "x", 1, 0));
    char d[20] = {0};
    T(ioctl(a, FIONREAD, &n));
    T(n);
    n = sizeof f;
    T(recvfrom(a, d, 20, 0, (void *)&f, &n));
    T(ntohs(f.sin_port) == port_of(b));
    T(recv(a, d, 3, MSG_TRUNC));
    T(recv(a, d, 3, 0));
    T(recv(a, d, 3, MSG_DONTWAIT));
    T(sendto(a, "answer", 6, 0, A(f)));
    T(connect(b, A(x)));
    T(send(b, "joined", 6, 0));
    T(recv(b, d, 20, MSG_DONTWAIT));
    T(read(a, d, 20));
    T(connect(a, A(f)));
    T(write(a, "w", 1));
    T(read(b, d, 20));
    close(a);
    T(send(b, "x", 1, 0));
    nap(5);
    T(send(b, "x", 1, 0));
    f.sin_family = AF_UNSPEC;
    T(connect(b, A(f)));
    static char big[70000];
    T(sendto(b, big, 70000, 0, A(x)));
    close(b);
    int s = socket(AF_INET6, SOCK_DGRAM, 0), r = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT}, g;
    T(bind(s, A(six)));
    n = sizeof g;
    getsockname(s, (void *)&g, &n);
    T(sendto(r, "six", 3, 0, A(g)));
    T(recvfrom(s, d, 20, 0, (void *)&six, &n));
    char t[50];
    puts(inet_ntop(AF_INET6, &six.sin6_addr, t, 50));
    close(s);
    close(r);
}

static void rights(int s, int fd) {
    char c = 'f', b[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec v = {&c, 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = b, .msg_controllen = sizeof b};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, 4);
    T(sendmsg(s, &m, 0));
}
static int taken(int s) {
    char c = 0, b[100];
    struct iovec v = {&c, 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = b, .msg_controllen = sizeof b};
    T(recvmsg(s, &m, 0));
    int fd = -1;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        printf("control %d %d\n", h->cmsg_level == SOL_SOCKET ? 1 : h->cmsg_level, h->cmsg_type);
        if (h->cmsg_type == SCM_RIGHTS)
            memcpy(&fd, CMSG_DATA(h), 4);
        if (h->cmsg_type == SCM_CREDENTIALS) {
            struct ucred u;
            memcpy(&u, CMSG_DATA(h), sizeof u);
            printf("from %d %d\n", u.pid == getpid(), u.uid == getuid());
        }
    }
    printf("flags %x\n", m.msg_flags);
    return fd;
}
static void unheard(int s) {
    char c = 0;
    struct iovec v = {&c, 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = (void *)16, .msg_controllen = CMSG_SPACE(sizeof(int))};
    int next = dup(s), after;
    close(next);
    T(recvmsg(s, &m, MSG_CMSG_CLOEXEC));
    printf("flags %x, %d bytes of control data\n", m.msg_flags, (int)m.msg_controllen);
    after = dup(s);
    T(after == next);
    close(after);
    T(recv(s, &c, 1, MSG_DONTWAIT));
}
static void un(void) {
    int p[2], one = 1;
    char b[100] = {0};
    T(socketpair(AF_UNIX, SOCK_STREAM, 0, p));
    T(write(p[0], "abc", 3));
    T(write(p[0], "def", 3));
    T(read(p[1], b, 100));
    T(look(p[1], POLLIN | POLLOUT));
    int f = open("passed", O_CREAT | O_RDWR, 0600);
    write(f, "through a socket", 16);
    rights(p[0], f);
    close(f);
    int g = taken(p[1]);
    T(pread(g, b, 100, 0));
    puts(b);
    close(g);
    rights(p[0], p[0]);
    unheard(p[1]);
    T(setsockopt(p[1], SOL_SOCKET, SO_PASSCRED, &one, 4));
    T(send(p[0], "x", 1, 0));
    taken(p[1]);
    struct ucred u;
    socklen_t n = sizeof u;
    T(getsockopt(p[0], SOL_SOCKET, SO_PEERCRED, &u, &n));
    T(u.pid == getpid());
    close(p[0]);
    T(look(p[1], POLLIN | POLLOUT | POLLRDHUP));
    T(read(p[1], b, 1));
    signal(SIGPIPE, SIG_IGN);
    T(write(p[1], b, 1));
    close(p[1]);
    T(socketpair(AF_UNIX, SOCK_DGRAM, 0, p));
    T(send(p[0], "one", 3, 0));
    T(send(p[0], "three", 5, 0));
    T(recv(p[1], b, 2, 0));
    T(recv(p[1], b, 100, 0));
    close(p[0]);
    T(send(p[1], "x", 1, 0));
    close(p[1]);
    T(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, p));
    T(send(p[0], "one", 3, 0));
    T(send(p[0], "three", 5, 0));
    T(recv(p[1], b, 100, 0));
    T(recv(p[1], b, 100, 0));
    close(p[0]);
    T(recv(p[1], b, 100, 0));
    close(p[1]);
    T(socketpair(AF_INET, SOCK_STREAM, 0, p));

    int l = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "s"}, q;
    T(connect(c, A(a)));
    T(bind(l, A(a)));
    T(bind(c, A(a)));
    T(connect(c, A(a)));
    T(listen(l, 1));
    T(connect(c, A(a)));
    struct stat st;
    T(stat("s", &st));
    T(S_ISSOCK(st.st_mode));
    T(open("s", O_RDWR));
    n = sizeof q;
    int s = accept(l, (void *)&q, &n);
    T(n);
    n = sizeof q;
    T(getsockname(s, (void *)&q, &n));
    printf("%d %s\n", n, q.sun_path);
    T(write(c, "path", 4));
    T(read(s, b, 100));
    close(s);
    close(c);
    close(l);
    c = socket(AF_UNIX, SOCK_STREAM, 0);
    T(connect(c, A(a)));
    T(unlink("s"));
    T(connect(c, A(a)));
    l = socket(AF_UNIX, SOCK_DGRAM, 0);
    a = (struct sockaddr_un){.sun_family = AF_UNIX, .sun_path = "\0pretends-test"};
    int len = offsetof(struct sockaddr_un, sun_path) + 14;
    T(bind(l, (void *)&a, len));
    s = socket(AF_UNIX, SOCK_DGRAM, 0);
    T(sendto(s, "abstract", 8, 0, (void *)&a, len));
    T(sendto(s, "abstract", 8, 0, (void *)&a, len - 1));
    n = sizeof q;
    T(recvfrom(l, b, 100, 0, (void *)&q, &n));
    T(n);
    T(connect(c, (void *)&a, len));
    close(l);
    close(c);
    close(s);
}

static void options(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0), v = 0, on = 1;
    socklen_t n = 4;
#define GET(level, name) (n = 4, v = -7, errno = 0, getsockopt(s, level, name, &v, &n), printf(#name " %d %d %s\n", v, n, errno ? strerror(errno) : ""))
    T(getsockopt(s, SOL_SOCKET, SO_TYPE, &v, &n));
    T(v == SOCK_STREAM);
    GET(SOL_SOCKET, SO_ERROR);
    GET(SOL_SOCKET, SO_REUSEADDR);
    GET(SOL_SOCKET, SO_KEEPALIVE);
    GET(SOL_SOCKET, SO_ACCEPTCONN);
    GET(SOL_SOCKET, SO_DOMAIN);
    GET(SOL_SOCKET, SO_PROTOCOL);
    GET(SOL_SOCKET, SO_BROADCAST);
    GET(SOL_SOCKET, SO_PEERCRED);
    GET(SOL_SOCKET, 9999);
    GET(77, 1);
    GET(IPPROTO_TCP, TCP_NODELAY);
    GET(IPPROTO_TCP, TCP_KEEPIDLE);
    GET(IPPROTO_TCP, TCP_KEEPINTVL);
    GET(IPPROTO_TCP, TCP_KEEPCNT);
    GET(IPPROTO_IP, IP_TTL);
    GET(IPPROTO_IP, IP_TOS);
    T(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, 4));
    GET(SOL_SOCKET, SO_KEEPALIVE);
    T(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, 3));
    v = 10000;
    T(setsockopt(s, SOL_SOCKET, SO_RCVBUF, &v, 4));
    GET(SOL_SOCKET, SO_RCVBUF);
    v = 1;
    T(setsockopt(s, SOL_SOCKET, SO_SNDBUF, &v, 4));
    GET(SOL_SOCKET, SO_SNDBUF);
    struct linger l = {1, 5}, g;
    n = sizeof g;
    T(setsockopt(s, SOL_SOCKET, SO_LINGER, &l, sizeof l));
    T(getsockopt(s, SOL_SOCKET, SO_LINGER, &g, &n));
    printf("%d %d %d\n", g.l_onoff, g.l_linger, n);
    T(setsockopt(1, SOL_SOCKET, SO_LINGER, &l, sizeof l));
    close(s);
    T(socket(AF_INET, 77, 0));
    T(socket(77, SOCK_STREAM, 0));
    T(socket(AF_INET, SOCK_STREAM, IPPROTO_UDP));
    T(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP));
    T(socket(AF_PACKET, SOCK_RAW, 0));
}

static void names(void) {
    struct addrinfo h = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *r;
    int e = getaddrinfo("127.0.0.1", "80", &h, &r);
    printf("%s\n", gai_strerror(e));
    if (!e) {
        struct sockaddr_in *a = (void *)r->ai_addr;
        printf("%s %d\n", inet_ntoa(a->sin_addr), ntohs(a->sin_port));
        freeaddrinfo(r);
    }
    struct if_nameindex *i = if_nameindex();
    printf("first %s %d\n", i[0].if_name, i[0].if_index);
    if_freenameindex(i);
    struct ifaddrs *l;
    T(getifaddrs(&l));
    for (struct ifaddrs *a = l; a; a = a->ifa_next)
        if (!strcmp(a->ifa_name, "lo") && a->ifa_addr && a->ifa_addr->sa_family == AF_INET)
            if (ntohl(((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr) == INADDR_LOOPBACK)
                printf("lo %s %x\n", inet_ntoa(((struct sockaddr_in *)a->ifa_addr)->sin_addr), a->ifa_flags & 0xffff);
    freeifaddrs(l);
    struct ifreq q = {.ifr_name = "lo"};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    T(ioctl(s, SIOCGIFADDR, &q));
    puts(inet_ntoa(((struct sockaddr_in *)&q.ifr_addr)->sin_addr));
    T(ioctl(s, SIOCGIFFLAGS, &q));
    printf("%x\n", q.ifr_flags & 0xffff);
    strcpy(q.ifr_name, "none");
    T(ioctl(s, SIOCGIFFLAGS, &q));
    close(s);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    tcp();
    later();
    server();
    udp();
    un();
    options();
    names();
    return 0;
}
