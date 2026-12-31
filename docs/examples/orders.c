/* A program that only does what a server tells it, and only if the answer has the right magic number, length and
   checksum. It shows how to get behind a connection that nobody answers any more, see "Network" in the guide. */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#define SOCKET int
#endif
#include <stdio.h>
#include <string.h>

static int take(SOCKET s, void *to, int n) {
    char *c = to;
    while (n > 0) {
        int k = (int)recv(s, c, n, 0);
        if (k <= 0) return 0;
        c += k, n -= k;
    }
    return 1;
}

int main(void) {
    struct addrinfo hint = {0}, *a = 0;
    unsigned head[3], sum = 0, i;
    unsigned char body[64];
    SOCKET s;
#ifdef _WIN32
    WSADATA w;
    WSAStartup(0x202, &w);
#endif
    hint.ai_family = AF_INET;
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("orders.example.net", "4444", &hint, &a)) { puts("no name"); return 1; }
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, a->ai_addr, (int)a->ai_addrlen)) { puts("no server"); return 2; }
    send(s, "READY", 5, 0);
    if (!take(s, head, 12) || head[0] != 0x4d444331) { puts("not our server"); return 3; }
    if (head[1] < 6 || head[1] > sizeof body || !take(s, body, (int)head[1])) { puts("bad length"); return 4; }
    for (i = 0; i < head[1]; i++) sum = (sum << 5 | sum >> 27) ^ body[i];
    if (sum != head[2]) { puts("bad checksum"); return 5; }
    switch (body[0]) {
    case 'L': puts("sending the list"); return 10;
    case 'W': puts("writing the file"); return 11;
    case 'X': puts("removing itself"); return 12;
    }
    puts("unknown order");
    return 0;
}
