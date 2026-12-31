#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#pragma comment(lib, "ws2_32")
#define close closesocket
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int SOCKET;
#endif

static void say(SOCKET c, const char *t) { send(c, t, (int)strlen(t), 0); }

static int secret(const char *t) {
    static const unsigned char w[] = {0x2d, 0x32, 0x3b, 0x28, 0x37};
    for (int i = 0; i < 5; i++)
        if ((t[i] ^ 0x5a) != w[i])
            return 0;
    return 1;
}

int main(void) {
#ifdef _WIN32
    WSADATA d;
    WSAStartup(0x202, &d);
#endif
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(4444);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 5);
    int in = 0;
    for (int calls = 0; calls < 3; calls++) {
        SOCKET c = accept(s, 0, 0);
        say(c, "ready\n");
        char b[256];
        int n;
        while ((n = recv(c, b, sizeof b - 1, 0)) > 0) {
            int x, y;
            b[n] = 0;
            if (!strncmp(b, "login ", 6)) {
                in = secret(b + 6);
                say(c, in ? "welcome\n" : "no\n");
            } else if (!in) {
                say(c, "who are you?\n");
            } else if (sscanf(b, "add %d %d", &x, &y) == 2) {
                char t[64];
                snprintf(t, sizeof t, "%d\n", x + y);
                say(c, t);
            } else if (!strncmp(b, "bye", 3)) {
                break;
            }
        }
        printf("caller %d has left\n", calls);
        fflush(stdout);
        close(c);
    }
    return 0;
}
