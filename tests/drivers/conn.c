#include <winsock2.h>
#include <stdio.h>

static void Try(const char *ip, int port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    int r;
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = inet_addr(ip);
    r = connect(s, (struct sockaddr *)&a, sizeof(a));
    printf("port %d: %d error %d\n", port, r, r ? WSAGetLastError() : 0);
    closesocket(s);
}
int main(void)
{
    WSADATA w;
    WSAStartup(0x202, &w);
    Try("10.1.2.3", 80);
    Try("10.1.2.3", 4444);
    return 0;
}
