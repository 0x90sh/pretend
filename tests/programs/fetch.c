#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "updates.example.net", *port = argc > 2 ? argv[2] : "8080";
    struct addrinfo want = {.ai_socktype = SOCK_STREAM}, *list;
    int e = getaddrinfo(host, port, &want, &list);
    if (e) return printf("no address: %s\n", gai_strerror(e)), 1;
    int s = socket(list->ai_family, list->ai_socktype, list->ai_protocol);
    if (connect(s, list->ai_addr, list->ai_addrlen)) return perror("connect"), 2;
    char b[4096];
    int n = snprintf(b, sizeof b, "GET /task HTTP/1.0\r\nHost: %s\r\n\r\n", host);
    if (write(s, b, n) != n) return perror("write"), 3;
    int got = 0;
    while ((n = read(s, b + got, sizeof b - 1 - got)) > 0) got += n;
    b[got] = 0;
    char *body = strstr(b, "\r\n\r\n");
    if (!body) return printf("no answer (%d bytes)\n", got), 4;
    for (char *p = body += 4; *p; p++) *p ^= 0x5a;
    if (!strncmp(body, "sleep", 5)) return printf("task: sleep\n"), 0;
    if (!strncmp(body, "wipe ", 5)) return printf("task: wipe %s\n", body + 5), 0;
    printf("unknown task %s\n", body);
    return 5;
}
