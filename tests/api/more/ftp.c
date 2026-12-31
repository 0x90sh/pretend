// libs: ws2_32 wininet
#include "api.h"
#include "base/wide.h"
#include <wininet.h>

static SOCKET listening(int *port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    SOCKADDR_IN a = {AF_INET};
    int n = sizeof a;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(s, (SOCKADDR *)&a, sizeof a), listen(s, 5);
    getsockname(s, (SOCKADDR *)&a, &n);
    *port = ntohs(a.sin_port);
    return s;
}
static SOCKET door, talk;
static void answers(const char *line) {
    char b[200];
    send(talk, b, sprintf(b, "%s\r\n", line), 0);
}
static DWORD WINAPI folder(void *p) {
    static const char list[] = "-rw-r--r--   1 me  us   1234 Jan 15  2020 one.txt\r\ndrwxr-xr-x   2 me  us      0 Feb 15  2021 more\r\n-r--r--r--   1 me  us      7 Mar 15  2022 two words.txt\r\n";
    char in[600] = "", line[100];
    SOCKET data = INVALID_SOCKET;
    int have = 0, got, port;
    talk = accept(door, NULL, NULL);
    answers("220 here");
    while ((got = recv(talk, in + have, sizeof in - 1 - have, 0)) > 0) {
        in[have += got] = 0;
        for (char *end; (end = strstr(in, "\r\n")) != NULL; memmove(in, end + 2, strlen(end + 2) + 1)) {
            *end = 0;
            if (!strncmp(in, "USER", 4)) answers("331 password");
            else if (!strncmp(in, "PASS", 4)) answers("230 welcome");
            else if (!strncmp(in, "PWD", 3)) answers("257 \"/\" is it");
            else if (!strncmp(in, "SYST", 4)) answers("215 UNIX Type: L8");
            else if (!strncmp(in, "TYPE", 4) || !strncmp(in, "CWD", 3) || !strncmp(in, "NOOP", 4)) answers("200 fine");
            else if (!strncmp(in, "PASV", 4)) {
                if (data != INVALID_SOCKET) closesocket(data);
                data = listening(&port);
                sprintf(line, "227 Entering Passive Mode (127,0,0,1,%d,%d)", port >> 8, port & 255), answers(line);
            } else if (!strncmp(in, "LIST", 4) && data != INVALID_SOCKET) {
                answers("150 now");
                SOCKET d = accept(data, NULL, NULL);
                if (!strstr(in, "none")) send(d, list, sizeof list - 1, 0);
                shutdown(d, SD_SEND), closesocket(d), closesocket(data);
                data = INVALID_SOCKET;
                answers("226 done");
            } else if (!strncmp(in, "QUIT", 4)) answers("221 bye");
            else answers("502 not here");
        }
        have = (int)strlen(in);
    }
    closesocket(talk);
    return 0;
}
static void tell(const WIN32_FIND_DATAW *f) {
    SYSTEMTIME t;
    FileTimeToSystemTime(&f->ftLastWriteTime, &t);
    say("attributes %lx, %lu bytes, %d/%d", f->dwFileAttributes, f->nFileSizeLow, t.wYear, t.wMonth), say_w("name", f->cFileName);
}
T(InternetFindNextFileW) {
    WSADATA w;
    int port;
    WIN32_FIND_DATAW f;
    WSAStartup(MAKEWORD(2, 2), &w);
    door = listening(&port);
    HANDLE t = CreateThread(NULL, 0, folder, NULL, 0, NULL);
    HINTERNET h = InternetOpenW(L"pd", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    say("opened %d", h != NULL);
    HINTERNET c = InternetConnectW(h, L"127.0.0.1", (INTERNET_PORT)port, L"test", L"test", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
    say_e("in", c);
    HINTERNET l = FtpFindFirstFileW(c, NULL, &f, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    say_e("first", l);
    if (l) {
        tell(&f);
        for (int i = 0; i < 3; i++) {
            memset(&f, 0, sizeof f);
            SetLastError(0);
            BOOL ok = InternetFindNextFileW(l, &f);
            say("next %d, error %lu", ok, ok ? 0 : GetLastError());
            if (ok) tell(&f);
        }
    }
    say_e("a session is no list", InternetFindNextFileW(h, &f));
    if (l) say_e("no place", InternetFindNextFileW(l, NULL));
    InternetCloseHandle(l);
    say_e("a closed list", InternetFindNextFileW(l, &f));
    say_e("NULL", InternetFindNextFileW(NULL, &f));
    InternetCloseHandle(c), InternetCloseHandle(h);
    closesocket(door), closesocket(talk);
    say("server ended %lx", WaitForSingleObject(t, 5000));
    CloseHandle(t);
    WSACleanup();
}
