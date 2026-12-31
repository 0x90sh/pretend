// libs: iphlpapi ws2_32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>

int main(void) {
    HANDLE h = IcmpCreateFile();
    DWORD to = htonl(INADDR_LOOPBACK);
    char back[200];
    printf("open %d\n", h != INVALID_HANDLE_VALUE);
    for (int i = 0; i < 5; i++) {
        memset(back, 0, sizeof back);
        DWORD n = IcmpSendEcho(h, to, "words", 5, NULL, back, sizeof back, 1000);
        ICMP_ECHO_REPLY *r = (void *)back;
        printf("%d: %lu status %lu, %d bytes \"%.*s\" from %08lx, quick %d\n", i, n, r->Status, r->DataSize, r->DataSize, (char *)r->Data, ntohl(r->Address), r->RoundTripTime < 500);
        Sleep(50 * i);
    }
    HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 3; i++) {
        ResetEvent(e);
        DWORD n = IcmpSendEcho2(h, e, NULL, NULL, to, "abc", 3, NULL, back, sizeof back, 1000), why = GetLastError();
        printf("with event: %lu error %lu, comes %lu\n", n, why, WaitForSingleObject(e, 2000));
        printf("  %lu answer\n", IcmpParseReplies(back, sizeof back));
        Sleep(20);
    }
    printf("close %d\n", IcmpCloseHandle(h));
    return 0;
}
