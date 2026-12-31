// libs: iphlpapi ws2_32
// says: 1: 1 answer, status 0, waited 0
// says: 2: 1 answer, status 0, waited 0
// says: 3: 1 answer, status 0, waited 0
// says: 4: 1 answer, status 0, waited 0
// says: nobody there: 0 answers, error 11010, waited 0
// says: 8 of 8 with a second between them
#include <winsock2.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>

int main(void) {
    HANDLE h = IcmpCreateFile(), e = CreateEventA(NULL, FALSE, FALSE, NULL);
    char back[200];
    for (int i = 1; i < 5; i++) {
        IcmpSendEcho2(h, e, NULL, NULL, inet_addr("192.168.1.1"), "abc", 3, NULL, back, sizeof back, 4000);
        for (ULONGLONG t = GetTickCount64(); GetTickCount64() < t + 16;) {}
        DWORD w = WaitForSingleObject(e, 60000), n = IcmpParseReplies(back, sizeof back);
        printf("%d: %lu answer, status %lu, waited %lu\n", i, n, ((ICMP_ECHO_REPLY *)back)->Status, w);
    }
    IcmpSendEcho2(h, e, NULL, NULL, inet_addr("192.168.1.77"), "abc", 3, NULL, back, sizeof back, 30);
    for (ULONGLONG t = GetTickCount64(); GetTickCount64() < t + 60;) {}
    DWORD w = WaitForSingleObject(e, 60000), n = IcmpParseReplies(back, sizeof back);
    printf("nobody there: %lu answers, error %lu, waited %lu\n", n, GetLastError(), w);
    int good = 0;
    for (int i = 0; i < 8; i++) {
        good += IcmpSendEcho(h, inet_addr("192.168.1.1"), "abc", 3, NULL, back, sizeof back, 4000) == 1;
        Sleep(1000);
    }
    printf("%d of 8 with a second between them\n", good);
    return 0;
}
