// libs: ws2_32 iphlpapi netapi32 dnsapi mpr wininet ndfapi
#include "api.h"
#include "base/wide.h"
#include <ws2tcpip.h>
#include <svcguid.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windns.h>
#include <lm.h>
#include <lmjoin.h>
#include <winnetwk.h>
#include <wininet.h>
#include <ndfapi.h>

static BOOL up(void) {
    WSADATA d;
    return !WSAStartup(MAKEWORD(2, 2), &d);
}
static GUID by_name = SVCID_INET_HOSTADDRBYNAME;
static WSAQUERYSETW *asked(const WCHAR *name) {
    static WSAQUERYSETW q;
    memset(&q, 0, sizeof q);
    q.dwSize = sizeof q, q.lpszServiceInstanceName = (WCHAR *)name, q.lpServiceClassId = &by_name, q.dwNameSpace = NS_DNS;
    return &q;
}
T(WSALookupServiceBeginW) {
    HANDLE h = NULL;
    say_e("before the start", !WSALookupServiceBeginW(asked(L"localhost"), LUP_RETURN_ADDR, &h));
    up();
    say_e("localhost", !WSALookupServiceBeginW(asked(L"localhost"), LUP_RETURN_ADDR | LUP_RETURN_NAME, &h));
    static __declspec(align(16)) BYTE room[4096];
    WSAQUERYSETW *a = (void *)room;
    DWORD n = sizeof room, home = 0;
    int r = WSALookupServiceNextW(h, LUP_RETURN_ADDR | LUP_RETURN_NAME, &n, a);
    say("%d", r);
    for (DWORD i = 0; !r && i < a->dwNumberOfCsAddrs; i++) {
        SOCKADDR_IN *s = (void *)a->lpcsaBuffer[i].RemoteAddr.lpSockaddr;
        home += s->sin_family == AF_INET && s->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    }
    say("it is this PC %d", home > 0);
    n = sizeof room;
    say_e("no more", !WSALookupServiceNextW(h, LUP_RETURN_ADDR, &n, a));
    say_e("over", !WSALookupServiceEnd(h));
    WSAQUERYSETW *q = asked(L"localhost");
    q->lpServiceClassId = NULL;
    say_e("no kind of question", !WSALookupServiceBeginW(q, LUP_RETURN_ADDR, &h));
    q = asked(L"localhost"), q->dwSize = 5;
    say_e("wrong size", !WSALookupServiceBeginW(q, LUP_RETURN_ADDR, &h));
    say_e("no place", !WSALookupServiceBeginW(asked(L"localhost"), LUP_RETURN_ADDR, NULL));
    WSACleanup();
}
T(WSALookupServiceEnd) {
    HANDLE h = NULL;
    say_e("before the start", !WSALookupServiceEnd(NULL));
    up();
    WSALookupServiceBeginW(asked(L"localhost"), LUP_RETURN_ADDR, &h);
    say_e("begun and ended", !WSALookupServiceEnd(h));
    say_e("NULL", !WSALookupServiceEnd(NULL));
    WSACleanup();
}
T(WSAEnumProtocolsW) {
    DWORD n = 0;
    up();
    int want[] = {IPPROTO_TCP, 0}, none[] = {250, 0};
    int r = WSAEnumProtocolsW(NULL, NULL, &n);
    say("how much room %d, error %d, some %d", r, WSAGetLastError(), n >= sizeof(WSAPROTOCOL_INFOW));
    WSAPROTOCOL_INFOW *p = malloc(n);
    r = WSAEnumProtocolsW(NULL, p, &n);
    int v4 = 0, v6 = 0, udp = 0;
    for (int i = 0; i < r; i++) {
        BOOL tcp = p[i].iSocketType == SOCK_STREAM && p[i].iProtocol == IPPROTO_TCP;
        v4 += tcp && p[i].iAddressFamily == AF_INET, v6 += tcp && p[i].iAddressFamily == AF_INET6;
        udp += p[i].iAddressFamily == AF_INET && p[i].iProtocol == IPPROTO_UDP && p[i].iMinSockAddr == sizeof(SOCKADDR_IN);
    }
    say("some %d, tcp %d, tcp 6 %d, udp %d", r > 0, v4 > 0, v6 > 0, udp > 0);
    int all = r, right = 0;
    r = WSAEnumProtocolsW(want, p, &n);
    for (int i = 0; i < r; i++) right += p[i].iProtocol == IPPROTO_TCP && (p[i].dwServiceFlags1 & XP1_GUARANTEED_DELIVERY);
    say("only tcp: fewer %d, all of them %d", r > 0 && r < all, right == r);
    say("none of this kind %d", WSAEnumProtocolsW(none, p, &n));
    n = 10;
    r = WSAEnumProtocolsW(want, p, &n);
    say("little room %d, error %d", r, WSAGetLastError());
    free(p);
    WSACleanup();
}
T(NetShareEnum) {
    BYTE *b = NULL;
    DWORD n = 0, all = 0, more = 0;
    NET_API_STATUS r = NetShareEnum(NULL, 1, &b, MAX_PREFERRED_LENGTH, &n, &all, &more);
    say("%lu, all of them %d", r, n == all);
    int ipc = 0, right = 0;
    for (DWORD i = 0; !r && i < n; i++) {
        SHARE_INFO_1 *s = (SHARE_INFO_1 *)b + i;
        right += s->shi1_netname[0] != 0;
        ipc += !wcscmp(s->shi1_netname, L"IPC$") && s->shi1_type == (STYPE_IPC | STYPE_SPECIAL);
    }
    say("each has a name %d, the one for pipes %d", right == (int)n, ipc);
    NetApiBufferFree(b), b = NULL;
    r = NetShareEnum(NULL, 0, &b, MAX_PREFERRED_LENGTH, &n, &all, NULL);
    say("only names %lu, as many %d", r, n == all && b);
    NetApiBufferFree(b), b = NULL;
    say("no such level %lu", NetShareEnum(NULL, 77, &b, MAX_PREFERRED_LENGTH, &n, &all, NULL));
}
T(DnsQuery_A) {
    DNS_RECORDA *a = NULL;
    DNS_STATUS r = DnsQuery_A("localhost", DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, (DNS_RECORD **)&a, NULL);
    say("%ld", r);
    if (a) say("%s, kind %d, %lx, %d bytes, no more %d", a->pName, a->wType, ntohl(a->Data.A.IpAddress), a->wDataLength, a->pNext == NULL);
    DnsRecordListFree(a, DnsFreeRecordList), a = NULL;
    r = DnsQuery_A("localhost", DNS_TYPE_AAAA, DNS_QUERY_STANDARD, NULL, (DNS_RECORD **)&a, NULL);
    say("%ld", r);
    if (a) say_bytes("address", &a->Data.AAAA.Ip6Address, 16);
    DnsRecordListFree(a, DnsFreeRecordList), a = NULL;
    r = DnsQuery_A("pd-unseen.invalid", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, (DNS_RECORD **)&a, NULL);
    say("not known here %ld %d", r, a != NULL);
    say("NULL %ld", DnsQuery_A(NULL, DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, (DNS_RECORD **)&a, NULL));
    say("not a name %ld", DnsQuery_A("a..b", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, (DNS_RECORD **)&a, NULL));
}
T(ConvertInterfaceAliasToLuid) {
    NET_LUID home = {0}, l = {0};
    WCHAR name[NDIS_IF_MAX_STRING_SIZE + 1] = L"";
    say("%lu", ConvertInterfaceIndexToLuid(1, &home));
    NETIO_STATUS r = ConvertInterfaceLuidToAlias(&home, name, NDIS_IF_MAX_STRING_SIZE + 1);
    say("%lu, a name %d", r, name[0] != 0);
    r = ConvertInterfaceAliasToLuid(name, &l);
    say("%lu, the same %d, kind %d", r, l.Value == home.Value, (int)l.Info.IfType);
    l.Value = 5;
    r = ConvertInterfaceAliasToLuid(L"pd no such card", &l);
    say("unknown %lu, %d", r, (int)l.Value);
    say("empty %lu", ConvertInterfaceAliasToLuid(L"", &l));
    say("NULL %lu, no place %lu", ConvertInterfaceAliasToLuid(NULL, &l), ConvertInterfaceAliasToLuid(name, NULL));
}
T(WNetEnumResourceA) {
    static BYTE b[16384];
    HANDLE h = NULL;
    say("%lu", WNetOpenEnumA(RESOURCE_CONNECTED, RESOURCETYPE_ANY, 0, NULL, &h));
    DWORD n = (DWORD)-1, size = sizeof b, r, right = 0, all = 0;
    while (!(r = WNetEnumResourceA(h, &n, b, &size))) {
        for (DWORD i = 0; i < n; i++) all++, right += ((NETRESOURCEA *)b)[i].dwScope == RESOURCE_CONNECTED;
        n = (DWORD)-1, size = sizeof b;
    }
    say("end %lu, all connected %d", r, right == all);
    say("again %lu", WNetEnumResourceA(h, &n, b, &size));
    say("closed %lu", WNetCloseEnum(h));
    n = 1;
    say("no list %lu", WNetEnumResourceA(NULL, &n, b, &size));
    say("no count %lu", WNetEnumResourceA(NULL, NULL, b, &size));
    say("no such scope %lu", WNetOpenEnumA(77, RESOURCETYPE_ANY, 0, NULL, &h));
}
T(GetUrlCacheEntryInfoExW) {
    static __declspec(align(8)) BYTE b[4096];
    DWORD n = sizeof b;
    say_e("never seen", GetUrlCacheEntryInfoExW(L"http://pd-unseen.invalid/none", (void *)b, &n, NULL, NULL, NULL, 0));
    say_e("without room", GetUrlCacheEntryInfoExW(L"http://pd-unseen.invalid/none", NULL, NULL, NULL, NULL, NULL, 0));
    say_e("NULL", GetUrlCacheEntryInfoExW(NULL, (void *)b, &n, NULL, NULL, NULL, 0));
    say_e("a place for what it leads to", GetUrlCacheEntryInfoExW(L"http://pd-unseen.invalid/none", (void *)b, &n, (WCHAR *)b, &n, NULL, 0));
}
T(NetFreeAadJoinInformation) {
    DSREG_JOIN_INFO *i = NULL;
    HRESULT r = NetGetAadJoinInformation(NULL, &i);
    say("%d, nothing or a company with a number %d", SUCCEEDED(r), !i || i->pszTenantId && i->pszTenantId[0]);
    NetFreeAadJoinInformation(i);
    NetFreeAadJoinInformation(NULL);
    say("freed");
}
T(NdfExecuteDiagnosis) {
    say("nothing begun %lx", NdfExecuteDiagnosis(NULL, NULL));
    say("nothing to close %lx", NdfCloseIncident(NULL));
}
