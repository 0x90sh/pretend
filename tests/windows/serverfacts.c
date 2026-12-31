// libs: winspool rasapi32 advapi32
#include <windows.h>
#include <ras.h>
#include <sddl.h>
#include <stdio.h>
#include <winspool.h>
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    HANDLE h = 0;
    printf("printer server: %d\n", OpenPrinterW(0, &h, 0));
    const WCHAR *names[] = {L"Architecture", L"DefaultSpoolDirectory", L"defaultspooldirectory", L"DNSMachineName", L"DsPresent", L"EventLog", L"MajorVersion", L"MinorVersion", L"OSVersion", L"OSVersionEx", L"PortThreadPriority", L"PrintDriverIsolationExecutionPolicy", L"PrintDriverIsolationGroups", L"RemoteFax", L"RestartJobOnPoolEnabled", L"RestartJobOnPoolError", L"NetPopup", L"pd no such"};
    BYTE b[600];
    DWORD type, n, r;
    for (int i = 0; i < 18; i++) {
        type = n = 77, r = GetPrinterDataW(h, (WCHAR *)names[i], &type, b, sizeof b, &n);
        printf("%ls: %lu, type %lu", names[i], r, type);
        if (!r && type == 4) printf(", %lx", *(DWORD *)b);
        if (!r && type == 1 && i != 3) printf(", %ls", (WCHAR *)b);
        if (!r && type == 3) printf(", %lu bytes, %x", n, b[0]);
        printf("\n");
    }
    type = n = 77, r = GetPrinterDataW(h, L"DefaultSpoolDirectory", &type, 0, 0, &n);
    printf("without room: %lu %lu %lu\n", r, type, n);
    ClosePrinter(h);

    LONG(NTAPI * sort)(PSID, int *) = (void *)GetProcAddress(LoadLibraryA("sechost"), "LsaLookupUserAccountType");
    const char *sids[] = {"S-1-5-18", "S-1-1-0", "S-1-5-32-544", "S-1-5-21-1-2-3-1001", "S-1-12-1-1-2-3-4", "S-1-15-2-1", "S-1-0-0"};
    int kind = 77;
    for (int i = 0; i < 7; i++, kind = 77) {
        PSID s = 0;
        ConvertStringSidToSidA(sids[i], &s);
        r = sort(s, &kind);
        printf("%s: %lx %d\n", sids[i], r, kind);
    }
    HANDLE t;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    GetTokenInformation(t, TokenUser, b, sizeof b, &n);
    PSID me = ((TOKEN_USER *)b)->User.Sid;
    r = sort(me, &kind);
    printf("the user: %lx %d", r, kind);
    *GetSidSubAuthority(me, 4) = 9999, r = sort(me, &kind);
    printf(", nobody of this PC: %lx %d\n", r, kind);

    typedef struct {
        USHORT length, room;
        WCHAR *text;
    } Text;
    LONG(NTAPI * name)(Text **, Text **) = (void *)GetProcAddress(LoadLibraryA("advapi32"), "LsaGetUserName");
    Text *user = 0, *domain = 0;
    WCHAR me2[100], home[100];
    n = 100, GetUserNameW(me2, &n), GetEnvironmentVariableW(L"USERDOMAIN", home, 100);
    r = name(&user, &domain);
    printf("name of the user: %lx %d %d", r, user->length == lstrlenW(me2) * 2 && !_wcsnicmp(user->text, me2, user->length / 2), user->room - user->length);
    printf(", domain %d %d", domain->length == lstrlenW(home) * 2 && !_wcsnicmp(domain->text, home, domain->length / 2), domain->room - domain->length);
    user = 0, r = name(&user, 0);
    printf(", without it %lx %d\n", r, user != 0);

    HANDLE e = CreateEventA(0, 0, 0, 0);
    printf("news of connections: %lu", RasConnectionNotificationW(INVALID_HANDLE_VALUE, e, RASCN_Connection | RASCN_Disconnection));
    printf(", none came: %d\n", WaitForSingleObject(e, 50) == WAIT_TIMEOUT);
    printf("without an event: %lu\n", RasConnectionNotificationW(INVALID_HANDLE_VALUE, 0, 1));
    RAS_STATS s = {sizeof s};
    printf("numbers of a connection: %lu\n", RasGetConnectionStatistics((HRASCONN)1, &s));
    printf("hang up: %lu\n", RasHangUpW((HRASCONN)1));
    return 0;
}
