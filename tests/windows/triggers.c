// libs: advapi32
#include <windows.h>
#include <stdio.h>
int main(void) {
    static BYTE b[8192];
    const char *names[] = {"RpcSs", "EventLog"};
    SC_HANDLE m = OpenSCManagerA(0, 0, SC_MANAGER_CONNECT);
    for (int i = 0; i < 2; i++) {
        SC_HANDLE s = OpenServiceA(m, names[i], SERVICE_QUERY_CONFIG);
        DWORD need = 0;
        BOOL ok = QueryServiceConfig2W(s, SERVICE_CONFIG_TRIGGER_INFO, 0, 0, &need);
        DWORD e = GetLastError();
        printf("%s: %d %lu, needs %d\n", names[i], ok, e, need == sizeof(SERVICE_TRIGGER_INFO));
        ok = QueryServiceConfig2W(s, SERVICE_CONFIG_TRIGGER_INFO, b, sizeof b, &need);
        SERVICE_TRIGGER_INFO *t = (void *)b;
        printf("  %d, %lu events, %d %d\n", ok, t->cTriggers, t->pTriggers != 0, t->pReserved != 0);
        ok = QueryServiceConfig2A(s, SERVICE_CONFIG_TRIGGER_INFO, b, sizeof b, &need);
        printf("  %d, %lu events\n", ok, t->cTriggers);
        CloseServiceHandle(s);
        s = OpenServiceA(m, names[i], SERVICE_QUERY_STATUS);
        ok = QueryServiceConfig2W(s, SERVICE_CONFIG_TRIGGER_INFO, b, sizeof b, &need);
        printf("  without the right: %d %lu\n", ok, GetLastError());
        CloseServiceHandle(s);
    }
    return 0;
}
