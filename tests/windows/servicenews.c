// Emulator only: creates and deletes services.
// elevated
// libs: advapi32
// says: listens 0
// says: makes one: yes
// says: told 0, because of 80, /pdtest
// says: sleep c0
// says: listens 0, for the mark 0
// says: deletes it: yes
// says: told 0, because of 200
// says: sleep c0
// says: the service is marked: 1072
// says: told 0, because of 100, pdtest
// says: sleep c0
// says: waits for a start 0, sleep 0
// says: starts: yes
// says: told 0, because of 8
// says: sleep c0
// says: waits for the end 0, stops: yes
// says: told 0, because of 1
// says: sleep c0
#include <windows.h>
#include <stdio.h>

static void CALLBACK told(void *p) {
    SERVICE_NOTIFYW *x = p;
    printf("told %lu, because of %lx", x->dwNotificationStatus, x->dwNotificationTriggered);
    if (x->pszServiceNames) {
        printf(", %ls", x->pszServiceNames);
        LocalFree(x->pszServiceNames);
        x->pszServiceNames = NULL;
    }
    puts("");
}
static DWORD wish(SC_HANDLE h, DWORD what) {
    static SERVICE_NOTIFYW all[8];
    static int n;
    SERVICE_NOTIFYW *x = all + n++;
    x->dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    x->pfnNotifyCallback = told;
    return NotifyServiceStatusChangeW(h, what, x);
}
static const char *yes(BOOL b) { return b ? "yes" : "no"; }
int main(void) {
    const DWORD some = SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED;
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    printf("listens %lu\n", wish(m, some));
    SC_HANDLE s = CreateServiceW(m, L"pdtest", L"pdtest", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\none.exe", NULL, NULL, NULL, NULL, NULL);
    printf("makes one: %s\n", yes(s != NULL));
    printf("sleep %lx\n", SleepEx(5000, TRUE));
    printf("listens %lu, ", wish(m, some));
    printf("for the mark %lu\n", wish(s, SERVICE_NOTIFY_DELETE_PENDING));
    printf("deletes it: %s\n", yes(DeleteService(s)));
    printf("sleep %lx\n", SleepEx(5000, TRUE));
    printf("the service is marked: %lu\n", wish(s, SERVICE_NOTIFY_RUNNING));
    CloseServiceHandle(s);
    printf("sleep %lx\n", SleepEx(5000, TRUE));

    s = OpenServiceW(m, L"wuauserv", SERVICE_ALL_ACCESS);
    printf("waits for a start %lu, ", wish(s, SERVICE_NOTIFY_RUNNING));
    printf("sleep %lx\n", SleepEx(200, TRUE));
    printf("starts: %s\n", yes(StartServiceW(s, 0, NULL)));
    printf("sleep %lx\n", SleepEx(20000, TRUE));
    SERVICE_STATUS st;
    printf("waits for the end %lu, ", wish(s, SERVICE_NOTIFY_STOPPED));
    printf("stops: %s\n", yes(ControlService(s, SERVICE_CONTROL_STOP, &st)));
    printf("sleep %lx\n", SleepEx(20000, TRUE));
    CloseServiceHandle(s);
    CloseServiceHandle(m);
    return 0;
}
