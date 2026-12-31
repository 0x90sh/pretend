// libs: advapi32
#include "api.h"

T(OpenSCManagerW) {
    SC_HANDLE m;
    say_e("connect", (m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT)) != NULL);
    CloseServiceHandle(m);
    say_e("list", (m = OpenSCManagerW(NULL, SERVICES_ACTIVE_DATABASEW, SC_MANAGER_ENUMERATE_SERVICE)) != NULL);
    CloseServiceHandle(m);
    say_e("everything", (m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS)) != NULL);
    say_e("other database", (m = OpenSCManagerW(NULL, L"nothing", SC_MANAGER_CONNECT)) != NULL);
}
T(CloseServiceHandle) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    say_e("close", CloseServiceHandle(m));
    say_e("nothing", CloseServiceHandle(NULL));
}
T(OpenServiceW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    say_e("ask", (s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)) != NULL);
    CloseServiceHandle(s);
    say_e("letters", (s = OpenServiceW(m, L"eventLOG", SERVICE_QUERY_STATUS)) != NULL);
    CloseServiceHandle(s);
    say_e("shown name", (s = OpenServiceW(m, L"Windows Event Log", SERVICE_QUERY_STATUS)) != NULL);
    say_e("everything", (s = OpenServiceW(m, L"EventLog", SERVICE_ALL_ACCESS)) != NULL);
    say_e("none", (s = OpenServiceW(m, L"pdtest-none", SERVICE_QUERY_STATUS)) != NULL);
    say_e("empty", (s = OpenServiceW(m, L"", SERVICE_QUERY_STATUS)) != NULL);
    CloseServiceHandle(m);
}
T(QueryServiceStatus) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS);
    SERVICE_STATUS x = {0};
    say_e("ask", QueryServiceStatus(s, &x));
    say("%lx %lu %lx %lu %lu %lu", x.dwServiceType, x.dwCurrentState, x.dwControlsAccepted, x.dwWin32ExitCode, x.dwCheckPoint, x.dwWaitHint);
    CloseServiceHandle(s);
    s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_CONFIG);
    say_e("no right", QueryServiceStatus(s, &x));
    CloseServiceHandle(s), CloseServiceHandle(m);
}
T(QueryServiceStatusEx) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS);
    SERVICE_STATUS_PROCESS x = {0};
    DWORD n = 0;
    say_e("ask", QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&x, sizeof x, &n));
    say("%lu %d %lu", x.dwCurrentState, x.dwProcessId > 0, x.dwServiceFlags);
    say_e("too small", QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&x, 4, &n));
    say("%lu", n);
    say_e("other kind", QueryServiceStatusEx(s, (SC_STATUS_TYPE)5, (BYTE *)&x, sizeof x, &n));
    CloseServiceHandle(s), CloseServiceHandle(m);
}
T(QueryServiceConfigW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_CONFIG);
    BYTE b[4096];
    QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW *)b;
    DWORD n = 0;
    say_e("size", QueryServiceConfigW(s, NULL, 0, &n));
    say("%d", n > sizeof *c);
    say_e("ask", QueryServiceConfigW(s, c, sizeof b, &n));
    say("%lx %lu %lu %lu", c->dwServiceType, c->dwStartType, c->dwErrorControl, c->dwTagId);
    say("%ls|%ls|%ls", c->lpBinaryPathName, c->lpLoadOrderGroup, c->lpServiceStartName);
    CloseServiceHandle(s), CloseServiceHandle(m);
}
T(StartServiceW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS);
    say_e("no right", StartServiceW(s, 0, NULL));
    CloseServiceHandle(s), CloseServiceHandle(m);
    say_e("none", StartServiceW(NULL, 0, NULL));
}
T(ControlService) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS);
    SERVICE_STATUS x;
    say_e("no right", ControlService(s, SERVICE_CONTROL_STOP, &x));
    CloseServiceHandle(s);
    s = OpenServiceW(m, L"EventLog", SERVICE_INTERROGATE);
    say_e("how are you", ControlService(s, SERVICE_CONTROL_INTERROGATE, &x));
    say("%lu", x.dwCurrentState);
    CloseServiceHandle(s), CloseServiceHandle(m);
}
T(DeleteService) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS);
    say_e("no right", DeleteService(s));
    CloseServiceHandle(s), CloseServiceHandle(m);
}
T(CreateServiceW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    say_e("no right", (s = CreateServiceW(m, L"pdtest-none", L"pdtest", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\none.exe", NULL, NULL, NULL, NULL, NULL)) != NULL);
    say_e("no name", (s = CreateServiceW(m, NULL, L"pdtest", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"C:\\none.exe", NULL, NULL, NULL, NULL, NULL)) != NULL);
    CloseServiceHandle(m);
}
T(ChangeServiceConfigW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_CONFIG);
    say_e("no right", ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL));
    CloseServiceHandle(s), CloseServiceHandle(m);
}
T(ChangeServiceConfig2W) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_CONFIG);
    SERVICE_DESCRIPTIONW d = {L"x"};
    say_e("no right", ChangeServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, &d));
    BYTE b[4096];
    DWORD n;
    say_e("ask", QueryServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, b, sizeof b, &n));
    say("%d", ((SERVICE_DESCRIPTIONW *)b)->lpDescription != NULL);
    say_e("later", QueryServiceConfig2W(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, b, sizeof b, &n));
    say("%d", *(BOOL *)b);
    CloseServiceHandle(s), CloseServiceHandle(m);
}
static void WINAPI service(DWORD n, WCHAR **a) {}
T(StartServiceCtrlDispatcherW) {
    SERVICE_TABLE_ENTRYW t[] = {{L"pdtest", service}, {NULL, NULL}}, none[] = {{NULL, NULL}};
    say_e("not started as a service", StartServiceCtrlDispatcherW(t));
    say_e("empty", StartServiceCtrlDispatcherW(none));
}
T(SetServiceStatus) {
    SERVICE_STATUS x = {SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING};
    say_e("no service", SetServiceStatus(NULL, &x));
    say_e("handler", RegisterServiceCtrlHandlerW(L"pdtest", NULL) != NULL);
}
static int heard;
static void CALLBACK told(void *p) {
    SERVICE_NOTIFYW *x = p;
    heard++;
    say("told: %lu, state %lu, because of %lx, names %d", x->dwNotificationStatus, x->ServiceStatus.dwCurrentState, x->dwNotificationTriggered, x->pszServiceNames != NULL);
}
T(NotifyServiceStatusChangeW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE), s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_STATUS);
    SERVICE_NOTIFYW x = {SERVICE_NOTIFY_STATUS_CHANGE, told}, y = x, z = x, old = {1, told}, none = {9, told};
    heard = 0;
    say("runs %lu", NotifyServiceStatusChangeW(s, SERVICE_NOTIFY_RUNNING, &x));
    say("sleep %lx heard %d", SleepEx(5000, TRUE), heard);
    say("runs, the older form %lu", NotifyServiceStatusChangeW(s, SERVICE_NOTIFY_RUNNING, &old));
    say("sleep %lx heard %d", SleepEx(5000, TRUE), heard);
    say("stopped %lu", NotifyServiceStatusChangeW(s, SERVICE_NOTIFY_STOPPED, &y));
    say("sleep %lx heard %d", SleepEx(300, TRUE), heard);
    say("no such form %lu", NotifyServiceStatusChangeW(s, SERVICE_NOTIFY_RUNNING, &none));
    say("a service that is made, of one service %lu", NotifyServiceStatusChangeW(s, SERVICE_NOTIFY_CREATED, &z));
    say("the state of the manager %lu", NotifyServiceStatusChangeW(m, SERVICE_NOTIFY_RUNNING, &z));
    say("close %d", CloseServiceHandle(s));
    say("sleep %lx heard %d", SleepEx(300, TRUE), heard);
    s = OpenServiceW(m, L"EventLog", SERVICE_QUERY_CONFIG);
    say("no right %lu", NotifyServiceStatusChangeW(s, SERVICE_NOTIFY_RUNNING, &z));
    CloseServiceHandle(s);
    say("made or gone %lu", NotifyServiceStatusChangeW(m, SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED, &z));
    say("sleep %lx heard %d", SleepEx(300, TRUE), heard);
    CloseServiceHandle(m);
    say("none %lu", NotifyServiceStatusChangeW(NULL, SERVICE_NOTIFY_RUNNING, &z));
}
T(RegisterEventSourceW) {
    HANDLE h;
    say_e("own name", (h = RegisterEventSourceW(NULL, L"pdtest")) != NULL);
    say_e("close", DeregisterEventSource(h));
    say_e("no name", (h = RegisterEventSourceW(NULL, NULL)) != NULL);
    say_e("security", (h = RegisterEventSourceW(NULL, L"Security")) != NULL);
    say_e("this PC", (h = RegisterEventSourceW(L".", L"pdtest")) != NULL);
    say_e("close", DeregisterEventSource(h));
}
T(RegisterEventSourceA) {
    HANDLE h;
    say_e("own name", (h = RegisterEventSourceA(NULL, "pdtest")) != NULL);
    say_e("close", DeregisterEventSource(h));
    say_e("empty", (h = RegisterEventSourceA(NULL, "")) != NULL);
    DeregisterEventSource(h);
}
T(OpenEventLogW) {
    HANDLE h;
    say_e("log", (h = OpenEventLogW(NULL, L"System")) != NULL);
    say_e("close", CloseEventLog(h));
    say_e("this PC", (h = OpenEventLogW(L".", L"System")) != NULL);
    say_e("close", CloseEventLog(h));
    say_e("no log", (h = OpenEventLogW(NULL, NULL)) != NULL);
    say_e("no right", (h = OpenEventLogW(NULL, L"Security")) != NULL);
    say_e("the key beside the logs", (h = OpenEventLogW(NULL, L"Parameters")) != NULL);
    CloseEventLog(h);
    say_e("no such log", (h = OpenEventLogW(NULL, L"pdtest-none")) != NULL);
    CloseEventLog(h);
}
T(OpenEventLogA) {
    HANDLE h;
    say_e("this PC", (h = OpenEventLogA(".", "Application")) != NULL);
    say_e("close", CloseEventLog(h));
}
T(DeregisterEventSource) {
    HANDLE h = RegisterEventSourceW(NULL, L"pdtest");
    say_e("close", DeregisterEventSource(h));
    say_e("nothing", DeregisterEventSource(NULL));
}
T(ReportEventW) {
    const WCHAR *t[] = {L"text"};
    say_e("no log", ReportEventW(NULL, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, t, NULL));
}
T(ReportEventA) {
    const char *t[] = {"text"};
    say_e("no log", ReportEventA(NULL, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 1, 0, t, NULL));
}
