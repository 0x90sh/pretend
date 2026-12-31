/* Installs a driver, either as a service or as a program run by an administrator. Expected errors:
   1063 not started as a service, 577 unsigned driver, 1056 already running, 1062 not running. */
#include <initguid.h>
#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

static SERVICE_STATUS_HANDLE Me;
static int Service;
static void say(const char *format, ...)
{
    char t[400];
    va_list l;
    va_start(l, format);
    vsnprintf(t, sizeof t, format, l);
    va_end(l);
    if (Service) {
        FILE *log = fopen("C:\\svc.log", "a");
        if (log) {
            fprintf(log, "%s\n", t);
            fclose(log);
        }
    } else
        printf("%s\n", t);
}
static DWORD start(SC_HANDLE all, const wchar_t *name, const wchar_t *file, SC_HANDLE *s)
{
    *s = CreateServiceW(all, name, name, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, file, 0, 0, 0, 0, 0);
    if (!*s)
        return GetLastError() + 100000;
    return StartServiceW(*s, 0, 0) ? 0 : GetLastError();
}
static void work(void)
{
    SC_HANDLE all = OpenSCManagerW(0, 0, SC_MANAGER_ALL_ACCESS), bad, hashed, good;
    SERVICE_STATUS st = { 0 };
    DWORD e, n = 0;
    BYTE in[3] = { 1, 2, 255 }, out[8] = { 0 };
    HANDLE h;
    if (!all) {
        say("no manager %lu", GetLastError());
        return;
    }
    say("without a signature %lu", start(all, L"PdPlain", L"\\??\\C:\\plain.sys", &bad));
    say("with a hash only %lu", start(all, L"PdHashed", L"\\??\\C:\\hashed.sys", &hashed));
    say("with one %lu", start(all, L"PdSigned", L"\\??\\C:\\signed.sys", &good));
    say("again %lu", StartServiceW(good, 0, 0) ? 0 : GetLastError());
    QueryServiceStatus(good, &st);
    say("state %lu, kind %lu", st.dwCurrentState, st.dwServiceType);
    h = CreateFileW(L"\\\\.\\PdHello", GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    say("device %d", h != INVALID_HANDLE_VALUE);
    e = DeviceIoControl(h, 0x222004, in, 3, out, 8, &n, 0) ? 0 : GetLastError();
    say("request %lu, %lu bytes: %02x %02x %02x", e, n, out[0], out[1], out[2]);
    CloseHandle(h);
    e = ControlService(good, SERVICE_CONTROL_STOP, &st) ? 0 : GetLastError();
    say("stop %lu, state %lu", e, st.dwCurrentState);
    say("stop again %lu", ControlService(good, SERVICE_CONTROL_STOP, &st) ? 0 : GetLastError());
    say("away %d %d %d", DeleteService(good), DeleteService(bad), DeleteService(hashed));
}
static HANDLE Heard;
static DWORD WINAPI control(DWORD c, DWORD kind, void *data, void *context)
{
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOPPED };
    if (c == SERVICE_CONTROL_STOP)
        SetServiceStatus(Me, &st);
    if (c == SERVICE_CONTROL_POWEREVENT && kind == PBT_POWERSETTINGCHANGE) {
        POWERBROADCAST_SETTING *p = data;
        say("power %d, %lu bytes: %lu, context %d", IsEqualGUID(&p->PowerSetting, &GUID_MONITOR_POWER_ON), p->DataLength, *(DWORD *)p->Data, context == &Heard);
        SetEvent(Heard);
    }
    return NO_ERROR;
}
static void power(void)
{
    HPOWERNOTIFY p = RegisterPowerSettingNotification(Me, &GUID_MONITOR_POWER_ON, DEVICE_NOTIFY_SERVICE_HANDLE);
    DWORD e = GetLastError();
    say("registered %lu", p ? 0 : e);
    say("heard %d", WaitForSingleObject(Heard, 5000) == WAIT_OBJECT_0);
    say("no more %d", UnregisterPowerSettingNotification(p));
}
static void WINAPI begins(DWORD n, LPWSTR *args)
{
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_POWEREVENT };
    char who[64] = "?";
    DWORD len = sizeof who, session = 99;
    Service = 1;
    Heard = CreateEventW(0, TRUE, FALSE, 0);
    Me = RegisterServiceCtrlHandlerExW(args[0], control, &Heard);
    SetServiceStatus(Me, &st);
    GetUserNameA(who, &len);
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    say("service %ls, %lu words, %s in session %lu", args[0], n, who, session);
    power();
    work();
    st.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(Me, &st);
}
int main(void)
{
    SERVICE_TABLE_ENTRYW t[] = { { L"", begins }, { 0, 0 } };
    if (StartServiceCtrlDispatcherW(t))
        return 0;
    say("no service %lu", GetLastError());
    work();
    return 0;
}
