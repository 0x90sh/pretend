// libs: ole32 oleaut32 uuid user32 advapi32
// link: /subsystem:windows /entry:mainCRTStartup
// elevated
// says: service 1
// says: first: 0
// says:   add: 0 7
// says:   runs: 4
// says:   as the system: 1
// says:   with the words: one two
// says: second: 0
// says:   the same process: 1
// says:   stopped: 1
// says: a service that is not there: 80070424
// says: over 1
#define COBJMACROS
#include "tools/comthing.h"

#define WHO "pdtestcom"
static SERVICE_STATUS_HANDLE status;
static HANDLE over_now;
static WCHAR given[200];

static void say(DWORD state) {
    SERVICE_STATUS s = {SERVICE_WIN32_OWN_PROCESS, state, state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0};
    SetServiceStatus(status, &s);
}
static void WINAPI control(DWORD what) { if (what == SERVICE_CONTROL_STOP) say(SERVICE_STOP_PENDING), SetEvent(over_now); }

static HRESULT STDMETHODCALLTYPE s_invoke(IDispatch *t, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) {
    if (id == 2) {
        WCHAR b[300], user[100] = L"";
        DWORD n = 100;
        GetUserNameW(user, &n);
        swprintf(b, 300, L"%ls|%ls", user, given);
        VariantInit(v);
        V_VT(v) = VT_BSTR, V_BSTR(v) = SysAllocString(b);
        return S_OK;
    }
    return t_invoke(t, id, r, l, f, p, v, e, a);
}
static void WINAPI service(DWORD n, LPWSTR *args) {
    DWORD cookie = 0;
    status = RegisterServiceCtrlHandlerA(WHO, control);
    over_now = CreateEventA(0, 1, 0, 0);
    for (DWORD i = 1; i < n; i++) wcscat(given, i > 1 ? L" " : L""), wcscat(given, args[i]);
    say(SERVICE_START_PENDING);
    CoInitializeEx(0, COINIT_MULTITHREADED);
    t_table.Invoke = s_invoke;
    CoRegisterClassObject(&CLASS, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    say(SERVICE_RUNNING);
    WaitForSingleObject(over_now, INFINITE);
    CoRevokeClassObject(cookie);
    CoUninitialize();
    say(SERVICE_STOPPED);
}
static void put(const char *key, const char *name, const char *v) {
    HKEY k;
    RegCreateKeyExA(HKEY_LOCAL_MACHINE, key, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    RegSetValueExA(k, name, 0, REG_SZ, (const BYTE *)v, (DWORD)strlen(v) + 1);
    RegCloseKey(k);
}

int main(int argc, char **argv) {
    char line[MAX_PATH + 100], app[200], id[60];
    setvbuf(stdout, 0, _IONBF, 0);
    GetModuleFileNameA(0, EXE, MAX_PATH);
    if (argc > 2 && !strcmp(argv[1], "svc")) {
        named_class(argv[2]);
        SERVICE_TABLE_ENTRYW t[] = {{L"" WHO, service}, {0, 0}};
        StartServiceCtrlDispatcherW(t);
        return 0;
    }
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    CLSID c;
    CoCreateGuid(&c);
    class_is(&c);
    sprintf(id, "%ls", CLASS_TEXT);
    sprintf(line, "\"%s\" svc %s", EXE, id);
    SC_HANDLE all = OpenSCManagerA(0, 0, SC_MANAGER_ALL_ACCESS);
    SC_HANDLE s = CreateServiceA(all, WHO, WHO, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, line, 0, 0, 0, 0, 0);
    printf("service %d\n", s != 0);
    sprintf(app, "Software\\Classes\\AppID\\%s", id);
    put(KEY, "", NAME);
    put(KEY, "AppID", id);
    put(app, "LocalService", WHO);
    put(app, "ServiceParameters", "one two");
    IDispatch *d = create("first");
    if (d) {
        VARIANT v, a[2];
        SERVICE_STATUS now;
        V_VT(a) = V_VT(a + 1) = VT_I4, V_I4(a) = 3, V_I4(a + 1) = 4;
        HRESULT h = ask(d, L"Add", 2, a, &v);
        printf("  add: %lx %ld\n", h, V_I4(&v));
        QueryServiceStatus(s, &now);
        printf("  runs: %lu\n", now.dwCurrentState);
        if (!ask(d, L"Line", 0, 0, &v)) {
            WCHAR *more = wcschr(V_BSTR(&v), '|');
            *more++ = 0;
            printf("  as the system: %d\n  with the words: %ls\n", !_wcsicmp(V_BSTR(&v), L"SYSTEM"), more);
        }
        IDispatch *e = create("second");
        if (e) printf("  the same process: %d\n", pid_of(e) == pid_of(d)), IDispatch_Release(e);
        IDispatch_Release(d);
        printf("  stopped: %d\n", ControlService(s, SERVICE_CONTROL_STOP, &now));
    }
    put(app, "LocalService", "pd-no-such-service");
    CoCreateGuid(&c);
    char old[200];
    strcpy(old, KEY);
    class_is(&c);
    put(KEY, "AppID", id);
    create("a service that is not there");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, KEY);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, old);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, app);
    printf("over %d\n", DeleteService(s));
    CoUninitialize();
    return 0;
}
