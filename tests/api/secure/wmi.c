// libs: ole32 oleaut32 wbemuuid advapi32
#define COBJMACROS
#include "../api.h"
#include <wbemidl.h>

static IWbemServices *space(const wchar_t *name) {
    IWbemLocator *l;
    IWbemServices *s = NULL;
    BSTR n = SysAllocString(name);
    HRESULT r = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(r)) say("no COM %lx", r);
    r = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&l);
    if (r) return say("no locator %lx", r), NULL;
    r = IWbemLocator_ConnectServer(l, n, NULL, NULL, NULL, 0, NULL, NULL, &s);
    if (r) say("no connection %lx", r);
    else CoSetProxyBlanket((IUnknown *)s, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    IWbemLocator_Release(l);
    SysFreeString(n);
    return s;
}
static BSTR text(const wchar_t *t) { return t ? SysAllocString(t) : NULL; }

typedef struct {
    IWbemObjectSink sink;
    LONG refs, calls, objects, progress, error;
    HRESULT status;
    wchar_t class[80];
    HANDLE done, some;
} Sink;
static HRESULT STDMETHODCALLTYPE as(IWbemObjectSink *s, REFIID i, void **o) {
    *o = IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IWbemObjectSink) ? s : NULL;
    if (*o) IWbemObjectSink_AddRef(s);
    return *o ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IWbemObjectSink *s) { return InterlockedIncrement(&((Sink *)s)->refs); }
static ULONG STDMETHODCALLTYPE release(IWbemObjectSink *s) { return InterlockedDecrement(&((Sink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE indicate(IWbemObjectSink *s, long n, IWbemClassObject **o) {
    Sink *x = (Sink *)s;
    x->calls++, x->objects += n;
    VARIANT v;
    if (n && !x->class[0] && !IWbemClassObject_Get(o[0], L"__CLASS", 0, &v, NULL, NULL) && v.vt == VT_BSTR) wcsncpy(x->class, v.bstrVal, 79), VariantClear(&v);
    SetEvent(x->some);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE status(IWbemObjectSink *s, long flags, HRESULT r, BSTR t, IWbemClassObject *o) {
    Sink *x = (Sink *)s;
    if (flags == WBEM_STATUS_COMPLETE) x->status = r, x->error = o != NULL, SetEvent(x->done);
    else x->progress++;
    return S_OK;
}
static IWbemObjectSinkVtbl table = {as, add, release, indicate, status};
static void fresh(Sink *x) {
    memset(x, 0, sizeof *x);
    x->sink.lpVtbl = &table, x->refs = 1, x->status = 0x77;
    x->done = CreateEventW(NULL, 0, 0, NULL), x->some = CreateEventW(NULL, 0, 0, NULL);
}
static void over(const char *what, Sink *x, HRESULT r) {
    if (r) return say("%s: at once %lx", what, r);
    DWORD w = WaitForSingleObject(x->done, 20000);
    say("%s: %s, status %lx%s, %s, class %ls", what, w ? "no end" : "done", x->status, x->error ? " with an object" : "", x->objects > 1 ? "objects" : x->objects ? "one object" : "nothing", x->class);
}

T(IWbemServices_ExecQueryAsync) {
    IWbemServices *s = space(L"root\\cimv2");
    static const wchar_t *q[] = {L"SELECT Year, Month FROM Win32_LocalTime", L"SELECT Name FROM Win32_Process", L"SELECT * FROM Win32_Process WHERE ProcessId=3", L"SELECT nonsense", L"SELECT * FROM Win32_None"};
    if (!s) return;
    for (int i = 0; i < 6; i++) {
        Sink x;
        char n[20];
        fresh(&x);
        sprintf(n, "query %d", i);
        over(n, &x, IWbemServices_ExecQueryAsync(s, text(i == 5 ? L"SQL" : L"WQL"), text(q[i % 5]), WBEM_FLAG_BIDIRECTIONAL, NULL, &x.sink));
        if (i == 0) say("%ld calls, %ld times progress", x.calls, x.progress);
    }
    say("no sink: %lx", IWbemServices_ExecQueryAsync(s, text(L"WQL"), text(q[0]), 0, NULL, NULL));
    Sink x;
    fresh(&x);
    over("no query", &x, IWbemServices_ExecQueryAsync(s, text(L"WQL"), NULL, 0, NULL, &x.sink));
    IWbemServices_Release(s);
}
T(IWbemServices_GetObjectAsync) {
    IWbemServices *s = space(L"root\\cimv2");
    static const wchar_t *q[] = {L"Win32_LocalTime=@", L"Win32_OperatingSystem", L"Win32_None", L"Win32_Process.Handle=\"3\"", L"Win32_Process.", L""};
    if (!s) return;
    for (int i = 0; i < 6; i++) {
        Sink x;
        char n[20];
        fresh(&x);
        sprintf(n, "path %d", i);
        over(n, &x, IWbemServices_GetObjectAsync(s, text(q[i]), 0, NULL, &x.sink));
    }
    IWbemServices_Release(s);
}
T(IWbemServices_CreateInstanceEnumAsync) {
    IWbemServices *s = space(L"root\\cimv2");
    Sink x;
    if (!s) return;
    fresh(&x);
    over("services", &x, IWbemServices_CreateInstanceEnumAsync(s, text(L"Win32_Service"), 0, NULL, &x.sink));
    fresh(&x);
    over("unknown", &x, IWbemServices_CreateInstanceEnumAsync(s, text(L"Win32_None"), 0, NULL, &x.sink));
    IWbemServices_Release(s);
}
T(IWbemServices_CreateClassEnumAsync) {
    IWbemServices *s = space(L"root\\default");
    Sink x;
    if (!s) return;
    fresh(&x);
    over("below", &x, IWbemServices_CreateClassEnumAsync(s, text(L"__EventConsumer"), WBEM_FLAG_SHALLOW, NULL, &x.sink));
    fresh(&x);
    over("unknown", &x, IWbemServices_CreateClassEnumAsync(s, text(L"Win32_None"), 0, NULL, &x.sink));
    IWbemServices_Release(s);
}
T(IWbemServices_ExecMethodAsync) {
    IWbemServices *s = space(L"root\\default");
    IWbemClassObject *c = NULL, *in = NULL, *args = NULL;
    Sink x;
    VARIANT v;
    if (!s) return;
    IWbemServices_GetObject(s, text(L"StdRegProv"), 0, NULL, &c, NULL);
    if (!c) return say("no class");
    IWbemClassObject_GetMethod(c, L"GetStringValue", 0, &in, NULL);
    IWbemClassObject_SpawnInstance(in, 0, &args);
    v.vt = VT_BSTR, v.bstrVal = text(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), IWbemClassObject_Put(args, L"sSubKeyName", 0, &v, 0);
    v.bstrVal = text(L"SystemRoot"), IWbemClassObject_Put(args, L"sValueName", 0, &v, 0);
    fresh(&x);
    over("a value", &x, IWbemServices_ExecMethodAsync(s, text(L"StdRegProv"), text(L"GetStringValue"), 0, NULL, args, &x.sink));
    fresh(&x);
    over("no such method", &x, IWbemServices_ExecMethodAsync(s, text(L"StdRegProv"), text(L"None"), 0, NULL, args, &x.sink));
    fresh(&x);
    over("no such object", &x, IWbemServices_ExecMethodAsync(s, text(L"None"), text(L"None"), 0, NULL, NULL, &x.sink));
    IWbemServices_Release(s);
}
T(IWbemServices_ExecNotificationQueryAsync) {
    IWbemServices *s = space(L"root\\cimv2");
    Sink x;
    if (!s) return;
    fresh(&x);
    HRESULT r = IWbemServices_ExecNotificationQueryAsync(s, text(L"WQL"), text(L"SELECT * FROM __InstanceModificationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_LocalTime'"), 0, NULL, &x.sink);
    say("ask: %lx", r);
    if (!r) {
        say("an event: %lx", WaitForSingleObject(x.some, 15000));
        say("another: %lx", WaitForSingleObject(x.some, 15000));
        say("cancel: %lx", IWbemServices_CancelAsyncCall(s, &x.sink));
        over("events", &x, 0);
        x.calls = 0;
        Sleep(2500);
        say("more after that: %s", x.calls ? "yes" : "no");
        say("held: %ld", x.refs);
    }
    fresh(&x);
    over("no WITHIN", &x, IWbemServices_ExecNotificationQueryAsync(s, text(L"WQL"), text(L"SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'Win32_Process'"), 0, NULL, &x.sink));
    fresh(&x);
    over("nonsense", &x, IWbemServices_ExecNotificationQueryAsync(s, text(L"WQL"), text(L"nonsense"), 0, NULL, &x.sink));
    fresh(&x);
    say("nothing to cancel: %lx", IWbemServices_CancelAsyncCall(s, &x.sink));
    IWbemServices_Release(s);
}
T(IUnsecuredApartment_CreateObjectStub) {
    IWbemServices *s = space(L"root\\cimv2");
    IUnsecuredApartment *a = NULL;
    IUnknown *stub = NULL;
    IWbemObjectSink *to = NULL;
    Sink x;
    if (!s) return;
    fresh(&x);
    say("create: %lx", CoCreateInstance(&CLSID_UnsecuredApartment, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnsecuredApartment, (void **)&a));
    if (!a) return;
    say("stub: %lx", IUnsecuredApartment_CreateObjectStub(a, (IUnknown *)&x.sink, &stub));
    if (!stub) return;
    say("as a sink: %lx", IUnknown_QueryInterface(stub, &IID_IWbemObjectSink, (void **)&to));
    over("query", &x, IWbemServices_ExecQueryAsync(s, text(L"WQL"), text(L"SELECT Year FROM Win32_LocalTime"), 0, NULL, to));
    fresh(&x);
    say("events: %lx", IWbemServices_ExecNotificationQueryAsync(s, text(L"WQL"), text(L"SELECT * FROM __InstanceModificationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_LocalTime'"), 0, NULL, to));
    say("an event: %lx", WaitForSingleObject(x.some, 15000));
    say("cancel: %lx", IWbemServices_CancelAsyncCall(s, to));
    over("events", &x, 0);
    IWbemObjectSink_Release(to), IUnknown_Release(stub), IUnsecuredApartment_Release(a), IWbemServices_Release(s);
}

static void class(IWbemServices *s, const wchar_t *name, int objects) {
    IWbemClassObject *c = NULL, *o = NULL;
    IEnumWbemClassObject *e = NULL;
    ULONG n = 0;
    BSTR p;
    CIMTYPE t;
    HRESULT r = IWbemServices_GetObject(s, text(name), 0, NULL, &c, NULL);
    say("%ls: %lx", name, r);
    if (r) return;
    IWbemClassObject_BeginEnumeration(c, WBEM_FLAG_NONSYSTEM_ONLY);
    char line[4096] = "";
    int k = 0;
    while (!IWbemClassObject_Next(c, 0, &p, NULL, &t, NULL)) k += snprintf(line + k, sizeof line - k, "%ls:%lx ", p, t);
    say("%s", line);
    IWbemClassObject_Release(c);
    if (!objects) return;
    r = IWbemServices_CreateInstanceEnum(s, text(name), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &e);
    if (!r) r = IEnumWbemClassObject_Next(e, 20000, 1, &o, &n);
    say("first object: %lx", r);
    if (!r && objects > 1) {
        VARIANT v;
        IWbemClassObject_BeginEnumeration(o, WBEM_FLAG_NONSYSTEM_ONLY);
        for (k = 0; !IWbemClassObject_Next(o, 0, &p, &v, &t, NULL); VariantClear(&v)) k += snprintf(line + k, sizeof line - k, "%ls=%s ", p, v.vt == VT_NULL ? "-" : v.vt == VT_BSTR && !*v.bstrVal ? "empty" : "x");
        say("%s", line);
    }
    if (o) IWbemClassObject_Release(o);
    if (e) IEnumWbemClassObject_Release(e);
}
T(Win32_ComputerSystem) {
    IWbemServices *s = space(L"root\\cimv2");
    static const wchar_t *all[] = {L"Win32_ComputerSystem", L"Win32_ComputerSystemProduct", L"Win32_OperatingSystem", L"Win32_BaseBoard", L"Win32_BIOS", L"Win32_SystemEnclosure"};
    for (int i = 0; s && i < 6; i++) class(s, all[i], 1);
}
T(Win32_DiskDrive) {
    IWbemServices *s = space(L"root\\cimv2");
    static const wchar_t *all[] = {L"Win32_DiskDrive", L"Win32_DiskPartition", L"Win32_LogicalDisk", L"Win32_Volume", L"Win32_PhysicalMedia", L"Win32_IDEController", L"Win32_SCSIController"};
    for (int i = 0; s && i < 7; i++) class(s, all[i], i < 5);
}
T(Win32_Processor) {
    IWbemServices *s = space(L"root\\cimv2");
    static const wchar_t *all[] = {L"Win32_Processor", L"Win32_CacheMemory", L"Win32_PhysicalMemory", L"Win32_PhysicalMemoryArray", L"Win32_VideoController", L"Win32_DesktopMonitor", L"Win32_SoundDevice",
        L"Win32_NetworkAdapter", L"Win32_NetworkAdapterConfiguration", L"Win32_USBController", L"Win32_USBHub", L"Win32_Keyboard", L"Win32_PointingDevice", L"Win32_PnPEntity", L"Win32_SerialPort", L"Win32_ParallelPort"};
    for (int i = 0; s && i < 16; i++) class(s, all[i], i < 5 || i == 7 || i == 8 || i == 13);
}
T(Win32_Fan) {
    IWbemServices *s = space(L"root\\cimv2");
    static const wchar_t *all[] = {L"Win32_Fan", L"Win32_TemperatureProbe", L"Win32_VoltageProbe", L"Win32_CurrentProbe", L"Win32_HeatPipe", L"Win32_Refrigeration", L"CIM_Fan", L"CIM_Sensor", L"CIM_TemperatureSensor", L"CIM_VoltageSensor",
        L"CIM_NumericSensor", L"CIM_Slot", L"Win32_Battery", L"Win32_PortableBattery", L"Win32_PortConnector", L"Win32_SystemSlot", L"Win32_OnBoardDevice", L"Win32_SMBIOSMemory", L"Win32_MemoryDevice", L"Win32_MemoryArray", L"Win32_DMAChannel", L"Win32_IRQResource"};
    for (int i = 0; s && i < 22; i++) class(s, all[i], 0);
}
T(Win32_Product) {
    IWbemServices *s = space(L"root\\cimv2");
    // querying Win32_Product makes the installer verify every product
    static const wchar_t *all[] = {L"Win32_Product", L"Win32_InstalledWin32Program", L"Win32_QuickFixEngineering", L"Win32_UserAccount", L"Win32_Group", L"Win32_LogonSession", L"Win32_LoggedOnUser", L"Win32_StartupCommand", L"Win32_Environment", L"Win32_NTLogEvent",
        L"Win32_NTEventlogFile", L"Win32_ScheduledJob", L"Win32_Share", L"Win32_TimeZone", L"Win32_LocalTime", L"Win32_Service", L"Win32_SystemDriver", L"Win32_Process", L"Win32_Thread", L"Win32_Registry", L"Win32_BootConfiguration", L"Win32_PageFileUsage",
        L"Win32_Desktop", L"Win32_Printer", L"Win32_NetworkClient", L"Win32_NetworkLoginProfile", L"Win32_UserProfile", L"Win32_ReliabilityRecords", L"Win32_WinSAT", L"Win32_ShadowCopy", L"Win32_OptionalFeature", L"CIM_DataFile", L"Win32_Directory"};
    for (int i = 0; s && i < 33; i++) class(s, all[i], 0);
}
T(MSAcpi_ThermalZoneTemperature) {
    IWbemServices *s = space(L"root\\wmi");
    static const wchar_t *all[] = {L"MSAcpi_ThermalZoneTemperature", L"MSStorageDriver_FailurePredictStatus", L"MSStorageDriver_ATAPISmartData", L"WmiMonitorID", L"WmiMonitorBasicDisplayParams", L"WmiMonitorBrightness", L"BatteryStatus", L"BatteryFullChargedCapacity", L"MSNdis_PhysicalMediumType"};
    for (int i = 0; s && i < 9; i++) class(s, all[i], 0);
}
T(AntiVirusProduct) {
    IWbemServices *s = space(L"root\\SecurityCenter2");
    static const wchar_t *all[] = {L"AntiVirusProduct", L"FirewallProduct", L"AntiSpywareProduct"};
    for (int i = 0; s && i < 3; i++) class(s, all[i], i == 0);
}
