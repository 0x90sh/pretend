// libs: ole32 oleaut32 uuid user32 advapi32
// link: /subsystem:windows /entry:mainCRTStartup
// outside
#define COBJMACROS
#include "tools/comthing.h"

static HRESULT ask0(IDispatch *d, LPOLESTR name, VARIANT *v) { return ask(d, name, 0, 0, v); }
static void words(IDispatch *d, LPOLESTR name) {
    VARIANT v;
    HRESULT h = ask0(d, name, &v);
    printf("  %ls: %lx %ls\n", name, h, h ? L"" : V_BSTR(&v));
    VariantClear(&v);
}
static void usual(void) {
    VARIANT v, a[2];
    begin("x", 0);
    IDispatch *d = create("first");
    if (!d) { finish(); return; }
    V_VT(a) = V_VT(a + 1) = VT_I4;
    V_I4(a) = 3, V_I4(a + 1) = 4;
    HRESULT h = ask(d, L"Add", 2, a, &v);
    printf("  add: %lx %ld\n", h, V_I4(&v));
    words(d, L"Line");
    words(d, L"Folder");
    words(d, L"Start");
    V_I4(a) = 10000;
    h = ask(d, L"Long", 1, a, &v);
    printf("  long: %lx %u %.5ls\n", h, SysStringLen(V_BSTR(&v)), V_BSTR(&v));
    V_VT(a) = VT_DISPATCH;
    V_DISPATCH(a) = thing();
    h = ask(d, L"Call", 1, a, &v);
    printf("  call back: %lx %ld\n", h, V_I4(&v));
    IDispatch_Release(V_DISPATCH(a));
    h = ask0(d, L"Nothing", &v);
    printf("  no such function: %lx\n", h);
    IUnknown *u = 0;
    printf("  another interface: %lx\n", IDispatch_QueryInterface(d, &IID_IPersist, (void **)&u));
    DWORD p = pid_of(d);
    printf("  its own process: %d\n", p != GetCurrentProcessId());
    IDispatch *e = create("second");
    if (e) printf("  the same process: %d\n", pid_of(e) == p);
    HANDLE hp = opened(p);
    IDispatch_Release(d);
    printf("  one left, still there: %d\n", WaitForSingleObject(hp, 200) == WAIT_TIMEOUT);
    if (e) IDispatch_Release(e);
    over(hp);
    d = create("after the end");
    if (d) {
        printf("  a new process: %d\n", pid_of(d) != p);
        hp = opened(pid_of(d));
        IDispatch_Release(d);
        over(hp);
    }
    finish();
}
static void one_use(void) {
    begin("1", 0);
    IDispatch *d = create("for one use"), *e = create("for one use again");
    if (d && e) {
        DWORD p = pid_of(d), q = pid_of(e);
        HANDLE hp = opened(p), hq = opened(q);
        printf("  two processes: %d\n", p != q);
        IDispatch_Release(d);
        over(hp);
        IDispatch_Release(e);
        over(hq);
    }
    finish();
}
static void suspended(void) {
    begin("s", 0);
    ULONGLONG t = GetTickCount64();
    IDispatch *d = create("suspended");
    t = GetTickCount64() - t;
    printf("  waited: %d\n", t >= 700 && t < 20000);
    if (d) {
        HANDLE hp = opened(pid_of(d));
        IDispatch_Release(d);
        over(hp);
    }
    finish();
}
static void factory_first(void) {
    begin("m", 0);
    IClassFactory *f = 0;
    IDispatch *d = 0;
    IUnknown *u = 0;
    printf("factory: %lx\n", CoGetClassObject(&CLASS, CLSCTX_LOCAL_SERVER, 0, &IID_IClassFactory, (void **)&f));
    if (f) {
        printf("  lock: %lx\n", IClassFactory_LockServer(f, 1));
        printf("  new: %lx\n", IClassFactory_CreateInstance(f, 0, &IID_IDispatch, (void **)&d));
        printf("  another interface: %lx\n", IClassFactory_CreateInstance(f, 0, &IID_IPersist, (void **)&u));
        HANDLE hp = opened(d ? pid_of(d) : 0);
        if (d) IDispatch_Release(d);
        printf("  locked, still there: %d\n", WaitForSingleObject(hp, 200) == WAIT_TIMEOUT);
        printf("  unlock: %lx\n", IClassFactory_LockServer(f, 0));
        IClassFactory_Release(f);
        over(hp);
    }
    finish();
}
static void dies(void) {
    VARIANT v;
    begin("x", 0);
    IDispatch *d = create("dies in a call");
    if (d) {
        DWORD p = pid_of(d);
        printf("  die: %lx\n", ask0(d, L"Die", &v));
        printf("  after that: %lx\n", ask0(d, L"Pid", &v));
        printf("  release: %lu\n", IDispatch_Release(d));
        d = create("again");
        if (d) {
            printf("  a new process: %d\n", pid_of(d) != p);
            HANDLE hp = opened(pid_of(d));
            IDispatch_Release(d);
            over(hp);
        }
    }
    finish();
}
static void two_clients(void) {
    begin("x", 0);
    IDispatch *d = create("for two clients");
    if (d) {
        char more[40];
        DWORD p = pid_of(d);
        HANDLE hp = opened(p);
        sprintf(more, "%lu", p);
            run_self("client", more);
        printf("  the other one is gone, still there: %d\n", WaitForSingleObject(hp, 200) == WAIT_TIMEOUT);
        printf("  and answers: %d\n", pid_of(d) == p);
        IDispatch_Release(d);
        over(hp);
    }
    finish();
}
static void refuses(void) {
    IUnknown *u = 0;
    begin("f", 0);
    IDispatch *d = create("makes nothing");
    if (d) IDispatch_Release(d);
    finish();
    begin("x", 0);
    printf("not this interface: %lx\n", CoCreateInstance(&CLASS, 0, CLSCTX_LOCAL_SERVER, &IID_IPersist, (void **)&u));
    MULTI_QI all[2] = {{&IID_IPersist}, {&IID_IDispatch}};
    printf("one of two: %lx", CoCreateInstanceEx(&CLASS, 0, CLSCTX_LOCAL_SERVER, 0, 2, all));
    printf(" %lx %lx\n", all[0].hr, all[1].hr);
    if (all[1].pItf) {
        HANDLE hp = opened(pid_of((IDispatch *)all[1].pItf));
        IUnknown_Release(all[1].pItf);
        over(hp);
    }
    finish();
}
static void used(IDispatch *d) {
    if (d) {
        HANDLE hp = opened(pid_of(d));
        words(d, L"Line");
        IDispatch_Release(d);
        over(hp);
    }
    finish();
}
static void wrong(void) {
    CLSID keep;
    begin("x", "C:\\pd-test\\nothing.exe");
    create("no such program");
    finish();
    begin("x", "C:\\Windows\\win.ini");
    create("no program at all");
    finish();
    begin("d", 0);
    create("dies when it should make one");
    finish();
    keep = CLASS;
    CoCreateGuid(&CLASS);
    create("no such class");
    CLASS = keep;
    static const char *lines[] = {"\"%s\" srv x %ls", "\"some words\" srv x %ls"};
    for (int i = 0; i < 2; i++) {
        char line[MAX_PATH + 100];
        begin("x", 0);
        set(SERVER, "ServerExecutable", EXE);
        if (i) sprintf(line, lines[1], CLASS_TEXT);
        else sprintf(line, lines[0], EXE, CLASS_TEXT);
        set(SERVER, "", line);
        used(create(i ? "named apart, only words in the line" : "named apart"));
    }
    begin("x", 0);
    set(SERVER, "ServerExecutable", "C:\\pd-test\\nothing.exe");
    used(create("named apart, but not there"));
    for (int i = 0; i < 2; i++) {
        char line[MAX_PATH + 100];
        HKEY k;
        begin("x", 0);
        sprintf(line, "\"%s\" srv x %ls %%SystemRoot%% %%PD_TEST_COM%%", EXE, CLASS_TEXT);
        RegOpenKeyExA(HKEY_CURRENT_USER, SERVER, 0, KEY_SET_VALUE, &k);
        RegSetValueExA(k, "", 0, i ? REG_EXPAND_SZ : REG_SZ, (const BYTE *)line, (DWORD)strlen(line) + 1);
        RegCloseKey(k);
        used(create(i ? "variables to fill in" : "variables in a plain text"));
    }
}
static void by_hand(void) {
    begin("x", 0);
    HANDLE ready = CreateEventA(0, 1, 0, "pd-test-com-ready");
    char more[100];
    PROCESS_INFORMATION pi;
    sprintf(more, "x %ls", CLASS_TEXT);
    start_self("srv", more, &pi);
    WaitForSingleObject(ready, 20000);
    IDispatch *d = create("was there before");
    if (d) {
        printf("  the one that was there: %d\n", pid_of(d) == pi.dwProcessId);
        IDispatch_Release(d);
        over(pi.hProcess);
    }
    CloseHandle(ready);
    finish();
}
static void running(void) {
    IRunningObjectTable *rot = 0;
    IMoniker *mk = 0;
    IUnknown *u = 0;
    begin("r", 0);
    IDispatch *d = create("puts itself into the table");
    if (d) {
        DWORD p = pid_of(d);
        HANDLE hp = opened(p);
        GetRunningObjectTable(0, &rot);
        CreateItemMoniker(L"!", CLASS_TEXT, &mk);
        printf("  running: %lx\n", IRunningObjectTable_IsRunning(rot, mk));
        HRESULT h = IRunningObjectTable_GetObject(rot, mk, &u);
        printf("  get: %lx\n", h);
        if (!h) {
            IDispatch *e = 0;
            printf("  as IDispatch: %lx\n", IUnknown_QueryInterface(u, &IID_IDispatch, (void **)&e));
            if (e) printf("  of the server: %d\n", pid_of(e) == p), IDispatch_Release(e);
            IUnknown_Release(u);
        }
        IMoniker_Release(mk);
        IDispatch_Release(d);
        over(hp);
        IRunningObjectTable_Release(rot);
    }
    finish();
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    GetModuleFileNameA(0, EXE, MAX_PATH);
    if (argc > 3 && !strcmp(argv[1], "srv")) return server(argv[2], argv[3]);
    if (argc > 2 && !strcmp(argv[1], "watch")) return watch(argv[2]);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    if (argc > 3 && !strcmp(argv[1], "client")) {
        named_class(argv[2]);
        IDispatch *d = create("  the other client");
        if (d) printf("  has the same server: %d\n", pid_of(d) == (DWORD)atoi(argv[3])), IDispatch_Release(d);
        CoUninitialize();
        return 0;
    }
    sweep();
    watched();
    SetEnvironmentVariableA("PD_TEST_COM", "of the client");
    usual();
    one_use();
    suspended();
    factory_first();
    dies();
    two_clients();
    refuses();
    wrong();
    by_hand();
    running();
    CoUninitialize();
    printf("nothing left: %d\n", !sweep());
    return 0;
}
