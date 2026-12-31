// link: /subsystem:windows /entry:mainCRTStartup
// libs: ole32 oleaut32 uuid user32 advapi32
// An out-of-process COM server and its client, to observe a real Windows: comprobe
// one|try|die|factory|leave MODE. Every process logs its ALPC messages to %TEMP%\pd-com, including
// names of the local machine.
#define COBJMACROS
#include "alpclog.h"
#include <objbase.h>
#include <oleauto.h>

static const char *mode = "";
static CLSID CLASS = {0x7b1f3c52, 0x9d04, 0x4e6a, {0xa3, 0x5d, 0x21, 0x8c, 0x6f, 0x70, 0xe4, 0x91}};
static const CLSID OTHER = {0x7b1f3c53, 0x9d04, 0x4e6a, {0xa3, 0x5d, 0x21, 0x8c, 0x6f, 0x70, 0xe4, 0x91}};
static char KEY[200], SERVER[200];
static void by_mode(void) {
    CLASS.Data2 = 0;
    for (const char *p = mode; *p; p++) CLASS.Data2 = CLASS.Data2 * 31 + *p;
    LPOLESTR t;
    StringFromCLSID(&CLASS, &t);
    sprintf(KEY, "Software\\Classes\\CLSID\\%ls", t);
    sprintf(SERVER, "%s\\LocalServer32", KEY);
}
#define APP "Software\\Classes\\AppID\\{7B1F3C54-9D04-4E6A-A35D-218C6F70E491}"

static DWORD main_thread;
static int alive;

typedef struct { IDispatchVtbl *v; LONG refs; LONG value; } Thing;
static HRESULT STDMETHODCALLTYPE t_qi(IDispatch *t, REFIID i, void **o) {
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IDispatch)) { *o = t; IDispatch_AddRef(t); return S_OK; }
    *o = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE t_add(IDispatch *t) { return InterlockedIncrement(&((Thing *)t)->refs); }
static ULONG STDMETHODCALLTYPE t_rel(IDispatch *t) {
    LONG n = InterlockedDecrement(&((Thing *)t)->refs);
    if (!n) { free(t); if (!CoReleaseServerProcess()) PostThreadMessageA(main_thread, WM_QUIT, 0, 0); }
    return n;
}
static HRESULT STDMETHODCALLTYPE t_count(IDispatch *t, UINT *n) { *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE t_info(IDispatch *t, UINT i, LCID l, ITypeInfo **o) { *o = 0; return DISP_E_BADINDEX; }
static const WCHAR *words[] = {L"Add", L"Line", L"Pid", L"Folder", L"Call", L"Sleep", L"Die", L"Long", L"Env"};
static HRESULT STDMETHODCALLTYPE t_names(IDispatch *t, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) {
    for (int i = 0; i < 9; i++) if (!lstrcmpiW(words[i], n[0])) { d[0] = i + 1; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT STDMETHODCALLTYPE t_invoke(IDispatch *t, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) {
    WCHAR b[1000];
    if (v) VariantInit(v);
    switch (id) {
    case 1: V_VT(v) = VT_I4; V_I4(v) = V_I4(&p->rgvarg[0]) + V_I4(&p->rgvarg[1]); return S_OK;
    case 2: V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocString(GetCommandLineW()); return S_OK;
    case 3: V_VT(v) = VT_I4; V_I4(v) = GetCurrentProcessId(); return S_OK;
    case 4: GetCurrentDirectoryW(1000, b); V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocString(b); return S_OK;
    case 5: { DISPID d; LPOLESTR n = L"Add"; VARIANT x[2]; DISPPARAMS q = {x, 0, 2, 0}; IDispatch *back = V_DISPATCH(&p->rgvarg[0]);
        V_VT(x) = V_VT(x + 1) = VT_I4; V_I4(x) = 5; V_I4(x + 1) = 6;
        HRESULT h = IDispatch_GetIDsOfNames(back, &IID_NULL, &n, 1, 0, &d);
        if (h) return h;
        return IDispatch_Invoke(back, d, &IID_NULL, 0, DISPATCH_METHOD, &q, v, 0, 0); }
    case 6: Sleep(V_I4(&p->rgvarg[0])); return S_OK;
    case 7: TerminateProcess(GetCurrentProcess(), 3); return S_OK;
    case 8: { int n = V_I4(&p->rgvarg[0]); V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocStringLen(0, n); for (int i = 0; i < n; i++) V_BSTR(v)[i] = L'a' + i % 26; return S_OK; }
    case 9: { STARTUPINFOW s; GetStartupInfoW(&s); swprintf(b, 1000, L"title %ls desktop %ls flags %lx show %d std %d %d %d, console %d, user %ls",
        s.lpTitle ? L"yes" : L"no", s.lpDesktop ? s.lpDesktop : L"-", s.dwFlags, s.wShowWindow, GetStdHandle(-10) != 0, GetStdHandle(-11) != 0, GetStdHandle(-12) != 0, GetConsoleWindow() != 0, _wgetenv(L"PDCOM") ? _wgetenv(L"PDCOM") : L"-");
        V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocString(b); return S_OK; }
    }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl t_table = {t_qi, t_add, t_rel, t_count, t_info, t_names, t_invoke};
static IDispatch *thing(void) {
    Thing *t = calloc(1, sizeof *t);
    t->v = &t_table, t->refs = 1;
    CoAddRefServerProcess();
    return (IDispatch *)t;
}
static HRESULT STDMETHODCALLTYPE f_qi(IClassFactory *t, REFIID i, void **o) {
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = t; return S_OK; }
    *o = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE f_ref(IClassFactory *t) { return 2; }
static HRESULT STDMETHODCALLTYPE f_new(IClassFactory *t, IUnknown *outer, REFIID i, void **o) {
    if (outer) return CLASS_E_NOAGGREGATION;
    IDispatch *d = thing();
    HRESULT h = IDispatch_QueryInterface(d, i, o);
    IDispatch_Release(d);
    return h;
}
static HRESULT STDMETHODCALLTYPE f_lock(IClassFactory *t, BOOL on) {
    if (on) CoAddRefServerProcess();
    else if (!CoReleaseServerProcess()) PostThreadMessageA(main_thread, WM_QUIT, 0, 0);
    return S_OK;
}
static IClassFactoryVtbl f_table = {f_qi, f_ref, f_ref, f_new, f_lock};
static struct { IClassFactoryVtbl *v; } factory = {&f_table};

static int server(void) {
    DWORD cookie = 0;
    int mta = strchr(mode, 'm') != 0;
    if (strchr(mode, 'q')) return 7;
    main_thread = GetCurrentThreadId();
    HRESULT h = CoInitializeEx(0, mta ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
    out("server init %lx line %s", h, GetCommandLineA());
    if (strchr(mode, 'n')) { Sleep(200000); return 0; }
    DWORD how = strchr(mode, '1') ? REGCLS_SINGLEUSE : REGCLS_MULTIPLEUSE;
    h = CoRegisterClassObject(strchr(mode, 'o') ? &OTHER : &CLASS, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, how | (strchr(mode, 's') ? REGCLS_SUSPENDED : 0), &cookie);
    out("registered %lx", h);
    if (strchr(mode, 's')) { Sleep(1000); out("resume %lx", CoResumeClassObjects()); }
    MSG m;
    if (strchr(mode, 'e')) { SetTimer(0, 0, 3000, 0); GetMessageA(&m, 0, 0, 0); while (m.message != WM_TIMER) { DispatchMessageA(&m); GetMessageA(&m, 0, 0, 0); } }
    else while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m);
    out("over");
    CoRevokeClassObject(cookie);
    CoUninitialize();
    out("end");
    return 0;
}
static HRESULT ask(IDispatch *d, LPOLESTR name, int n, VARIANT *args, VARIANT *back) {
    DISPID id;
    HRESULT h = IDispatch_GetIDsOfNames(d, &IID_NULL, &name, 1, 0, &id);
    if (h) return h;
    DISPPARAMS p = {args, 0, n, 0};
    VariantInit(back);
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &p, back, 0, 0);
}
static void set(const char *key, const char *name, const char *v) {
    HKEY k;
    RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    RegSetValueExA(k, name, 0, REG_SZ, (BYTE *)v, (DWORD)strlen(v) + 1);
    RegCloseKey(k);
}
static IDispatch *create(const char *what, DWORD ctx) {
    IDispatch *d = 0;
    ULONGLONG t = GetTickCount64();
    out("------ create %s", what);
    HRESULT h = CoCreateInstance(&CLASS, 0, ctx, &IID_IDispatch, (void **)&d);
    for (int i = 0; h == REGDB_E_CLASSNOTREG && i < 60; i++) { if (!i) printf("not yet\n"); Sleep(50); h = CoCreateInstance(&CLASS, 0, ctx, &IID_IDispatch, (void **)&d); }
    printf("%s: %lx after %llu ms\n", what, h, GetTickCount64() - t);
    out("------ created %lx", h);
    return d;
}
static DWORD pid_of(IDispatch *d) {
    VARIANT v;
    HRESULT h = ask(d, L"Pid", 0, 0, &v);
    if (h) printf("pid: %lx\n", h);
    return h ? 0 : V_I4(&v);
}
static void gone(DWORD pid) {
    HANDLE p = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    ULONGLONG t = GetTickCount64();
    DWORD r = WaitForSingleObject(p, 30000), code = 0;
    GetExitCodeProcess(p, &code);
    printf("server ends: wait %lu after %llu ms, code %lu\n", r, GetTickCount64() - t, code);
}
int main(int argc, char **argv) {
    static char exe[MAX_PATH], line[MAX_PATH + 100];
    if (argc > 2 && !strcmp(argv[1], "srv")) {
        mode = argv[2];
        by_mode();
        log_alpc("server");
        return server();
    }
    mode = argc > 2 ? argv[2] : "x";
    by_mode();
    if (argc > 3 && !strcmp(argv[1], "watch")) {
        HANDLE p = OpenProcess(SYNCHRONIZE, 0, atoi(argv[3]));
        if (p) WaitForSingleObject(p, INFINITE);
        RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
        return 0;
    }
    const char *how = argc > 1 ? argv[1] : "one";
    setvbuf(stdout, 0, _IONBF, 0);
    log_alpc("client");
    GetModuleFileNameA(0, exe, MAX_PATH);
    sprintf(line, "\"%s\" srv %s", exe, mode);
    set(KEY, "", "Pretends test server");
    set(SERVER, "", line);
    SetEnvironmentVariableA("PDCOM", "client");
    if (!strcmp(how, "setup")) return 0;
    if (!strchr(mode, 'k') && strcmp(how, "clean")) {
        STARTUPINFOA si = {sizeof si};
        PROCESS_INFORMATION pi;
        sprintf(line, "\"%s\" watch %s %lu", exe, mode, GetCurrentProcessId());
        CreateProcessA(exe, line, 0, 0, 0, 0, 0, 0, &si, &pi);
    }
    if (!strcmp(how, "clean")) { RegDeleteTreeA(HKEY_CURRENT_USER, KEY); return 0; }
    printf("init %lx\n", CoInitializeEx(0, strchr(mode, 'M') ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED));
    VARIANT v, a[2];
    if (!strcmp(how, "one")) {
        IDispatch *d = create("first", CLSCTX_LOCAL_SERVER);
        if (d) {
            V_VT(a) = V_VT(a + 1) = VT_I4;
            V_I4(a) = 3, V_I4(a + 1) = 4;
            HRESULT h = ask(d, L"Add", 2, a, &v);
            printf("add %lx %ld\n", h, V_I4(&v));
            h = ask(d, L"Line", 0, 0, &v);
            printf("line %lx %ls\n", h, V_BSTR(&v));
            h = ask(d, L"Folder", 0, 0, &v);
            printf("folder %lx %ls\n", h, V_BSTR(&v));
            h = ask(d, L"Env", 0, 0, &v);
            printf("env %lx %ls\n", h, V_BSTR(&v));
            V_I4(a) = 10000;
            h = ask(d, L"Long", 1, a, &v);
            printf("long %lx %u\n", h, SysStringLen(V_BSTR(&v)));
            V_VT(a) = VT_DISPATCH;
            V_DISPATCH(a) = thing();
            out("------ call back");
            h = ask(d, L"Call", 1, a, &v);
            printf("call back %lx %ld\n", h, V_I4(&v));
            DWORD p = pid_of(d);
            printf("same process %d\n", p == GetCurrentProcessId());
            IDispatch *e = create("second", CLSCTX_LOCAL_SERVER);
            if (e) printf("second in the same process %d\n", pid_of(e) == p), IDispatch_Release(e);
            printf("release %lu\n", IDispatch_Release(d));
            gone(p);
        }
    } else if (!strcmp(how, "die")) {
        IDispatch *d = create("first", CLSCTX_LOCAL_SERVER);
        printf("die %lx\n", ask(d, L"Die", 0, 0, &v));
        printf("after %lx\n", ask(d, L"Pid", 0, 0, &v));
        printf("release %lu\n", IDispatch_Release(d));
        d = create("again", CLSCTX_LOCAL_SERVER);
        if (d) IDispatch_Release(d);
    } else if (!strcmp(how, "leave")) {
        IDispatch *d = create("first", CLSCTX_LOCAL_SERVER);
        DWORD p = pid_of(d);
        printf("pid %lu\n", p);
        TerminateProcess(GetCurrentProcess(), p);
    } else if (!strcmp(how, "wait")) {
        gone(atoi(argv[3]));
    } else if (!strcmp(how, "factory")) {
        IClassFactory *f = 0;
        HRESULT h = CoGetClassObject(&CLASS, CLSCTX_LOCAL_SERVER, 0, &IID_IClassFactory, (void **)&f);
        printf("factory %lx\n", h);
        if (f) {
            IDispatch *d = 0;
            printf("lock %lx\n", IClassFactory_LockServer(f, 1));
            printf("new %lx\n", IClassFactory_CreateInstance(f, 0, &IID_IDispatch, (void **)&d));
            IPersist *q = 0;
            printf("persist %lx\n", IClassFactory_CreateInstance(f, 0, &IID_IPersist, (void **)&q));
            DWORD p = pid_of(d);
            IDispatch_Release(d);
            Sleep(500);
            HANDLE hp = OpenProcess(SYNCHRONIZE, 0, p);
            printf("still there %lx\n", WaitForSingleObject(hp, 0));
            printf("unlock %lx\n", IClassFactory_LockServer(f, 0));
            IClassFactory_Release(f);
            gone(p);
        }
    } else if (!strcmp(how, "try")) {
        IDispatch *d = create("try", CLSCTX_LOCAL_SERVER);
        if (d) { DWORD p = pid_of(d); IDispatch_Release(d); gone(p); }
    }
    CoUninitialize();
    out("client ends");
    if (!strchr(mode, 'k') && argc < 5) RegDeleteTreeA(HKEY_CURRENT_USER, KEY);
    return 0;
}
