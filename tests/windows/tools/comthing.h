#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

#define CLASSES "Software\\Classes\\CLSID"
#define NAME "pd-test-server"
static CLSID CLASS;
static WCHAR CLASS_TEXT[40];
static char KEY[200], SERVER[220], EXE[MAX_PATH];
static const char *mode = "";
static DWORD main_thread;

static void class_is(const CLSID *c) {
    CLASS = *c;
    StringFromGUID2(&CLASS, CLASS_TEXT, 40);
    sprintf(KEY, "%s\\%ls", CLASSES, CLASS_TEXT);
    sprintf(SERVER, "%s\\LocalServer32", KEY);
}
static void named_class(const char *text) {
    WCHAR w[40];
    CLSID c;
    MultiByteToWideChar(CP_ACP, 0, text, -1, w, 40);
    CLSIDFromString(w, &c);
    class_is(&c);
}
static void set(const char *key, const char *name, const char *v) {
    HKEY k;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0)) return;
    RegSetValueExA(k, name, 0, REG_SZ, (const BYTE *)v, (DWORD)strlen(v) + 1);
    RegCloseKey(k);
}
static int sweep(void) {
    HKEY all;
    char id[200], gone[20][100];
    int n = 0;
    DWORD len = sizeof id;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, CLASSES, 0, KEY_READ, &all)) return 0;
    for (DWORD i = 0; n < 20 && !RegEnumKeyExA(all, i, id, &len, 0, 0, 0, 0); i++, len = sizeof id) {
        char v[100] = "";
        LONG size = sizeof v;
        if (!RegQueryValueA(all, id, v, &size) && !strcmp(v, NAME) && len < 100) strcpy(gone[n++], id);
    }
    RegCloseKey(all);
    for (int i = 0; i < n; i++) {
        sprintf(id, "%s\\%s", CLASSES, gone[i]);
        RegDeleteTreeA(HKEY_CURRENT_USER, id);
    }
    return n;
}
static void begin(const char *how, const char *program) {
    char line[MAX_PATH + 100];
    CLSID c;
    CoCreateGuid(&c);
    class_is(&c);
    set(KEY, "", NAME);
    if (program) sprintf(line, "%s", program);
    else sprintf(line, "\"%s\" srv %s %ls", EXE, how, CLASS_TEXT);
    set(SERVER, "", line);
}
static void finish(void) { RegDeleteTreeA(HKEY_CURRENT_USER, KEY); }

typedef struct { IDispatchVtbl *v; LONG refs; } Thing;
static HRESULT STDMETHODCALLTYPE t_qi(IDispatch *t, REFIID i, void **o) {
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IDispatch)) { *o = t; IDispatch_AddRef(t); return S_OK; }
    *o = 0;
    return E_NOINTERFACE;
}
static void server_less(void) { if (!CoReleaseServerProcess()) PostThreadMessageA(main_thread, WM_QUIT, 0, 0); }
static ULONG STDMETHODCALLTYPE t_add(IDispatch *t) { return InterlockedIncrement(&((Thing *)t)->refs); }
static ULONG STDMETHODCALLTYPE t_rel(IDispatch *t) {
    LONG n = InterlockedDecrement(&((Thing *)t)->refs);
    if (!n) {
        free(t);
        if (main_thread) server_less();
    }
    return n;
}
static HRESULT STDMETHODCALLTYPE t_count(IDispatch *t, UINT *n) { *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE t_info(IDispatch *t, UINT i, LCID l, ITypeInfo **o) { *o = 0; return DISP_E_BADINDEX; }
static const WCHAR *names[] = {L"Add", L"Line", L"Pid", L"Folder", L"Call", L"Die", L"Long", L"Start"};
static HRESULT STDMETHODCALLTYPE t_names(IDispatch *t, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) {
    for (int i = 0; i < sizeof names / sizeof *names; i++) if (!lstrcmpiW(names[i], n[0])) { d[0] = i + 1; return S_OK; }
    d[0] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT ask(IDispatch *d, LPOLESTR name, int n, VARIANT *args, VARIANT *back) {
    DISPID id;
    VariantInit(back);
    HRESULT h = IDispatch_GetIDsOfNames(d, &IID_NULL, &name, 1, 0, &id);
    if (h) return h;
    DISPPARAMS p = {args, 0, n, 0};
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &p, back, 0, 0);
}
static void own_line(WCHAR *b) {
    const WCHAR *l = GetCommandLineW(), *end = *l == '"' ? wcschr(l + 1, '"') : wcschr(l, ' '), *last = end;
    while (last > l && last[-1] != '\\' && last[-1] != '"') last--;
    swprintf(b, 300, L"%c%ls", *l, last);
    WCHAR *id = wcschr(b, '{');
    if (id && !wcsncmp(id, CLASS_TEXT, 38)) memmove(id, id + 38, (wcslen(id + 38) + 1) * 2);
}
static HRESULT STDMETHODCALLTYPE t_invoke(IDispatch *t, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) {
    WCHAR b[1000], *said = b;
    VARIANT none;
    if (!v) v = &none;
    VariantInit(v);
    switch (id) {
    case 1: V_VT(v) = VT_I4; V_I4(v) = V_I4(&p->rgvarg[0]) + V_I4(&p->rgvarg[1]); return S_OK;
    case 2: own_line(b); break;
    case 3: V_VT(v) = VT_I4; V_I4(v) = GetCurrentProcessId(); return S_OK;
    case 4: GetCurrentDirectoryW(1000, b); _wcslwr(b); break;
    case 5: {
        VARIANT x[2];
        V_VT(x) = V_VT(x + 1) = VT_I4, V_I4(x) = 5, V_I4(x + 1) = 6;
        return ask(V_DISPATCH(&p->rgvarg[0]), L"Add", 2, x, v);
    }
    case 6: TerminateProcess(GetCurrentProcess(), 3); return S_OK;
    case 7: {
        int n = V_I4(&p->rgvarg[0]);
        V_VT(v) = VT_BSTR, V_BSTR(v) = SysAllocStringLen(0, n);
        for (int i = 0; i < n; i++) V_BSTR(v)[i] = L'a' + i % 26;
        return S_OK;
    }
    case 8: {
        STARTUPINFOW s;
        GetStartupInfoW(&s);
        WCHAR own[60] = L"none";
        GetEnvironmentVariableW(L"PD_TEST_COM", own, 60);
        swprintf(b, 1000, L"desktop %ls flags %lx show %d streams %d %d %d console %d variable %ls", s.lpDesktop ? s.lpDesktop : L"none", s.dwFlags, s.wShowWindow,
                 GetStdHandle(-10) != 0, GetStdHandle(-11) != 0, GetStdHandle(-12) != 0, GetConsoleCP() != 0, own);
        break;
    }
    default: return DISP_E_MEMBERNOTFOUND;
    }
    V_VT(v) = VT_BSTR, V_BSTR(v) = SysAllocString(said);
    return S_OK;
}
static IDispatchVtbl t_table = {t_qi, t_add, t_rel, t_count, t_info, t_names, t_invoke};
static IDispatch *thing(void) {
    Thing *t = calloc(1, sizeof *t);
    t->v = &t_table, t->refs = 1;
    if (main_thread) CoAddRefServerProcess();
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
    if (strchr(mode, 'd')) TerminateProcess(GetCurrentProcess(), 5);
    if (strchr(mode, 'f')) { *o = 0; PostThreadMessageA(main_thread, WM_QUIT, 0, 0); return E_ACCESSDENIED; }
    IDispatch *d = thing();
    HRESULT h = IDispatch_QueryInterface(d, i, o);
    IDispatch_Release(d);
    return h;
}
static HRESULT STDMETHODCALLTYPE f_lock(IClassFactory *t, BOOL on) {
    if (on) CoAddRefServerProcess();
    else server_less();
    return S_OK;
}
static IClassFactoryVtbl f_table = {f_qi, f_ref, f_ref, f_new, f_lock};
static struct { IClassFactoryVtbl *v; } factory = {&f_table};

// The letters of `how`: x several uses, 1 single use, m threads without an apartment, s suspended
// for a while, q ends at once, n never registers, o registers another class, f creates no objects, d
// dies when asked for one, r enters the running object table, l is late, t takes long to end.
static int server(const char *how, const char *id) {
    DWORD cookie = 0, place = 0;
    CLSID c;
    IRunningObjectTable *rot = 0;
    mode = how;
    named_class(id);
    c = CLASS;
    if (strchr(mode, 'q')) return 7;
    main_thread = GetCurrentThreadId();
    CoInitializeEx(0, strchr(mode, 'm') ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
    if (strchr(mode, 'n')) { Sleep(200000); return 0; }
    if (strchr(mode, 'o')) c.Data1++;
    if (strchr(mode, 'l')) Sleep(45000);
    CoRegisterClassObject(&c, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, (strchr(mode, '1') ? REGCLS_SINGLEUSE : REGCLS_MULTIPLEUSE) | (strchr(mode, 's') ? REGCLS_SUSPENDED : 0), &cookie);
    if (strchr(mode, 's')) { Sleep(700); CoResumeClassObjects(); }
    if (strchr(mode, 'r')) {
        IMoniker *mk;
        CreateItemMoniker(L"!", CLASS_TEXT, &mk);
        GetRunningObjectTable(0, &rot);
        IDispatch *d = thing();
        IRunningObjectTable_Register(rot, 0, (IUnknown *)d, mk, &place);
        IDispatch_Release(d);
        IMoniker_Release(mk);
    }
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, 0, "pd-test-com-ready");
    if (ready) SetEvent(ready), CloseHandle(ready);
    MSG m;
    UINT_PTR end = SetTimer(0, 0, strchr(mode, 't') ? 600000 : 40000, 0);
    while (GetMessageA(&m, 0, 0, 0) > 0 && (m.message != WM_TIMER || m.wParam != end)) DispatchMessageA(&m);
    if (rot) IRunningObjectTable_Revoke(rot, place), IRunningObjectTable_Release(rot);
    CoRevokeClassObject(cookie);
    CoUninitialize();
    return 0;
}

static IDispatch *create(const char *what) {
    IDispatch *d = 0;
    HRESULT h = CoCreateInstance(&CLASS, 0, CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&d);
    printf("%s: %lx\n", what, h);
    return d;
}
static DWORD pid_of(IDispatch *d) {
    VARIANT v;
    HRESULT h = ask(d, L"Pid", 0, 0, &v);
    if (h) printf("  no answer: %lx\n", h);
    return h ? 0 : V_I4(&v);
}
static HANDLE opened(DWORD pid) { return OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid); }
static void over(HANDLE p) {
    DWORD r = WaitForSingleObject(p, 5000), code = 99;
    GetExitCodeProcess(p, &code);
    if (r) printf("  the server stays: %lu\n", r);
    else printf("  the server ends: %lu\n", code);
    CloseHandle(p);
}
static void start_self(const char *as, const char *more, PROCESS_INFORMATION *pi) {
    char line[MAX_PATH + 200];
    STARTUPINFOA si = {sizeof si};
    if (!strcmp(as, "client")) sprintf(line, "\"%s\" client %ls %s", EXE, CLASS_TEXT, more);
    else sprintf(line, "\"%s\" %s %s", EXE, as, more);
    if (!CreateProcessA(EXE, line, 0, 0, TRUE, 0, 0, 0, &si, pi)) printf("not started %lu\n", GetLastError());
}
static void watched(void) {
    char more[20];
    PROCESS_INFORMATION pi;
    sprintf(more, "%lu", GetCurrentProcessId());
    start_self("watch", more, &pi);
}
static int watch(const char *pid) {
    HANDLE p = OpenProcess(SYNCHRONIZE, 0, atoi(pid));
    if (p) WaitForSingleObject(p, INFINITE);
    sweep();
    return 0;
}
static void run_self(const char *as, const char *more) {
    PROCESS_INFORMATION pi = {0};
    DWORD code = 0;
    start_self(as, more, &pi);
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    if (code) printf("  it ended with %lu\n", code);
}
