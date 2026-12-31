// libs: ole32 oleaut32 uuid user32 advapi32
// link: /subsystem:windows /entry:mainCRTStartup
// says: description 0, registered 0
// says: create 0
// says: twice 0 42
// says: greet 0 hello from C
// says: count 0 2
// says: fails 80070005
// says: by name 0 14
// says: types 0 IPdDual, 4 functions of its own
// says: script: 42
// says: script: hello from VBScript
// says: script: 6
// says: script: 70
// says: script: IPdDual
// says: script ends 0
// says: server ends 0
#define COBJMACROS
#include "tools/comthing.h"

static const IID IID_DUAL = {0x9b3d6c10, 0x52f1, 0x4a7e, {0x8d, 0x0c, 0x61, 0x5e, 0x2b, 0x94, 0xa7, 0x01}};
static const GUID LIB = {0x9b3d6c10, 0x52f1, 0x4a7e, {0x8d, 0x0c, 0x61, 0x5e, 0x2b, 0x94, 0xa7, 0x02}};
#define OVER "pd-test-dual-over"
#define PROGRAM "Software\\Classes\\PdTest.Dual"

typedef struct Dual Dual;
typedef struct {
    IDispatchVtbl d;
    HRESULT(STDMETHODCALLTYPE *Twice)(Dual *, long, long *);
    HRESULT(STDMETHODCALLTYPE *Greet)(Dual *, BSTR, BSTR *);
    HRESULT(STDMETHODCALLTYPE *get_Count)(Dual *, long *);
    HRESULT(STDMETHODCALLTYPE *Fail)(Dual *);
} DualVtbl;
struct Dual { const DualVtbl *v; };
static ITypeInfo *types;
static long calls, held;

static HRESULT STDMETHODCALLTYPE d_ask(IDispatch *t, REFIID i, void **o) {
    *o = 0;
    if (!IsEqualIID(i, &IID_IUnknown) && !IsEqualIID(i, &IID_IDispatch) && !IsEqualIID(i, &IID_DUAL)) return E_NOINTERFACE;
    *o = t;
    held++;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE d_add(IDispatch *t) { return ++held; }
static ULONG STDMETHODCALLTYPE d_less(IDispatch *t) {
    if (!--held) PostThreadMessageA(main_thread, WM_QUIT, 0, 0);
    return held;
}
static HRESULT STDMETHODCALLTYPE d_count(IDispatch *t, UINT *n) { *n = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE d_info(IDispatch *t, UINT i, LCID l, ITypeInfo **o) {
    *o = i ? 0 : types;
    if (i) return DISP_E_BADINDEX;
    ITypeInfo_AddRef(types);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE d_names(IDispatch *t, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { return ITypeInfo_GetIDsOfNames(types, n, c, d); }
static HRESULT STDMETHODCALLTYPE d_invoke(IDispatch *t, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) {
    return ITypeInfo_Invoke(types, t, id, f, p, v, e, a);
}
static HRESULT STDMETHODCALLTYPE d_twice(Dual *t, long n, long *r) { calls++; *r = n * 2; return S_OK; }
static HRESULT STDMETHODCALLTYPE d_greet(Dual *t, BSTR who, BSTR *r) {
    WCHAR b[200];
    calls++;
    swprintf(b, 200, L"hello from %.100ls", who);
    *r = SysAllocString(b);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE d_calls(Dual *t, long *r) { *r = calls; return S_OK; }
static HRESULT STDMETHODCALLTYPE d_fail(Dual *t) { calls++; return E_ACCESSDENIED; }
static const DualVtbl d_table = {{d_ask, d_add, d_less, d_count, d_info, d_names, d_invoke}, d_twice, d_greet, d_calls, d_fail};
static Dual dual = {&d_table};
static HRESULT STDMETHODCALLTYPE g_new(IClassFactory *t, IUnknown *outer, REFIID i, void **o) { return outer ? CLASS_E_NOAGGREGATION : d_ask((IDispatch *)&dual, i, o); }
static HRESULT STDMETHODCALLTYPE g_lock(IClassFactory *t, BOOL on) { return S_OK; }
static IClassFactoryVtbl g_table = {f_qi, f_ref, f_ref, g_new, g_lock};
static struct { IClassFactoryVtbl *v; } maker = {&g_table};

static void in_temp(char *b, const char *name) {
    GetTempPathA(MAX_PATH, b);
    strcat(b, name);
}
static HRESULT function(ICreateTypeInfo *c, UINT at, MEMBERID id, INVOKEKIND kind, LPOLESTR name, VARTYPE in, VARTYPE back) {
    ELEMDESC args[2] = {0};
    TYPEDESC to = {0};
    LPOLESTR all[3] = {name, L"value", L"back"};
    FUNCDESC f = {0};
    int n = 0;
    if (in) args[n].tdesc.vt = in, args[n++].paramdesc.wParamFlags = PARAMFLAG_FIN;
    if (back) to.vt = back, args[n].tdesc.vt = VT_PTR, args[n].tdesc.lptdesc = &to, args[n++].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
    f.memid = id, f.funckind = FUNC_PUREVIRTUAL, f.invkind = kind, f.callconv = CC_STDCALL;
    f.lprgelemdescParam = args, f.cParams = (SHORT)n, f.elemdescFunc.tdesc.vt = VT_HRESULT;
    HRESULT h = ICreateTypeInfo_AddFuncDesc(c, at, &f);
    if (!in && n) all[1] = all[2];
    return h ? h : ICreateTypeInfo_SetFuncAndParamNames(c, at, all, n + 1);
}
static HRESULT describe(const WCHAR *file) {
    ICreateTypeLib2 *lib = 0;
    ICreateTypeInfo *c = 0;
    ITypeLib *ole = 0;
    ITypeInfo *base = 0;
    HREFTYPE ref;
    HRESULT h = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, file, &lib);
    if (h) return h;
    ICreateTypeLib2_SetGuid(lib, &LIB);
    ICreateTypeLib2_SetVersion(lib, 1, 0);
    ICreateTypeLib2_SetLcid(lib, LOCALE_NEUTRAL);
    ICreateTypeLib2_SetName(lib, L"PdDualLib");
    h = ICreateTypeLib2_CreateTypeInfo(lib, L"IPdDual", TKIND_INTERFACE, &c);
    if (!h) h = ICreateTypeInfo_SetGuid(c, &IID_DUAL);
    if (!h) h = ICreateTypeInfo_SetTypeFlags(c, TYPEFLAG_FDUAL | TYPEFLAG_FOLEAUTOMATION);
    if (!h) h = LoadTypeLib(L"stdole2.tlb", &ole);
    if (!h) h = ITypeLib_GetTypeInfoOfGuid(ole, &IID_IDispatch, &base);
    if (!h) h = ICreateTypeInfo_AddRefTypeInfo(c, base, &ref);
    if (!h) h = ICreateTypeInfo_AddImplType(c, 0, ref);
    if (!h) h = function(c, 0, 1, INVOKE_FUNC, L"Twice", VT_I4, VT_I4);
    if (!h) h = function(c, 1, 2, INVOKE_FUNC, L"Greet", VT_BSTR, VT_BSTR);
    if (!h) h = function(c, 2, 3, INVOKE_PROPERTYGET, L"Count", 0, VT_I4);
    if (!h) h = function(c, 3, 4, INVOKE_FUNC, L"Fail", 0, 0);
    if (!h) h = ICreateTypeInfo_LayOut(c);
    if (!h) h = ICreateTypeLib2_SaveAllChanges(lib);
    ICreateTypeInfo_Release(c);
    ICreateTypeLib2_Release(lib);
    return h;
}
static int serve(const char *id) {
    ITypeLib *lib = 0;
    DWORD cookie = 0;
    MSG m;
    main_thread = GetCurrentThreadId();
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    if (LoadRegTypeLib(&LIB, 1, 0, 0, &lib) || ITypeLib_GetTypeInfoOfGuid(lib, &IID_DUAL, &types)) return 9;
    named_class(id);
    CoRegisterClassObject(&CLASS, (IUnknown *)&maker, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    while (GetMessageA(&m, 0, 0, 0) > 0) DispatchMessageA(&m);
    CoRevokeClassObject(cookie);
    CoUninitialize();
    SetEvent(OpenEventA(EVENT_MODIFY_STATE, 0, OVER));
    return 0;
}
static void script(void) {
    static const char *text =
        "Set o = CreateObject(\"PdTest.Dual\")\r\n"
        "WScript.Echo \"script: \" & o.Twice(21)\r\n"
        "WScript.Echo \"script: \" & o.greet(\"VBScript\")\r\n"
        "WScript.Echo \"script: \" & o.Count\r\n"
        "On Error Resume Next\r\n"
        "o.Fail\r\n"
        "WScript.Echo \"script: \" & Err.Number\r\n"
        "WScript.Echo \"script: \" & TypeName(o)\r\n";
    char file[MAX_PATH], line[MAX_PATH + 100];
    DWORD n, code = 99;
    in_temp(file, "pd-dual.vbs");
    HANDLE f = CreateFileA(file, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    WriteFile(f, text, (DWORD)strlen(text), &n, 0);
    CloseHandle(f);
    sprintf(line, "cscript.exe //nologo \"%s\"", file);
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (CreateProcessA(0, line, 0, 0, TRUE, 0, 0, 0, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
    }
    DeleteFileA(file);
    printf("script ends %lu\n", code);
}

int main(int argc, char **argv) {
    char file[MAX_PATH], line[MAX_PATH + 100];
    WCHAR wide[MAX_PATH];
    setvbuf(stdout, 0, _IONBF, 0);
    GetModuleFileNameA(0, EXE, MAX_PATH);
    if (argc > 2 && !strcmp(argv[1], "srv")) return serve(argv[2]);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    in_temp(file, "pd-dual.tlb");
    MultiByteToWideChar(CP_ACP, 0, file, -1, wide, MAX_PATH);
    ITypeLib *lib = 0;
    HRESULT h = describe(wide), r = LoadTypeLibEx(wide, REGKIND_NONE, &lib);
    if (!r) r = RegisterTypeLibForUser(lib, wide, 0);
    printf("description %lx, registered %lx\n", h, r);
    CLSID c;
    CoCreateGuid(&c);
    class_is(&c);
    set(KEY, "", NAME);
    sprintf(line, "\"%s\" srv %ls", EXE, CLASS_TEXT);
    set(SERVER, "", line);
    sprintf(line, "%ls", CLASS_TEXT);
    set(PROGRAM "\\CLSID", "", line);

    Dual *d = 0;
    IDispatch *by = 0;
    HANDLE gone = CreateEventA(0, 1, 0, OVER);
    h = CoCreateInstance(&CLASS, 0, CLSCTX_LOCAL_SERVER, &IID_DUAL, (void **)&d);
    printf("create %lx\n", h);
    if (d) {
        long n = 0;
        BSTR who = SysAllocString(L"C"), said = 0;
        IDispatch *o = (IDispatch *)d;
        h = d->v->Twice(d, 21, &n);
        printf("twice %lx %ld\n", h, n);
        h = d->v->Greet(d, who, &said);
        printf("greet %lx %ls\n", h, said ? said : L"");
        h = d->v->get_Count(d, &n);
        printf("count %lx %ld\n", h, n);
        printf("fails %lx\n", d->v->Fail(d));
        VARIANT a, v;
        V_VT(&a) = VT_I4, V_I4(&a) = 7;
        IDispatch_QueryInterface(o, &IID_IDispatch, (void **)&by);
        h = ask(by, L"twice", 1, &a, &v);
        printf("by name %lx %ld\n", h, V_I4(&v));
        ITypeInfo *t = 0;
        BSTR name = 0;
        TYPEATTR *all = 0;
        h = IDispatch_GetTypeInfo(by, 0, 0, &t);
        if (!h) {
            ITypeInfo_GetDocumentation(t, MEMBERID_NIL, &name, 0, 0, 0);
            ITypeInfo_GetTypeAttr(t, &all);
            printf("types %lx %ls, %d functions of its own\n", h, name, all->typekind == TKIND_INTERFACE ? all->cFuncs : all->cFuncs - 7);
            ITypeInfo_ReleaseTypeAttr(t, all);
            ITypeInfo_Release(t);
        } else printf("types %lx\n", h);
        script();
        IDispatch_Release(by);
        IDispatch_Release(o);
        printf("server ends %lu\n", WaitForSingleObject(gone, 5000));
    }
    finish();
    RegDeleteTreeA(HKEY_CURRENT_USER, PROGRAM);
    UnRegisterTypeLibForUser(&LIB, 1, 0, 0, sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32);
    DeleteFileA(file);
    CoUninitialize();
    return 0;
}
