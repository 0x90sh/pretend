// libs: user32 ole32 oleaut32 uuid
// quiet
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>

static DWORD home;
static long held;

static HRESULT STDMETHODCALLTYPE query(IClassFactory *t, REFIID id, void **out) {
    if (IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IClassFactory)) {
        *out = t;
        InterlockedIncrement(&held);
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IClassFactory *t) { return InterlockedIncrement(&held); }
static ULONG STDMETHODCALLTYPE drop(IClassFactory *t) { return InterlockedDecrement(&held); }
static HRESULT STDMETHODCALLTYPE create(IClassFactory *t, IUnknown *outer, REFIID id, void **out) {
    printf("  create in the %s thread\n", GetCurrentThreadId() == home ? "first" : "second");
    *out = 0;
    return CLASS_E_NOAGGREGATION;
}
static HRESULT STDMETHODCALLTYPE lock(IClassFactory *t, BOOL on) {
    printf("  lock %d in the %s thread\n", on, GetCurrentThreadId() == home ? "first" : "second");
    return on ? S_OK : S_FALSE;
}
static IClassFactoryVtbl table = {query, add, drop, create, lock};
static IClassFactory thing = {&table};

static const CLSID nobody = {0x12345678, 0x9abc, 0x4def, {1, 2, 3, 4, 5, 6, 7, 8}};
static const CLSID mine = {0x5a1c7e02, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};

struct pass {
    DWORD kind;
    IStream *s;
    IClassFactory *made;
    HANDLE done, go;
};
static DWORD WINAPI other(void *x) {
    struct pass *p = x;
    IClassFactory *f = 0;
    IUnknown *u;
    printf(" init %lx\n", CoInitializeEx(0, p->kind));
    printf(" get %lx\n", CoGetInterfaceAndReleaseStream(p->s, &IID_IClassFactory, (void **)&f));
    if (f) {
        printf(" same %d\n", f == &thing);
        printf(" lock %lx\n", IClassFactory_LockServer(f, 1));
        printf(" unlock %lx\n", IClassFactory_LockServer(f, 0));
        printf(" create %lx\n", IClassFactory_CreateInstance(f, 0, &IID_IUnknown, (void **)&u));
        printf(" query %lx\n", IClassFactory_QueryInterface(f, &IID_IPersist, (void **)&u));
        IClassFactory_Release(f);
    }
    CoUninitialize();
    return 0;
}
static void across(DWORD kind) {
    struct pass p = {kind};
    DWORD i;
    printf("across, kind %lu\n", kind);
    printf(" marshal %lx\n", CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&thing, &p.s));
    fflush(stdout);
    HANDLE t = CreateThread(0, 0, other, &p, 0, 0);
    printf(" wait %lx\n", CoWaitForMultipleHandles(0, INFINITE, 1, &t, &i));
    CloseHandle(t);
}
static void running(void) {
    IRunningObjectTable *r;
    IMoniker *m, *n;
    IBindCtx *c;
    IUnknown *u = 0;
    IEnumMoniker *all;
    DWORD key = 0;
    FILETIME t = {0x11223344, 0x1d00000}, back = {0};
    printf("table %lx\n", GetRunningObjectTable(0, &r));
    printf("item %lx\n", CreateItemMoniker(L"!", L"pretends test", &m));
    printf("not there %lx %lx\n", IRunningObjectTable_IsRunning(r, m), IRunningObjectTable_GetObject(r, m, &u));
    printf("register %lx\n", IRunningObjectTable_Register(r, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)&thing, m, &key));
    printf("key %d\n", key != 0);
    printf("there %lx", IRunningObjectTable_IsRunning(r, m));
    printf(" %lx", IRunningObjectTable_GetObject(r, m, &u));
    printf(" %d\n", u == (IUnknown *)&thing);
    if (u) IUnknown_Release(u);
    printf("note %lx\n", IRunningObjectTable_NoteChangeTime(r, key, &t));
    printf("time %lx", IRunningObjectTable_GetTimeOfLastChange(r, m, &back));
    printf(" %lx %lx\n", back.dwHighDateTime, back.dwLowDateTime);
    int found = 0;
    printf("all %lx\n", IRunningObjectTable_EnumRunning(r, &all));
    CreateBindCtx(0, &c);
    while (IEnumMoniker_Next(all, 1, &n, 0) == S_OK) {
        LPOLESTR s = 0;
        IMoniker_GetDisplayName(n, c, 0, &s);
        found += s && !wcscmp(s, L"!pretends test");
        CoTaskMemFree(s);
        IMoniker_Release(n);
    }
    IEnumMoniker_Release(all);
    IBindCtx_Release(c);
    printf("found %d\n", found);
    printf("revoke %lx\n", IRunningObjectTable_Revoke(r, key));
    printf("gone %lx\n", IRunningObjectTable_IsRunning(r, m));
    IMoniker_Release(m);
    printf("table %d\n", IRunningObjectTable_Release(r) != 0);
}
int main(void) {
    void *u = 0;
    DWORD i = 9, reg;
    HANDLE e = CreateEventW(0, 0, 0, 0);
    home = GetCurrentThreadId();
    printf("before %lx\n", CoCreateInstance(&nobody, 0, CLSCTX_ALL, &IID_IUnknown, &u));
    printf("init %lx %lx\n", CoInitializeEx(0, COINIT_APARTMENTTHREADED), CoInitializeEx(0, COINIT_MULTITHREADED));
    printf("wait %lx", CoWaitForMultipleHandles(0, 30, 1, &e, &i));
    printf(" %lu\n", i);
    SetEvent(e);
    printf("set %lx", CoWaitForMultipleHandles(0, 30, 1, &e, &i));
    printf(" %lu\n", i);
    printf("nobody %lx %p\n", CoCreateInstance(&nobody, 0, CLSCTX_ALL, &IID_IUnknown, &u), u);
    printf("nobody elsewhere %lx %p\n", CoCreateInstance(&nobody, 0, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &u), u);
    printf("nobody's class %lx %p\n", CoGetClassObject(&nobody, CLSCTX_ALL, 0, &IID_IUnknown, &u), u);
    printf("offer %lx\n", CoRegisterClassObject(&mine, (IUnknown *)&thing, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg));
    printf("mine %lx\n", CoCreateInstance(&mine, 0, CLSCTX_INPROC_SERVER, &IID_IUnknown, &u));
    printf("take back %lx\n", CoRevokeClassObject(reg));
    printf("mine %lx\n", CoCreateInstance(&mine, 0, CLSCTX_INPROC_SERVER, &IID_IUnknown, &u));
    printf("marshal nothing %lx\n", CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, 0, &(IStream *){0}));
    fflush(stdout);
    across(COINIT_APARTMENTTHREADED);
    across(COINIT_MULTITHREADED);
    running();
    CoUninitialize();
    printf("held %ld\n", held);
    return 0;
}
