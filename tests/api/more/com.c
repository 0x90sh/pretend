// libs: user32 ole32 oleaut32 uuid rpcrt4 urlmon runtimeobject
#define COBJMACROS
#include "api.h"
#include "base/wide.h"
#include <objbase.h>
#include <urlmon.h>
#include <combaseapi.h>
#include <rpcproxy.h>

static const CLSID mine = {0x5a1c7e03, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static const IID unknown = {0x12345678, 0x9abc, 0x4def, {1, 2, 3, 4, 5, 6, 7, 8}};
static LONG held;
static DWORD home;
static HRESULT STDMETHODCALLTYPE query(IClassFactory *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IClassFactory);
    *out = ok ? t : NULL;
    if (ok) InterlockedIncrement(&held);
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IClassFactory *t) { return InterlockedIncrement(&held); }
static ULONG STDMETHODCALLTYPE drop(IClassFactory *t) { return InterlockedDecrement(&held); }
static HRESULT STDMETHODCALLTYPE create(IClassFactory *t, IUnknown *outer, REFIID id, void **out) {
    say("makes one in the %s thread", GetCurrentThreadId() == home ? "first" : "second");
    return outer ? CLASS_E_NOAGGREGATION : query(t, id, out);
}
static HRESULT STDMETHODCALLTYPE lock(IClassFactory *t, BOOL on) {
    return S_OK;
}
static IClassFactoryVtbl table = {query, add, drop, create, lock};
static IClassFactory thing = {&table};

static IAgileReference *agile;
static DWORD WINAPI other(void *s) {
    IClassFactory *f = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT r = s ? CoGetInterfaceAndReleaseStream(s, &IID_IClassFactory, (void **)&f) : IAgileReference_Resolve(agile, &IID_IClassFactory, (void **)&f);
    say("got %lx, the thing itself %d", r, f == &thing);
    if (f) {
        IUnknown *u = NULL;
        r = IClassFactory_CreateInstance(f, NULL, &IID_IClassFactory, (void **)&u);
        say("%lx %d", r, u != NULL);
        if (u) IUnknown_Release(u);
        IClassFactory_Release(f);
    }
    CoUninitialize();
    return 0;
}
static void meanwhile(void *s) {
    MSG m;
    home = GetCurrentThreadId();
    HANDLE t = CreateThread(NULL, 0, other, s, 0, NULL);
    for (int i = 0; i < 1000 && MsgWaitForMultipleObjects(1, &t, FALSE, 20, QS_ALLINPUT); i++)
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    CloseHandle(t);
}
T(CoGetInterfaceAndReleaseStream) {
    IStream *s = NULL;
    IUnknown *u = NULL;
    say("%lx", CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    say("into a stream %lx", CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&thing, &s));
    meanwhile(s);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&thing, &s);
    HRESULT r = CoGetInterfaceAndReleaseStream(s, &IID_IClassFactory, (void **)&u);
    say("the same thread %lx, the thing itself %d", r, u == (IUnknown *)&thing);
    if (u) IUnknown_Release(u);
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    u = (void *)1;
    r = CoGetInterfaceAndReleaseStream(s, &IID_IClassFactory, (void **)&u);
    say("nothing in it %lx %d", r, u != NULL);
    say("no stream %lx", CoGetInterfaceAndReleaseStream(NULL, &IID_IClassFactory, (void **)&u));
    CoUninitialize();
}
T(RoGetAgileReference) {
    say("%lx", CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    agile = NULL;
    HRESULT r = RoGetAgileReference(AGILEREFERENCE_DEFAULT, &IID_IClassFactory, (IUnknown *)&thing, &agile);
    say("%lx %d", r, agile != NULL);
    if (agile) {
        IClassFactory *f = NULL;
        r = IAgileReference_Resolve(agile, &IID_IClassFactory, (void **)&f);
        say("here %lx, the thing itself %d", r, f == &thing);
        if (f) IClassFactory_Release(f);
        meanwhile(NULL);
        IAgileReference_Release(agile);
    }
    say("does not have it %lx", RoGetAgileReference(AGILEREFERENCE_DEFAULT, &unknown, (IUnknown *)&thing, &agile));
    say("no such way %lx", RoGetAgileReference(7, &IID_IClassFactory, (IUnknown *)&thing, &agile));

    CoUninitialize();
}
T(CoRegisterClassObject) {
    DWORD a = 0, b = 0;
    IUnknown *u = NULL;
    IClassFactory *f = NULL;
    home = GetCurrentThreadId();
    say("before COM is started %lx", CoRegisterClassObject(&mine, (IUnknown *)&thing, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &a));
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT r = CoRegisterClassObject(&mine, (IUnknown *)&thing, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &a);
    say("%lx %d", r, a != 0);
    r = CoGetClassObject(&mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&f);
    say("found %lx, the thing itself %d", r, f == &thing);
    if (f) IClassFactory_Release(f);
    r = CoCreateInstance(&mine, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    say("made one %lx %d", r, u == (IUnknown *)&thing);
    if (u) IUnknown_Release(u);
    say("the same class again %lx", CoRegisterClassObject(&mine, (IUnknown *)&thing, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &b));
    say("taken back %lx %lx", CoRevokeClassObject(a), CoRevokeClassObject(b));
    say("taken back twice %lx", CoRevokeClassObject(a));
    say("not found %lx", CoGetClassObject(&mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&f));
    CoRegisterClassObject(&mine, (IUnknown *)&thing, CLSCTX_LOCAL_SERVER, REGCLS_SINGLEUSE | REGCLS_SUSPENDED, &a);
    say("asleep and not found %d", FAILED(CoGetClassObject(&mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&f)));
    CoRevokeClassObject(a);
    say("no thing %lx", CoRegisterClassObject(&mine, NULL, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &a));
    CoUninitialize();
}
T(CoGetObjectContext) {
    IComThreadingInfo *i = NULL;
    IUnknown *c = NULL;
    say("before COM is started %lx", CoGetObjectContext(&IID_IComThreadingInfo, (void **)&i));
    for (int k = 0; k < 2; k++) {
        CoInitializeEx(NULL, k ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED);
        i = NULL;
        HRESULT r = CoGetObjectContext(&IID_IComThreadingInfo, (void **)&i);
        say("%lx", r);
        if (i) {
            APTTYPE a = 99;
            THDTYPE t = 99;
            GUID g = {0};
            r = IComThreadingInfo_GetCurrentApartmentType(i, &a);
            say("  %lx apartment %d", r, a);
            r = IComThreadingInfo_GetCurrentThreadType(i, &t);
            say("  %lx thread %d", r, t);
            IComThreadingInfo_GetCurrentLogicalThreadId(i, &g);
            say("  a number of its own %d", g.Data1 != 0);
            IComThreadingInfo_Release(i);
        }
        say("not to be had %lx", CoGetObjectContext(&unknown, (void **)&c));
        CoUninitialize();
    }
}
typedef struct Restricted Restricted;
struct Restricted {
    struct {
        HRESULT(STDMETHODCALLTYPE *query)(Restricted *, REFIID, void **);
        ULONG(STDMETHODCALLTYPE *add)(Restricted *);
        ULONG(STDMETHODCALLTYPE *release)(Restricted *);
        HRESULT(STDMETHODCALLTYPE *details)(Restricted *, BSTR *, HRESULT *, BSTR *, BSTR *);
    } *table;
};
BOOL WINAPI RoOriginateLanguageException(HRESULT error, void *text, IUnknown *exception);
HRESULT WINAPI GetRestrictedErrorInfo(Restricted **e);
HRESULT WINAPI SetRestrictedErrorInfo(Restricted *e);
HRESULT WINAPI WindowsCreateString(const WCHAR *s, UINT32 n, void **out);
HRESULT WINAPI WindowsDeleteString(void *s);
T(RoOriginateLanguageException) {
    void *s = NULL;
    Restricted *e = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WindowsCreateString(L"it went wrong", 13, &s);
    say("%d", RoOriginateLanguageException(E_ACCESSDENIED, s, NULL));
    HRESULT r = GetRestrictedErrorInfo(&e);
    say("%lx %d", r, e != NULL);
    if (e) {
        BSTR a = NULL, b = NULL, c = NULL;
        HRESULT code = 0;
        r = e->table->details(e, &a, &code, &b, &c);
        say("%lx, code %lx, a text of windows %d", r, code, a && *a);
        say_w("text", b);
        SysFreeString(a), SysFreeString(b), SysFreeString(c);
        e->table->release(e);
    }
    e = NULL;
    say("only once %lx", GetRestrictedErrorInfo(&e));
    say("no error at all %d", RoOriginateLanguageException(S_OK, s, NULL));
    say("no text %d", RoOriginateLanguageException(E_FAIL, NULL, NULL));
    SetRestrictedErrorInfo(NULL);
    WindowsDeleteString(s);
    CoUninitialize();
}
T(CoInternetCreateSecurityManager) {
    IInternetSecurityManager *m = NULL;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT r = CoInternetCreateSecurityManager(NULL, &m, 0);
    say("%lx %d", r, m != NULL);
    if (m) {
        DWORD zone = 99, n = 512;
        BYTE id[512];
        r = IInternetSecurityManager_MapUrlToZone(m, L"file:///C:/Windows/notepad.exe", &zone, 0);
        say("a file here %lx, zone %lu", r, zone);
        r = IInternetSecurityManager_GetSecurityId(m, L"file:///C:/Windows/notepad.exe", id, &n, 0);
        say("its name %lx %d", r, r ? 0 : !memcmp(id, "file:", 5));
        zone = 99;
        r = IInternetSecurityManager_MapUrlToZone(m, NULL, &zone, 0);
        say("nothing %lx", r);
        IInternetSecurityManager_Release(m);
    }
    CoUninitialize();
}
T(NdrOleFree) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMalloc *m = NULL;
    CoGetMalloc(1, &m);
    char *p = NdrOleAllocate(100);
    say("%d, from the pool of COM %d, %d bytes", p != NULL, IMalloc_DidAlloc(m, p), (int)IMalloc_GetSize(m, p));
    memset(p, 1, 100);
    NdrOleFree(p);
    NdrOleFree(CoTaskMemAlloc(50));
    NdrOleFree(NULL);
    say("three freed, heap whole %d", HeapValidate(GetProcessHeap(), 0, NULL));
    IMalloc_Release(m);
    CoUninitialize();
}
