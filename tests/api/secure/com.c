// libs: user32 ole32 oleaut32 uuid advapi32
#define COBJMACROS
#include "api.h"
#include <objbase.h>
#include <shlobj.h>

static const CLSID nobody = {0x12345678, 0x9abc, 0x4def, {1, 2, 3, 4, 5, 6, 7, 8}};
static const CLSID mine = {0x5a1c7e02, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x02}};
static const WCHAR *text(REFGUID g) {
    static WCHAR w[40];
    StringFromGUID2(g, w, 40);
    return w;
}

static long held;
static HRESULT STDMETHODCALLTYPE query(IClassFactory *t, REFIID id, void **out) {
    if (IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IClassFactory)) return *out = t, InterlockedIncrement(&held), S_OK;
    return *out = NULL, E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IClassFactory *t) { return InterlockedIncrement(&held); }
static ULONG STDMETHODCALLTYPE drop(IClassFactory *t) { return InterlockedDecrement(&held); }
static HRESULT STDMETHODCALLTYPE create(IClassFactory *t, IUnknown *outer, REFIID id, void **out) {
    if (outer) return *out = NULL, CLASS_E_NOAGGREGATION;
    return query(t, id, out);
}
static HRESULT STDMETHODCALLTYPE lock(IClassFactory *t, BOOL on) { return S_OK; }
static IClassFactoryVtbl table = {query, add, drop, create, lock};
static IClassFactory thing = {&table};

T(CoInitialize) {
    say("%lx", CoInitialize(NULL));
    say("again %lx", CoInitialize(NULL));
    CoUninitialize();
    CoUninitialize();
    say("reserved %lx", CoInitialize(&held));
}
T(CoInitializeEx) {
    say("%lx", CoInitializeEx(NULL, COINIT_MULTITHREADED));
    say("other kind %lx", CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    APTTYPE a = 9;
    APTTYPEQUALIFIER q = 9;
    say("%lx", CoGetApartmentType(&a, &q));
    say("%d %d", a, q);
    CoUninitialize();
    say("%lx", CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE));
    say("%lx", CoGetApartmentType(&a, &q));
    say("%d %d", a, q);
    CoUninitialize();
    say("without %lx", CoGetApartmentType(&a, &q));
    say("flags %lx", CoInitializeEx(NULL, 0x100));
}
T(CoUninitialize) {
    IUnknown *u;
    CoInitialize(NULL);
    CoUninitialize();
    say("closed %lx", CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u));
    CoUninitialize();
}
T(OleInitialize) {
    say("%lx", OleInitialize(NULL));
    say("again %lx", OleInitialize(NULL));
    OleUninitialize(), OleUninitialize();
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    say("other kind %lx", OleInitialize(NULL));
    CoUninitialize();
}
T(OleUninitialize) {
    OleInitialize(NULL);
    OleUninitialize();
    APTTYPE a;
    APTTYPEQUALIFIER q;
    say("%lx", CoGetApartmentType(&a, &q));
}
T(CoInitializeSecurity) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    say("%lx", CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
    say("again %lx", CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
    CoUninitialize();
    say("without %lx", CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL));
}
T(CoTaskMemAlloc) {
    BYTE *p = CoTaskMemAlloc(100);
    say("%d", p != NULL);
    memset(p, 1, 100);
    CoTaskMemFree(p);
    p = CoTaskMemAlloc(0);
    say("nothing %d", p != NULL);
    CoTaskMemFree(p);
    say("too much %d", CoTaskMemAlloc((SIZE_T)-1) == NULL);
}
T(CoTaskMemRealloc) {
    char *p = CoTaskMemRealloc(NULL, 10);
    strcpy(p, "hello");
    p = CoTaskMemRealloc(p, 1000);
    say("%s", p);
    say("%d", CoTaskMemRealloc(p, 0) == NULL);
}
T(CoTaskMemFree) {
    CoTaskMemFree(CoTaskMemAlloc(5));
    CoTaskMemFree(NULL);
    say("fine");
}
T(CoGetMalloc) {
    IMalloc *m = NULL;
    say("%lx", CoGetMalloc(1, &m));
    void *p = IMalloc_Alloc(m, 33);
    say("%d %d %d", (int)IMalloc_GetSize(m, p), IMalloc_DidAlloc(m, p), IMalloc_DidAlloc(m, m));
    p = IMalloc_Realloc(m, p, 77);
    say("%d", (int)IMalloc_GetSize(m, p));
    IMalloc_Free(m, p);
    IMalloc_HeapMinimize(m);
    IMalloc_Release(m);
    say("other %lx", CoGetMalloc(2, &m));
    say("%d", m == NULL);
}
T(CoCreateGuid) {
    GUID a, b;
    say("%lx", CoCreateGuid(&a));
    say("%lx", CoCreateGuid(&b));
    say("%d, version %x, kind %x", memcmp(&a, &b, 16) != 0, a.Data3 >> 12, a.Data4[0] >> 6);
}
T(IsEqualGUID) {
    BOOL(WINAPI * same)(REFGUID, REFGUID) = (void *)GetProcAddress(GetModuleHandleA("ole32"), "IsEqualGUID");
    CLSID c = mine;
    say("%d %d", same(&mine, &c), same(&mine, &nobody));
}
T(StringFromGUID2) {
    WCHAR w[39];
    say("%d", StringFromGUID2(&mine, w, 39));
    say("%ls", w);
    say("too small %d", StringFromGUID2(&mine, w, 38));
}
T(StringFromCLSID) {
    WCHAR *w = NULL;
    say("%lx", StringFromCLSID(&mine, &w));
    say("%ls", w);
    CoTaskMemFree(w);
}
T(CLSIDFromString) {
    CLSID c;
    const WCHAR *all[] = {L"{5A1C7E02-3B4D-4C5E-9122-334455667702}", L"{5a1c7e02-3b4d-4c5e-9122-334455667702}", L"5A1C7E02-3B4D-4C5E-9122-334455667702", L"{5A1C7E02-3B4D-4C5E-9122-33445566770}", L"{XA1C7E02-3B4D-4C5E-9122-334455667702}", L"Folder", L"pdtest.none", L""};
    for (int i = 0; i < 8; i++) {
        memset(&c, 0xee, sizeof c);
        say("%lx", CLSIDFromString(all[i], &c));
        say("%ls", text(&c));
    }
    say("NULL %lx", CLSIDFromString(NULL, &c));
    say("%ls", text(&c));
}
T(IIDFromString) {
    IID c;
    say("%lx", IIDFromString(L"{00000000-0000-0000-C000-000000000046}", &c));
    say("%d", IsEqualIID(&c, &IID_IUnknown));
    say("bad %lx", IIDFromString(L"{0000}", &c));
    say("name %lx", IIDFromString(L"Folder", &c));
    say("NULL %lx", IIDFromString(NULL, &c));
}
T(CLSIDFromProgID) {
    CLSID c;
    WCHAR *w = NULL;
    say("%lx", CLSIDFromProgID(L"Scripting.FileSystemObject", &c));
    say("%ls", text(&c));
    say("back %lx", ProgIDFromCLSID(&c, &w));
    say("%ls", w);
    CoTaskMemFree(w);
    say("%lx", CLSIDFromProgID(L"WScript.Shell", &c));
    say("%ls", text(&c));
    say("none %lx", CLSIDFromProgID(L"pdtest.none", &c));
}
T(CoCreateInstance) {
    IUnknown *u = (IUnknown *)5;
    say("without %lx", CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u));
    say("%d", u == NULL);
    CoInitialize(NULL);
    IShellLinkW *l = NULL;
    say("a link %lx", CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&l));
    IPersistFile *f = NULL;
    say("file %lx", IShellLinkW_QueryInterface(l, &IID_IPersistFile, (void **)&f));
    CLSID c;
    say("%lx %d", IPersistFile_GetClassID(f, &c), IsEqualCLSID(&c, &CLSID_ShellLink));
    IPersistFile_Release(f), IShellLinkW_Release(l);
    say("nobody %lx", CoCreateInstance(&nobody, NULL, CLSCTX_ALL, &IID_IUnknown, (void **)&u));
    say("other side %lx", CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IStorage, (void **)&u));
    say("%d", u == NULL);
    say("no place %lx", CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, NULL));
    CLSID x;
    CLSIDFromProgID(L"Scripting.Dictionary", &x);
    say("dictionary %lx", CoCreateInstance(&x, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&u));
    IUnknown_Release(u);
    CoUninitialize();
}
T(CoRevokeClassObject) {
    CoInitialize(NULL);
    DWORD key = 0;
    IUnknown *u = NULL;
    say("%lx", CoRegisterClassObject(&mine, (IUnknown *)&thing, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &key));
    say("%d", key != 0);
    say("made %lx", CoCreateInstance(&mine, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u));
    say("%d", u == (IUnknown *)&thing);
    if (u) IUnknown_Release(u);
    say("revoke %lx", CoRevokeClassObject(key));
    say("twice %lx", CoRevokeClassObject(key));
    say("gone %lx", CoCreateInstance(&mine, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u));
    CoUninitialize();
}
T(CoFreeUnusedLibraries) {
    CoInitialize(NULL);
    CoFreeUnusedLibraries();
    CoUninitialize();
    say("fine");
}
T(CoCreateFreeThreadedMarshaler) {
    IUnknown *u = NULL;
    IMarshal *m = NULL;
    CoInitialize(NULL);
    say("%lx", CoCreateFreeThreadedMarshaler(NULL, &u));
    say("%lx", IUnknown_QueryInterface(u, &IID_IMarshal, (void **)&m));
    CLSID c;
    say("%lx", IMarshal_GetUnmarshalClass(m, &IID_IUnknown, u, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &c));
    say("%ls", text(&c));
    DWORD n = 0;
    say("%lx", IMarshal_GetMarshalSizeMax(m, &IID_IUnknown, u, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &n));
    say("%lu", n);
    IMarshal_Release(m), IUnknown_Release(u);
    CoUninitialize();
}
T(CoDisconnectObject) {
    CoInitialize(NULL);
    held = 5;
    say("never passed on %lx", CoDisconnectObject((IUnknown *)&thing, 0));
    IStream *s = NULL;
    say("%lx", CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&thing, &s));
    say("more hold it %d", held > 5);
    say("%lx", CoDisconnectObject((IUnknown *)&thing, 0));
    say("%ld", held);
    IStream_Release(s);
    CoUninitialize();
}
T(CoLockObjectExternal) {
    CoInitialize(NULL);
    held = 5;
    say("%lx", CoLockObjectExternal((IUnknown *)&thing, TRUE, FALSE));
    say("held %d", held > 5);
    say("%lx", CoLockObjectExternal((IUnknown *)&thing, FALSE, TRUE));
    say("%ld", held);
    CoUninitialize();
}
static DWORD WINAPI other(void *s) {
    IClassFactory *f = NULL;
    IUnknown *u = NULL;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    say("get %lx", CoGetInterfaceAndReleaseStream(s, &IID_IClassFactory, (void **)&f));
    say("another pointer %d", f && f != &thing);
    if (f) {
        say("proxy %lx", CoSetProxyBlanket((IUnknown *)f, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE));
        say("create %lx", IClassFactory_CreateInstance(f, NULL, &IID_IUnknown, (void **)&u));
        if (u) IUnknown_Release(u);
        IClassFactory_Release(f);
    }
    CoUninitialize();
    return 0;
}
T(CoMarshalInterThreadInterfaceInStream) {
    IStream *s = NULL;
    DWORD i;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    held = 5;
    say("%lx", CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&thing, &s));
    HANDLE t = CreateThread(NULL, 0, other, s, 0, NULL);
    say("wait %lx", CoWaitForMultipleHandles(0, INFINITE, 1, &t, &i));
    CloseHandle(t);
    CoUninitialize();
}
T(CoSetProxyBlanket) {
    CoInitialize(NULL);
    say("no proxy %lx", CoSetProxyBlanket((IUnknown *)&thing, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE));
    say("nothing %lx", CoSetProxyBlanket(NULL, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE));
    CoUninitialize();
}
T(CreateStreamOnHGlobal) {
    IStream *s = NULL;
    ULONG n = 0;
    STATSTG t;
    LARGE_INTEGER at = {0};
    ULARGE_INTEGER now, size;
    char b[8] = {0};
    say("%lx", CreateStreamOnHGlobal(NULL, TRUE, &s));
    say("%lx", IStream_Write(s, "hello", 5, &n));
    say("%lu", n);
    at.QuadPart = -4;
    say("%lx", IStream_Seek(s, at, STREAM_SEEK_CUR, &now));
    say("%d", (int)now.QuadPart);
    say("%lx", IStream_Read(s, b, 8, &n));
    say("%lu %s", n, b);
    say("at the end %lx", IStream_Read(s, b, 8, &n));
    say("%lu", n);
    at.QuadPart = -44;
    say("before the start %lx", IStream_Seek(s, at, STREAM_SEEK_SET, NULL));
    size.QuadPart = 100;
    say("%lx", IStream_SetSize(s, size));
    say("%lx", IStream_Stat(s, &t, STATFLAG_NONAME));
    say("%d %lu %lu %d", (int)t.cbSize.QuadPart, t.type, t.grfMode, t.pwcsName == NULL);
    IStream *c = NULL;
    say("%lx", IStream_Clone(s, &c));
    if (c) IStream_Release(c);
    say("%lu", IStream_Release(s));
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    say("own memory %lx", CreateStreamOnHGlobal(h, FALSE, &s));
    IStream_Stat(s, &t, STATFLAG_NONAME);
    say("%d", t.cbSize.QuadPart >= 10);
    IStream_Release(s);
    say("still there %d", GlobalSize(h) >= 10);
    GlobalFree(h);
}
T(GetHGlobalFromStream) {
    IStream *s = NULL;
    HGLOBAL h = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    IStream_Write(s, "hello", 5, NULL);
    say("%lx", GetHGlobalFromStream(s, &h));
    say("%.5s", (char *)GlobalLock(h));
    GlobalUnlock(h);
    IStream_Release(s);
    say("none %lx", GetHGlobalFromStream(NULL, &h));
}
T(CreateILockBytesOnHGlobal) {
    ILockBytes *l = NULL;
    ULARGE_INTEGER at = {3};
    ULONG n = 0;
    STATSTG t;
    HGLOBAL h;
    say("%lx", CreateILockBytesOnHGlobal(NULL, TRUE, &l));
    say("%lx", ILockBytes_WriteAt(l, at, "hello", 5, &n));
    say("%lu", n);
    char b[8] = {0};
    at.QuadPart = 4;
    say("%lx", ILockBytes_ReadAt(l, at, b, 8, &n));
    say("%lu %s", n, b);
    say("%lx", ILockBytes_Stat(l, &t, STATFLAG_NONAME));
    say("%d %lu", (int)t.cbSize.QuadPart, t.type);
    say("%lx", GetHGlobalFromILockBytes(l, &h));
    ILockBytes_Release(l);
}
T(StgCreateDocfileOnILockBytes) {
    ILockBytes *l = NULL;
    IStorage *r = NULL, *b = NULL;
    IStream *s = NULL;
    CoInitialize(NULL);
    CreateILockBytesOnHGlobal(NULL, TRUE, &l);
    say("%lx", StgCreateDocfileOnILockBytes(l, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &r));
    say("%lx", IStorage_CreateStorage(r, L"below", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &b));
    say("%lx", IStorage_CreateStream(b, L"text", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s));
    say("%lx", IStream_Write(s, "hello", 5, NULL));
    IStream_Release(s), IStorage_Release(b);
    say("%lx", IStorage_SetClass(r, &mine));
    say("%lx", IStorage_Commit(r, STGC_DEFAULT));
    IStorage_Release(r);
    say("is it one %lx", StgIsStorageILockBytes(l));
    say("open %lx", StgOpenStorageOnILockBytes(l, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &r));
    IEnumSTATSTG *e = NULL;
    STATSTG t;
    IStorage_EnumElements(r, 0, NULL, 0, &e);
    while (IEnumSTATSTG_Next(e, 1, &t, NULL) == S_OK) {
        say("%ls %lu", t.pwcsName, t.type);
        CoTaskMemFree(t.pwcsName);
    }
    IEnumSTATSTG_Release(e);
    say("%lx", IStorage_OpenStorage(r, L"below", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &b));
    say("%lx", IStorage_OpenStream(b, L"text", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s));
    char x[8] = {0};
    IStream_Read(s, x, 8, NULL);
    say("%s", x);
    IStream_Release(s);
    say("none %lx", IStorage_OpenStream(b, L"other", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s));
    IStorage_Release(b), IStorage_Release(r);
    ILockBytes_Release(l);
    CoUninitialize();
}
T(PropVariantClear) {
    PROPVARIANT v;
    PropVariantInit(&v);
    v.vt = VT_LPWSTR;
    v.pwszVal = CoTaskMemAlloc(20);
    wcscpy(v.pwszVal, L"text");
    PROPVARIANT c;
    say("%lx", PropVariantCopy(&c, &v));
    say("%ls %d", c.pwszVal, c.pwszVal != v.pwszVal);
    say("%lx", PropVariantClear(&v));
    say("%d", v.vt);
    PropVariantClear(&c);
    v.vt = 0x7777;
    say("unknown %lx", PropVariantClear(&v));
    say("NULL %lx", PropVariantClear(NULL));
}
