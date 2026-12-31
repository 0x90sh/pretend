// OLE embedding: ole32 and oleaut32 functions for objects inside the documents of other programs.
// libs: user32 ole32 oleaut32 uuid
#define COBJMACROS
#include "api.h"
#include "base/wide.h"
#include <ole2.h>
#include <olectl.h>

static const CLSID mine = {0x5a1c7e07, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static const CLSID nobody = {0x5a1c7e08, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
#define C STDMETHODCALLTYPE

static IOleObject o;
static IPersistStorage ps;
static IPersistFile pf;
static IRunnableObject run;
static IClassFactory make;
static BOOL can_run, running;
static HRESULT face(REFIID id, void **out) {
    *out = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IOleObject) ? (void *)&o
         : IsEqualIID(id, &IID_IPersistStorage) || IsEqualIID(id, &IID_IPersist) ? (void *)&ps
         : IsEqualIID(id, &IID_IPersistFile) ? (void *)&pf
         : IsEqualIID(id, &IID_IRunnableObject) && can_run ? (void *)&run : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
#define TOLD(line) { say line; return S_OK; }
static HRESULT C o_query(IOleObject *t, REFIID id, void **out) { return face(id, out); }
static ULONG C o_one(IOleObject *t) { return 1; }
static HRESULT C o_site(IOleObject *t, IOleClientSite *s) TOLD(("  gets a place %d", s != NULL))
static HRESULT C o_get_site(IOleObject *t, IOleClientSite **s) { *s = NULL; return S_OK; }
static HRESULT C o_names(IOleObject *t, LPCOLESTR a, LPCOLESTR b) TOLD(("  gets names"))
static HRESULT C o_close(IOleObject *t, DWORD how) TOLD(("  closed %lu", how))
static HRESULT C o_moniker(IOleObject *t, DWORD which, IMoniker *m) TOLD(("  gets a moniker %lu", which))
static HRESULT C o_get_moniker(IOleObject *t, DWORD how, DWORD which, IMoniker **m) { *m = NULL; return E_NOTIMPL; }
static HRESULT C o_init(IOleObject *t, IDataObject *d, BOOL make, DWORD r) { return E_NOTIMPL; }
static HRESULT C o_clip(IOleObject *t, DWORD r, IDataObject **d) { return E_NOTIMPL; }
static HRESULT C o_verb(IOleObject *t, LONG v, MSG *m, IOleClientSite *s, LONG i, HWND w, LPCRECT r) TOLD(("  verb %ld", v))
static HRESULT C o_verbs(IOleObject *t, IEnumOLEVERB **e) { return OLE_S_USEREG; }
static HRESULT C o_update(IOleObject *t) { return S_OK; }
static HRESULT C o_class(IOleObject *t, CLSID *c) { *c = mine; return S_OK; }
static HRESULT C o_type(IOleObject *t, DWORD k, LPOLESTR *s) { return OLE_S_USEREG; }
static HRESULT C o_extent(IOleObject *t, DWORD a, SIZEL *s) TOLD(("  gets a size"))
static HRESULT C o_advise(IOleObject *t, IAdviseSink *s, DWORD *c) { *c = 1; return S_OK; }
static HRESULT C o_unadvise(IOleObject *t, DWORD c) { return S_OK; }
static HRESULT C o_advises(IOleObject *t, IEnumSTATDATA **e) { return E_NOTIMPL; }
static HRESULT C o_misc(IOleObject *t, DWORD a, DWORD *s) { say("  asked for its status %lu", a); *s = 0; return S_OK; }
static HRESULT C o_colours(IOleObject *t, LOGPALETTE *p) { return E_NOTIMPL; }
static IOleObjectVtbl o_table = {o_query, o_one, o_one, o_site, o_get_site, o_names, o_close, o_moniker, o_get_moniker, o_init, o_clip, o_verb, o_verbs, o_update, o_update, o_class, o_type, o_extent, o_extent, o_advise, o_unadvise, o_advises, o_misc, o_colours};
static HRESULT C ps_query(IPersistStorage *t, REFIID id, void **out) { return face(id, out); }
static ULONG C ps_one(IPersistStorage *t) { return 1; }
static HRESULT C ps_class(IPersistStorage *t, CLSID *c) { *c = mine; return S_OK; }
static HRESULT C ps_dirty(IPersistStorage *t) { return S_FALSE; }
static HRESULT C ps_new(IPersistStorage *t, IStorage *s) TOLD(("  begins with a new storage %d", s != NULL))
static HRESULT C ps_load(IPersistStorage *t, IStorage *s) TOLD(("  loads from a storage"))
static HRESULT C ps_save(IPersistStorage *t, IStorage *s, BOOL same) TOLD(("  saves, the same storage %d", same))
static HRESULT C ps_saved(IPersistStorage *t, IStorage *s) { return S_OK; }
static HRESULT C ps_off(IPersistStorage *t) { return S_OK; }
static IPersistStorageVtbl ps_table = {ps_query, ps_one, ps_one, ps_class, ps_dirty, ps_new, ps_load, ps_save, ps_saved, ps_off};
static HRESULT C pf_query(IPersistFile *t, REFIID id, void **out) { return face(id, out); }
static ULONG C pf_one(IPersistFile *t) { return 1; }
static HRESULT C pf_class(IPersistFile *t, CLSID *c) { *c = mine; return S_OK; }
static HRESULT C pf_dirty(IPersistFile *t) { return S_FALSE; }
static HRESULT C pf_load(IPersistFile *t, LPCOLESTR name, DWORD mode) TOLD(("  loads the file %ls", wcsrchr(name, '\\') ? wcsrchr(name, '\\') + 1 : name))
static HRESULT C pf_save(IPersistFile *t, LPCOLESTR name, BOOL keep) { return E_NOTIMPL; }
static HRESULT C pf_saved(IPersistFile *t, LPCOLESTR name) { return S_OK; }
static HRESULT C pf_now(IPersistFile *t, LPOLESTR *name) { return E_NOTIMPL; }
static IPersistFileVtbl pf_table = {pf_query, pf_one, pf_one, pf_class, pf_dirty, pf_load, pf_save, pf_saved, pf_now};
static HRESULT C r_query(IRunnableObject *t, REFIID id, void **out) { return face(id, out); }
static ULONG C r_one(IRunnableObject *t) { return 1; }
static HRESULT C r_class(IRunnableObject *t, CLSID *c) { *c = mine; return S_OK; }
static HRESULT C r_run(IRunnableObject *t, IBindCtx *b) { running = TRUE; return S_OK; }
static BOOL C r_is(IRunnableObject *t) { return running; }
static HRESULT C r_lock(IRunnableObject *t, BOOL on, BOOL close) { return S_OK; }
static HRESULT C r_contained(IRunnableObject *t, BOOL on) { return S_OK; }
static IRunnableObjectVtbl r_table = {r_query, r_one, r_one, r_class, r_run, r_is, r_lock, r_contained};
static HRESULT C m_query(IClassFactory *t, REFIID id, void **out) { *out = t; return IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IClassFactory) ? S_OK : (*out = NULL, E_NOINTERFACE); }
static ULONG C m_one(IClassFactory *t) { return 1; }
static HRESULT C m_create(IClassFactory *t, IUnknown *outer, REFIID id, void **out) { say("  made"); return face(id, out); }
static HRESULT C m_lock(IClassFactory *t, BOOL on) { return S_OK; }
static IClassFactoryVtbl m_table = {m_query, m_one, m_one, m_create, m_lock};
static IOleObject o = {&o_table};
static IPersistStorage ps = {&ps_table};
static IPersistFile pf = {&pf_table};
static IRunnableObject run = {&r_table};
static IClassFactory make = {&m_table};

static DWORD known;
static IStorage *begin(void) {
    IStorage *s = NULL;
    ILockBytes *b = NULL;
    OleInitialize(NULL);
    CoRegisterClassObject(&mine, (IUnknown *)&make, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &known);
    CreateILockBytesOnHGlobal(NULL, TRUE, &b);
    StgCreateDocfileOnILockBytes(b, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s);
    ILockBytes_Release(b);
    can_run = running = FALSE;
    return s;
}
static void end(IStorage *s) {
    IStorage_Release(s);
    CoRevokeClassObject(known);
    OleUninitialize();
}
T(OleCreate) {
    IStorage *s = begin();
    IUnknown *u = NULL;
    HRESULT r = OleCreate(&mine, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, s, (void **)&u);
    say("%lx, the thing itself %d", r, u == (IUnknown *)&o);
    CLSID c = {0};
    ReadClassStg(s, &c);
    say("the storage knows its class %d", IsEqualCLSID(&c, &mine));
    can_run = TRUE, u = NULL;
    r = OleCreate(&mine, &IID_IOleObject, OLERENDER_DRAW, NULL, NULL, s, (void **)&u);
    say("to be drawn %lx %d, runs %d", r, u != NULL, running);
    say("unknown class %lx", OleCreate(&nobody, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, s, (void **)&u));
    say("no storage %lx", OleCreate(&mine, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, NULL, (void **)&u));
    say("no such way %lx", OleCreate(&mine, &IID_IOleObject, 77, NULL, NULL, s, (void **)&u));
    end(s);
}
T(OleCreateFromFile) {
    IStorage *s = begin(), *d = NULL;
    IUnknown *u = NULL;
    WCHAR path[MAX_PATH];
    CLSID c = {0};
    GetFullPathNameW(L"pd-doc.stg", MAX_PATH, path, NULL);
    StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &d);
    WriteClassStg(d, &mine);
    IStorage_Release(d);
    HRESULT r = GetClassFile(path, &c);
    say("whose file %lx %d", r, IsEqualCLSID(&c, &mine));
    WCHAR before[MAX_PATH], temp[MAX_PATH];
    GetEnvironmentVariableW(L"TMP", before, MAX_PATH);
    GetFullPathNameW(L"pd-temp", MAX_PATH, temp, NULL);
    CreateDirectoryW(temp, NULL);
    SetEnvironmentVariableW(L"TMP", temp);
    static const CLSID package = {0x3000c, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
    r = OleCreateFromFile(&CLSID_NULL, path, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, s, (void **)&u);
    say("%lx, the thing itself %d", r, u == (IUnknown *)&o);
    if (u) {
        r = IOleObject_GetUserClassID((IOleObject *)u, &c);
        say("%lx, a package %d", r, IsEqualCLSID(&c, &package));
        IUnknown_Release(u), u = NULL;
    }
    SetEnvironmentVariableW(L"TMP", before);
    WIN32_FIND_DATAW left;
    HANDLE h = FindFirstFileW(L"pd-temp\\*.stg", &left);
    say("a copy is left %d", h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        do swprintf(temp, MAX_PATH, L"pd-temp\\%s", left.cFileName), DeleteFileW(temp);
        while (FindNextFileW(h, &left));
        FindClose(h);
    }
    RemoveDirectoryW(L"pd-temp");
    DeleteFileW(path);
    say("no file %lx", OleCreateFromFile(&CLSID_NULL, path, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, s, (void **)&u));
    say("no name %lx", OleCreateFromFile(&CLSID_NULL, NULL, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, s, (void **)&u));
    say("no storage %lx", OleCreateFromFile(&CLSID_NULL, path, &IID_IOleObject, OLERENDER_NONE, NULL, NULL, NULL, (void **)&u));
    end(s);
}
T(OleIsRunning) {
    can_run = running = FALSE;
    say("cannot tell %d", OleIsRunning(&o));
    can_run = TRUE;
    say("sleeps %d", OleIsRunning(&o));
    say("woken %lx", OleRun((IUnknown *)&o));
    say("runs %d", OleIsRunning(&o));
    running = 5;
    say("another word for yes %d", OleIsRunning(&o));
    say("nothing %d", OleIsRunning(NULL));
}
T(OleRegGetUserType) {
    static const CLSID dib = {0x316, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}}, link = {0x300, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
    WCHAR *s;
    for (DWORD k = 0; k < 5; k++) {
        s = NULL;
        HRESULT r = OleRegGetUserType(&dib, k, &s);
        say("%lu: %lx", k, r), k == USERCLASSTYPE_SHORT ? say("some text %d", s && *s) : say_w("text", s);
        CoTaskMemFree(s);
    }
    s = NULL;
    HRESULT r = OleRegGetUserType(&link, USERCLASSTYPE_FULL, &s);
    say("a link %lx", r), say_w("text", s);
    CoTaskMemFree(s);
    say("unknown class %lx", OleRegGetUserType(&nobody, USERCLASSTYPE_FULL, &s));
    say("no place %lx", OleRegGetUserType(&dib, USERCLASSTYPE_FULL, NULL));
}
