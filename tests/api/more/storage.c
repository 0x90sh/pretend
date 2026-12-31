// libs: ole32 oleaut32 uuid propsys rpcrt4
#define COBJMACROS
#include "api.h"
#include "base/wide.h"
#include <objbase.h>
#include <ole2.h>
#include <olectl.h>
#include <propsys.h>
#include <propkey.h>
#include <propvarutil.h>
#include <midles.h>

static const CLSID mine = {0x5a1c7e06, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static const IID unknown = {0x12345678, 0x9abc, 0x4def, {1, 2, 3, 4, 5, 6, 7, 8}};

T(GetHGlobalFromILockBytes) {
    ILockBytes *b = NULL;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 10), h = NULL;
    ULONG n = 0;
    say("%lx", CreateILockBytesOnHGlobal(g, FALSE, &b));
    say("written %lx", ILockBytes_WriteAt(b, (ULARGE_INTEGER){0}, "memory", 7, &n));
    HRESULT r = GetHGlobalFromILockBytes(b, &h);
    say("%lx, the same %d, %s", r, h == g, (char *)GlobalLock(h));
    GlobalUnlock(h);
    ILockBytes_Release(b);
    say("still there %d", GlobalSize(g) >= 7);
    GlobalFree(g);
    CreateILockBytesOnHGlobal(NULL, TRUE, &b);
    h = NULL;
    r = GetHGlobalFromILockBytes(b, &h);
    say("its own %lx %d, %d bytes", r, h != NULL, (int)GlobalSize(h));
    ILockBytes_Release(b);
    say("nothing %lx", GetHGlobalFromILockBytes(NULL, &h));
}
T(StgOpenStorageOnILockBytes) {
    ILockBytes *b = NULL;
    IStorage *s = NULL, *t = NULL;
    IStream *f = NULL;
    ULONG n = 0;
    char text[20] = "";
    CreateILockBytesOnHGlobal(NULL, TRUE, &b);
    say("nothing in it %lx", StgOpenStorageOnILockBytes(b, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &s));
    say("made %lx", StgCreateDocfileOnILockBytes(b, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s));
    IStorage_CreateStream(s, L"part", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &f);
    f->lpVtbl->Write(f, "hello", 5, &n);
    IStream_Release(f);
    WriteClassStg(s, &mine);
    IStorage_Commit(s, STGC_DEFAULT);
    IStorage_Release(s);
    HRESULT r = StgOpenStorageOnILockBytes(b, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &t);
    say("opened %lx %d, is one %lx", r, t != NULL, StgIsStorageILockBytes(b));
    if (t) {
        CLSID c = {0};
        ReadClassStg(t, &c);
        say("its class %d", IsEqualCLSID(&c, &mine));
        r = IStorage_OpenStream(t, L"part", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &f);
        f->lpVtbl->Read(f, text, 20, &n);
        say("%lx, %lu %s", r, n, text);
        IStream_Release(f);
        say("to write %lx", IStorage_CreateStream(t, L"other", STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &f));
        IStorage_Release(t);
    }
    ILockBytes_WriteAt(b, (ULARGE_INTEGER){0}, "no storage at all", 17, &n);
    say("damaged %lx", StgOpenStorageOnILockBytes(b, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &t));
    ILockBytes_Release(b);
    say("nothing %lx", StgOpenStorageOnILockBytes(NULL, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &t));
}
static HRESULT refuses;
static HRESULT STDMETHODCALLTYPE query(IPersistStream *t, REFIID id, void **out) { *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE one(IPersistStream *t) { return 1; }
static HRESULT STDMETHODCALLTYPE class_of(IPersistStream *t, CLSID *c) {
    say("asked for its class");
    *c = mine;
    return refuses;
}
static HRESULT STDMETHODCALLTYPE dirty(IPersistStream *t) { say("asked for changes"); return S_FALSE; }
static HRESULT STDMETHODCALLTYPE load(IPersistStream *t, IStream *s) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE save(IPersistStream *t, IStream *s, BOOL clear) {
    say("asked to save, clear %d", clear);
    return s->lpVtbl->Write(s, "word", 4, NULL);
}
static HRESULT STDMETHODCALLTYPE most(IPersistStream *t, ULARGE_INTEGER *n) { return E_NOTIMPL; }
static IPersistStreamVtbl table = {query, one, one, class_of, dirty, load, save, most};
static IPersistStream thing = {&table};
T(OleSaveToStream) {
    IStream *s = NULL;
    HGLOBAL g = NULL;
    STATSTG st = {0};
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    refuses = S_OK;
    say("%lx", OleSaveToStream(&thing, s));
    IStream_Stat(s, &st, STATFLAG_NONAME);
    GetHGlobalFromStream(s, &g);
    BYTE *p = GlobalLock(g);
    say("%lu bytes", st.cbSize.LowPart), say_bytes("all", p, 20);
    GlobalUnlock(g);
    refuses = E_FAIL;
    say("without a class %lx", OleSaveToStream(&thing, s));
    IStream_Release(s);
    say("no stream %lx, no thing %lx", OleSaveToStream(&thing, NULL), OleSaveToStream(NULL, s));
}
T(PSCreateMemoryPropertyStore) {
    IPropertyStore *s = NULL;
    IUnknown *u = NULL;
    PROPVARIANT v;
    PROPERTYKEY k = {0};
    DWORD n = 9;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT r = PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&s);
    say("%lx %d", r, s != NULL);
    if (s) {
        IPropertyStore_GetCount(s, &n);
        say("holds %lu", n);
        PROPVARIANT w = {0};
        w.vt = VT_LPWSTR, w.pwszVal = L"a title";
        say("set %lx", IPropertyStore_SetValue(s, &PKEY_Title, &w));
        w.vt = VT_UI4, w.ulVal = 5;
        say("set %lx", IPropertyStore_SetValue(s, &PKEY_Rating, &w));
        IPropertyStore_GetCount(s, &n);
        r = IPropertyStore_GetAt(s, 0, &k);
        say("holds %lu, first %lx %d", n, r, IsEqualGUID(&k.fmtid, &PKEY_Title.fmtid) && k.pid == PKEY_Title.pid);
        r = IPropertyStore_GetValue(s, &PKEY_Title, &v);
        say("%lx, kind %d", r, v.vt), say_w("title", v.vt == VT_LPWSTR ? v.pwszVal : NULL);
        PropVariantClear(&v);
        r = IPropertyStore_GetValue(s, &PKEY_Author, &v);
        say("one that is not there %lx, kind %d", r, v.vt);
        say("behind the end %lx", IPropertyStore_GetAt(s, 2, &k));
        say("kept %lx", IPropertyStore_Commit(s));
        say("also a bag %lx", IPropertyStore_QueryInterface(s, &IID_IPropertyBag, (void **)&u));
        if (u) IUnknown_Release(u);
        IPropertyStore_Release(s);
    }
    say("other interface %lx", PSCreateMemoryPropertyStore(&unknown, (void **)&u));
    CoUninitialize();
}
T(OleLoadPicturePath) {
    BITMAPFILEHEADER h = {0x4d42, 14 + 40 + 8, 0, 0, 54};
    BITMAPINFOHEADER i = {40, 2, 1, 1, 24};
    WCHAR path[MAX_PATH], url[MAX_PATH + 20] = L"file:///";
    DWORD n;
    IPicture *p = NULL;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    GetFullPathNameW(L"pd-pic.bmp", MAX_PATH, path, NULL);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, &h, 14, &n, NULL), WriteFile(f, &i, 40, &n, NULL), WriteFile(f, "\xff\0\0\0\xff\0\0", 8, &n, NULL);
    CloseHandle(f);
    for (int k = 0; k < 2; k++) {
        p = NULL;
        HRESULT r = OleLoadPicturePath(k ? url : path, NULL, 0, 0, &IID_IPicture, (void **)&p);
        say("%s: %lx %d", k ? "address" : "path", r, p != NULL);
        if (p) {
            SHORT kind = -5;
            OLE_XSIZE_HIMETRIC w = 0;
            IPicture_get_Type(p, &kind), IPicture_get_Width(p, &w);
            say("kind %d, wide %d", kind, w > 0);
            IPicture_Release(p);
        }
        wcscat(url, path);
        for (WCHAR *c = url; *c; c++) if (*c == '\\') *c = '/';
    }
    DeleteFileW(path);
    say("no file %lx", OleLoadPicturePath(path, NULL, 0, 0, &IID_IPicture, (void **)&p));
    say("nothing %lx", OleLoadPicturePath(NULL, NULL, 0, 0, &IID_IPicture, (void **)&p));
    CoUninitialize();
}
T(VARIANT_UserMarshal) {
    BYTE room[100], *from = room;
    MIDL_STUB_MESSAGE m = {0};
    RPC_MESSAGE rpc = {0};
    USER_MARSHAL_CB cb = {0};
    VARIANT v, w;
    while ((ULONG_PTR)from & 7) from++;
    rpc.DataRepresentation = NDR_LOCAL_DATA_REPRESENTATION, rpc.Buffer = from, rpc.BufferLength = 80;
    m.RpcMsg = &rpc, m.Buffer = m.BufferStart = from, m.BufferEnd = from + 80, m.BufferLength = 80;
    cb.Flags = MAKELONG(MSHCTX_DIFFERENTMACHINE, NDR_LOCAL_DATA_REPRESENTATION);
    cb.pStubMsg = &m, cb.Signature = USER_MARSHAL_CB_SIGNATURE, cb.CBType = USER_MARSHAL_CB_MARSHALL;
    for (int k = 0; k < 3; k++) {
        memset(&v, 0, sizeof v), memset(&w, 0, sizeof w);
        if (k == 0) v.vt = VT_I4, v.lVal = 0x12345678;
        if (k == 1) v.vt = VT_BSTR, v.bstrVal = SysAllocString(L"hey");
        if (k == 2) v.vt = VT_BOOL, v.boolVal = VARIANT_TRUE;
        memset(from, 0, 80);
        ULONG n = VARIANT_UserSize(&cb.Flags, 0, &v);
        BYTE *to = VARIANT_UserMarshal(&cb.Flags, from, &v);
        BYTE copy[80];
        memcpy(copy, from, 80);
        if (k == 1) say("an address %d", *(DWORD *)(copy + 20) != 0), memset(copy + 20, 0, 4);
        say("kind %d: size %lu, written %d", v.vt, n, (int)(to - from)), say_bytes("bytes", copy, to - from);
        cb.CBType = USER_MARSHAL_CB_UNMARSHALL;
        to = VARIANT_UserUnmarshal(&cb.Flags, from, &w);
        cb.CBType = USER_MARSHAL_CB_MARSHALL;
        say("read %d, the same %d", (int)(to - from), VarCmp(&v, &w, LOCALE_INVARIANT, 0) == VARCMP_EQ || v.vt == VT_BOOL && w.boolVal == v.boolVal);
        VARIANT_UserFree(&cb.Flags, &w);
        VariantClear(&v);
    }
}
T(VarDateFromStr) {
    static const WCHAR *const all[] = {L"1/2/2024", L"2/30/2024", L"December 31, 1999 11:59:59 PM", L"2024-02-29 06:00", L"18:00", L"hello", L"", L"1/1/1900", L"12/30/1899"};
    for (int i = 0; i < _countof(all); i++) {
        DATE d = -1;
        HRESULT r = VarDateFromStr(all[i], 0x409, LOCALE_NOUSEROVERRIDE, &d);
        say("%ls: %lx %.6f", all[i], r, d);
    }
    DATE d = -1;
    HRESULT r = VarDateFromStr(L"1.2.2024", 0x407, LOCALE_NOUSEROVERRIDE, &d);
    say("german %lx %.1f", r, d);
    r = VarDateFromStr(L"1/2/2024 18:00", 0x409, LOCALE_NOUSEROVERRIDE | VAR_TIMEVALUEONLY, &d);
    say("only the time %lx %.2f", r, d);
    r = VarDateFromStr(L"1/2/2024 18:00", 0x409, LOCALE_NOUSEROVERRIDE | VAR_DATEVALUEONLY, &d);
    say("only the date %lx %.2f", r, d);
    say("nothing %lx", VarDateFromStr(NULL, 0x409, 0, &d));
}
T(SafeArrayPtrOfIndex) {
    SAFEARRAYBOUND b[2] = {{3, 10}, {4, -1}};
    SAFEARRAY *a = SafeArrayCreate(VT_I4, 2, b);
    int *first = a->pvData, *p = NULL;
    static const LONG places[][2] = {{10, -1}, {11, -1}, {10, 0}, {12, 2}, {13, 0}, {9, 0}, {10, 3}, {10, -2}};
    for (int i = 0; i < _countof(places); i++) {
        p = NULL;
        HRESULT r = SafeArrayPtrOfIndex(a, (LONG *)places[i], (void **)&p);
        say("%ld,%ld: %lx, at %d", places[i][0], places[i][1], r, p ? (int)(p - first) : -1);
    }
    LONG at[2] = {11, 1}, v = 0;
    SafeArrayPtrOfIndex(a, at, (void **)&p);
    *p = 77;
    SafeArrayGetElement(a, at, &v);
    say("written there %ld, locks %lu", v, a->cLocks);
    say("no array %lx, no place %lx", SafeArrayPtrOfIndex(NULL, at, (void **)&p), SafeArrayPtrOfIndex(a, NULL, (void **)&p));
    SafeArrayDestroy(a);
}
