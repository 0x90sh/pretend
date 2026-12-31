// libs: ole32 oleaut32 uuid runtimeobject
#define COBJMACROS
#include "api.h"
#include <oleauto.h>
#include <roapi.h>
#include <winstring.h>

#define US 0x409

T(SysAllocString) {
    BSTR b = SysAllocString(L"hello");
    say("%ls %u %u", b, SysStringLen(b), ((DWORD *)b)[-1]);
    SysFreeString(b);
    say("NULL %d", SysAllocString(NULL) == NULL);
    b = SysAllocString(L"");
    say("empty %d %u", b != NULL, SysStringLen(b));
    SysFreeString(b);
}
T(SysFreeString) {
    SysFreeString(NULL);
    SysFreeString(SysAllocString(L"x"));
    say("fine");
}
T(SysStringLen) {
    BSTR b = SysAllocStringLen(L"a\0b", 3);
    say("%u %u", SysStringLen(b), SysStringLen(NULL));
    say("%d", SysReAllocString(&b, L"another one"));
    say("%u", SysStringLen(b));
    say("%d", SysReAllocStringLen(&b, b, 3));
    say("%ls %u", b, SysStringLen(b));
    SysFreeString(b);
}
T(SysAllocStringLen) {
    BSTR b = SysAllocStringLen(L"hello", 3);
    say("%ls %u", b, SysStringLen(b));
    SysFreeString(b);
    b = SysAllocStringLen(NULL, 4);
    say("%d %u %d", b != NULL, SysStringLen(b), b[4]);
    SysFreeString(b);
    say("too much %d", SysAllocStringLen(NULL, 0x7ffffff0) == NULL);
}
T(SysAllocStringByteLen) {
    BSTR b = SysAllocStringByteLen("abc", 3);
    say("%u %u", SysStringByteLen(b), SysStringLen(b));
    say_bytes("it", b, 5);
    SysFreeString(b);
}
T(SysStringByteLen) {
    BSTR b = SysAllocString(L"abc");
    say("%u %u", SysStringByteLen(b), SysStringByteLen(NULL));
    SysFreeString(b);
}
T(VariantInit) {
    VARIANT v;
    memset(&v, 0xcc, sizeof v);
    VariantInit(&v);
    say("%d", v.vt);
}
T(VariantClear) {
    VARIANT v;
    v.vt = VT_BSTR, v.bstrVal = SysAllocString(L"x");
    say("%lx", VariantClear(&v));
    say("%d", v.vt);
    v.vt = VT_ARRAY | VT_I4, v.parray = SafeArrayCreateVector(VT_I4, 0, 3);
    say("%lx", VariantClear(&v));
    v.vt = 99;
    say("no kind %lx", VariantClear(&v));
    say("%d", v.vt);
    v.vt = VT_I4 | VT_BYREF;
    say("%lx", VariantClear(&v));
}
T(VariantCopy) {
    VARIANT a, b;
    VariantInit(&a), VariantInit(&b);
    a.vt = VT_BSTR, a.bstrVal = SysAllocString(L"text");
    say("%lx", VariantCopy(&b, &a));
    say("%ls %d", b.bstrVal, b.bstrVal != a.bstrVal);
    say("itself %lx", VariantCopy(&a, &a));
    VariantClear(&a);
    a.vt = 99;
    say("no kind %lx", VariantCopy(&b, &a));
    VariantClear(&b);
}
T(VariantCopyInd) {
    VARIANT a, b;
    long n = 7;
    VariantInit(&b);
    a.vt = VT_I4 | VT_BYREF, a.plVal = &n;
    say("%lx", VariantCopyInd(&b, &a));
    say("%d %ld", b.vt, b.lVal);
    BSTR s = SysAllocString(L"far");
    a.vt = VT_BSTR | VT_BYREF, a.pbstrVal = &s;
    say("%lx", VariantCopyInd(&b, &a));
    say("%d %ls %d", b.vt, b.bstrVal, b.bstrVal != s);
    VariantClear(&b);
    SysFreeString(s);
}
T(VariantChangeType) {
    VARIANT a, b;
    VariantInit(&b);
    a.vt = VT_I4, a.lVal = -1234;
    say("%lx", VariantChangeType(&b, &a, 0, VT_BSTR));
    say("%ls", b.bstrVal);
    say("back %lx", VariantChangeType(&b, &b, 0, VT_I2));
    say("%d %d", b.vt, b.iVal);
    a.lVal = 100000;
    say("too big %lx", VariantChangeType(&b, &a, 0, VT_I2));
    a.vt = VT_BSTR, a.bstrVal = SysAllocString(L"12.5");
    say("%lx", VariantChangeTypeEx(&b, &a, US, 0, VT_R8));
    say("%g", b.dblVal);
    say("%lx", VariantChangeTypeEx(&b, &a, US, 0, VT_I4));
    say("%ld", b.lVal);
    SysFreeString(a.bstrVal);
    a.bstrVal = SysAllocString(L"hello");
    say("no number %lx", VariantChangeTypeEx(&b, &a, US, 0, VT_I4));
    SysFreeString(a.bstrVal);
    a.bstrVal = SysAllocString(L"True");
    say("%lx", VariantChangeTypeEx(&b, &a, US, 0, VT_BOOL));
    say("%d", b.boolVal);
    SysFreeString(a.bstrVal);
    a.bstrVal = SysAllocString(L"3/14/2024 5:06:07 PM");
    say("%lx", VariantChangeTypeEx(&b, &a, US, 0, VT_DATE));
    say("%.6f", b.date);
    SysFreeString(a.bstrVal);
    a.vt = VT_DATE, a.date = 45365.25;
    say("%lx", VariantChangeTypeEx(&b, &a, US, VARIANT_NOUSEROVERRIDE, VT_BSTR));
    say("%ls", b.bstrVal);
    VariantClear(&b);
    a.vt = VT_BOOL, a.boolVal = VARIANT_TRUE;
    say("%lx", VariantChangeTypeEx(&b, &a, US, 0, VT_I4));
    say("%ld", b.lVal);
    say("%lx", VariantChangeTypeEx(&b, &a, US, VARIANT_ALPHABOOL, VT_BSTR));
    say("%ls", b.bstrVal);
    VariantClear(&b);
    a.vt = VT_NULL;
    say("null %lx", VariantChangeType(&b, &a, 0, VT_I4));
    a.vt = VT_EMPTY;
    say("empty %lx", VariantChangeType(&b, &a, 0, VT_I4));
    a.vt = VT_CY, a.cyVal.int64 = 123456;
    say("%lx", VariantChangeTypeEx(&b, &a, US, 0, VT_BSTR));
    say("%ls", b.bstrVal);
    VariantClear(&b);
    a.vt = VT_I4;
    say("no kind %lx", VariantChangeType(&b, &a, 0, 99));
}
T(VariantTimeToSystemTime) {
    SYSTEMTIME t = {0};
    say("%d", VariantTimeToSystemTime(45365.7125, &t));
    say("%d-%d-%d %d %d:%d:%d", t.wYear, t.wMonth, t.wDay, t.wDayOfWeek, t.wHour, t.wMinute, t.wSecond);
    say("%d", VariantTimeToSystemTime(-1.25, &t));
    say("%d-%d-%d %d:%d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
    say("too far %d", VariantTimeToSystemTime(1e9, &t));
    double d = 0;
    SYSTEMTIME s = {2024, 2, 0, 29, 12, 30, 15};
    say("%d", SystemTimeToVariantTime(&s, &d));
    say("%.6f", d);
}
T(VarUI4FromStr) {
    ULONG v = 7;
    const WCHAR *all[] = {L"123", L"-1", L"4294967295", L"4294967296", L"&H10", L" 5 ", L"x", L"", L"1,000", L"2.5", L"3.5"};
    for (int i = 0; i < 11; i++) {
        v = 7;
        HRESULT r = VarUI4FromStr((WCHAR *)all[i], US, 0, &v);
        say("%ls: %lx %lu", all[i], r, v);
    }
}
T(VarBstrCmp) {
    BSTR a = SysAllocString(L"abc"), b = SysAllocString(L"ABC"), c = SysAllocString(L"");
    say("%lx", VarBstrCmp(a, a, US, 0));
    say("%lx %lx", VarBstrCmp(a, b, US, 0), VarBstrCmp(b, a, US, 0));
    say("%lx", VarBstrCmp(a, b, US, NORM_IGNORECASE));
    say("%lx %lx", VarBstrCmp(NULL, c, US, 0), VarBstrCmp(NULL, a, US, 0));
    SysFreeString(a), SysFreeString(b), SysFreeString(c);
}
T(SafeArrayCreate) {
    SAFEARRAYBOUND b[2] = {{3, 1}, {4, 0}};
    SAFEARRAY *a = SafeArrayCreate(VT_I2, 2, b);
    say("%d", a != NULL);
    // the bounds are stored in reverse order
    say("%d %x %lu, %lu %ld, %lu %ld", a->cDims, a->fFeatures, a->cbElements, a->rgsabound[0].cElements, a->rgsabound[0].lLbound, a->rgsabound[1].cElements, a->rgsabound[1].lLbound);
    LONG at[2] = {2, 3};
    short v = 77, back = 0;
    say("%lx", SafeArrayPutElement(a, at, &v));
    say("%lx", SafeArrayGetElement(a, at, &back));
    say("%d, place %d", back, ((short *)a->pvData)[3 * 3 + 1]);
    at[0] = 4;
    say("outside %lx", SafeArrayGetElement(a, at, &back));
    SafeArrayDestroy(a);
    say("no kind %d", SafeArrayCreate(99, 1, b) == NULL);
    b[0].cElements = 0x40000000, b[1].cElements = 0x40000000;
    say("too much %d", SafeArrayCreate(VT_I4, 2, b) == NULL);
}
T(SafeArrayCreateVector) {
    SAFEARRAY *a = SafeArrayCreateVector(VT_UI1, 0, 5);
    say("%d %x %lu %lu", a->cDims, a->fFeatures, a->cbElements, a->rgsabound[0].cElements);
    say_bytes("empty", a->pvData, 5);
    SafeArrayDestroy(a);
    a = SafeArrayCreateVector(VT_BSTR, 1, 0);
    say("no elements %d", a != NULL);
    SafeArrayDestroy(a);
}
T(SafeArrayDestroy) {
    SAFEARRAY *a = SafeArrayCreateVector(VT_I4, 0, 2);
    SafeArrayLock(a);
    say("locked %lx", SafeArrayDestroy(a));
    SafeArrayUnlock(a);
    say("%lx", SafeArrayDestroy(a));
    say("NULL %lx", SafeArrayDestroy(NULL));
}
T(SafeArrayPutElement) {
    SAFEARRAY *a = SafeArrayCreateVector(VT_BSTR, 0, 2);
    LONG i = 1;
    BSTR s = SysAllocString(L"one"), b = NULL;
    say("%lx", SafeArrayPutElement(a, &i, s));
    SysFreeString(s);
    say("%lx", SafeArrayGetElement(a, &i, &b));
    say("%ls", b);
    SysFreeString(b);
    i = 2;
    say("outside %lx", SafeArrayPutElement(a, &i, NULL));
    say("NULL %lx", SafeArrayPutElement(NULL, &i, NULL));
    SafeArrayDestroy(a);
}
T(SafeArrayAccessData) {
    SAFEARRAY *a = SafeArrayCreateVector(VT_I4, 0, 3);
    long *p = NULL;
    say("%lx", SafeArrayAccessData(a, (void **)&p));
    p[2] = 5;
    say("%lu %d", a->cLocks, p == a->pvData);
    SafeArrayUnaccessData(a);
    SafeArrayDestroy(a);
    say("NULL %lx", SafeArrayAccessData(NULL, (void **)&p));
}
T(SafeArrayUnaccessData) {
    SAFEARRAY *a = SafeArrayCreateVector(VT_I4, 0, 3);
    void *p;
    SafeArrayAccessData(a, &p);
    say("%lx", SafeArrayUnaccessData(a));
    say("once too often %lx", SafeArrayUnaccessData(a));
    SafeArrayDestroy(a);
}
T(SafeArrayGetLBound) {
    SAFEARRAYBOUND b[2] = {{3, 1}, {4, -5}};
    SAFEARRAY *a = SafeArrayCreate(VT_I2, 2, b);
    LONG l = 99;
    say("%lx", SafeArrayGetLBound(a, 1, &l));
    say("%ld", l);
    say("%lx", SafeArrayGetLBound(a, 2, &l));
    say("%ld", l);
    say("third %lx", SafeArrayGetLBound(a, 3, &l));
    SafeArrayDestroy(a);
}
T(SafeArrayGetUBound) {
    SAFEARRAYBOUND b[2] = {{3, 1}, {4, -5}};
    SAFEARRAY *a = SafeArrayCreate(VT_I2, 2, b);
    LONG l = 99;
    say("%lx", SafeArrayGetUBound(a, 1, &l));
    say("%ld", l);
    say("%lx", SafeArrayGetUBound(a, 2, &l));
    say("%ld", l);
    say("none %lx", SafeArrayGetUBound(a, 0, &l));
    SafeArrayDestroy(a);
    a = SafeArrayCreateVector(VT_I4, 0, 0);
    say("%lx", SafeArrayGetUBound(a, 1, &l));
    say("%ld", l);
    SafeArrayDestroy(a);
}
T(SafeArrayGetDim) {
    SAFEARRAYBOUND b[3] = {{1, 0}, {1, 0}, {1, 0}};
    SAFEARRAY *a = SafeArrayCreate(VT_I2, 3, b);
    say("%u %u %u", SafeArrayGetDim(a), SafeArrayGetElemsize(a), SafeArrayGetDim(NULL));
    SafeArrayDestroy(a);
}
T(SafeArrayGetVartype) {
    VARTYPE all[] = {VT_I4, VT_BSTR, VT_VARIANT, VT_DISPATCH, VT_R8, VT_DECIMAL};
    for (int i = 0; i < 6; i++) {
        SAFEARRAY *a = SafeArrayCreateVector(all[i], 0, 1);
        VARTYPE t = 0;
        say("%lx", SafeArrayGetVartype(a, &t));
        say("%d %d %x", all[i], t, a->fFeatures);
        SafeArrayDestroy(a);
    }
}
T(SetErrorInfo) {
    ICreateErrorInfo *c = NULL;
    IErrorInfo *e = NULL, *got = NULL;
    BSTR s = NULL;
    say("%lx", CreateErrorInfo(&c));
    say("%lx", ICreateErrorInfo_SetDescription(c, L"it broke"));
    ICreateErrorInfo_SetSource(c, L"pdtest");
    ICreateErrorInfo_QueryInterface(c, &IID_IErrorInfo, (void **)&e);
    say("set %lx", SetErrorInfo(0, e));
    say("get %lx", GetErrorInfo(0, &got));
    say("same %d", got == e);
    say("%lx", IErrorInfo_GetDescription(got, &s));
    say("%ls", s);
    SysFreeString(s);
    IErrorInfo_Release(got), IErrorInfo_Release(e), ICreateErrorInfo_Release(c);
    say("away %lx", SetErrorInfo(0, NULL));
}
T(GetErrorInfo) {
    IErrorInfo *e = (IErrorInfo *)5;
    SetErrorInfo(0, NULL);
    say("none %lx", GetErrorInfo(0, &e));
    say("%d", e == NULL);
    say("reserved %lx", GetErrorInfo(1, &e));
}
static void library(ITypeLib *l) {
    TLIBATTR *a = NULL;
    BSTR s = NULL;
    say("%d parts", ITypeLib_GetTypeInfoCount(l) > 5);
    say("%lx", ITypeLib_GetLibAttr(l, &a));
    say("%08lx %d.%d %d", a->guid.Data1, a->wMajorVerNum, a->wMinorVerNum, a->syskind);
    ITypeLib_ReleaseTLibAttr(l, a);
    say("%lx", ITypeLib_GetDocumentation(l, -1, &s, NULL, NULL, NULL));
    say("%ls", s);
    SysFreeString(s);
}
T(LoadTypeLib) {
    ITypeLib *l = NULL;
    CoInitialize(NULL);
    say("%lx", LoadTypeLib(L"stdole2.tlb", &l));
    if (l) library(l), ITypeLib_Release(l);
    say("in a library %lx", LoadTypeLib(L"C:\\Windows\\System32\\scrrun.dll", &l));
    if (l) library(l), ITypeLib_Release(l);
    say("none %lx", LoadTypeLib(L"pdtest-none.tlb", &l));
    say("no library in it %lx", LoadTypeLib(L"C:\\Windows\\win.ini", &l));
    CoUninitialize();
}
T(LoadRegTypeLib) {
    static const GUID ole = {0x00020430, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}}, none = {0x12345678};
    ITypeLib *l = NULL;
    CoInitialize(NULL);
    say("%lx", LoadRegTypeLib(&ole, 2, 0, 0, &l));
    if (l) library(l);
    ITypeInfo *i = NULL;
    if (l) {
        say("%lx", ITypeLib_GetTypeInfoOfGuid(l, &IID_IDispatch, &i));
        TYPEATTR *a = NULL;
        if (i) {
            ITypeInfo_GetTypeAttr(i, &a);
            say("%d %d", a->typekind, a->cFuncs);
            ITypeInfo_ReleaseTypeAttr(i, a), ITypeInfo_Release(i);
        }
        ITypeLib_Release(l);
    }
    say("other version %lx", LoadRegTypeLib(&ole, 77, 0, 0, &l));
    say("none %lx", LoadRegTypeLib(&none, 1, 0, 0, &l));
    CoUninitialize();
}

T(RoInitialize) {
    say("%lx", RoInitialize(RO_INIT_MULTITHREADED));
    say("again %lx", RoInitialize(RO_INIT_MULTITHREADED));
    say("other %lx", RoInitialize(RO_INIT_SINGLETHREADED));
    RoUninitialize(), RoUninitialize();
}
T(RoUninitialize) {
    RoInitialize(RO_INIT_SINGLETHREADED);
    RoUninitialize();
    APTTYPE a;
    APTTYPEQUALIFIER q;
    say("%lx", CoGetApartmentType(&a, &q));
}
T(WindowsCreateString) {
    HSTRING s = NULL;
    say("%lx", WindowsCreateString(L"hello", 5, &s));
    say("%u", WindowsGetStringLen(s));
    WindowsDeleteString(s);
    say("empty %lx", WindowsCreateString(L"", 0, &s));
    say("%d", s == NULL);
    say("nothing %lx", WindowsCreateString(NULL, 3, &s));
    say("no place %lx", WindowsCreateString(L"x", 1, NULL));
}
T(WindowsCreateStringReference) {
    HSTRING_HEADER h;
    HSTRING s = NULL, d = NULL;
    say("%lx", WindowsCreateStringReference(L"hello", 5, &h, &s));
    say("%u", WindowsGetStringLen(s));
    say("%lx", WindowsDuplicateString(s, &d));
    say("a copy %d", d != s);
    WindowsDeleteString(d);
    say("no end %lx", WindowsCreateStringReference(L"hello", 3, &h, &s));
}
T(WindowsDeleteString) {
    HSTRING s = NULL;
    WindowsCreateString(L"x", 1, &s);
    say("%lx %lx", WindowsDeleteString(s), WindowsDeleteString(NULL));
}
T(WindowsGetStringRawBuffer) {
    HSTRING s = NULL;
    UINT32 n = 77;
    WindowsCreateString(L"hello", 5, &s);
    say("%ls", WindowsGetStringRawBuffer(s, &n));
    say("%u", n);
    say("[%ls]", WindowsGetStringRawBuffer(NULL, &n));
    say("%u", n);
    WindowsDeleteString(s);
}
T(RoGetActivationFactory) {
    static const GUID uri = {0x44A9796F, 0x723E, 0x4FDF, {0xA2, 0x18, 0x03, 0x3E, 0x75, 0xB0, 0xC0, 0x84}};
    static const GUID activation = {0x00000035, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
    HSTRING_HEADER h;
    HSTRING s;
    IUnknown *f = NULL;
    const WCHAR *name = L"Windows.Foundation.Uri", *json = L"Windows.Data.Json.JsonObject", *none = L"pdtest.None";
    WindowsCreateStringReference(name, (UINT32)wcslen(name), &h, &s);
    RoInitialize(RO_INIT_MULTITHREADED);
    say("%lx", RoGetActivationFactory(s, &uri, (void **)&f));
    if (f) IUnknown_Release(f);
    WindowsCreateStringReference(json, (UINT32)wcslen(json), &h, &s);
    say("json %lx", RoGetActivationFactory(s, &activation, (void **)&f));
    if (f) IUnknown_Release(f);
    IInspectable *o = NULL;
    say("object %lx", RoActivateInstance(s, &o));
    if (o) IUnknown_Release((IUnknown *)o);
    WindowsCreateStringReference(none, (UINT32)wcslen(none), &h, &s);
    say("none %lx", RoGetActivationFactory(s, &activation, (void **)&f));
    RoUninitialize();
}
