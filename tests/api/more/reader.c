// UI Automation providers: what a window tells screen readers.
// libs: user32 uiautomationcore ole32 oleaut32 uuid
#define COBJMACROS
#include "api.h"
#include "base/wide.h"
#include <uiautomation.h>

static LONG held, asked;
static HWND window;
static HRESULT STDMETHODCALLTYPE query(IRawElementProviderSimple *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IRawElementProviderSimple);
    *out = ok ? t : NULL;
    if (ok) InterlockedIncrement(&held);
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IRawElementProviderSimple *t) { return InterlockedIncrement(&held); }
static ULONG STDMETHODCALLTYPE drop(IRawElementProviderSimple *t) { return InterlockedDecrement(&held); }
static HRESULT STDMETHODCALLTYPE options(IRawElementProviderSimple *t, enum ProviderOptions *o) {
    InterlockedIncrement(&asked);
    *o = ProviderOptions_ServerSideProvider;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pattern(IRawElementProviderSimple *t, PATTERNID id, IUnknown **out) {
    *out = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE property(IRawElementProviderSimple *t, PROPERTYID id, VARIANT *v) {
    VariantInit(v);
    if (id == UIA_NamePropertyId) v->vt = VT_BSTR, v->bstrVal = SysAllocString(L"my name");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE host(IRawElementProviderSimple *t, IRawElementProviderSimple **out) {
    return UiaHostProviderFromHwnd(window, out);
}
static IRawElementProviderSimpleVtbl table = {query, add, drop, options, pattern, property, host};
static IRawElementProviderSimple thing = {&table};

static LRESULT CALLBACK answers(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_GETOBJECT && (LONG)l == UiaRootObjectId) return UiaReturnRawElementProvider(h, w, l, &thing);
    return DefWindowProcA(h, m, w, l);
}
static HWND made(void) {
    WNDCLASSA c = {0, answers, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "pd-reader"};
    RegisterClassA(&c);
    return window = CreateWindowExA(0, "pd-reader", "title", WS_POPUP, 0, 0, 50, 50, NULL, NULL, c.hInstance, NULL);
}
T(UiaHostProviderFromHwnd) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HWND w = made();
    IRawElementProviderSimple *p = NULL, *h = NULL;
    HRESULT r = UiaHostProviderFromHwnd(w, &p);
    say("%lx %d", r, p != NULL);
    if (p) {
        VARIANT v;
        enum ProviderOptions o = 0;
        VariantInit(&v);
        r = IRawElementProviderSimple_GetPropertyValue(p, UIA_NativeWindowHandlePropertyId, &v);
        say("its window %lx %d %d", r, v.vt, v.vt == VT_I4 && v.lVal == (LONG)(LONG_PTR)w);
        VariantClear(&v);
        r = IRawElementProviderSimple_get_ProviderOptions(p, &o);
        say("kind %lx %x", r, o);
        r = IRawElementProviderSimple_get_HostRawElementProvider(p, &h);
        say("behind it %lx %d", r, h != NULL);
        IRawElementProviderSimple_Release(p);
    }
    p = (void *)1;
    r = UiaHostProviderFromHwnd(NULL, &p);
    say("no window %lx %d", r, p == NULL);
    say("no place %lx", UiaHostProviderFromHwnd(w, NULL));
    DestroyWindow(w);
    CoUninitialize();
}
T(UiaReturnRawElementProvider) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HWND w = made();
    held = asked = 0;
    LRESULT r = SendMessageA(w, WM_GETOBJECT, 0, UiaRootObjectId);
    say("an answer %d, asked %d", r != 0, asked > 0);
    say("the other question %d", (int)SendMessageA(w, WM_GETOBJECT, 0, OBJID_CLIENT));
    say("asked by hand %d", UiaReturnRawElementProvider(w, 0, UiaRootObjectId, &thing) > 0);
    say("no thing %x", (int)UiaReturnRawElementProvider(w, 0, UiaRootObjectId, NULL));
    IUIAutomation *u = NULL;
    IUIAutomationElement *e = NULL;
    BSTR s = NULL;
    CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation, (void **)&u);
    if (u) say("found %lx", IUIAutomation_ElementFromHandle(u, w, &e));
    if (e) {
        say("%lx", IUIAutomationElement_get_CurrentName(e, &s));
        say_w("name", s);
        SysFreeString(s), s = NULL;
        IUIAutomationElement_get_CurrentClassName(e, &s);
        say_w("class", s);
        SysFreeString(s);
        IUIAutomationElement_Release(e);
    }
    if (u) IUIAutomation_Release(u);
    UiaReturnRawElementProvider(w, 0, 0, NULL);
    DestroyWindow(w);
    CoUninitialize();
}
T(UiaGetReservedNotSupportedValue) {
    IUnknown *a = NULL, *b = NULL, *mixed = NULL;
    HRESULT r = UiaGetReservedNotSupportedValue(&a);
    say("%lx %d", r, a != NULL);
    UiaGetReservedNotSupportedValue(&b), UiaGetReservedMixedAttributeValue(&mixed);
    say("always the same %d, not the other one %d", a == b, a != mixed);
    IUnknown *q = NULL;
    if (a) say("asks as usual %lx %d", IUnknown_QueryInterface(a, &IID_IUnknown, (void **)&q), IUnknown_AddRef(a) > 0);
    say("no place %lx", UiaGetReservedNotSupportedValue(NULL));
}
static HRESULT STDMETHODCALLTYPE hears(IUIAutomationEventHandler *t, IUIAutomationElement *e, EVENTID id) { return S_OK; }
static HRESULT STDMETHODCALLTYPE query_ear(IUIAutomationEventHandler *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IUIAutomationEventHandler);
    *out = ok ? t : NULL;
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE one(IUIAutomationEventHandler *t) { return 1; }
static IUIAutomationEventHandlerVtbl ears = {query_ear, one, one, hears};
static IUIAutomationEventHandler ear = {&ears};
T(UiaClientsAreListening) {
    BOOL b = UiaClientsAreListening();
    say("yes or no %d", b == TRUE || b == FALSE);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HWND w = made();
    IUIAutomation *u = NULL;
    IUIAutomationElement *e = NULL;
    CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation, (void **)&u);
    if (u) IUIAutomation_ElementFromHandle(u, w, &e);
    if (e) {
        say("now listens %lx", IUIAutomation_AddAutomationEventHandler(u, UIA_Invoke_InvokedEventId, e, TreeScope_Element, NULL, &ear));
        say("%d", UiaClientsAreListening());
        say("stops %lx", IUIAutomation_RemoveAllEventHandlers(u));
        IUIAutomationElement_Release(e);
    }
    if (u) IUIAutomation_Release(u);
    DestroyWindow(w);
    CoUninitialize();
}
