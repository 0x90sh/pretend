// libs: user32 ole32 oleaut32 uuid
#define COBJMACROS
#include "api.h"
#include <ole2.h>
#include <olectl.h>
#define C STDMETHODCALLTYPE

static HRESULT C f_query(IOleInPlaceFrame *t, REFIID id, void **out) { *out = NULL; return E_NOINTERFACE; }
static ULONG C f_one(IOleInPlaceFrame *t) { return 1; }
static HRESULT C f_window(IOleInPlaceFrame *t, HWND *w) { *w = NULL; return E_FAIL; }
static HRESULT C f_help(IOleInPlaceFrame *t, BOOL on) { return S_OK; }
static HRESULT C f_border(IOleInPlaceFrame *t, RECT *r) { return E_NOTIMPL; }
static HRESULT C f_space(IOleInPlaceFrame *t, LPCBORDERWIDTHS w) { return S_OK; }
static HRESULT C f_active(IOleInPlaceFrame *t, IOleInPlaceActiveObject *o, LPCOLESTR name) { return S_OK; }
static HRESULT C f_menus(IOleInPlaceFrame *t, HMENU m, OLEMENUGROUPWIDTHS *w) { return S_OK; }
static HRESULT C f_menu(IOleInPlaceFrame *t, HMENU m, HOLEMENU h, HWND w) { return S_OK; }
static HRESULT C f_no_menus(IOleInPlaceFrame *t, HMENU m) { return S_OK; }
static HRESULT C f_status(IOleInPlaceFrame *t, LPCOLESTR s) { say("  status, a text %d", s && *s); return S_OK; }
static HRESULT C f_modeless(IOleInPlaceFrame *t, BOOL on) { return S_OK; }
static HRESULT C f_key(IOleInPlaceFrame *t, MSG *m, WORD id) {
    say("  the frame gets %x of key %x", id, (int)m->wParam);
    return id == 101 ? S_OK : S_FALSE;
}
static IOleInPlaceFrameVtbl f_table = {f_query, f_one, f_one, f_window, f_help, f_border, f_space, f_space, f_active, f_menus, f_menu, f_no_menus, f_status, f_modeless, f_key};
static IOleInPlaceFrame frame = {&f_table};
T(OleTranslateAccelerator) {
    ACCEL a[] = {{FVIRTKEY, VK_F3, 101}, {FVIRTKEY, VK_F4, 102}, {0, 'q', 103}};
    HWND w = CreateWindowExA(0, "STATIC", "pd", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    OLEINPLACEFRAMEINFO i = {sizeof i, FALSE, w, CreateAcceleratorTableA(a, 3), 3};
    static const struct { UINT message; WPARAM key; } all[] = {{WM_KEYDOWN, VK_F3}, {WM_KEYDOWN, VK_F4}, {WM_KEYDOWN, VK_F5}, {WM_CHAR, 'q'}, {WM_KEYUP, VK_F3}, {WM_MOUSEMOVE, VK_F3}};
    WORD id = 0;
    OleInitialize(NULL);
    for (int k = 0; k < _countof(all); k++) {
        MSG m = {w, all[k].message, all[k].key, 1};
        say("%x %x: %lx", all[k].message, (int)all[k].key, OleTranslateAccelerator(&frame, &i, &m));
    }
    MSG m = {w, WM_KEYDOWN, VK_F4, 1};
    BOOL ok = IsAccelerator(i.haccel, 3, &m, &id);
    say("is one %d %d", ok, id);
    say("no frame %lx", OleTranslateAccelerator(NULL, &i, &m));

    DestroyAcceleratorTable(i.haccel);
    DestroyWindow(w);
    OleUninitialize();
}

static const CLSID page_class = {0x5a1c7e09, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static const CLSID nobody = {0x5a1c7e0a, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static HWND shown;
static HRESULT C p_query(IPropertyPage *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IPropertyPage);
    *out = ok ? t : NULL;
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG C p_one(IPropertyPage *t) { return 1; }
static HRESULT C p_site(IPropertyPage *t, IPropertyPageSite *s) { say("  page: a place %d", s != NULL); return S_OK; }
static VOID CALLBACK closes(HWND w, UINT m, UINT_PTR id, DWORD time) {
    KillTimer(w, id);
    PostMessageA(GetAncestor(w, GA_ROOT), WM_COMMAND, IDCANCEL, 0);
}
static HRESULT C p_activate(IPropertyPage *t, HWND parent, LPCRECT r, BOOL modal) {
    char title[60] = "";
    GetWindowTextA(GetAncestor(parent, GA_ROOT), title, sizeof title);
    say("  page: active, the title holds ours %d", strstr(title, "Settings of pd") != NULL);
    shown = CreateWindowExA(0, "STATIC", "page", WS_CHILD, r->left, r->top, 50, 50, parent, NULL, NULL, NULL);
    SetTimer(shown, 7, 50, closes);
    return S_OK;
}
static HRESULT C p_deactivate(IPropertyPage *t) { say("  page: not active"); DestroyWindow(shown); return S_OK; }
static HRESULT C p_info(IPropertyPage *t, PROPPAGEINFO *i) {
    static const WCHAR text[] = L"First";
    memset(i, 0, sizeof *i);
    i->cb = sizeof *i, i->size.cx = 200, i->size.cy = 100;
    i->pszTitle = CoTaskMemAlloc(sizeof text);
    memcpy(i->pszTitle, text, sizeof text);
    return S_OK;
}
static HRESULT C p_objects(IPropertyPage *t, ULONG n, IUnknown **o) { say("  page: %lu things", n); return S_OK; }
static HRESULT C p_show(IPropertyPage *t, UINT how) { return S_OK; }
static HRESULT C p_move(IPropertyPage *t, LPCRECT r) { return S_OK; }
static HRESULT C p_dirty(IPropertyPage *t) { return S_FALSE; }
static HRESULT C p_apply(IPropertyPage *t) { say("  page: apply"); return S_OK; }
static HRESULT C p_help(IPropertyPage *t, LPCOLESTR dir) { return E_NOTIMPL; }
static HRESULT C p_key(IPropertyPage *t, MSG *m) { return S_FALSE; }
static IPropertyPageVtbl p_table = {p_query, p_one, p_one, p_site, p_activate, p_deactivate, p_info, p_objects, p_show, p_move, p_dirty, p_apply, p_help, p_key};
static IPropertyPage page = {&p_table};
static HRESULT C m_query(IClassFactory *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IClassFactory);
    *out = ok ? t : NULL;
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG C m_one(IClassFactory *t) { return 1; }
static HRESULT C m_create(IClassFactory *t, IUnknown *outer, REFIID id, void **out) { return p_query(&page, id, out); }
static HRESULT C m_lock(IClassFactory *t, BOOL on) { return S_OK; }
static IClassFactoryVtbl m_table = {m_query, m_one, m_one, m_create, m_lock};
static IClassFactory make = {&m_table};
T(OleCreatePropertyFrame) {
    DWORD known;
    IUnknown *things[] = {(IUnknown *)&page};
    CLSID both[] = {page_class, nobody};
    OleInitialize(NULL);
    CoRegisterClassObject(&page_class, (IUnknown *)&make, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &known);
    HRESULT r = OleCreatePropertyFrame(NULL, 10, 10, L"Settings of pd", 1, things, 1, both, 0x409, 0, NULL);
    say("%lx", r);
    say("no list of things %lx", OleCreatePropertyFrame(NULL, 0, 0, L"pd", 1, NULL, 1, both, 0x409, 0, NULL));
    say("no list of pages %lx", OleCreatePropertyFrame(NULL, 0, 0, L"pd", 1, things, 1, NULL, 0x409, 0, NULL));
    CoRevokeClassObject(known);
    OleUninitialize();
}
