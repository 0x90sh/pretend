// libs: user32 gdi32 ole32 uuid urlmon
// Clipboard and drag and drop, in a window station of its own so that the user's clipboard is left
// alone.
#define COBJMACROS
#include "api.h"
#include <ole2.h>

static int apart(void) {
    static int done;
    if (done) return done > 0;
    done = -1;
    HWINSTA s = CreateWindowStationW(NULL, 0, GENERIC_ALL, NULL);
    if (!s || !SetProcessWindowStation(s)) return say("no window station, error %lu", GetLastError()), 0;
    HDESK d = CreateDesktopA("pdtest", NULL, NULL, 0, GENERIC_ALL, NULL);
    if (!d || !SetThreadDesktop(d)) return say("no desktop, error %lu", GetLastError()), 0;
    done = 1;
    return 1;
}

struct data {
    IDataObjectVtbl *v;
    long held, asked;
};
static HRESULT STDMETHODCALLTYPE d_query(IDataObject *t, REFIID id, void **out) {
    if (!IsEqualIID(id, &IID_IUnknown) && !IsEqualIID(id, &IID_IDataObject)) return *out = NULL, E_NOINTERFACE;
    ((struct data *)t)->held++;
    return *out = t, S_OK;
}
static ULONG STDMETHODCALLTYPE d_add(IDataObject *t) { return ++((struct data *)t)->held; }
static ULONG STDMETHODCALLTYPE d_drop(IDataObject *t) { return --((struct data *)t)->held; }
static HRESULT STDMETHODCALLTYPE d_ask(IDataObject *t, FORMATETC *f) { return f->cfFormat == CF_TEXT && f->tymed & TYMED_HGLOBAL ? S_OK : DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE d_get(IDataObject *t, FORMATETC *f, STGMEDIUM *m) {
    if (d_ask(t, f)) return DV_E_FORMATETC;
    ((struct data *)t)->asked++;
    m->tymed = TYMED_HGLOBAL, m->pUnkForRelease = NULL;
    m->hGlobal = GlobalAlloc(GMEM_MOVEABLE, 6);
    strcpy(GlobalLock(m->hGlobal), "hello");
    GlobalUnlock(m->hGlobal);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE d_here(IDataObject *t, FORMATETC *f, STGMEDIUM *m) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE d_same(IDataObject *t, FORMATETC *f, FORMATETC *g) { return g->ptd = NULL, DATA_S_SAMEFORMATETC; }
static HRESULT STDMETHODCALLTYPE d_set(IDataObject *t, FORMATETC *f, STGMEDIUM *m, BOOL own) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE d_list(IDataObject *t, DWORD way, IEnumFORMATETC **e) {
    static FORMATETC f = {CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
    return way == DATADIR_GET ? CreateFormatEnumerator(1, &f, e) : E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE d_advise(IDataObject *t, FORMATETC *f, DWORD k, IAdviseSink *s, DWORD *n) { return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE d_no(IDataObject *t, DWORD n) { return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE d_all(IDataObject *t, IEnumSTATDATA **e) { return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl d_table = {d_query, d_add, d_drop, d_get, d_here, d_ask, d_same, d_set, d_list, d_advise, d_no, d_all};

static void show(IDataObject *o) {
    FORMATETC f = {CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
    STGMEDIUM m = {0};
    HRESULT r = IDataObject_GetData(o, &f, &m);
    say("get %lx", r);
    if (r) return;
    say("%s", (char *)GlobalLock(m.hGlobal));
    GlobalUnlock(m.hGlobal);
    ReleaseStgMedium(&m);
}

T(OleSetClipboard) {
    struct data d = {&d_table, 1};
    if (!apart()) return;
    say("without %lx", OleSetClipboard((IDataObject *)&d));
    OleInitialize(NULL);
    say("%lx", OleSetClipboard((IDataObject *)&d));
    say("held %d", d.held > 1);
    say("text %d, a bitmap %d", IsClipboardFormatAvailable(CF_TEXT), IsClipboardFormatAvailable(CF_BITMAP));
    say("%d", OpenClipboard(NULL));
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    say("%ls", h ? (WCHAR *)GlobalLock(h) : L"none");
    if (h) GlobalUnlock(h);
    CloseClipboard();
    say("asked for it %d", d.asked > 0);
    say("empty it %lx", OleSetClipboard(NULL));
    say("held %ld, text %d", d.held, IsClipboardFormatAvailable(CF_TEXT));
    OleUninitialize();
}
T(OleGetClipboard) {
    struct data d = {&d_table, 1};
    IDataObject *o = NULL;
    if (!apart()) return;
    OleInitialize(NULL);
    OleSetClipboard((IDataObject *)&d);
    say("%lx", OleGetClipboard(&o));
    say("another object %d", o != (IDataObject *)&d);
    show(o);
    FORMATETC f = {CF_BITMAP, NULL, DVASPECT_CONTENT, -1, TYMED_GDI};
    say("a bitmap %lx", IDataObject_QueryGetData(o, &f));
    IEnumFORMATETC *e = NULL;
    IDataObject_EnumFormatEtc(o, DATADIR_GET, &e);
    while (e && IEnumFORMATETC_Next(e, 1, &f, NULL) == S_OK) say("%u %lu", f.cfFormat, f.tymed);
    if (e) IEnumFORMATETC_Release(e);
    IDataObject_Release(o);
    OleSetClipboard(NULL);
    say("empty %lx", OleGetClipboard(&o));
    if (o) IDataObject_Release(o);
    say("no place %lx", OleGetClipboard(NULL));
    OleUninitialize();
}
T(OleIsCurrentClipboard) {
    struct data d = {&d_table, 1}, e = {&d_table, 1};
    if (!apart()) return;
    OleInitialize(NULL);
    OleSetClipboard((IDataObject *)&d);
    say("%lx %lx", OleIsCurrentClipboard((IDataObject *)&d), OleIsCurrentClipboard((IDataObject *)&e));
    OleSetClipboard(NULL);
    say("%lx", OleIsCurrentClipboard((IDataObject *)&d));
    OleUninitialize();
}
T(OleFlushClipboard) {
    struct data d = {&d_table, 1};
    IDataObject *o = NULL;
    if (!apart()) return;
    OleInitialize(NULL);
    OleSetClipboard((IDataObject *)&d);
    say("%lx", OleFlushClipboard());
    say("held %ld, asked %d, current %lx", d.held, d.asked > 0, OleIsCurrentClipboard((IDataObject *)&d));
    say("%lx", OleGetClipboard(&o));
    show(o);
    IDataObject_Release(o);
    say("nothing to keep %lx", OleFlushClipboard());
    OleSetClipboard(NULL);
    OleUninitialize();
}
T(OleDuplicateData) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 6), c;
    strcpy(GlobalLock(h), "hello");
    GlobalUnlock(h);
    say("%d", (c = OleDuplicateData(h, CF_TEXT, 0)) != NULL && c != h);
    say("%s %d", (char *)GlobalLock(c), GlobalFlags(c) == 1);
    GlobalUnlock(c), GlobalFree(c), GlobalFree(h);
    say("nothing %d", OleDuplicateData(NULL, CF_TEXT, 0) == NULL);
    HBITMAP b = CreateBitmap(4, 4, 1, 1, NULL), x = OleDuplicateData(b, CF_BITMAP, 0);
    BITMAP i = {0};
    say("bitmap %d", GetObjectA(x, sizeof i, &i) > 0);
    say("%ld %ld", i.bmWidth, i.bmHeight);
    DeleteObject(b), DeleteObject(x);
}
T(ReleaseStgMedium) {
    struct data d = {&d_table, 2};
    STGMEDIUM m = {TYMED_HGLOBAL};
    m.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 6);
    ReleaseStgMedium(&m);
    say("%lu", m.tymed);
    HGLOBAL h = m.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 6);
    m.tymed = TYMED_HGLOBAL, m.pUnkForRelease = (IUnknown *)&d;
    ReleaseStgMedium(&m);
    say("the owner decides %ld, memory %d", d.held, GlobalSize(h) == 6);
    GlobalFree(h);
    m.tymed = TYMED_NULL, m.pUnkForRelease = NULL;
    ReleaseStgMedium(&m);
}

struct target {
    IDropTargetVtbl *v;
    long held, enters, leaves, drops;
};
static HRESULT STDMETHODCALLTYPE t_query(IDropTarget *t, REFIID id, void **out) {
    if (!IsEqualIID(id, &IID_IUnknown) && !IsEqualIID(id, &IID_IDropTarget)) return *out = NULL, E_NOINTERFACE;
    ((struct target *)t)->held++;
    return *out = t, S_OK;
}
static ULONG STDMETHODCALLTYPE t_add(IDropTarget *t) { return ++((struct target *)t)->held; }
static ULONG STDMETHODCALLTYPE t_drop(IDropTarget *t) { return --((struct target *)t)->held; }
static HRESULT STDMETHODCALLTYPE t_enter(IDropTarget *t, IDataObject *o, DWORD k, POINTL p, DWORD *e) { return ((struct target *)t)->enters++, *e = DROPEFFECT_COPY, S_OK; }
static HRESULT STDMETHODCALLTYPE t_over(IDropTarget *t, DWORD k, POINTL p, DWORD *e) { return *e = DROPEFFECT_COPY, S_OK; }
static HRESULT STDMETHODCALLTYPE t_leave(IDropTarget *t) { return ((struct target *)t)->leaves++, S_OK; }
static HRESULT STDMETHODCALLTYPE t_put(IDropTarget *t, IDataObject *o, DWORD k, POINTL p, DWORD *e) { return ((struct target *)t)->drops++, *e = DROPEFFECT_COPY, S_OK; }
static IDropTargetVtbl t_table = {t_query, t_add, t_drop, t_enter, t_over, t_leave, t_put};
static HWND window(void) { return CreateWindowExA(0, "STATIC", "pdtest", WS_POPUP, 0, 0, 50, 50, NULL, NULL, GetModuleHandleA(NULL), NULL); }

T(RegisterDragDrop) {
    struct target t = {&t_table, 1};
    HWND w = window();
    say("without %lx", RegisterDragDrop(w, (IDropTarget *)&t));
    OleInitialize(NULL);
    say("%lx", RegisterDragDrop(w, (IDropTarget *)&t));
    say("held %d", t.held > 1);
    say("again %lx", RegisterDragDrop(w, (IDropTarget *)&t));
    say("no window %lx", RegisterDragDrop(NULL, (IDropTarget *)&t));
    say("nothing %lx", RegisterDragDrop(w, NULL));
    say("%lx", RevokeDragDrop(w));
    say("held %ld", t.held);
    OleUninitialize();
    DestroyWindow(w);
}
T(RevokeDragDrop) {
    HWND w = window();
    OleInitialize(NULL);
    say("never registered %lx", RevokeDragDrop(w));
    say("no window %lx", RevokeDragDrop(NULL));
    OleUninitialize();
    DestroyWindow(w);
}
static HRESULT STDMETHODCALLTYPE s_query(IDropSource *t, REFIID id, void **out) {
    if (!IsEqualIID(id, &IID_IUnknown) && !IsEqualIID(id, &IID_IDropSource)) return *out = NULL, E_NOINTERFACE;
    return *out = t, S_OK;
}
static ULONG STDMETHODCALLTYPE s_count(IDropSource *t) { return 1; }
static HRESULT STDMETHODCALLTYPE s_on(IDropSource *t, BOOL esc, DWORD keys) { return DRAGDROP_S_CANCEL; }
static HRESULT STDMETHODCALLTYPE s_look(IDropSource *t, DWORD e) { return DRAGDROP_S_USEDEFAULTCURSORS; }
static IDropSourceVtbl s_table = {s_query, s_count, s_count, s_on, s_look};
static BOOL CALLBACK move(HWND w, LPARAM x) { return PostMessageA(w, WM_MOUSEMOVE, 0, 0); }
static DWORD WINAPI hand(void *desk) {
    SetThreadDesktop(desk);
    for (int i = 0; i < 100; i++) {
        EnumDesktopWindows(desk, move, 0);
        for (HWND w = NULL; (w = FindWindowExA(HWND_MESSAGE, w, NULL, NULL));) move(w, 0);
        Sleep(20);
    }
    return 0;
}
T(DoDragDrop) {
    struct data d = {&d_table, 1};
    IDropSource s = {&s_table};
    DWORD e = 99;
    if (!apart()) return;
    say("without %lx", DoDragDrop((IDataObject *)&d, &s, DROPEFFECT_COPY, &e));
    OleInitialize(NULL);
    CloseHandle(CreateThread(NULL, 0, hand, GetThreadDesktop(GetCurrentThreadId()), 0, NULL));
    say("given up at once %lx", DoDragDrop((IDataObject *)&d, &s, DROPEFFECT_COPY, &e));
    say("%lu, held %ld", e, d.held);
    say("nothing %lx", DoDragDrop(NULL, &s, DROPEFFECT_COPY, &e));
    OleUninitialize();
}
