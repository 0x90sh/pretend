// Emulator only: starts COM servers and requests elevation.
// libs: ole32 oleaut32 uuid user32 advapi32 shell32
// link: /subsystem:windows /entry:mainCRTStartup
// says: in a process of its own: 0
// says:   items 0 2
// says:   an item 0 two
// says:   not here 1
// says: once more: 0
// says:   items 0 0
// says: without rights 0
// says: with rights 0
// says:   not here 1
// says: a class that nobody may have like that 80080017
#define COBJMACROS
#include "tools/comthing.h"
#include <shobjidl.h>

static const CLSID DICTIONARY = {0xee09b103, 0x97e0, 0x11cf, {0x97, 0x8f, 0x00, 0xa0, 0x24, 0x63, 0xe0, 0x6f}};

static void add(IDispatch *d, long key, LPCOLESTR text) {
    VARIANT a[2], v;
    V_VT(a) = VT_BSTR, V_BSTR(a) = SysAllocString(text);
    V_VT(a + 1) = VT_I4, V_I4(a + 1) = key;
    ask(d, L"Add", 2, a, &v);
}
static HRESULT get(IDispatch *d, LPOLESTR name, int n, VARIANT *a, VARIANT *v) {
    DISPID id;
    DISPPARAMS p = {a, 0, n, 0};
    VariantInit(v);
    HRESULT h = IDispatch_GetIDsOfNames(d, &IID_NULL, &name, 1, 0, &id);
    return h ? h : IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &p, v, 0, 0);
}
static int elsewhere(IUnknown *u) {
    IUnknown *p = 0;
    static const IID CLIENT = {0x0000013d, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
    if (IUnknown_QueryInterface(u, &CLIENT, (void **)&p)) return 0;
    IUnknown_Release(p);
    return 1;
}
static void in_a_host(void) {
    char key[200], app[200];
    GUID g;
    CoCreateGuid(&g);
    class_is(&g);
    char text[60];
    sprintf(text, "%ls", CLASS_TEXT);
    sprintf(app, "Software\\Classes\\AppID\\%s", text);
    set(app, "DllSurrogate", "");
    class_is(&DICTIONARY);
    sprintf(key, "%s\\InprocServer32", KEY);
    set(KEY, "", NAME);
    set(KEY, "AppID", text);
    set(key, "", "C:\\Windows\\System32\\scrrun.dll");
    set(key, "ThreadingModel", "Both");
    for (int i = 0; i < 2; i++) {
        VARIANT v, a;
        IDispatch *d = create(i ? "once more" : "in a process of its own");
        if (!d) continue;
        if (!i) add(d, 1, L"one"), add(d, 2, L"two");
        HRESULT h = get(d, L"Count", 0, 0, &v);
        printf("  items %lx %ld\n", h, V_I4(&v));
        if (!i) {
            V_VT(&a) = VT_I4, V_I4(&a) = 2;
            h = get(d, L"Item", 1, &a, &v);
            printf("  an item %lx %ls\n", h, h ? L"" : V_BSTR(&v));
            printf("  not here %d\n", elsewhere((IUnknown *)d));
        }
        IDispatch_Release(d);
    }
    finish();
    RegDeleteTreeA(HKEY_CURRENT_USER, app);
}
static void with_rights(const char *what, LPCOLESTR class, REFIID i, int more) {
    WCHAR name[200];
    BIND_OPTS3 o = {sizeof o};
    IUnknown *u = 0;
    o.dwClassContext = CLSCTX_LOCAL_SERVER;
    swprintf(name, 200, L"%lsnew:%ls", more ? L"Elevation:Administrator!" : L"", class);
    HRESULT h = CoGetObject(name, more ? (BIND_OPTS *)&o : 0, i, (void **)&u);
    printf("%s %lx\n", what, h);
    if (u) {
        if (more) printf("  not here %d\n", elsewhere(u));
        IUnknown_Release(u);
    }
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    in_a_host();
    static const WCHAR files[] = L"{3AD05575-8857-4850-9277-11B85BDB8E09}";
    with_rights("without rights", files, &IID_IFileOperation, 0);
    with_rights("with rights", files, &IID_IFileOperation, 1);
    with_rights("a class that nobody may have like that", L"{EE09B103-97E0-11CF-978F-00A02463E06F}", &IID_IDispatch, 1);
    CoUninitialize();
    return 0;
}
