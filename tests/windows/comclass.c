// libs: ole32 oleaut32 uuid user32
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <stdio.h>

static HRESULT invoke(IDispatch *d, LPOLESTR name, WORD how, VARIANT *back, int n, VARIANT *args) {
    DISPID id, put = DISPID_PROPERTYPUT;
    HRESULT h = IDispatch_GetIDsOfNames(d, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &id);
    if (h) return h;
    DISPPARAMS p = {args, 0, n, 0};
    if (how == DISPATCH_PROPERTYPUT) p.rgdispidNamedArgs = &put, p.cNamedArgs = 1;
    return IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, how, &p, back, 0, 0);
}
static VARIANT text(LPCOLESTR s) {
    VARIANT v;
    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(s);
    return v;
}
static void named(LPCOLESTR name) {
    CLSID c;
    LPOLESTR s = 0;
    HRESULT h = CLSIDFromProgID(name, &c);
    printf("%ls %lx", name, h);
    if (!h) {
        StringFromCLSID(&c, &s);
        printf(" %ls", s);
        CoTaskMemFree(s);
    }
    printf("\n");
}
int main(void) {
    CLSID c;
    IDispatch *d = 0;
    IShellLinkW *l = 0;
    IPersistFile *f = 0;
    WCHAR b[260];
    VARIANT r, a[2];
    printf("init %lx\n", CoInitializeEx(0, COINIT_APARTMENTTHREADED));
    named(L"Scripting.Dictionary");
    named(L"WScript.Shell");
    named(L"Pretends.Nothing");
    CLSIDFromProgID(L"Scripting.Dictionary", &c);
    printf("dictionary %lx\n", CoCreateInstance(&c, 0, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d));
    if (d) {
        a[1] = text(L"one");
        a[0] = text(L"first");
        printf("add %lx\n", invoke(d, L"Add", DISPATCH_METHOD, &r, 2, a));
        a[1] = text(L"two");
        a[0] = text(L"second");
        printf("add %lx\n", invoke(d, L"Add", DISPATCH_METHOD, &r, 2, a));
        printf("again %lx\n", invoke(d, L"Add", DISPATCH_METHOD, 0, 2, a));
        VariantInit(&r);
        printf("count %lx", invoke(d, L"Count", DISPATCH_PROPERTYGET, &r, 0, 0));
        printf(" %ld\n", V_I4(&r));
        a[0] = text(L"two");
        printf("item %lx", invoke(d, L"Item", DISPATCH_PROPERTYGET, &r, 1, a));
        printf(" %ls\n", V_VT(&r) == VT_BSTR ? V_BSTR(&r) : L"?");
        printf("nothing %lx\n", invoke(d, L"Nothing", DISPATCH_METHOD, 0, 0, 0));
        IDispatch_Release(d);
    }
    printf("shortcut %lx\n", CoCreateInstance(&CLSID_ShellLink, 0, CLSCTX_ALL, &IID_IShellLinkW, (void **)&l));
    if (l) {
        printf("arguments %lx\n", IShellLinkW_SetArguments(l, L"/a /b"));
        printf("description %lx\n", IShellLinkW_SetDescription(l, L"A test"));
        b[0] = 0;
        printf("back %lx", IShellLinkW_GetArguments(l, b, 260));
        printf(" %ls\n", b);
        printf("file %lx\n", IShellLinkW_QueryInterface(l, &IID_IPersistFile, (void **)&f));
        if (f) {
            printf("changed %lx\n", IPersistFile_IsDirty(f));
            IPersistFile_GetClassID(f, &c);
            printf("class %d\n", IsEqualCLSID(&c, &CLSID_ShellLink));
            IPersistFile_Release(f);
        }
        IShellLinkW_Release(l);
    }
    CoUninitialize();
    return 0;
}
