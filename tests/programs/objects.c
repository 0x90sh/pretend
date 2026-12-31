#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")

static HRESULT member(IDispatch *d, const wchar_t *name, WORD how, VARIANT *args, UINT n, VARIANT *out) {
    DISPID id;
    HRESULT h = d->lpVtbl->GetIDsOfNames(d, &IID_NULL, (LPOLESTR *)&name, 1, 0, &id);
    if (FAILED(h))
        return h;
    DISPPARAMS p = {args, 0, n, 0};
    return d->lpVtbl->Invoke(d, id, &IID_NULL, 0, how, &p, out, 0, 0);
}

int main(void) {
    IShellLinkW *link;
    IPersistFile *file;
    IDispatch *words;
    CLSID id;
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    if (CoCreateInstance(&CLSID_ShellLink, 0, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&link))
        return 1;
    link->lpVtbl->SetPath(link, L"C:\\Windows\\notepad.exe");
    link->lpVtbl->SetArguments(link, L"/p x");
    if (link->lpVtbl->QueryInterface(link, &IID_IPersistFile, (void **)&file))
        return 2;
    if (file->lpVtbl->Save(file, L"C:\\Users\\Public\\x.lnk", TRUE))
        return 3;
    if (CLSIDFromProgID(L"Scripting.Dictionary", &id) || CoCreateInstance(&id, 0, CLSCTX_ALL, &IID_IDispatch, (void **)&words))
        return 4;
    VARIANT v[2], n;
    v[1].vt = VT_BSTR, v[1].bstrVal = SysAllocString(L"one");
    v[0].vt = VT_I4, v[0].lVal = 1;
    VariantInit(&n);
    member(words, L"Add", DISPATCH_METHOD, v, 2, 0);
    member(words, L"Count", DISPATCH_PROPERTYGET, 0, 0, &n);
    printf("%ld\n", n.lVal);
    return 0;
}
