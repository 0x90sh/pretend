// An out-of-process COM server and its client. `rights` asks for a Windows class with administrator
// rights, never run that natively.
#define COBJMACROS
#include "../windows/tools/comthing.h"

int main(int argc, char **argv) {
    VARIANT v, a[2];
    GetModuleFileNameA(0, EXE, MAX_PATH);
    if (argc > 3 && !strcmp(argv[1], "srv")) return server(argv[2], argv[3]);
    if (argc > 2 && !strcmp(argv[1], "watch")) return watch(argv[2]);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    if (argc > 1 && !strcmp(argv[1], "rights")) {
        BIND_OPTS3 o = {sizeof o};
        IUnknown *u = 0;
        o.dwClassContext = CLSCTX_LOCAL_SERVER;
        HRESULT h = CoGetObject(L"Elevation:Administrator!new:{3AD05575-8857-4850-9277-11B85BDB8E09}", (BIND_OPTS *)&o, &IID_IUnknown, (void **)&u);
        printf("object %lx\n", h);
        if (u) IUnknown_Release(u);
        CoUninitialize();
        return 0;
    }
    begin("x", 0);
    watched();
    IDispatch *d = create("object");
    if (d) {
        V_VT(a) = V_VT(a + 1) = VT_I4, V_I4(a) = 3, V_I4(a + 1) = 4;
        HRESULT h = ask(d, L"Add", 2, a, &v);
        printf("sum %lx %ld\n", h, V_I4(&v));
        HANDLE p = opened(pid_of(d));
        IDispatch_Release(d);
        over(p);
    }
    finish();
    CoUninitialize();
    (void)run_self;
    return 0;
}
