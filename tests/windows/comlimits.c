// libs: ole32 oleaut32 uuid user32 advapi32
// link: /subsystem:windows /entry:mainCRTStartup
// How long COM waits for a server that never registers, and a server for a client that is gone.
// Takes ten minutes, so it only runs emulated; the expected values are those of Windows 11, build
// 26300.
// says: ends at once: 80080005 after 30 s
// says: never offers the class: 80080005 after 120 s
// says: offers another class: 80080005 after 120 s
// says: offers it late: 0 after 45 s
// says:   the server ends: 0
// says: while a client dies: 0 after 0 s
// says:   the client has it too: 0 after 0 s
// says:   the server is still there: 1
// says:   it ends 360 s after its client: 1
// says: nothing left: 1
#define COBJMACROS
#include "tools/comthing.h"

static IDispatch *timed(const char *what) {
    ULONGLONG t = GetTickCount64();
    IDispatch *d = 0;
    HRESULT h = CoCreateInstance(&CLASS, 0, CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&d);
    printf("%s: %lx after %llu s\n", what, h, (GetTickCount64() - t + 500) / 1000);
    return d;
}
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    GetModuleFileNameA(0, EXE, MAX_PATH);
    if (argc > 3 && !strcmp(argv[1], "srv")) return server(argv[2], argv[3]);
    if (argc > 2 && !strcmp(argv[1], "watch")) return watch(argv[2]);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    if (argc > 3 && !strcmp(argv[1], "client")) {
        named_class(argv[2]);
        timed("  the client has it too");
        TerminateProcess(GetCurrentProcess(), 0);
    }
    watched();
    static const char *how[] = {"q", "n", "ot"}, *what[] = {"ends at once", "never offers the class", "offers another class"};
    for (int i = 0; i < 3; i++) {
        begin(how[i], 0);
        timed(what[i]);
        finish();
    }
    begin("l", 0);
    IDispatch *d = timed("offers it late");
    if (d) {
        HANDLE hp = opened(pid_of(d));
        IDispatch_Release(d);
        over(hp);
    }
    finish();
    begin("t", 0);
    d = timed("while a client dies");
    if (d) {
        HANDLE hp = opened(pid_of(d));
        run_self("client", "-");
        ULONGLONG t = GetTickCount64();
        IDispatch_Release(d);
        printf("  the server is still there: %d\n", WaitForSingleObject(hp, 300000) == WAIT_TIMEOUT);
        WaitForSingleObject(hp, 300000);
        t = GetTickCount64() - t;
        printf("  it ends 360 s after its client: %d\n", t > 355000 && t < 365000);
        CloseHandle(hp);
    }
    finish();
    CoUninitialize();
    printf("nothing left: %d\n", !sweep());
    return 0;
}
