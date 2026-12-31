#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32.lib")

static HANDLE ctx;
static void now(const char *t) {
    HANDLE c = 0;
    GetCurrentActCtx(&c);
    printf("%s %s\n", t, !c ? "none" : c == ctx ? "its own" : "another");
    if (c) ReleaseActCtx(c);
}
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM a, LPARAM b) {
    switch (m) {
    case WM_NCCREATE: now("nccreate"); break;
    case WM_CREATE: {
        now("create");
        HWND k = CreateWindowA("ComboBox", "", WS_CHILD, 0, 0, 10, 10, h, 0, 0, 0);
        printf("combo %d, %lu bytes\n", k != 0, GetClassLongA(k, GCL_CBWNDEXTRA));
        break;
    }
    case WM_SIZE: now("size"); break;
    case WM_USER: now("user"); break;
    case WM_TIMER: now("timer"); break;
    case WM_PAINT: now("paint"); break;
    case WM_DESTROY: now("destroy");
    }
    return DefWindowProcA(h, m, a, b);
}
static DWORD WINAPI other(void *h) {
    SendMessageA(h, WM_USER, 0, 0);
    return 0;
}
int main(void) {
    const char *f = "library.manifest";
    FILE *o = fopen(f, "wb");
    fputs("<?xml version=\"1.0\"?><assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
          "<assemblyIdentity type=\"win32\" name=\"a.b\" version=\"1.0.0.0\"/><dependency><dependentAssembly>"
          "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" "
          "publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/></dependentAssembly></dependency></assembly>", o);
    fclose(o);
    ACTCTXA c = {sizeof c};
    c.lpSource = f;
    ctx = CreateActCtxA(&c);
    printf("made %d\n", ctx != INVALID_HANDLE_VALUE);
    DeleteFileA(f);
    ULONG_PTR k;
    ActivateActCtx(ctx, &k);
    WNDCLASSA w = {0, proc, 0, 0, 0, 0, 0, 0, 0, "library"};
    RegisterClassA(&w);
    HWND h = CreateWindowA("library", "", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, 0, 0, 0, 0);
    DeactivateActCtx(0, k);
    now("outside");
    MoveWindow(h, 0, 0, 200, 200, 0);
    ShowWindow(h, SW_SHOWNA);
    UpdateWindow(h);
    HANDLE t = CreateThread(0, 0, other, h, 0, 0);
    MSG m;
    while (MsgWaitForMultipleObjects(1, &t, FALSE, INFINITE, QS_ALLINPUT) == 1)
        while (PeekMessageA(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    SetTimer(h, 1, 10, 0);
    while (GetMessageA(&m, 0, WM_TIMER, WM_TIMER) && (DispatchMessageA(&m), m.message != WM_TIMER));
    now("outside");
    DestroyWindow(h);
    return 0;
}
