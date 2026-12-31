// quiet
// libs: user32 ole32 ntdll
#include <windows.h>
#include <stdio.h>
#include <intrin.h>
typedef struct {
    DWORD size;
    int thread, apartment;
} Options;
typedef struct Job {
    void **v;
    const char *name;
} Job;
static DWORD first;
static volatile LONG done;
static HRESULT STDMETHODCALLTYPE ask(Job *j, REFIID i, void **o) {
    BOOL good = !i->Data1 || i->Data1 == 0x94ea2b94 || i->Data1 == 0xdfa2dc9c || i->Data1 == 0x8b5644c8;
    *o = good ? j : 0;
    return good ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE count(Job *j) { return 2; }
static HRESULT STDMETHODCALLTYPE run(Job *j) {
    printf("  %s runs in %s\n", j->name, GetCurrentThreadId() == first ? "this thread" : "a thread of its own");
    InterlockedIncrement(&done);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tick(Job *j, void *timer, void *more) { return run(j); }
static void *work[] = {ask, count, count, run}, *ticks[] = {ask, count, count, tick};
#define V(o, n) ((*(void ***)(o))[n])
static HRESULT put(void *queue, Job *j) {
    BYTE ok = 9;
    HRESULT r = ((HRESULT(STDMETHODCALLTYPE *)(void *, Job *, BYTE *))V(queue, 7))(queue, j, &ok);
    return r ? r : ok == 1 ? S_OK : S_FALSE;
}
static void pump(int until, DWORD most) {
    MSG m;
    for (DWORD t = GetTickCount(); done < until && GetTickCount() - t < most;) {
        MsgWaitForMultipleObjects(0, 0, 0, 30, QS_ALLINPUT);
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
}
static void *queue;
static DWORD WINAPI other(void *x) {
    static Job j = {work, "work from another thread"};
    CoInitializeEx(0, COINIT_MULTITHREADED);
    Sleep(30);
    return put(queue, &j);
}
static void queues(void) {
    HRESULT(WINAPI * make)(Options, void **) = (void *)GetProcAddress(LoadLibraryA("coremessaging.dll"), "CreateDispatcherQueueController");
    int kinds[][3] = {{12, 1, 0}, {12, 3, 0}, {8, 1, 0}};
    for (int i = 0; i < 3; i++) {
        Options o = {kinds[i][0], kinds[i][1], kinds[i][2]};
        void *c = 0;
        printf("size %d thread %d apartment %d: %lx\n", o.size, o.thread, o.apartment, make(o, &c));
    }
    Options here = {12, 2, 0}, own = {12, 1, 1};
    void *c = 0, *timer = 0;
    HRESULT r = make(here, &c);
    printf("for this thread: %lx", r);
    printf(", a second one: %lx\n", make(here, &timer));
    if (r) return;
    ((HRESULT(STDMETHODCALLTYPE *)(void *, void **))V(c, 6))(c, &queue);
    static Job a = {work, "the first"}, b = {work, "the second"}, t = {ticks, "the timer"}, d = {work, "work elsewhere"};
    r = put(queue, &a);
    printf("put: %lx %lx, nothing ran yet: %d\n", r, put(queue, &b), done == 0);
    pump(2, 2000);
    HANDLE h = CreateThread(0, 0, other, 0, 0, 0);
    pump(3, 2000);
    WaitForSingleObject(h, INFINITE);
    r = ((HRESULT(STDMETHODCALLTYPE *)(void *, void **))V(queue, 6))(queue, &timer);
    printf("timer: %lx", r);
    LONGLONG token;
    r = ((HRESULT(STDMETHODCALLTYPE *)(void *, LONGLONG))V(timer, 7))(timer, 300000);
    printf(" %lx", r);
    r = ((HRESULT(STDMETHODCALLTYPE *)(void *, Job *, LONGLONG *))V(timer, 13))(timer, &t, &token);
    printf(" %lx", r);
    printf(" %lx\n", ((HRESULT(STDMETHODCALLTYPE *)(void *))V(timer, 11))(timer));
    pump(5, 3000);
    ((HRESULT(STDMETHODCALLTYPE *)(void *))V(timer, 12))(timer);
    c = 0, r = make(own, &c);
    printf("with a thread of its own: %lx\n", r);
    if (r) return;
    ((HRESULT(STDMETHODCALLTYPE *)(void *, void **))V(c, 6))(c, &queue);
    LONG was = done;
    r = put(queue, &d);
    printf("put: %lx\n", r);
    for (int i = 0; i < 200 && done == was; i++) Sleep(10);
}

// the kernel queues finished packets in a list whose links are 64 bits wide, also for 32-bit
// programs
static ULONGLONG lists[6], packets[4][2];
static HWND win[3];
static BOOL(WINAPI *drain)(HWND);
static int drains;
static int number(HWND w) { return w == win[0] ? 0 : w == win[1] ? 1 : w == win[2] ? 2 : 9; }
static int packet(ULONGLONG at) {
    for (int i = 0; i < 4; i++)
        if (at == (ULONG_PTR)packets[i]) return i;
    return at ? 8 : 9;
}
static void show(void) {
    printf(" list");
    for (ULONGLONG at = lists[1]; at; at = *(ULONGLONG *)(ULONG_PTR)at) printf(" %d", packet(at));
}
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    if (m == 0x60) {
        printf(" window %d (%x %x", number(w), (UINT)a, (UINT)b);
        if (drains && !(a & 0x80000000)) printf(" drain %d", drain(w));
        printf(")");
        return 77;
    }
    return DefWindowProcW(w, m, a, b);
}
static void peek(HWND w, UINT low, UINT high, UINT how) {
    MSG m;
    if (PeekMessageW(&m, w, low, high, how)) printf(" got %x %x %x", m.message, (UINT)m.wParam, (UINT)m.lParam);
    else printf(" nothing");
}
static void parts(void) {
    HMODULE u = GetModuleHandleA("user32"), nt = GetModuleHandleA("ntdll");
    HANDLE(WINAPI * init)(HWND, DWORD *) = (void *)GetProcAddress(u, MAKEINTRESOURCEA(2669));
    BOOL(WINAPI * schedule)(HWND) = (void *)GetProcAddress(u, MAKEINTRESOURCEA(2582));
    LONG(NTAPI * set)(HANDLE, void *, void *, LONG, ULONG_PTR) = (void *)GetProcAddress(nt, "NtSetIoCompletion");
    drain = (void *)GetProcAddress(u, MAKEINTRESOURCEA(2670));
    WNDCLASSW k = {0};
    k.lpfnWndProc = proc, k.lpszClassName = L"PdQueue";
    RegisterClassW(&k);
    for (int i = 0; i < 3; i++) win[i] = CreateWindowExW(0, L"PdQueue", 0, 0, 0, 0, 0, 0, HWND_MESSAGE, 0, 0, 0);
    MSG m;
    for (int i = 0; i < 3; i++, Sleep(10))
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE));

    printf("only looked at:");
    PostMessageW(win[2], 0x60, 5, 4);
    peek(0, 0, 0, PM_NOREMOVE), peek(0, 0, 0, PM_REMOVE), peek(0, 0, 0, PM_REMOVE);
    printf("\nothers only:");
    PostMessageW(win[2], 0x60, 5, 4);
    peek(0, WM_APP, WM_APP, PM_REMOVE), peek(win[1], 0, 0, PM_REMOVE), peek(0, 0, 0, PM_REMOVE);
    printf("\nfor the thread:");
    PostThreadMessageW(GetCurrentThreadId(), 0x60, 5, 4);
    peek(0, 0, 0, PM_REMOVE);
    printf("\nsent: %d", (int)SendMessageW(win[2], 0x60, 1, 2));
    printf(", with a function that is not there: %d", SendMessageCallbackW(win[2], 0x60, 3, 4, 0, 5));
    printf("\nGetMessage:");
    PostMessageW(win[2], 0x60, 1, 0);
    GetMessageW(&m, 0, 0, 0);
    printf(" %x", (UINT)m.wParam);
    printf("\nscheduled: %d", schedule(win[2]));
    peek(0, WM_APP, WM_APP, PM_REMOVE);
    SetLastError(0);
    printf("\nscheduled for nobody: %d", schedule(0));
    printf(" %lu\n", GetLastError());

    DWORD kind = 77;
    SetLastError(0);
    printf("drain without a port: %d", drain(win[0]));
    printf(" %lu\n", GetLastError());
    HANDLE port = init(win[0], &kind);
    printf("port: %d, number %lu", port != 0, kind);
    kind = 77, SetLastError(0);
    HANDLE again = init(win[0], &kind);
    printf(", once more %d %lu %lu", again != 0, kind, GetLastError());
    SetLastError(0);
    again = init(0, &kind);
    printf(", no window %d %lu %lu\n", again != 0, kind, GetLastError());
#ifdef _WIN64
    __writegsqword(0x9e8, (ULONGLONG)lists);
#else
    BYTE *t = (BYTE *)__readfsdword(0x18);
    *(ULONGLONG *)(t + *(int *)(t + 0xfdc) + 0x9e8) = (ULONG_PTR)lists;
#endif
    for (drains = 0; drains < 2; drains++) {
        printf("three packets:");
        for (int i = 0; i < 3; i++) set(port, packets[i], 0, 0, 0);
        peek(0, 0, 0, PM_REMOVE), peek(0, 0, 0, PM_REMOVE);
        show(), lists[1] = 0;
        printf("\nnot asked for:");
        set(port, packets[3], 0, 0, 0);
        peek(0, WM_APP, WM_APP, PM_REMOVE);
        show(), lists[1] = 0;
        peek(0, 0, 0, PM_REMOVE);
        printf("\n");
    }
    printf("while the window works:");
    set(port, packets[1], 0, 0, 0);
    SendMessageW(win[0], 0x60, 5, 4);
    show(), lists[1] = 0;
    peek(0, 0, 0, PM_REMOVE);
    printf("\nwaits:");
    set(port, packets[2], 0, 0, 0);
    DWORD r = MsgWaitForMultipleObjects(0, 0, 0, 1000, QS_ALLINPUT);
    printf(" %lx", r);
    show(), lists[1] = 0;
    peek(0, 0, 0, PM_REMOVE);
    kind = 77, again = init(win[1], &kind);
    printf("\na second window: the same port %d, number %lu", again == port, kind);
    kind = 77, again = init(win[2], &kind);
    printf(", a third %d %lu\n", again != 0, kind);
    DestroyWindow(win[0]), DestroyWindow(win[1]);
    set(port, packets[0], 0, 0, 0);
    printf("no window left:");
    peek(0, 0, 0, PM_REMOVE);
    show();
    printf("\n");
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    first = GetCurrentThreadId();
    HANDLE h = CreateThread(0, 0, (void *)parts, 0, 0, 0);
    WaitForSingleObject(h, INFINITE);
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    queues();
    TerminateProcess(GetCurrentProcess(), 0);
}
