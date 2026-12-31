#include <windows.h>
#include <stdio.h>
#include <process.h>

static __declspec(thread) int own = 11;
static DWORD tls, fls;
static volatile LONG stop, done;

static void NTAPI at_thread(void *h, DWORD why, void *x) {
    if (why == DLL_THREAD_DETACH) InterlockedIncrement(&done);
}
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used /INCLUDE:callback")
#pragma const_seg(".CRT$XLB")
extern const PIMAGE_TLS_CALLBACK callback = at_thread;
#pragma const_seg()
#else
#pragma comment(linker, "/INCLUDE:__tls_used /INCLUDE:_callback")
#pragma data_seg(".CRT$XLB")
PIMAGE_TLS_CALLBACK callback = at_thread;
#pragma data_seg()
#endif

static void NTAPI fls_end(void *x) { printf("fls %d\n", (int)(size_t)x); }
static DWORD WINAPI plain(void *x) {
    own += (int)(size_t)x;
    TlsSetValue(tls, x);
    FlsSetValue(fls, x);
    return own * 100 + (int)(size_t)TlsGetValue(tls);
}
static DWORD WINAPI spin(void *x) {
    while (!stop) InterlockedIncrement((LONG *)x);
    return 1;
}
static DWORD WINAPI early(void *x) {
    ExitThread(77);
}
static DWORD WINAPI forever(void *x) {
    SetEvent(x);
    Sleep(INFINITE);
    return 0;
}
static unsigned __stdcall crt(void *x) {
    printf("crt %s\n", (char *)x);
    return 9;
}
static DWORD end(HANDLE t) {
    DWORD c = 0;
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &c);
    CloseHandle(t);
    return c;
}

static void *main_fiber, *other;
static void CALLBACK fiber(void *x) {
    for (int i = 0;; i++) {
        printf("fiber %d %s\n", i, (char *)GetFiberData());
        SwitchToFiber(main_fiber);
    }
}

static HANDLE event;
static void CALLBACK work(PTP_CALLBACK_INSTANCE i, void *x, PTP_WORK w) { InterlockedAdd((LONG *)x, 3); }
static void CALLBACK tick(PTP_CALLBACK_INSTANCE i, void *x, PTP_TIMER t) {
    if (InterlockedIncrement((LONG *)x) == 3) SetEvent(event);
}
static void CALLBACK waited(PTP_CALLBACK_INSTANCE i, void *x, PTP_WAIT w, TP_WAIT_RESULT r) {
    printf("pool wait %lu\n", r);
    SetEvent(x);
}
static DWORD WINAPI item(void *x) {
    SetEvent(x);
    return 0;
}
static void CALLBACK old_timer(void *x, BOOLEAN b) { SetEvent(x); }

static void pool(void) {
    LONG n = 0;
    PTP_WORK w = CreateThreadpoolWork(work, &n, NULL);
    for (int i = 0; i < 50; i++) SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CloseThreadpoolWork(w);
    printf("work %ld\n", n);
    n = 0;
    event = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_TIMER t = CreateThreadpoolTimer(tick, &n, NULL);
    LARGE_INTEGER due = {.QuadPart = -50000};
    SetThreadpoolTimer(t, (FILETIME *)&due, 5, 0);
    printf("ticks %lu\n", WaitForSingleObject(event, 5000));
    SetThreadpoolTimer(t, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(t, TRUE);
    CloseThreadpoolTimer(t);
    HANDLE a = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_WAIT wa = CreateThreadpoolWait(waited, event, NULL);
    SetThreadpoolWait(wa, a, NULL);
    SetEvent(a);
    printf("wait %lu\n", WaitForSingleObject(event, 5000));
    CloseThreadpoolWait(wa);
    QueueUserWorkItem(item, event, WT_EXECUTEDEFAULT);
    printf("item %lu\n", WaitForSingleObject(event, 5000));
    HANDLE q, tm;
    q = CreateTimerQueue();
    CreateTimerQueueTimer(&tm, q, old_timer, event, 5, 0, 0);
    printf("queue %lu\n", WaitForSingleObject(event, 5000));
    printf("delete %d\n", DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
}

int main(void) {
    tls = TlsAlloc();
    fls = FlsAlloc(fls_end);
    for (int i = 1; i <= 3; i++) printf("code %lu\n", end(CreateThread(NULL, 0, plain, (void *)(size_t)i, 0, NULL)));
    printf("own %d\n", own);
    printf("early %lu\n", end(CreateThread(NULL, 0x40000, early, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL)));
    printf("crt %lu\n", end((HANDLE)_beginthreadex(NULL, 0, crt, "text", 0, NULL)));

    LONG n = 0;
    HANDLE t = CreateThread(NULL, 0, spin, &n, CREATE_SUSPENDED, NULL);
    printf("suspended %ld\n", n);
    printf("suspend %lu", SuspendThread(t));
    printf(" resume %lu", ResumeThread(t));
    printf(" %lu", ResumeThread(t));
    printf(" %lu\n", ResumeThread(t));
    while (n < 100) Sleep(1);
    SuspendThread(t);
    CONTEXT c = {.ContextFlags = CONTEXT_FULL};
    printf("context %d\n", GetThreadContext(t, &c));
    LONG before = n;
    Sleep(5);
    printf("stands still %d\n", n == before);
#ifdef _WIN64
    printf("in program %d flags %lx\n", c.Rip > 0x10000, c.ContextFlags);
#else
    printf("in program %d flags %lx\n", c.Eip > 0x10000, c.ContextFlags);
#endif
    printf("set %d\n", SetThreadContext(t, &c));
    ResumeThread(t);
    stop = 1;
    printf("spin %lu\n", end(t));
    // a thread that is terminated while it starts can take the loader lock with it
    HANDLE runs = CreateEventA(NULL, FALSE, FALSE, NULL);
    t = CreateThread(NULL, 0, forever, runs, 0, NULL);
    WaitForSingleObject(runs, INFINITE);
    DWORD code;
    GetExitCodeThread(t, &code);
    printf("running %lu\n", code);
    printf("terminate %d", TerminateThread(t, 33));
    printf(" %lu\n", end(t));

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    printf("priority %d\n", GetThreadPriority(GetCurrentThread()));
    printf("ids %d %d\n", GetThreadId(GetCurrentThread()) == GetCurrentThreadId(), GetProcessIdOfThread(GetCurrentThread()) == GetCurrentProcessId());
    PWSTR name = NULL;
    SetThreadDescription(GetCurrentThread(), L"first");
    GetThreadDescription(GetCurrentThread(), &name);
    printf("name %ls\n", name);

    main_fiber = ConvertThreadToFiber("main");
    other = CreateFiber(0, fiber, "other");
    SwitchToFiber(other);
    SwitchToFiber(other);
    DeleteFiber(other);
    ConvertFiberToThread();
    pool();
    FlsFree(fls);
    printf("end\n");
    return 3;
}
