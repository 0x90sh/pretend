#include "api.h"
#include <malloc.h>

static DWORD end(HANDLE t) {
    DWORD code = 99;
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code;
}
static DWORD WINAPI returns(void *p) {
    return (DWORD)(ULONG_PTR)p;
}
static DWORD WINAPI sleeps(void *p) {
    Sleep(20000);
    return 1;
}
static volatile LONG number;
static DWORD WINAPI counts(void *p) {
    for (;;) number++;
}
static HANDLE go(LPTHREAD_START_ROUTINE f, void *p, DWORD how) {
    return CreateThread(NULL, 0, f, p, how, NULL);
}

T(CreateThread) {
    DWORD id = 0;
    HANDLE t = CreateThread(NULL, 0x10000, returns, (void *)55, 0, &id);
    say("%d %d", t != NULL, id == GetThreadId(t));
    say("%lu", end(t));
    t = go(returns, (void *)5, CREATE_SUSPENDED);
    say("%lu", WaitForSingleObject(t, 10));
    say("%lu", ResumeThread(t));
    say("%lu", end(t));
    t = CreateThread(NULL, 1 << 20, returns, (void *)6, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    say("%lu", end(t));
    say_e("far too large", CreateThread(NULL, (SIZE_T)-1 / 2, returns, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL));
}
static DWORD WINAPI exits(void *p) {
    ExitThread(33);
}
T(ExitThread) {
    say("%lu", end(go(exits, NULL, 0)));
}
T(GetExitCodeThread) {
    DWORD code = 0;
    say("%d", GetExitCodeThread(GetCurrentThread(), &code));
    say("%lu", code);
    say_e("none", GetExitCodeThread(NULL, &code));
}
T(TerminateThread) {
    HANDLE t = go(sleeps, NULL, 0);
    say("%lu", WaitForSingleObject(t, 20));
    say("%d", TerminateThread(t, 77));
    say("%lu", WaitForSingleObject(t, 5000));
    say_e("again", TerminateThread(t, 78));
    say("%lu", end(t));
    say_e("none", TerminateThread(NULL, 1));
}
T(SuspendThread) {
    number = 0;
    HANDLE t = go(counts, NULL, 0);
    while (!number) Sleep(1);
    say("%lu", SuspendThread(t));
    say("%lu", SuspendThread(t));
    CONTEXT c = {CONTEXT_CONTROL};
    GetThreadContext(t, &c);
    LONG was = number;
    Sleep(30);
    say("stands %d", was == number);
    ResumeThread(t);
    Sleep(10);
    say("still %d", was == number);
    ResumeThread(t);
    while (was == number) Sleep(1);
    say("goes on");
    TerminateThread(t, 0);
    end(t);
    say_e("none", SuspendThread(NULL) != (DWORD)-1);
}
T(ResumeThread) {
    HANDLE t = go(returns, (void *)3, CREATE_SUSPENDED);
    SuspendThread(t);
    say("%lu", ResumeThread(t));
    say("%lu", ResumeThread(t));
    WaitForSingleObject(t, 5000);
    say_e("over", ResumeThread(t) != (DWORD)-1);
    say("%lu", end(t));
    say_e("none", ResumeThread(NULL) != (DWORD)-1);
}
T(OpenThread) {
    DWORD id;
    HANDLE t = CreateThread(NULL, 0, sleeps, NULL, 0, &id);
    HANDLE o = OpenThread(THREAD_TERMINATE, FALSE, id);
    say("%d", o != NULL);
    say_e("no right", SuspendThread(o) != (DWORD)-1);
    say("%d %lu", TerminateThread(o, 4), end(t));
    CloseHandle(o);
    say_e("no number", OpenThread(THREAD_TERMINATE, FALSE, 0x7ffffff0));
    say_e("0", OpenThread(THREAD_TERMINATE, FALSE, 0));
}
static DWORD WINAPI tells_id(void *p) {
    *(DWORD *)p = GetCurrentThreadId();
    return 0;
}
T(GetCurrentThreadId) {
    DWORD id = 0, told = 0;
    HANDLE t = CreateThread(NULL, 0, tells_id, &told, 0, &id);
    end(t);
    say("%d %d", id == told, id != GetCurrentThreadId());
    say("a multiple of 4 %d", GetCurrentThreadId() % 4 == 0);
}
T(GetCurrentThread) {
    say("%d", GetCurrentThread() == (HANDLE)-2);
}
T(GetThreadId) {
    say("%d", GetThreadId(GetCurrentThread()) == GetCurrentThreadId());
    say_e("none", GetThreadId(NULL));
}
T(GetThreadPriority) {
    say("%d", GetThreadPriority(GetCurrentThread()));
    say_e("none", GetThreadPriority(NULL) != THREAD_PRIORITY_ERROR_RETURN);
}
T(SetThreadPriority) {
    int all[] = {THREAD_PRIORITY_IDLE, THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_HIGHEST, THREAD_PRIORITY_TIME_CRITICAL, THREAD_PRIORITY_ABOVE_NORMAL, 0};
    for (int i = 0; i < 6; i++) {
        int ok = SetThreadPriority(GetCurrentThread(), all[i]);
        say("%d %d", ok, GetThreadPriority(GetCurrentThread()));
    }
    say_e("wrong", SetThreadPriority(GetCurrentThread(), 9));
    say_e("in the background", SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN));
    say_e("twice", SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN));
    say_e("back", SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END));
}
T(SetThreadAffinityMask) {
    DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(), 2);
    say("%d", old != 0);
    Sleep(0);
    say("on processor %lu", GetCurrentProcessorNumber());
    say("%lu", (DWORD)SetThreadAffinityMask(GetCurrentThread(), old));
    say_e("nowhere", SetThreadAffinityMask(GetCurrentThread(), 0));
}
T(GetThreadGroupAffinity) {
    GROUP_AFFINITY g = {0};
    DWORD_PTR mine, all;
    say("%d", GetThreadGroupAffinity(GetCurrentThread(), &g));
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &all);
    say("group %d, all of them %d", g.Group, g.Mask == mine);
    say_e("none", GetThreadGroupAffinity(NULL, &g));
}
T(SwitchToThread) {
    SwitchToThread();
    say("back again");
}
T(Sleep) {
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    Sleep(50);
    QueryPerformanceCounter(&b);
    int ms = (int)((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart);
    say("%d", ms >= 48 && ms < 2000);
    Sleep(0);
}
static VOID CALLBACK apc(ULONG_PTR p) {
    say("call %lu", (DWORD)p);
}
static volatile LONG kept;
static VOID CALLBACK keeps(ULONG_PTR p) {
    kept = (LONG)p;
}
T(SleepEx) {
    say("%lu", SleepEx(5, TRUE));
    QueueUserAPC(apc, GetCurrentThread(), 1);
    QueueUserAPC(apc, GetCurrentThread(), 2);
    say("%lu", SleepEx(5, FALSE));
    say("%lu", SleepEx(INFINITE, TRUE));
}
static DWORD WINAPI waits_for_calls(void *p) {
    return SleepEx(5000, TRUE);
}
T(QueueUserAPC) {
    HANDLE t = go(waits_for_calls, NULL, 0);
    Sleep(200);
    say("%lu", QueueUserAPC(keeps, t, 3));
    DWORD over = WaitForSingleObject(t, 5000);
    say("%lu %ld", over, kept);
    say_e("over", QueueUserAPC(apc, t, 3));
    say("%lu", end(t));
    t = go(returns, (void *)8, CREATE_SUSPENDED);
    QueueUserAPC(keeps, t, 4);
    ResumeThread(t);
    DWORD code = end(t);
    say("before it begins: %lu %ld", code, kept);
    say_e("none", QueueUserAPC(apc, NULL, 3));
}
static int deep(int n) {
    volatile char b[2000];
    b[0] = (char)n;
    return n ? deep(n - 1) + b[0] : 0;
}
static DWORD WINAPI overflows(void *p) {
    ULONG left = 0x8000;
    say("%d", SetThreadStackGuarantee(&left));
    say("before %lu", left);
    left = 0;
    SetThreadStackGuarantee(&left);
    say("now %lx", left);
    __try {
        deep(100000);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("%lx, saved: %d", GetExceptionCode(), _resetstkoflw());
    }
    return 5;
}
T(SetThreadStackGuarantee) {
    say("%lu", end(go(overflows, NULL, 0)));
}
T(GetThreadContext) {
    HANDLE t = go(returns, (void *)0x1234, CREATE_SUSPENDED);
    static __declspec(align(16)) CONTEXT c;
    c.ContextFlags = CONTEXT_FULL;
    say("%d", GetThreadContext(t, &c));
#ifdef _WIN64
    say("%d %lx", c.Rcx == (ULONG_PTR)returns, (DWORD)c.Rdx);
    say("cs %x, ss %x", c.SegCs, c.SegSs);
#else
    say("%d %lx", c.Eax == (ULONG_PTR)returns, c.Ebx);
    say("cs %lx, ss %lx", c.SegCs, c.SegSs);
#endif
    ResumeThread(t);
    end(t);
    say_e("none", GetThreadContext(NULL, &c));
}
static DWORD WINAPI other(void *p) {
    return 1000 + (DWORD)(ULONG_PTR)p;
}
T(SetThreadContext) {
    HANDLE t = go(returns, (void *)7, CREATE_SUSPENDED);
    static __declspec(align(16)) CONTEXT c;
    c.ContextFlags = CONTEXT_FULL;
    GetThreadContext(t, &c);
#ifdef _WIN64
    c.Rcx = (ULONG_PTR)other;
#else
    c.Eax = (ULONG_PTR)other;
#endif
    say("%d", SetThreadContext(t, &c));
    ResumeThread(t);
    say("another beginning: %lu", end(t));
    t = go(returns, (void *)7, CREATE_SUSPENDED);
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = 0x12345678;
    c.Dr7 = 0;
    say("%d", SetThreadContext(t, &c));
    c.Dr0 = 0;
    GetThreadContext(t, &c);
    say("%lx", (DWORD)c.Dr0);
    ResumeThread(t);
    end(t);
}
T(CreateRemoteThread) {
    DWORD id = 0;
    HANDLE t = CreateRemoteThread(GetCurrentProcess(), NULL, 0, returns, (void *)21, 0, &id);
    say("%d", id == GetThreadId(t));
    say("%lu", end(t));
    say_e("none", CreateRemoteThread(NULL, NULL, 0, returns, NULL, 0, NULL));
}

static void *home;
static VOID WINAPI fiber(void *p) {
    for (int i = 0; i < 3; i++) {
        say("fiber %d, %d, %d", (int)(ULONG_PTR)p, i, GetFiberData() == p);
        SwitchToFiber(home);
    }
    SwitchToFiber(home);
}
T(ConvertThreadToFiberEx) {
    home = ConvertThreadToFiberEx((void *)5, FIBER_FLAG_FLOAT_SWITCH);
    say("%d %d %d", home != NULL, GetCurrentFiber() == home, GetFiberData() == (void *)5);
    say_e("again", ConvertThreadToFiberEx((void *)6, 0));
    ConvertFiberToThread();
    say_e("wrong flags", ConvertThreadToFiberEx(NULL, 0x40));
}
T(ConvertFiberToThread) {
    say("%d", IsThreadAFiber());
    say_e("not one", ConvertFiberToThread());
    ConvertThreadToFiber(NULL);
    say("%d", IsThreadAFiber());
    say_e("one", ConvertFiberToThread());
    say("%d", IsThreadAFiber());
}
T(CreateFiberEx) {
    home = ConvertThreadToFiberEx(NULL, 0);
    void *f = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, fiber, (void *)1);
    say("%d", f != NULL);
    SwitchToFiber(f);
    say("back");
    DeleteFiber(f);
    f = CreateFiberEx(0x1000, 0x10000, 0, fiber, (void *)2);
    say("%d", f != NULL);
    DeleteFiber(f);
    say_e("wrong flags", CreateFiberEx(0, 0, 0x40, fiber, NULL));
    ConvertFiberToThread();
}
T(SwitchToFiber) {
    home = ConvertThreadToFiberEx(NULL, 0);
    void *a = CreateFiber(0, fiber, (void *)1), *b = CreateFiber(0, fiber, (void *)2);
    SwitchToFiber(a);
    SwitchToFiber(b);
    SwitchToFiber(a);
    SwitchToFiber(b);
    say("%d", GetCurrentFiber() == home);
    DeleteFiber(a);
    DeleteFiber(b);
    ConvertFiberToThread();
}
T(DeleteFiber) {
    void *f = CreateFiber(0, fiber, NULL);
    DeleteFiber(f);
    say("gone");
}

static HANDLE done;
static volatile LONG calls;
static VOID CALLBACK work(PTP_CALLBACK_INSTANCE i, void *p, PTP_WORK w) {
    InterlockedIncrement(&calls);
}
T(CreateThreadpoolWork) {
    PTP_WORK w = CreateThreadpoolWork(work, NULL, NULL);
    say("%d", w != NULL);
    CloseThreadpoolWork(w);
}
T(SubmitThreadpoolWork) {
    calls = 0;
    PTP_WORK w = CreateThreadpoolWork(work, NULL, NULL);
    for (int i = 0; i < 20; i++) SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    say("%ld", calls);
    CloseThreadpoolWork(w);
}
static VOID CALLBACK in_group(PTP_CALLBACK_INSTANCE i, void *p) {
    InterlockedIncrement(&calls);
    SetEventWhenCallbackReturns(i, p);
}
T(CloseThreadpoolWork) {
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    say("%d", TrySubmitThreadpoolCallback(in_group, done, NULL));
    DWORD r = WaitForSingleObject(done, 5000);
    say("%lu %ld", r, calls);
    PTP_WORK w = CreateThreadpoolWork(work, NULL, NULL);
    SubmitThreadpoolWork(w);
    CloseThreadpoolWork(w);
    for (int i = 0; i < 100 && calls < 2; i++) Sleep(10);
    say("%ld", calls);
    CloseHandle(done);
}
static VOID CALLBACK waited(PTP_CALLBACK_INSTANCE i, void *p, PTP_WAIT w, TP_WAIT_RESULT r) {
    say("waited: %lu", r);
    SetEvent(done);
}
T(CreateThreadpoolWait) {
    PTP_WAIT w = CreateThreadpoolWait(waited, NULL, NULL);
    say("%d", w != NULL);
    CloseThreadpoolWait(w);
}
T(SetThreadpoolWait) {
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(waited, NULL, NULL);
    SetThreadpoolWait(w, e, NULL);
    say("nothing yet %lu", WaitForSingleObject(done, 20));
    SetEvent(e);
    say("%lu", WaitForSingleObject(done, 5000));
    SetEvent(e);
    say("only once %lu", WaitForSingleObject(done, 30));
    ResetEvent(e);
    LARGE_INTEGER soon = {(DWORD)-100000, -1};
    SetThreadpoolWait(w, e, (FILETIME *)&soon);
    say("%lu", WaitForSingleObject(done, 5000));
    CloseThreadpoolWait(w);
    CloseHandle(e);
    CloseHandle(done);
}
T(CloseThreadpoolWait) {
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(waited, NULL, NULL);
    SetThreadpoolWait(w, e, NULL);
    SetThreadpoolWait(w, NULL, NULL);
    WaitForThreadpoolWaitCallbacks(w, TRUE);
    CloseThreadpoolWait(w);
    SetEvent(e);
    Sleep(20);
    say("no call");
    CloseHandle(e);
}
static VOID CALLBACK registered(void *p, BOOLEAN late) {
    InterlockedIncrement(&calls);
    if (p) say("%s", late ? "too late" : "signalled");
    SetEvent(done);
}
T(RegisterWaitForSingleObject) {
    HANDLE w, e = CreateEventA(NULL, FALSE, FALSE, NULL);
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    say("%d", RegisterWaitForSingleObject(&w, e, registered, (void *)1, INFINITE, WT_EXECUTEDEFAULT));
    SetEvent(e);
    say("%lu", WaitForSingleObject(done, 5000));
    SetEvent(e);
    say("and again %lu", WaitForSingleObject(done, 5000));
    UnregisterWaitEx(w, INVALID_HANDLE_VALUE);
    say("%d", RegisterWaitForSingleObject(&w, e, registered, (void *)1, 10, WT_EXECUTEONLYONCE));
    say("%lu", WaitForSingleObject(done, 5000));
    say("only once %lu", WaitForSingleObject(done, 40));
    UnregisterWaitEx(w, INVALID_HANDLE_VALUE);
    say_e("nothing to wait for", RegisterWaitForSingleObject(&w, NULL, registered, NULL, INFINITE, 0));
    CloseHandle(e);
    CloseHandle(done);
}
T(UnregisterWait) {
    HANDLE w, e = CreateEventA(NULL, FALSE, FALSE, NULL);
    RegisterWaitForSingleObject(&w, e, registered, NULL, INFINITE, 0);
    calls = 0;
    say_e("at rest", UnregisterWait(w));
    SetEvent(e);
    Sleep(20);
    say("%ld", calls);
    say_e("none", UnregisterWait(NULL));
    CloseHandle(e);
}
T(UnregisterWaitEx) {
    HANDLE w, e = CreateEventA(NULL, FALSE, FALSE, NULL), over = CreateEventA(NULL, FALSE, FALSE, NULL);
    RegisterWaitForSingleObject(&w, e, registered, NULL, INFINITE, 0);
    UnregisterWaitEx(w, over);
    say("tells an event: %lu", WaitForSingleObject(over, 5000));
    RegisterWaitForSingleObject(&w, e, registered, NULL, INFINITE, 0);
    say_e("waits until it is over", UnregisterWaitEx(w, INVALID_HANDLE_VALUE));
    CloseHandle(e);
    CloseHandle(over);
}
static DWORD WINAPI item(void *p) {
    InterlockedIncrement(&calls);
    SetEvent(p);
    return 0;
}
T(QueueUserWorkItem) {
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    say("%d", QueueUserWorkItem(item, done, WT_EXECUTEDEFAULT));
    say("%lu", WaitForSingleObject(done, 5000));
    say("%d", QueueUserWorkItem(item, done, WT_EXECUTELONGFUNCTION));
    DWORD over = WaitForSingleObject(done, 5000);
    say("%lu %ld", over, calls);
    CloseHandle(done);
}

T(DuplicateHandle) {
    HANDLE a = CreateEventA(NULL, FALSE, FALSE, NULL), b = NULL, me = GetCurrentProcess();
    say("%d", DuplicateHandle(me, a, me, &b, 0, FALSE, DUPLICATE_SAME_ACCESS));
    SetEvent(b);
    say("%d %lu", a != b, WaitForSingleObject(a, 0));
    CloseHandle(b);
    DuplicateHandle(me, a, me, &b, SYNCHRONIZE, FALSE, 0);
    say_e("no right", SetEvent(b));
    CloseHandle(b);
    say("%d", DuplicateHandle(me, a, me, &b, 0, TRUE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE));
    say_e("the source is closed", SetEvent(a));
    CloseHandle(b);
    say("a real handle to this thread %d", DuplicateHandle(me, GetCurrentThread(), me, &b, 0, FALSE, DUPLICATE_SAME_ACCESS));
    say("%d %d", b != GetCurrentThread(), GetThreadId(b) == GetCurrentThreadId());
    CloseHandle(b);
    say_e("none", DuplicateHandle(me, NULL, me, &b, 0, FALSE, DUPLICATE_SAME_ACCESS));
    say_e("no process", DuplicateHandle(NULL, me, me, &b, 0, FALSE, DUPLICATE_SAME_ACCESS));
    // a duplicated file handle cannot gain rights, that of an event can
    a = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say_e("less", DuplicateHandle(me, a, me, &b, SYNCHRONIZE, FALSE, 0));
    say_e("more", DuplicateHandle(me, a, me, &b, GENERIC_READ | GENERIC_WRITE, FALSE, 0));
    say_e("more, closes the source", DuplicateHandle(me, a, me, &b, GENERIC_WRITE, FALSE, DUPLICATE_CLOSE_SOURCE));
    say_e("it is closed", GetHandleInformation(a, &(DWORD){0}));
    a = CreateEventA(NULL, FALSE, FALSE, NULL);
    DuplicateHandle(me, a, me, &b, SYNCHRONIZE, FALSE, 0);
    DuplicateHandle(me, b, me, &a, EVENT_MODIFY_STATE, FALSE, 0);
    say_e("event", SetEvent(a));
    DuplicateHandle(me, b, me, &a, MAXIMUM_ALLOWED, FALSE, 0);
    say_e("the most that is allowed", SetEvent(a));
    LONG(NTAPI *query)(HANDLE, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryObject");
    for (int i = 0; i < 13; i++) {
        DWORD x[14] = {0}, y[14] = {0};
        DuplicateHandle(me, me, me, &a, 1 << i, FALSE, 0);
        DuplicateHandle(me, GetCurrentThread(), me, &b, 1 << i, FALSE, 0);
        query(a, 0, x, sizeof x, NULL);
        query(b, 0, y, sizeof y, NULL);
        say("%x: process %lx thread %lx", 1 << i, x[1], y[1]);
        CloseHandle(a);
        CloseHandle(b);
    }
}
T(SetHandleInformation) {
    DWORD f = 9;
    HANDLE a = CreateEventA(NULL, FALSE, FALSE, NULL);
    say("%d", SetHandleInformation(a, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT));
    GetHandleInformation(a, &f);
    say("%lu", f);
    say("%d", SetHandleInformation(a, HANDLE_FLAG_INHERIT, 0));
    GetHandleInformation(a, &f);
    say("%lu", f);
    CloseHandle(a);
    say_e("closed", SetHandleInformation(a, HANDLE_FLAG_INHERIT, 0));
}
T(GetHandleInformation) {
    DWORD f = 9;
    SECURITY_ATTRIBUTES s = {sizeof s, NULL, TRUE};
    HANDLE a = CreateEventA(&s, FALSE, FALSE, NULL);
    say("%d", GetHandleInformation(a, &f));
    say("%lu", f);
    CloseHandle(a);
    say_e("closed", GetHandleInformation(a, &f));
    say_e("this process", GetHandleInformation(GetCurrentProcess(), &f));
}
T(SetHandleCount) {
    say("%u", SetHandleCount(40));
}
