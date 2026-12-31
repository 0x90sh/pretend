#include "api.h"

static DWORD end(HANDLE t) {
    DWORD code = 99;
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code;
}
static DWORD WINAPI tells(void *p) {
    PROCESSOR_NUMBER n = {9, 9};
    GetThreadIdealProcessorEx(GetCurrentThread(), &n);
    *(DWORD *)p = GetCurrentThreadId();
    return 100 + n.Group * 10 + n.Number;
}
T(CreateRemoteThreadEx) {
    DWORD id = 0, seen = 0;
    HANDLE t = CreateRemoteThreadEx(GetCurrentProcess(), NULL, 0, tells, &seen, CREATE_SUSPENDED, NULL, &id);
    say("%d, waits %lx", t != NULL, WaitForSingleObject(t, 20));
    say("suspended %lu times", ResumeThread(t));
    WaitForSingleObject(t, 5000);
    say("its number %d", id && id == seen && GetThreadId(t) == id);
    CloseHandle(t);
    SIZE_T n = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &n);
    LPPROC_THREAD_ATTRIBUTE_LIST list = malloc(n);
    PROCESSOR_NUMBER want = {0, 0};
    InitializeProcThreadAttributeList(list, 1, 0, &n);
    say("%d", UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_IDEAL_PROCESSOR, &want, sizeof want, NULL, NULL));
    t = CreateRemoteThreadEx(GetCurrentProcess(), NULL, 0, tells, &seen, 0, list, NULL);
    say("ended with %lu", end(t));
    DeleteProcThreadAttributeList(list);
    free(list);
    say_e("no process", CreateRemoteThreadEx(NULL, NULL, 0, tells, &seen, 0, NULL, NULL));
    HANDLE weak = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    say_e("a weak handle of itself", t = CreateRemoteThreadEx(weak, NULL, 0, tells, &seen, 0, NULL, NULL));
    if (t) end(t);
    CloseHandle(weak);
}
static int rang;
static VOID CALLBACK rings(void *p, DWORD low, DWORD high) {
    rang += *(int *)p;
    if (!low && !high) rang = -100;
}
T(SetWaitableTimerEx) {
    HANDLE t = CreateWaitableTimerW(NULL, FALSE, NULL), e = CreateEventA(NULL, FALSE, FALSE, NULL);
    LARGE_INTEGER due;
    REASON_CONTEXT why = {POWER_REQUEST_CONTEXT_VERSION, POWER_REQUEST_CONTEXT_SIMPLE_STRING};
    why.Reason.SimpleReasonString = L"test";
    int one = 1;
    due.QuadPart = -200000;
    say_e("once", SetWaitableTimerEx(t, &due, 0, NULL, NULL, &why, 5));
    say("%lx", WaitForSingleObject(t, 5000));
    say("not again %lx", WaitForSingleObject(t, 60));
    say_e("every 10 ms", SetWaitableTimerEx(t, &due, 10, rings, &one, NULL, 0));
    rang = 0;
    for (int i = 0; i < 200 && rang < 3 && rang >= 0; i++) SleepEx(50, TRUE);
    say("rang three times %d", rang >= 3);
    CancelWaitableTimer(t);
    due.QuadPart = -10000000ll * 3600;
    say_e("in an hour", SetWaitableTimerEx(t, &due, 0, NULL, NULL, NULL, 0));
    say("%lx", WaitForSingleObject(t, 0));
    due.QuadPart = 1;
    say_e("long ago", SetWaitableTimerEx(t, &due, 0, NULL, NULL, NULL, 0));
    say("%lx", WaitForSingleObject(t, 1000));
    say_e("less than none", SetWaitableTimerEx(t, &due, -1, NULL, NULL, NULL, 0));
    say_e("an event", SetWaitableTimerEx(e, &due, 0, NULL, NULL, NULL, 0));
    say_e("NULL", SetWaitableTimerEx(NULL, &due, 0, NULL, NULL, NULL, 0));
    CloseHandle(t), CloseHandle(e);
}
static volatile LONG done, together, most;
static VOID CALLBACK works(PTP_CALLBACK_INSTANCE i, void *p, PTP_WORK w) {
    LONG n = InterlockedIncrement(&together);
    if (n > most) most = n;
    Sleep(5);
    InterlockedDecrement(&together);
    InterlockedIncrement(&done);
}
T(CloseThreadpool) {
    PTP_POOL pool = CreateThreadpool(NULL);
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolThreadMaximum(pool, 2);
    say("%d %d", pool != NULL, SetThreadpoolThreadMinimum(pool, 1));
    PTP_WORK w = CreateThreadpoolWork(works, NULL, &env);
    done = most = 0;
    for (int i = 0; i < 6; i++) SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    say("%ld done, never more than two %d", done, most <= 2);
    CloseThreadpoolWork(w);
    PTP_CLEANUP_GROUP group = CreateThreadpoolCleanupGroup();
    SetThreadpoolCallbackCleanupGroup(&env, group, NULL);
    done = 0;
    for (int i = 0; i < 3; i++) SubmitThreadpoolWork(CreateThreadpoolWork(works, NULL, &env));
    CloseThreadpoolCleanupGroupMembers(group, FALSE, NULL);
    say("%ld done", done);
    CloseThreadpoolCleanupGroup(group);
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
    w = CreateThreadpoolWork(works, NULL, NULL);
    SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CloseThreadpoolWork(w);
    say("%ld done", done);
    pool = CreateThreadpool(NULL);
    CloseThreadpool(pool);
    say("one without any work");
}
static int may;
static VOID CALLBACK longer(PTP_CALLBACK_INSTANCE i, void *p) {
    may = CallbackMayRunLong(i);
    SetEvent(p);
    if (may) Sleep(50);
}
T(CallbackMayRunLong) {
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    may = 9;
    say("%d", TrySubmitThreadpoolCallback(longer, e, NULL));
    DWORD r = WaitForSingleObject(e, 5000);
    say("%lx, may %d", r, may);
    for (int n = 1; n < 3; n++) {
        PTP_POOL pool = CreateThreadpool(NULL);
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        SetThreadpoolThreadMaximum(pool, n);
        may = 9;
        TrySubmitThreadpoolCallback(longer, e, &env);
        r = WaitForSingleObject(e, 5000);
        say("at most %d: %lx, may %d", n, r, may);
        CloseThreadpool(pool);
    }
    CloseHandle(e);
}
T(SetThreadIdealProcessor) {
    // MAXIMUM_PROCESSORS only queries
    HANDLE me = GetCurrentThread();
    PROCESSOR_NUMBER n = {9, 9};
    DWORD now = SetThreadIdealProcessor(me, 64);
    say("only asked: one of them %d, again %d", now < 64, SetThreadIdealProcessor(me, 64) == now);
    say("the one before %d", SetThreadIdealProcessor(me, 0) == now);
    say("now %lu", SetThreadIdealProcessor(me, 64));
    GetThreadIdealProcessorEx(me, &n);
    say("the other call says %d %d", n.Group, n.Number);
    SetLastError(0);
    DWORD r = SetThreadIdealProcessor(me, 65);
    say("too many %ld, error %lu", (long)r, GetLastError());
    r = SetThreadIdealProcessor(NULL, 0);
    say("no thread %ld, error %lu", (long)r, GetLastError());
    SetThreadIdealProcessor(me, now);
}
static VOID CALLBACK ticks(void *p, BOOLEAN fired) {
    InterlockedIncrement(&done), may = fired;
    SetEvent(p);
}
T(DeleteTimerQueueEx) {
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL), q = CreateTimerQueue(), t = NULL;
    done = 0;
    say("%d %d", q != NULL, CreateTimerQueueTimer(&t, q, ticks, e, 1, 5, 0));
    DWORD r = WaitForSingleObject(e, 5000);
    say("%lx, by its time %d", r, may);
    say_e("waits for the last one", DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
    LONG n = done;
    Sleep(40);
    say("silent then %d", n == done);
    HANDLE over = CreateEventA(NULL, FALSE, FALSE, NULL);
    q = CreateTimerQueue();
    CreateTimerQueueTimer(&t, q, ticks, e, 100000, 0, 0);
    SetLastError(0);
    BOOL ok = DeleteTimerQueueEx(q, over);
    say("with an event %d", ok || GetLastError() == ERROR_IO_PENDING);
    say("told %lx", WaitForSingleObject(over, 5000));
    q = CreateTimerQueue();
    say_e("without any timer", DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
    say_e("NULL", DeleteTimerQueueEx(NULL, NULL));
    CloseHandle(e), CloseHandle(over);
}
static VOID CALLBACK called(ULONG_PTR p) {
    ++*(int *)p;
}
T(GetOverlappedResultEx) {
    HANDLE a = CreateNamedPipeA("\\\\.\\pipe\\pd-unseen", PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 100, 100, 0, NULL);
    HANDLE b = CreateFileA("\\\\.\\pipe\\pd-unseen", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    OVERLAPPED o = {0};
    char text[20] = "";
    DWORD n = 77;
    int count = 0;
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    say_e("read", ReadFile(a, text, 20, NULL, &o));
    say_e("not yet", GetOverlappedResultEx(a, &o, &n, 0, FALSE));
    say_e("after 30 ms", GetOverlappedResultEx(a, &o, &n, 30, FALSE));
    QueueUserAPC(called, GetCurrentThread(), (ULONG_PTR)&count);
    SetLastError(0);
    BOOL ok = GetOverlappedResultEx(a, &o, &n, 5000, TRUE);
    say("woken by a call: %d, error %lu, %d", ok, GetLastError(), count);
    WriteFile(b, "hello", 5, &n, NULL);
    n = 77;
    ok = GetOverlappedResultEx(a, &o, &n, 5000, FALSE);
    say("%d %lu %.5s", ok, n, text);
    ReadFile(a, text, 20, NULL, &o);
    CancelIoEx(a, &o);
    n = 77;
    SetLastError(0);
    ok = GetOverlappedResultEx(a, &o, &n, 5000, FALSE);
    say("cancelled: %d, error %lu, %lu", ok, GetLastError(), n);
    CloseHandle(b);
    ReadFile(a, text, 20, NULL, &o);
    CloseHandle(o.hEvent), CloseHandle(a);
}
