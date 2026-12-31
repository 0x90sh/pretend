#include "api.h"

static HANDLE event;
static LONG calls;
static ULONGLONG moment;
static LARGE_INTEGER in(int ms) {
    LARGE_INTEGER t;
    t.QuadPart = -10000ll * ms;
    return t;
}
static const char *about(ULONGLONG ms, int least, int most) {
    return ms + 16 < (ULONGLONG)least ? "too early" : ms > (ULONGLONG)most ? "too late" : "in time";
}
T(CreateWaitableTimerW) {
    HANDLE t = CreateWaitableTimerW(NULL, TRUE, L"pd timer");
    say("%d error %lu", t != NULL, GetLastError());
    HANDLE again = CreateWaitableTimerW(NULL, TRUE, L"pd timer");
    say("again %d error %lu", again != NULL, GetLastError());
    HANDLE o = OpenWaitableTimerW(SYNCHRONIZE, FALSE, L"pd timer");
    say("opened %d", o != NULL);
    say("not set %lu", WaitForSingleObject(t, 0));
    CloseHandle(t), CloseHandle(again), CloseHandle(o);
    say_e("gone", OpenWaitableTimerW(SYNCHRONIZE, FALSE, L"pd timer"));
    HANDLE e = CreateEventW(NULL, 0, 0, L"pd other kind");
    say_e("name of an event", CreateWaitableTimerW(NULL, TRUE, L"pd other kind"));
    CloseHandle(e);
}
T(CreateWaitableTimerA) {
    HANDLE t = CreateWaitableTimerA(NULL, FALSE, NULL), n = CreateWaitableTimerA(NULL, FALSE, "pd timer");
    SetLastError(0);
    HANDLE again = CreateWaitableTimerA(NULL, FALSE, "pd timer");
    say("%d %d %d error %lu", t != NULL, n != NULL, again != NULL, GetLastError());
    CloseHandle(t), CloseHandle(n), CloseHandle(again);
}
T(CreateWaitableTimerExW) {
    HANDLE t = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    say("fine one %d", t != NULL);
    LARGE_INTEGER d = in(5);
    ULONGLONG a = GetTickCount64();
    say("%d", SetWaitableTimerEx(t, &d, 0, NULL, NULL, NULL, 0));
    say("%lu %s", WaitForSingleObject(t, 5000), about(GetTickCount64() - a, 5, 1000));
    CloseHandle(t);
    t = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_MANUAL_RESET, SYNCHRONIZE);
    say_e("only to wait for", SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE));
    CloseHandle(t);
    say_e("unknown flags", CreateWaitableTimerExW(NULL, NULL, 0x100, TIMER_ALL_ACCESS));
    say_e("fine one by hand", CreateWaitableTimerExW(NULL, NULL, 3, TIMER_ALL_ACCESS));
}
static void CALLBACK rings(void *p, DWORD low, DWORD high) {
    ++*(int *)p;
}
T(SetWaitableTimer) {
    HANDLE t = CreateWaitableTimerW(NULL, FALSE, NULL);
    LARGE_INTEGER d = in(50);
    ULONGLONG a = GetTickCount64();
    say("%d", SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE));
    say("%lu", WaitForSingleObject(t, 5000));
    say("%s", about(GetTickCount64() - a, 50, 1500));
    say("only once %lu", WaitForSingleObject(t, 100));
    a = GetTickCount64();
    SetWaitableTimer(t, &d, 30, NULL, NULL, FALSE);
    for (int i = 0; i < 4; i++) WaitForSingleObject(t, 5000);
    say("again and again %s", about(GetTickCount64() - a, 140, 1500));
    say("%d", CancelWaitableTimer(t));
    say("cancelled %lu", WaitForSingleObject(t, 100));
    int n = 0;
    d = in(20);
    say("%d", SetWaitableTimer(t, &d, 0, rings, &n, FALSE));
    say("%lu", SleepEx(5000, TRUE));
    say("called %d", n);
    d.QuadPart = 1;
    SetWaitableTimer(t, &d, 0, NULL, NULL, FALSE);
    say("a time long ago %lu", WaitForSingleObject(t, 1000));
    say_e("below 0", SetWaitableTimer(t, &d, -5, NULL, NULL, FALSE));
    say_e("NULL", SetWaitableTimer(t, NULL, 0, NULL, NULL, FALSE));
    CloseHandle(t);
    say_e("no timer", SetWaitableTimer((HANDLE)0x4444, &d, 0, NULL, NULL, FALSE));
}
static void CALLBACK tick(PTP_CALLBACK_INSTANCE i, void *p, PTP_TIMER t) {
    moment = GetTickCount64();
    if (InterlockedIncrement(&calls) == (LONG)(INT_PTR)p) SetEvent(event);
}
static FILETIME after(int ms) {
    ULARGE_INTEGER u;
    u.QuadPart = (ULONGLONG)(-10000ll * ms);
    return (FILETIME){u.LowPart, u.HighPart};
}
T(CreateThreadpoolTimer) {
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    PTP_TIMER t = CreateThreadpoolTimer(tick, (void *)1, NULL);
    say("%d set %d", t != NULL, IsThreadpoolTimerSet(t));
    FILETIME f = after(20);
    SetThreadpoolTimer(t, &f, 0, 0);
    DWORD over = WaitForSingleObject(event, 5000);
    say("%lu %ld", over, calls);
    WaitForThreadpoolTimerCallbacks(t, FALSE);
    CloseThreadpoolTimer(t);
}
T(SetThreadpoolTimer) {
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    PTP_TIMER t = CreateThreadpoolTimer(tick, (void *)4, NULL);
    FILETIME f = after(50);
    ULONGLONG a = GetTickCount64();
    SetThreadpoolTimer(t, &f, 30, 0);
    say("set %d", IsThreadpoolTimerSet(t));
    say("%lu", WaitForSingleObject(event, 5000));
    say("four times %s", about(moment - a, 140, 1500));
    SetThreadpoolTimer(t, NULL, 0, 0);
    say("set %d", IsThreadpoolTimerSet(t));
    WaitForThreadpoolTimerCallbacks(t, TRUE);
    LONG n = calls;
    Sleep(100);
    say("stopped %d", calls == n);
    f = after(0), calls = 3;
    SetThreadpoolTimer(t, &f, 0, 0);
    say("at once %lu", WaitForSingleObject(event, 5000));
    CloseThreadpoolTimer(t);
}
static void CALLBACK slow(PTP_CALLBACK_INSTANCE i, void *p, PTP_TIMER t) {
    SetEvent(event);
    Sleep(100);
    InterlockedIncrement(&calls);
}
T(WaitForThreadpoolTimerCallbacks) {
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    PTP_TIMER t = CreateThreadpoolTimer(slow, NULL, NULL);
    FILETIME f = after(1);
    SetThreadpoolTimer(t, &f, 0, 0);
    WaitForSingleObject(event, 5000);
    WaitForThreadpoolTimerCallbacks(t, FALSE);
    say("done %ld", calls);
    CloseThreadpoolTimer(t);
}
T(CloseThreadpoolTimer) {
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    PTP_TIMER t = CreateThreadpoolTimer(tick, NULL, NULL);
    FILETIME f = after(60);
    SetThreadpoolTimer(t, &f, 0, 0);
    SetThreadpoolTimer(t, NULL, 0, 0);
    CloseThreadpoolTimer(t);
    Sleep(120);
    say("never called %ld", calls);
}
static void CALLBACK queued(void *p, BOOLEAN timer) {
    moment = GetTickCount64();
    if (InterlockedIncrement(&calls) == (LONG)(INT_PTR)p && timer) SetEvent(event);
}
T(CreateTimerQueue) {
    HANDLE q = CreateTimerQueue(), t = NULL;
    say("%d", q != NULL);
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    CreateTimerQueueTimer(&t, q, queued, (void *)1, 10, 0, WT_EXECUTEDEFAULT);
    say("%lu", WaitForSingleObject(event, 5000));
    say("%d", DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
}
T(CreateTimerQueueTimer) {
    HANDLE t = NULL;
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    ULONGLONG a = GetTickCount64();
    BOOL ok = CreateTimerQueueTimer(&t, NULL, queued, (void *)4, 50, 30, WT_EXECUTEINTIMERTHREAD);
    say("%d %d", ok, t != NULL);
    say("%lu", WaitForSingleObject(event, 5000));
    say("four times %s", about(moment - a, 140, 1500));
    say("%d", DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE));
    calls = 0;
    CreateTimerQueueTimer(&t, NULL, queued, (void *)1, 0, 0, WT_EXECUTEONLYONCE);
    say("at once %lu", WaitForSingleObject(event, 5000));
    (void)!DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE);
}
T(ChangeTimerQueueTimer) {
    HANDLE t = NULL;
    event = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    CreateTimerQueueTimer(&t, NULL, queued, (void *)1, 100000, 0, 0);
    say("%d", ChangeTimerQueueTimer(NULL, t, 20, 0));
    say("%lu", WaitForSingleObject(event, 5000));
    (void)!DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE);
}
T(DeleteTimerQueueTimer) {
    HANDLE t = NULL, done = CreateEventA(NULL, FALSE, FALSE, NULL);
    calls = 0;
    CreateTimerQueueTimer(&t, NULL, queued, NULL, 100000, 0, 0);
    say("waits for the end %d", DeleteTimerQueueTimer(NULL, t, INVALID_HANDLE_VALUE));
    CreateTimerQueueTimer(&t, NULL, queued, NULL, 100000, 0, 0);
    BOOL ok = DeleteTimerQueueTimer(NULL, t, done);
    say("tells an event %d %lu", ok || GetLastError() == ERROR_IO_PENDING, WaitForSingleObject(done, 5000));
    say_e("NULL", DeleteTimerQueueTimer(NULL, NULL, NULL));
    say("never called %ld", calls);
}
