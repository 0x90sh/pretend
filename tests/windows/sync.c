// libs: synchronization
#include <windows.h>
#include <stdio.h>

static HANDLE ev[3];
static void yes(const char *what, DWORD r) { printf("%s: %lx error %lu\n", what, r, r == WAIT_FAILED ? GetLastError() : 0); }

static DWORD WINAPI set_later(void *x) {
    Sleep(20);
    SetEvent(x);
    return 5;
}
static DWORD WINAPI leave_mutex(void *x) {
    WaitForSingleObject(x, INFINITE);
    return 0;
}
static void CALLBACK apc(ULONG_PTR x) { printf("apc %d\n", (int)x); }
static void CALLBACK timer_apc(void *x, DWORD low, DWORD high) { printf("timer apc %d\n", (int)(size_t)x); }

static void events(void) {
    HANDLE a = CreateEventW(NULL, FALSE, TRUE, NULL), m = CreateEventW(NULL, TRUE, FALSE, L"pd-event");
    yes("auto set", WaitForSingleObject(a, 0));
    yes("auto taken", WaitForSingleObject(a, 0));
    yes("manual", WaitForSingleObject(m, 10));
    SetEvent(m);
    yes("manual set", WaitForSingleObject(m, 0));
    yes("still set", WaitForSingleObject(m, 0));
    HANDLE o = OpenEventW(SYNCHRONIZE, FALSE, L"pd-event");
    yes("by name", WaitForSingleObject(o, 0));
    printf("set without right %d %lu\n", SetEvent(o), GetLastError());
    HANDLE again = CreateMutexW(NULL, FALSE, L"pd-event");
    printf("other kind %d %lu\n", again != NULL, GetLastError());
    ResetEvent(m);
    HANDLE t = CreateThread(NULL, 0, set_later, a, 0, NULL);
    yes("wait for thread", WaitForSingleObject(a, INFINITE));
    yes("end of thread", WaitForSingleObject(t, INFINITE));
    DWORD code;
    GetExitCodeThread(t, &code);
    printf("code %lu\n", code);
    PulseEvent(m);
    yes("pulse", WaitForSingleObject(m, 0));
    yes("bad handle", WaitForSingleObject((HANDLE)0x1234567c, 0));
    HANDLE two[2] = {a, m};
    SetEvent(m);
    yes("any", WaitForMultipleObjects(2, two, FALSE, 0));
    yes("all", WaitForMultipleObjects(2, two, TRUE, 5));
    SetEvent(a);
    yes("all", WaitForMultipleObjects(2, two, TRUE, 5));
    yes("taken by all", WaitForSingleObject(a, 0));
    HANDLE same[2] = {a, a};
    yes("same twice", WaitForMultipleObjects(2, same, TRUE, 5));
    yes("none", WaitForMultipleObjects(0, two, FALSE, 5));
    yes("signal and wait", SignalObjectAndWait(a, a, 10, FALSE));
}

static void mutexes(void) {
    HANDLE m = CreateMutexW(NULL, TRUE, NULL);
    yes("own", WaitForSingleObject(m, 0));
    printf("release %d %d %d", ReleaseMutex(m), ReleaseMutex(m), ReleaseMutex(m));
    printf(" %lu\n", GetLastError());
    HANDLE t = CreateThread(NULL, 0, leave_mutex, m, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    yes("abandoned", WaitForSingleObject(m, 0));
    ReleaseMutex(m);
    yes("free again", WaitForSingleObject(m, 0));
    HANDLE s = CreateSemaphoreW(NULL, 2, 3, NULL);
    yes("one", WaitForSingleObject(s, 0));
    yes("two", WaitForSingleObject(s, 0));
    yes("three", WaitForSingleObject(s, 0));
    LONG was = -1;
    printf("release %d was %ld\n", ReleaseSemaphore(s, 2, &was), was);
    printf("too many %d %lu\n", ReleaseSemaphore(s, 2, &was), GetLastError());
}

static void timers(void) {
    HANDLE t = CreateWaitableTimerW(NULL, FALSE, NULL);
    LARGE_INTEGER due = {.QuadPart = -100000};
    yes("not set", WaitForSingleObject(t, 5));
    SetWaitableTimer(t, &due, 10, NULL, NULL, FALSE);
    for (int i = 0; i < 3; i++) yes("tick", WaitForSingleObject(t, 1000));
    CancelWaitableTimer(t);
    yes("cancelled", WaitForSingleObject(t, 30));
    SetWaitableTimer(t, &due, 0, timer_apc, (void *)3, FALSE);
    yes("alertable", SleepEx(1000, TRUE));
    QueueUserAPC(apc, GetCurrentThread(), 1);
    QueueUserAPC(apc, GetCurrentThread(), 2);
    yes("sleep", SleepEx(0, FALSE));
    yes("sleep", SleepEx(0, TRUE));
    yes("sleep", SleepEx(0, TRUE));
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    QueueUserAPC(apc, GetCurrentThread(), 3);
    yes("wait", WaitForSingleObjectEx(e, 1000, TRUE));
    ULONGLONG from = GetTickCount64();
    Sleep(50);
    ULONGLONG took = GetTickCount64() - from;
    printf("slept %d\n", took >= 45 && took < 500);
}

static CRITICAL_SECTION cs;
static CONDITION_VARIABLE cv;
static SRWLOCK srw;
static int count, turn;
static DWORD WINAPI adder(void *x) {
    for (int i = 0; i < 2000; i++) {
        EnterCriticalSection(&cs);
        int v = count;
        if (i % 500 == 0) Sleep(0);
        count = v + 1;
        LeaveCriticalSection(&cs);
    }
    for (int i = 0; i < 5; i++) {
        AcquireSRWLockExclusive(&srw);
        while (turn % 4 != (int)(size_t)x) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0);
        printf("%d", turn++);
        ReleaseSRWLockExclusive(&srw);
        WakeAllConditionVariable(&cv);
    }
    return 0;
}
static BOOL CALLBACK once(INIT_ONCE *o, void *x, void **y) {
    printf("once ");
    *y = x;
    return TRUE;
}
static DWORD WINAPI address(void *x) {
    Sleep(10);
    *(int *)x = 1;
    WakeByAddressSingle(x);
    return 0;
}

int main(void) {
    events();
    mutexes();
    timers();
    InitializeCriticalSectionAndSpinCount(&cs, 100);
    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, adder, (void *)(size_t)i, 0, NULL);
    yes("\nthreads", WaitForMultipleObjects(4, t, TRUE, INFINITE));
    printf("count %d\n", count);
    INIT_ONCE o = INIT_ONCE_STATIC_INIT;
    void *got = NULL;
    InitOnceExecuteOnce(&o, once, (void *)8, &got);
    InitOnceExecuteOnce(&o, once, (void *)16, &got);
    printf("%d\n", (int)(size_t)got);
    volatile int word = 0;
    int zero = 0;
    CreateThread(NULL, 0, address, (void *)&word, 0, NULL);
    while (word == 0) WaitOnAddress(&word, &zero, 4, INFINITE);
    printf("address %d\n", word);
    int one = 1;
    printf("late %d %lu\n", WaitOnAddress(&word, &one, 4, 10), GetLastError());
    printf("try %d %d\n", TryEnterCriticalSection(&cs), TryAcquireSRWLockShared(&srw));
    return 0;
}
