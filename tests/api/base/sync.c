// libs: synchronization
#include "api.h"

static HANDLE go(LPTHREAD_START_ROUTINE f, void *p) {
    return CreateThread(NULL, 0, f, p, 0, NULL);
}
static DWORD end(HANDLE t) {
    DWORD code = 99;
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code;
}

static CRITICAL_SECTION cs;
static int count;
static DWORD WINAPI counts(void *p) {
    for (int i = 0; i < 2000; i++) {
        EnterCriticalSection(&cs);
        int n = count;
        if (i % 100 == 0) Sleep(0);
        count = n + 1;
        LeaveCriticalSection(&cs);
    }
    return 0;
}
static DWORD WINAPI tries(void *p) {
    int got = TryEnterCriticalSection(&cs);
    if (got) LeaveCriticalSection(&cs);
    return got;
}
T(InitializeCriticalSection) {
    memset(&cs, 0xcc, sizeof cs);
    InitializeCriticalSection(&cs);
    say("%ld %ld %d %d", cs.LockCount, cs.RecursionCount, cs.OwningThread == NULL, cs.LockSemaphore == NULL);
    DeleteCriticalSection(&cs);
}
T(EnterCriticalSection) {
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    EnterCriticalSection(&cs);
    say("%ld %ld %d", cs.LockCount, cs.RecursionCount, (DWORD)(ULONG_PTR)cs.OwningThread == GetCurrentThreadId());
    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    count = 0;
    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = go(counts, NULL);
    for (int i = 0; i < 4; i++) end(t[i]);
    say("%d", count);
    DeleteCriticalSection(&cs);
}
T(LeaveCriticalSection) {
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    say("%ld %ld %d", cs.LockCount, cs.RecursionCount, cs.OwningThread == NULL);
    say("%lu", end(go(tries, NULL)));
    DeleteCriticalSection(&cs);
}
T(DeleteCriticalSection) {
    InitializeCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    say("%ld %ld %d %d", cs.LockCount, cs.RecursionCount, cs.OwningThread == NULL, cs.DebugInfo == NULL);
}
T(TryEnterCriticalSection) {
    InitializeCriticalSection(&cs);
    say("%d %d", TryEnterCriticalSection(&cs), TryEnterCriticalSection(&cs));
    say("another thread %lu", end(go(tries, NULL)));
    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    say("now %lu", end(go(tries, NULL)));
    DeleteCriticalSection(&cs);
}
T(InitializeCriticalSectionAndSpinCount) {
    say("%d", InitializeCriticalSectionAndSpinCount(&cs, 4000));
    say("%lx", (DWORD)cs.SpinCount & 0xffffff);
    say("%lx", SetCriticalSectionSpinCount(&cs, 100) & 0xffffff);
    DeleteCriticalSection(&cs);
}
T(InitializeCriticalSectionEx) {
    say("%d", InitializeCriticalSectionEx(&cs, 500, CRITICAL_SECTION_NO_DEBUG_INFO));
    say("%lx %d", (DWORD)cs.SpinCount & 0xffffff, cs.DebugInfo == (void *)-1);
    DeleteCriticalSection(&cs);
    say("%d", InitializeCriticalSectionEx(&cs, 500, 0));
    say("%d", cs.DebugInfo == (void *)-1);
    DeleteCriticalSection(&cs);
    say_e("wrong flags", InitializeCriticalSectionEx(&cs, 500, 0x10));
}

T(CreateEventW) {
    SetLastError(5);
    HANDLE a = CreateEventW(NULL, TRUE, TRUE, L"pdtest-event");
    say("%d, error %lu", a != NULL, GetLastError());
    HANDLE b = CreateEventW(NULL, FALSE, FALSE, L"pdtest-event");
    say("again %d, error %lu, still set %lu", b != NULL, GetLastError(), WaitForSingleObject(b, 0));
    HANDLE c = CreateEventW(NULL, FALSE, FALSE, L"PDTEST-EVENT");
    say("other letters: error %lu", GetLastError());
    CloseHandle(a);
    CloseHandle(b);
    CloseHandle(c);
    say_e("gone with the last", OpenEventW(EVENT_ALL_ACCESS, FALSE, L"pdtest-event"));
}
T(CreateEventA) {
    HANDLE a = CreateEventA(NULL, FALSE, TRUE, NULL);
    say("%lu %lu", WaitForSingleObject(a, 0), WaitForSingleObject(a, 0));
    CloseHandle(a);
    a = CreateEventA(NULL, FALSE, FALSE, "Global\\pdtest-event");
    say("%d", a != NULL);
    CloseHandle(a);
    say_e("no such folder", CreateEventA(NULL, FALSE, FALSE, "x\\pdtest-event"));
}
T(CreateEventExW) {
    HANDLE a = CreateEventExW(NULL, NULL, CREATE_EVENT_INITIAL_SET | CREATE_EVENT_MANUAL_RESET, SYNCHRONIZE);
    say("%lu %lu", WaitForSingleObject(a, 0), WaitForSingleObject(a, 0));
    say_e("no right to set", SetEvent(a));
    CloseHandle(a);
    say_e("wrong flags", CreateEventExW(NULL, NULL, 8, EVENT_ALL_ACCESS));
}
T(OpenEventW) {
    HANDLE a = CreateEventW(NULL, FALSE, FALSE, L"pdtest-event");
    HANDLE b = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\pdtest-event");
    say("%d %lu", SetEvent(b), WaitForSingleObject(a, 0));
    say_e("no right to wait", WaitForSingleObject(b, 0) != WAIT_FAILED);
    CloseHandle(b);
    CloseHandle(a);
    a = CreateMutexA(NULL, FALSE, "pdtest-mutex");
    say_e("name of a mutex", OpenEventW(EVENT_ALL_ACCESS, FALSE, L"pdtest-mutex"));
    CloseHandle(a);
    say_e("NULL", OpenEventW(EVENT_ALL_ACCESS, FALSE, NULL));
}
T(OpenEventA) {
    HANDLE a = CreateEventA(NULL, FALSE, FALSE, "pdtest-event");
    HANDLE b = OpenEventA(EVENT_ALL_ACCESS, TRUE, "pdtest-event");
    DWORD f = 9;
    GetHandleInformation(b, &f);
    say("%d %lu", b != NULL, f);
    CloseHandle(a);
    CloseHandle(b);
    say_e("not there", OpenEventA(EVENT_ALL_ACCESS, FALSE, "pdtest-event"));
}
T(SetEvent) {
    HANDLE a = CreateEventA(NULL, FALSE, FALSE, NULL);
    say("%d %d", SetEvent(a), SetEvent(a));
    say("only one: %lu %lu", WaitForSingleObject(a, 0), WaitForSingleObject(a, 0));
    CloseHandle(a);
    say_e("closed", SetEvent(a));
    HANDLE m = CreateMutexA(NULL, FALSE, NULL);
    say_e("a mutex", SetEvent(m));
    CloseHandle(m);
}
T(ResetEvent) {
    HANDLE a = CreateEventA(NULL, TRUE, TRUE, NULL);
    say("%lu", WaitForSingleObject(a, 0));
    say("%d", ResetEvent(a));
    say("%lu", WaitForSingleObject(a, 0));
    CloseHandle(a);
    say_e("none", ResetEvent(NULL));
}

static DWORD WINAPI takes_and_goes(void *m) {
    return WaitForSingleObject(m, 0);
}
T(CreateMutexW) {
    SetLastError(5);
    HANDLE a = CreateMutexW(NULL, TRUE, L"pdtest-mutex");
    say("%d, error %lu", a != NULL, GetLastError());
    HANDLE b = CreateMutexW(NULL, TRUE, L"pdtest-mutex");
    say("the program runs already: %d, error %lu", b != NULL, GetLastError());
    say("taken: %lu", end(go(takes_and_goes, b)));
    ReleaseMutex(a);
    say("left behind: %lu %lu", end(go(takes_and_goes, b)), WaitForSingleObject(b, 0));
    CloseHandle(a);
    CloseHandle(b);
}
T(CreateMutexA) {
    HANDLE a = CreateMutexA(NULL, FALSE, NULL);
    say("%lu %lu", WaitForSingleObject(a, 0), WaitForSingleObject(a, 0));
    say("%d %d", ReleaseMutex(a), ReleaseMutex(a));
    CloseHandle(a);
    HANDLE e = CreateEventA(NULL, 0, 0, "pdtest-event");
    say_e("name of an event", CreateMutexA(NULL, FALSE, "pdtest-event"));
    CloseHandle(e);
}
T(OpenMutexW) {
    say_e("not there", OpenMutexW(SYNCHRONIZE, FALSE, L"pdtest-mutex"));
    HANDLE a = CreateMutexA(NULL, TRUE, "pdtest-mutex");
    HANDLE b = OpenMutexW(SYNCHRONIZE, FALSE, L"pdtest-mutex");
    say("%d %d", b != NULL, ReleaseMutex(b));
    CloseHandle(a);
    CloseHandle(b);
}
static DWORD WINAPI releases(void *m) {
    return ReleaseMutex(m) ? 0 : GetLastError();
}
T(ReleaseMutex) {
    HANDLE a = CreateMutexA(NULL, TRUE, NULL);
    say("another thread: %lu", end(go(releases, a)));
    say_e("mine", ReleaseMutex(a));
    say_e("once too often", ReleaseMutex(a));
    CloseHandle(a);
    say_e("none", ReleaseMutex(NULL));
}
T(CreateSemaphoreW) {
    HANDLE a = CreateSemaphoreW(NULL, 2, 3, L"pdtest-semaphore");
    say("%lu %lu %lu", WaitForSingleObject(a, 0), WaitForSingleObject(a, 0), WaitForSingleObject(a, 0));
    HANDLE b = CreateSemaphoreW(NULL, 1, 1, L"pdtest-semaphore");
    say("again: error %lu", GetLastError());
    CloseHandle(a);
    CloseHandle(b);
    say_e("more than the most", CreateSemaphoreW(NULL, 3, 2, NULL));
    say_e("nothing", CreateSemaphoreW(NULL, 0, 0, NULL));
    say_e("less than nothing", CreateSemaphoreW(NULL, -1, 2, NULL));
}
T(CreateSemaphoreA) {
    HANDLE a = CreateSemaphoreA(NULL, 0, 1, NULL);
    say("%lu", WaitForSingleObject(a, 0));
    CloseHandle(a);
}
T(CreateSemaphoreExW) {
    HANDLE a = CreateSemaphoreExW(NULL, 1, 5, NULL, 0, SYNCHRONIZE);
    say("%lu", WaitForSingleObject(a, 0));
    say_e("no right", ReleaseSemaphore(a, 1, NULL));
    CloseHandle(a);
    say_e("wrong flags", CreateSemaphoreExW(NULL, 1, 5, NULL, 1, SEMAPHORE_ALL_ACCESS));
}
T(OpenSemaphoreW) {
    LONG old = 9;
    HANDLE a = CreateSemaphoreA(NULL, 1, 5, "pdtest-semaphore");
    HANDLE b = OpenSemaphoreW(SEMAPHORE_MODIFY_STATE, FALSE, L"pdtest-semaphore");
    int ok = ReleaseSemaphore(b, 2, &old);
    say("%d %ld", ok, old);
    CloseHandle(a);
    CloseHandle(b);
    say_e("not there", OpenSemaphoreW(SYNCHRONIZE, FALSE, L"pdtest-semaphore"));
}
T(ReleaseSemaphore) {
    LONG old = 9;
    HANDLE a = CreateSemaphoreA(NULL, 0, 3, NULL);
    int ok = ReleaseSemaphore(a, 2, &old);
    say("%d %ld", ok, old);
    say_e("too many", ReleaseSemaphore(a, 2, &old));
    say_e("none", ReleaseSemaphore(a, 0, &old));
    ok = ReleaseSemaphore(a, 1, &old);
    say("%d %ld", ok, old);
    CloseHandle(a);
}

T(WaitForSingleObject) {
    HANDLE a = CreateEventA(NULL, FALSE, FALSE, NULL);
    DWORD t = GetTickCount();
    say("%lu", WaitForSingleObject(a, 60));
    t = GetTickCount() - t;
    say("it takes its time: %d", t >= 45 && t < 3000);
    CloseHandle(a);
    say_e("closed", WaitForSingleObject(a, 0) != WAIT_FAILED);
    say_e("NULL", WaitForSingleObject(NULL, 0) != WAIT_FAILED);
    say("this process %lu", WaitForSingleObject(GetCurrentProcess(), 0));
}
static VOID CALLBACK apc(ULONG_PTR p) {
    say("call %lu", (DWORD)p);
}
T(WaitForSingleObjectEx) {
    HANDLE a = CreateEventA(NULL, FALSE, FALSE, NULL);
    QueueUserAPC(apc, GetCurrentThread(), 1);
    say("%lu", WaitForSingleObjectEx(a, 0, FALSE));
    say("%lu", WaitForSingleObjectEx(a, 0, TRUE));
    say("%lu", WaitForSingleObjectEx(a, 0, TRUE));
    CloseHandle(a);
}
T(WaitForMultipleObjects) {
    HANDLE h[3];
    for (int i = 0; i < 3; i++) h[i] = CreateEventA(NULL, FALSE, i > 0, NULL);
    say("the first one: %lu", WaitForMultipleObjects(3, h, FALSE, 0));
    say("the next: %lu", WaitForMultipleObjects(3, h, FALSE, 0));
    say("none: %lu", WaitForMultipleObjects(3, h, FALSE, 5));
    SetEvent(h[1]);
    say("all: %lu, taken nothing: %lu", WaitForMultipleObjects(3, h, TRUE, 5), WaitForSingleObject(h[1], 0));
    for (int i = 0; i < 3; i++) SetEvent(h[i]);
    say("all: %lu", WaitForMultipleObjects(3, h, TRUE, 5));
    say_e("nothing", WaitForMultipleObjects(0, h, TRUE, 5) != WAIT_FAILED);
    say_e("too many", WaitForMultipleObjects(65, h, TRUE, 5) != WAIT_FAILED);
    HANDLE twice[2] = {h[0], h[0]};
    say_e("twice the same, all", WaitForMultipleObjects(2, twice, TRUE, 5) != WAIT_FAILED);
    HANDLE m = CreateMutexA(NULL, FALSE, NULL);
    end(go(takes_and_goes, m));
    twice[1] = m;
    say("left behind: %lu", WaitForMultipleObjects(2, twice, FALSE, 5));
    CloseHandle(m);
    for (int i = 0; i < 3; i++) CloseHandle(h[i]);
    say_e("closed", WaitForMultipleObjects(3, h, FALSE, 0) != WAIT_FAILED);
}
T(WaitForMultipleObjectsEx) {
    HANDLE h[2] = {CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL)};
    QueueUserAPC(apc, GetCurrentThread(), 2);
    say("%lu", WaitForMultipleObjectsEx(2, h, FALSE, 1000, TRUE));
    SetEvent(h[1]);
    say("%lu", WaitForMultipleObjectsEx(2, h, FALSE, 1000, TRUE));
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}
static HANDLE pair[2];
static DWORD WINAPI answers(void *p) {
    WaitForSingleObject(pair[0], 5000);
    SetEvent(pair[1]);
    return 0;
}
T(SignalObjectAndWait) {
    pair[0] = CreateEventA(NULL, FALSE, FALSE, NULL);
    pair[1] = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE t = go(answers, NULL);
    say("%lu", SignalObjectAndWait(pair[0], pair[1], 5000, FALSE));
    end(t);
    say("%lu", SignalObjectAndWait(pair[0], pair[1], 5, FALSE));
    say("signalled: %lu", WaitForSingleObject(pair[0], 0));
    HANDLE m = CreateMutexA(NULL, FALSE, NULL);
    say_e("not mine", SignalObjectAndWait(m, pair[1], 5, FALSE) != WAIT_FAILED);
    say_e("none", SignalObjectAndWait(NULL, pair[1], 5, FALSE) != WAIT_FAILED);
    CloseHandle(m);
    CloseHandle(pair[0]);
    CloseHandle(pair[1]);
}

static SRWLOCK srw = SRWLOCK_INIT;
static DWORD WINAPI try_both(void *p) {
    int alone = TryAcquireSRWLockExclusive(&srw);
    if (alone) ReleaseSRWLockExclusive(&srw);
    int shared = TryAcquireSRWLockShared(&srw);
    if (shared) ReleaseSRWLockShared(&srw);
    return alone * 10 + shared;
}
static DWORD WINAPI counts_srw(void *p) {
    for (int i = 0; i < 1000; i++) {
        AcquireSRWLockExclusive(&srw);
        int n = count;
        if (i % 100 == 0) Sleep(0);
        count = n + 1;
        ReleaseSRWLockExclusive(&srw);
        AcquireSRWLockShared(&srw);
        ReleaseSRWLockShared(&srw);
    }
    return 0;
}
T(InitializeSRWLock) {
    SRWLOCK l = {(void *)5};
    InitializeSRWLock(&l);
    say("%d", l.Ptr == NULL);
}
T(AcquireSRWLockExclusive) {
    AcquireSRWLockExclusive(&srw);
    say("%lu", end(go(try_both, NULL)));
    ReleaseSRWLockExclusive(&srw);
    say("%d", srw.Ptr == NULL);
}
T(ReleaseSRWLockExclusive) {
    count = 0;
    HANDLE t[3];
    for (int i = 0; i < 3; i++) t[i] = go(counts_srw, NULL);
    for (int i = 0; i < 3; i++) end(t[i]);
    say("%d", count);
}
T(AcquireSRWLockShared) {
    AcquireSRWLockShared(&srw);
    AcquireSRWLockShared(&srw);
    say("%lu", end(go(try_both, NULL)));
    ReleaseSRWLockShared(&srw);
    ReleaseSRWLockShared(&srw);
}
T(ReleaseSRWLockShared) {
    AcquireSRWLockShared(&srw);
    ReleaseSRWLockShared(&srw);
    say("%lu %d", end(go(try_both, NULL)), srw.Ptr == NULL);
}
T(TryAcquireSRWLockExclusive) {
    say("%d", TryAcquireSRWLockExclusive(&srw));
    say("twice %d", TryAcquireSRWLockExclusive(&srw));
    ReleaseSRWLockExclusive(&srw);
}
T(TryAcquireSRWLockShared) {
    say("%d %d", TryAcquireSRWLockShared(&srw), TryAcquireSRWLockShared(&srw));
    say("alone %d", TryAcquireSRWLockExclusive(&srw));
    ReleaseSRWLockShared(&srw);
    ReleaseSRWLockShared(&srw);
}

static CONDITION_VARIABLE cv;
static int full, woken;
static DWORD WINAPI waits_srw(void *p) {
    AcquireSRWLockExclusive(&srw);
    while (!full) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0);
    full--;
    woken++;
    ReleaseSRWLockExclusive(&srw);
    return 0;
}
T(InitializeConditionVariable) {
    memset(&cv, 1, sizeof cv);
    InitializeConditionVariable(&cv);
    say("%d", cv.Ptr == NULL);
}
T(SleepConditionVariableSRW) {
    AcquireSRWLockShared(&srw);
    say_e("nobody wakes", SleepConditionVariableSRW(&cv, &srw, 10, CONDITION_VARIABLE_LOCKMODE_SHARED));
    say("still mine: %lu", end(go(try_both, NULL)));
    ReleaseSRWLockShared(&srw);
}
T(WakeConditionVariable) {
    full = woken = 0;
    HANDLE a = go(waits_srw, NULL), b = go(waits_srw, NULL);
    Sleep(30);
    AcquireSRWLockExclusive(&srw);
    full = 1;
    ReleaseSRWLockExclusive(&srw);
    WakeConditionVariable(&cv);
    Sleep(30);
    say("%d", woken);
    AcquireSRWLockExclusive(&srw);
    full = 1;
    ReleaseSRWLockExclusive(&srw);
    WakeConditionVariable(&cv);
    end(a);
    end(b);
    say("%d", woken);
}
T(WakeAllConditionVariable) {
    HANDLE t[4];
    full = woken = 0;
    for (int i = 0; i < 4; i++) t[i] = go(waits_srw, NULL);
    Sleep(30);
    AcquireSRWLockExclusive(&srw);
    full = 4;
    WakeAllConditionVariable(&cv);
    ReleaseSRWLockExclusive(&srw);
    for (int i = 0; i < 4; i++) end(t[i]);
    say("%d %d", woken, full);
}
static DWORD WINAPI fills(void *p) {
    EnterCriticalSection(&cs);
    full = 1;
    LeaveCriticalSection(&cs);
    WakeConditionVariable(&cv);
    return 0;
}
T(SleepConditionVariableCS) {
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    say_e("nobody wakes", SleepConditionVariableCS(&cv, &cs, 10));
    full = 0;
    HANDLE t = go(fills, NULL);
    int ok = 1;
    while (!full && ok) ok = SleepConditionVariableCS(&cv, &cs, 5000);
    say("%d %d, mine again %d", ok, full, (DWORD)(ULONG_PTR)cs.OwningThread == GetCurrentThreadId());
    LeaveCriticalSection(&cs);
    end(t);
    DeleteCriticalSection(&cs);
}

static volatile LONG word;
static DWORD WINAPI waits_word(void *p) {
    LONG old = 0;
    while (word == 0) WaitOnAddress(&word, &old, 4, INFINITE);
    return word;
}
T(WaitOnAddress) {
    LONG old = 5;
    word = 0;
    say("another value: %d", WaitOnAddress(&word, &old, 4, INFINITE));
    old = 0;
    say_e("nobody wakes", WaitOnAddress(&word, &old, 4, 10));
    say_e("wrong size", WaitOnAddress(&word, &old, 3, 10));
}
T(WakeByAddressSingle) {
    word = 0;
    HANDLE t = go(waits_word, NULL);
    Sleep(20);
    word = 3;
    WakeByAddressSingle((void *)&word);
    say("%lu", end(t));
}
T(WakeByAddressAll) {
    HANDLE t[3];
    word = 0;
    for (int i = 0; i < 3; i++) t[i] = go(waits_word, NULL);
    Sleep(20);
    word = 4;
    WakeByAddressAll((void *)&word);
    say("%lu %lu %lu", end(t[0]), end(t[1]), end(t[2]));
}

static BOOL CALLBACK begins(INIT_ONCE *o, void *p, void **out) {
    say("begins with %d", *(int *)p);
    *out = (void *)0x40;
    return *(int *)p > 1;
}
T(InitOnceExecuteOnce) {
    INIT_ONCE o = INIT_ONCE_STATIC_INIT;
    void *got = NULL;
    int a = 1, b = 2, c = 3;
    say("fails: %d", InitOnceExecuteOnce(&o, begins, &a, &got));
    int ok = InitOnceExecuteOnce(&o, begins, &b, &got);
    say("%d %p", ok, got);
    got = NULL;
    ok = InitOnceExecuteOnce(&o, begins, &c, &got);
    say("%d %p", ok, got);
}
T(InitOnceBeginInitialize) {
    INIT_ONCE o = INIT_ONCE_STATIC_INIT;
    BOOL todo = 9;
    void *got = NULL;
    say_e("only look", InitOnceBeginInitialize(&o, INIT_ONCE_CHECK_ONLY, &todo, &got));
    int ok = InitOnceBeginInitialize(&o, 0, &todo, &got);
    say("%d %d", ok, todo);
    InitOnceComplete(&o, 0, (void *)0x100);
    ok = InitOnceBeginInitialize(&o, 0, &todo, &got);
    say("%d %d %p", ok, todo, got);
}
T(InitOnceComplete) {
    INIT_ONCE o = INIT_ONCE_STATIC_INIT;
    BOOL todo = 9;
    say_e("not begun", InitOnceComplete(&o, 0, NULL));
    InitOnceBeginInitialize(&o, 0, &todo, NULL);
    say_e("it did not work", InitOnceComplete(&o, INIT_ONCE_INIT_FAILED, NULL));
    InitOnceBeginInitialize(&o, INIT_ONCE_ASYNC, &todo, NULL);
    say("%d", todo);
    say_e("for all", InitOnceComplete(&o, INIT_ONCE_ASYNC, NULL));
    say_e("again", InitOnceComplete(&o, INIT_ONCE_ASYNC, NULL));
}
