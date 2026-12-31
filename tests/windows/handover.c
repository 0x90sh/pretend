/* What threads leave behind for others: values with a callback, one-time initialization, abandoned
   mutexes, and waits for several objects at once. */
#include <windows.h>
#include <stdio.h>

static DWORD error(BOOL ok) { return ok ? 0 : GetLastError(); }

static void WINAPI released(void *x) { printf("  released %d\n", (int)(size_t)x); }

static DWORD WINAPI with_values(void *x) {
    DWORD *slots = x;
    for (int i = 0; i < 5; i++)
        if (i != 2) FlsSetValue(slots[i], (void *)(size_t)(100 + i));
    printf("thread has %d %d\n", (int)(size_t)FlsGetValue(slots[0]), (int)(size_t)FlsGetValue(slots[2]));
    return 0;
}

static void values(void) {
    DWORD slots[5];
    for (int i = 0; i < 5; i++) {
        slots[i] = FlsAlloc(i == 3 ? NULL : released);
        FlsSetValue(slots[i], (void *)(size_t)(i == 1 ? 0 : 10 + i));
    }
    HANDLE t = CreateThread(NULL, 0, with_values, slots, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    static const int order[] = {4, 0, 3, 1, 2};
    for (int i = 0; i < 5; i++) {
        SetLastError(0);
        printf("free %d\n", order[i]);
        BOOL ok = FlsFree(slots[order[i]]);
        printf("  %d error %lu\n", ok, error(ok));
    }
    SetLastError(0);
    void *gone = FlsGetValue(slots[0]);
    printf("after that %p error %lu, again %d\n", gone, GetLastError(), FlsFree(slots[0]));
}

static BOOL CALLBACK begin(INIT_ONCE *once, void *left, void **context) {
    int n = (*(int *)left)--;
    printf("  begins, %d left\n", n);
    if (n) {
        SetLastError(1000 + n);
        return FALSE;
    }
    *context = (void *)(size_t)0x1230;
    return TRUE;
}

static void once(void) {
    INIT_ONCE a = INIT_ONCE_STATIC_INIT, b = INIT_ONCE_STATIC_INIT;
    int left = 2;
    for (int i = 0; i < 4; i++) {
        void *context = (void *)1;
        SetLastError(0);
        BOOL ok = InitOnceExecuteOnce(&a, begin, &left, &context);
        printf("once %d: %d error %lu context %p\n", i, ok, error(ok), context);
    }
    static const DWORD how[] = {INIT_ONCE_CHECK_ONLY, INIT_ONCE_ASYNC, INIT_ONCE_ASYNC, 0, INIT_ONCE_CHECK_ONLY, 0x80};
    for (int i = 0; i < 6; i++) {
        BOOL pending = 7;
        void *context = NULL;
        SetLastError(0);
        BOOL ok = InitOnceBeginInitialize(&b, how[i], &pending, &context);
        printf("begin %lx: %d error %lu pending %d context %p\n", how[i], ok, error(ok), pending, context);
    }
    static const struct { DWORD how; size_t context; } ends[] = {
        {0, 0x40}, {INIT_ONCE_ASYNC, 0x41}, {INIT_ONCE_ASYNC, 0x40}, {INIT_ONCE_ASYNC, 0x80}, {INIT_ONCE_INIT_FAILED, 0},
    };
    for (int i = 0; i < 5; i++) {
        SetLastError(0);
        BOOL ok = InitOnceComplete(&b, ends[i].how, (void *)ends[i].context);
        printf("complete %lx: %d error %lu\n", ends[i].how, ok, error(ok));
    }
    BOOL pending = 7;
    void *context = NULL;
    BOOL ok = InitOnceBeginInitialize(&b, 0, &pending, &context);
    printf("then %d pending %d context %p\n", ok, pending, context);
}

static struct { HANDLE there, back, mutex; DWORD slot; } turn;

static DWORD WINAPI other(void *x) {
    TlsSetValue(turn.slot, (void *)(size_t)500);
    for (int i = 0; i < 3; i++) {
        WaitForSingleObject(turn.there, INFINITE);
        printf("other %d: %d mutex %lx\n", i, (int)(size_t)TlsGetValue(turn.slot), WaitForSingleObject(turn.mutex, 0));
        TlsSetValue(turn.slot, (void *)(size_t)(501 + i));
        SetEvent(turn.back);
    }
    return 77;
}

static void abandoned(void) {
    turn.there = CreateEventW(NULL, FALSE, FALSE, NULL);
    turn.back = CreateEventW(NULL, FALSE, FALSE, NULL);
    turn.mutex = CreateMutexW(NULL, FALSE, NULL);
    turn.slot = TlsAlloc();
    HANDLE t = CreateThread(NULL, 0, other, NULL, 0, NULL);
    for (int i = 0; i < 3; i++) {
        SignalObjectAndWait(turn.there, turn.back, INFINITE, FALSE);
        DWORD w = WaitForSingleObject(turn.mutex, 0);
        printf("main %d: %d mutex %lx\n", i, (int)(size_t)TlsGetValue(turn.slot), w);
    }
    WaitForSingleObject(t, INFINITE);
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    HANDLE both[2] = {t, turn.mutex};
    printf("exit code %lu, both %lx\n", code, WaitForMultipleObjects(2, both, TRUE, 0));
    printf("again %lx\n", WaitForSingleObject(turn.mutex, 0));
    for (int i = 0; i < 3; i++) {
        SetLastError(0);
        BOOL ok = ReleaseMutex(turn.mutex);
        printf("release %d error %lu\n", ok, error(ok));
    }
    CloseHandle(t);
}

static void several(void) {
    HANDLE o[4] = {CreateSemaphoreW(NULL, 1, 4, NULL), CreateEventW(NULL, TRUE, FALSE, NULL),
                   CreateEventW(NULL, FALSE, TRUE, NULL), CreateMutexW(NULL, TRUE, NULL)};
    unsigned x = 2024;
    for (int i = 0; i < 80; i++) {
        x = x * 69069 + 1;
        unsigned what = x >> 28, v = x >> 20 & 255;
        LONG before = -1;
        DWORD r;
        SetLastError(0);
        switch (what & 7) {
        case 0: r = error(ReleaseSemaphore(o[0], v % 4 + 1, &before)); break;
        case 1: r = error(SetEvent(o[1 + v % 2])); break;
        case 2: r = error(ResetEvent(o[1 + v % 2])); break;
        case 3: r = error(ReleaseMutex(o[3])); break;
        case 4: r = WaitForSingleObject(o[v % 4], 0); break;
        case 5: r = WaitForMultipleObjects(v % 3 + 2, o, FALSE, 0); break;
        case 6: r = WaitForMultipleObjects(v % 3 + 2, o, TRUE, 0); break;
        default: r = error(PulseEvent(o[1 + v % 2])); break;
        }
        printf("%u.%u=%lx/%ld ", what & 7, v, r, before);
    }
    printf("\n");
}

int main(void) {
    values();
    once();
    abandoned();
    several();
    return 0;
}
