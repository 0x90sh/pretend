/* Two threads and two locks: `cross` deadlocks, `apart` runs one after the other, `gate` adds an outer
   lock, `same` keeps one order, `self` locks twice. The second argument is the kind of lock: section,
   srw or mutex on Windows, mutex or spin elsewhere. */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#include <windows.h>
typedef struct { CRITICAL_SECTION section; SRWLOCK srw; HANDLE mutex; } lock;
typedef HANDLE thread;
#define THREAD(name) unsigned __stdcall name(void *p)
#define START(t, f, x) t = (HANDLE)_beginthreadex(0, 0, f, x, 0, 0)
#define END(t) WaitForSingleObject(t, INFINITE)
#define NAP() Sleep(1)
#else
#include <pthread.h>
#include <unistd.h>
typedef struct { pthread_mutex_t mutex; volatile int spin; } lock;
typedef pthread_t thread;
#define THREAD(name) void *name(void *p)
#define START(t, f, x) pthread_create(&t, 0, f, x)
#define END(t) pthread_join(t, 0)
#define NAP() usleep(1000)
#endif

lock left, right, gate;
int kind, gated, nap, total;

static void init(lock *l) {
#ifdef _WIN32
    InitializeCriticalSection(&l->section), InitializeSRWLock(&l->srw), l->mutex = CreateMutexA(0, 0, 0);
#else
    pthread_mutex_init(&l->mutex, 0);
#endif
}
static void take(lock *l) {
#ifdef _WIN32
    kind == 'm' ? (void)WaitForSingleObject(l->mutex, INFINITE) : kind == 's' ? AcquireSRWLockExclusive(&l->srw) : EnterCriticalSection(&l->section);
#else
    if (kind == 's') while (__sync_lock_test_and_set(&l->spin, 1)) usleep(100);
    else pthread_mutex_lock(&l->mutex);
#endif
}
static void give(lock *l) {
#ifdef _WIN32
    kind == 'm' ? (void)ReleaseMutex(l->mutex) : kind == 's' ? ReleaseSRWLockExclusive(&l->srw) : LeaveCriticalSection(&l->section);
#else
    if (kind == 's') __sync_lock_release(&l->spin);
    else pthread_mutex_unlock(&l->mutex);
#endif
}

static void move(lock *from, lock *to) {
    if (gated) take(&gate);
    take(from);
    if (nap) NAP();
    take(to);
    total++;
    give(to);
    give(from);
    if (gated) give(&gate);
}
THREAD(there) { move(&left, &right); return 0; }
THREAD(back) { move(&right, &left); return 0; }

int main(int n, char **v) {
    const char *how = n > 1 ? v[1] : "same";
    thread a, b;
    kind = n > 2 ? v[2][0] == 's' && v[2][1] == 'e' ? 'c' : v[2][0] : 'c';
    init(&left), init(&right), init(&gate);
    gated = !strcmp(how, "gate");
    nap = !strcmp(how, "cross") || gated;
    if (!strcmp(how, "self")) take(&left), take(&left);
    START(a, there, 0);
    if (!strcmp(how, "apart")) for (volatile int i = 0; i < 100000; i++);
    START(b, strcmp(how, "same") ? back : there, 0);
    END(a), END(b);
    printf("%d\n", total);
    return 0;
}
