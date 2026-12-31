/* Threads that share memory. Without an argument every access is synchronized; `pay`, `use` and `give`
   contain a lost update, a check before a use, and an order that nothing guarantees. */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#include <windows.h>
typedef CRITICAL_SECTION lock;
typedef CONDITION_VARIABLE signal;
typedef HANDLE thread;
#define THREAD(name) unsigned __stdcall name(void *p)
#define START(t, f, x) t = (HANDLE)_beginthreadex(0, 0, f, x, 0, 0)
#define END(t) WaitForSingleObject(t, INFINITE)
#define LOCK(l) EnterCriticalSection(&l)
#define UNLOCK(l) LeaveCriticalSection(&l)
#define WAIT(s, l) SleepConditionVariableCS(&s, &l, INFINITE)
#define WAKE(s) WakeConditionVariable(&s)
#define ADD(n) InterlockedIncrement(&n)
#else
#include <pthread.h>
typedef pthread_mutex_t lock;
typedef pthread_cond_t signal_;
#define signal signal_
typedef pthread_t thread;
#define THREAD(name) void *name(void *p)
#define START(t, f, x) pthread_create(&t, 0, f, x)
#define END(t) pthread_join(t, 0)
#define LOCK(l) pthread_mutex_lock(&l)
#define UNLOCK(l) pthread_mutex_unlock(&l)
#define WAIT(s, l) pthread_cond_wait(&s, &l)
#define WAKE(s) pthread_cond_signal(&s)
#define ADD(n) __sync_fetch_and_add(&n, 1)
#endif

lock l;
signal s;
long hits;
int sum, box, full, last;
volatile int balance = 100, ready, value;
const char *volatile name = "alex";

static void pause(int n) { for (volatile int i = 0; i < n; i++); }
THREAD(pay) { pause(3000); int b = balance; if (b >= 80) balance = b - 80; else puts("refused"); return 0; }
THREAD(use) { pause(20000); if (name) printf("%d letters\n", (int)strlen(name)); return 0; }
THREAD(drop) { pause(21000); name = 0; return 0; }
THREAD(give) { ready = 1; value = 7; return 0; }
THREAD(take) { if (ready && !value) puts("ready without value"); return 0; }

THREAD(count) { for (int i = 0; i < 300; i++) { LOCK(l); sum++; UNLOCK(l); ADD(hits); } return 0; }
THREAD(send) {
    for (int i = 1; i < 10; i++) { LOCK(l); while (full) WAIT(s, l); box = i; full = 1; WAKE(s); UNLOCK(l); }
    last = 5;
    return 0;
}

int main(int n, char **v) {
    thread a, b;
    if (n > 1) {
        START(a, *v[1] == 'p' ? pay : *v[1] == 'u' ? use : give, 0);
        START(b, *v[1] == 'p' ? pay : *v[1] == 'u' ? drop : take, 0);
        END(a), END(b);
        printf("balance %d\n", balance);
        return 0;
    }
#ifdef _WIN32
    InitializeCriticalSection(&l);
#endif
    START(a, count, 0);
    START(b, count, 0);
    END(a), END(b);
    START(a, send, 0);
    for (int i = 1; i < 10; i++) { LOCK(l); while (!full) WAIT(s, l); sum += box; full = 0; WAKE(s); UNLOCK(l); }
    END(a);
    printf("%d %ld\n", sum + last, hits);
    return 0;
}
