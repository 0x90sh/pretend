#include "t.h"
#include <limits.h>
#include <linux/futex.h>
#include <semaphore.h>
#include <sys/prctl.h>

#define N 8
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static long sum;
static __thread int own = 5;

static void *adds(void *x) {
    for (int i = 0; i < 20000; i++) {
        pthread_mutex_lock(&lock);
        sum += (long)x;
        pthread_mutex_unlock(&lock);
    }
    own += (long)x;
    return (void *)(long)own;
}
static void counting(void) {
    pthread_t t[N];
    long all = 0;
    for (long i = 0; i < N; i++)
        pthread_create(&t[i], NULL, adds, (void *)i);
    for (int i = 0; i < N; i++) {
        void *r;
        T(pthread_join(t[i], &r));
        all += (long)r;
    }
    T(sum);
    T(all);
    T(own);
}

static int queue[4], head, tail, done;
static void *takes(void *x) {
    long n = 0;
    for (;;) {
        pthread_mutex_lock(&lock);
        while (head == tail && !done)
            pthread_cond_wait(&cond, &lock);
        if (head == tail) {
            pthread_mutex_unlock(&lock);
            return (void *)n;
        }
        n += queue[tail++ % 4];
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
    }
}
static void conditions(void) {
    pthread_t t[4];
    for (int i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, takes, NULL);
    for (int i = 1; i <= 1000; i++) {
        pthread_mutex_lock(&lock);
        while (head - tail == 4)
            pthread_cond_wait(&cond, &lock);
        queue[head++ % 4] = i;
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
    }
    pthread_mutex_lock(&lock);
    done = 1;
    pthread_cond_broadcast(&cond);
    pthread_mutex_unlock(&lock);
    long n = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        n += (long)r;
    }
    T(n);
    struct timespec w;
    clock_gettime(CLOCK_REALTIME, &w);
    w.tv_nsec += 20000000;
    if (w.tv_nsec >= 1000000000)
        w.tv_sec++, w.tv_nsec -= 1000000000;
    pthread_mutex_lock(&lock);
    long a = ms();
    T(pthread_cond_timedwait(&cond, &lock, &w) == ETIMEDOUT);
    T(ms() - a >= 19 && ms() - a < 200);
    pthread_mutex_unlock(&lock);
}

static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static pthread_barrier_t bar;
static int value, bad;
static void *reads(void *x) {
    pthread_barrier_wait(&bar);
    for (int i = 0; i < 2000; i++) {
        if ((long)x == 0) {
            pthread_rwlock_wrlock(&rw);
            value++;
            sched_yield();
            value++;
            pthread_rwlock_unlock(&rw);
        } else {
            pthread_rwlock_rdlock(&rw);
            if (value % 2)
                bad++;
            pthread_rwlock_unlock(&rw);
        }
    }
    return (void *)(long)(pthread_barrier_wait(&bar) == PTHREAD_BARRIER_SERIAL_THREAD);
}
static void others(void) {
    pthread_t t[4];
    pthread_barrier_init(&bar, NULL, 4);
    for (long i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, reads, (void *)i);
    long n = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        n += (long)r;
    }
    T(n);
    T(value);
    T(bad);
    T(pthread_rwlock_tryrdlock(&rw));
    T(pthread_rwlock_trywrlock(&rw) == EBUSY);
    pthread_rwlock_unlock(&rw);
}

static pthread_mutex_t kinds[4];
static void *dies(void *x) {
    pthread_mutex_lock(&kinds[2]);
    return NULL;
}
static void *tries(void *x) { return (void *)(long)pthread_mutex_trylock(x); }
static void *holds(void *x) {
    pthread_mutex_lock(x);
    nap(20);
    pthread_mutex_unlock(x);
    return NULL;
}
static void mutexes(void) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&kinds[0], &a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&kinds[1], &a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_NORMAL);
    pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
    pthread_mutex_init(&kinds[2], &a);
    pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_STALLED);
    T(pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT));
    pthread_mutex_init(&kinds[3], &a);
    T(pthread_mutex_lock(&kinds[0]));
    T(pthread_mutex_lock(&kinds[0]));
    T(pthread_mutex_lock(&kinds[1]));
    T(pthread_mutex_lock(&kinds[1]) == EDEADLK);
    pthread_t t;
    void *r;
    pthread_create(&t, NULL, tries, &kinds[0]);
    pthread_join(t, &r);
    T((long)r == EBUSY);
    pthread_create(&t, NULL, dies, NULL);
    pthread_join(t, &r);
    T(pthread_mutex_lock(&kinds[2]) == EOWNERDEAD);
    T(pthread_mutex_consistent(&kinds[2]));
    T(pthread_mutex_unlock(&kinds[2]));
    T(pthread_mutex_lock(&kinds[2]));
    T(pthread_mutex_lock(&kinds[3]));
    pthread_create(&t, NULL, tries, &kinds[3]);
    pthread_join(t, &r);
    T((long)r == EBUSY);
    pthread_create(&t, NULL, holds, &kinds[3]);
    nap(5);
    T(pthread_mutex_unlock(&kinds[3]));
    nap(5);
    T(pthread_mutex_lock(&kinds[3]));
    pthread_join(t, &r);
    T(pthread_mutex_unlock(&kinds[3]));
    struct timespec w = {1, 0};
    pthread_mutex_lock(&kinds[3]);
    pthread_create(&t, NULL, holds, &lock);
    nap(5);
    T(pthread_mutex_timedlock(&lock, &w) == ETIMEDOUT);
    pthread_join(t, NULL);
    pthread_mutex_unlock(&kinds[3]);
}

static pthread_key_t key;
static int cleaned;
static void clean(void *x) { cleaned += (long)x; }
static void *cancelled(void *x) {
    pthread_setspecific(key, (void *)100);
    pthread_cleanup_push(clean, (void *)1);
    if (x)
        pause();
    for (;;)
        pthread_testcancel();
    pthread_cleanup_pop(0);
    return NULL;
}
static void once(void) { cleaned += 1000; }
static sem_t sem;
static void *posts(void *x) {
    nap(5);
    sem_post(&sem);
    return NULL;
}
static void rest(void) {
    pthread_key_create(&key, clean);
    pthread_t t;
    void *r;
    for (long i = 0; i < 2; i++) {
        pthread_create(&t, NULL, cancelled, (void *)i);
        nap(5);
        T(pthread_cancel(t));
        T(pthread_join(t, &r));
        T(r == PTHREAD_CANCELED);
    }
    T(cleaned);
    pthread_once_t o = PTHREAD_ONCE_INIT;
    pthread_once(&o, once);
    pthread_once(&o, once);
    T(cleaned);
    sem_init(&sem, 0, 1);
    T(sem_wait(&sem));
    T(sem_trywait(&sem));
    pthread_create(&t, NULL, posts, NULL);
    T(sem_wait(&sem));
    pthread_detach(t);
    char n[20] = {0};
    T(pthread_setname_np(pthread_self(), "a name"));
    T(pthread_getname_np(pthread_self(), n, 20));
    puts(n);
    T(pthread_setname_np(pthread_self(), "a name that is far too long") == ERANGE);
    T(prctl(PR_GET_NAME, n));
    cpu_set_t c;
    T(pthread_getaffinity_np(pthread_self(), sizeof c, &c));
    pthread_attr_t a;
    pthread_attr_init(&a);
    T(pthread_attr_setstacksize(&a, 1 << 20));
    pthread_create(&t, &a, tries, &lock);
    pthread_join(t, &r);
    T((long)r);
}

static int word;
static long fut(int *a, int op, int v, void *t, int *b, int v3) { return syscall(SYS_futex, a, op, v, t, b, v3); }
static void *waits(void *x) {
    long r = fut(&word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, (long)x);
    return (void *)r;
}
static void futexes(void) {
    struct timespec t = {0, 5000000}, bad = {0, 1000000000}, past = {1, 0};
    T(fut(&word, FUTEX_WAIT, 1, NULL, NULL, 0));
    T(fut(&word, FUTEX_WAIT, 0, &t, NULL, 0));
    T(fut(&word, FUTEX_WAIT, 0, &bad, NULL, 0));
    T(fut(&word, FUTEX_WAIT_BITSET, 0, &past, NULL, -1));
    T(fut(&word, FUTEX_WAIT_BITSET, 0, &past, NULL, 0));
    T(fut((int *)3, FUTEX_WAIT, 0, NULL, NULL, 0));
    T(fut((int *)8, FUTEX_WAIT, 0, NULL, NULL, 0));
    T(fut(&word, 77, 0, NULL, NULL, 0));
    T(fut(&word, FUTEX_WAKE, 5, NULL, NULL, 0));
    pthread_t a[4];
    for (long i = 0; i < 4; i++)
        pthread_create(&a[i], NULL, waits, (void *)(1L << i));
    nap(10);
    T(fut(&word, FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG, 5, NULL, NULL, 2));
    T(fut(&word, FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG, 5, NULL, NULL, 2));
    int two = 7;
    T(fut(&word, FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, 1, (void *)1, &two, 9));
    T(fut(&word, FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, 1, (void *)1, &two, 0));
    T(fut(&two, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 5, NULL, NULL, 0));
    T(fut(&word, FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG, 5, (void *)5, &two, FUTEX_OP(FUTEX_OP_ADD, 3, FUTEX_OP_CMP_EQ, 7)));
    T(two);
    for (int i = 0; i < 4; i++)
        T(pthread_join(a[i], NULL));
}

static void *last(void *x) {
    nap(20);
    T(syscall(SYS_gettid) != getpid());
    puts("the last thread ends the process");
    fflush(stdout);
    exit(4);
}
int main(void) {
    counting();
    conditions();
    others();
    mutexes();
    rest();
    futexes();
    pthread_t t;
    pthread_create(&t, NULL, last, NULL);
    fflush(stdout);
    pthread_exit(NULL);
}
