// libs: ktmw32
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <ktmw32.h>

typedef NTSTATUS S;
typedef struct { GUID last; ULONG count; GUID ids[6]; } LIST;
#define CALLS(F) \
    F(NtCreateTransactionManager, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, UNICODE_STRING *, ULONG, ULONG)) \
    F(NtOpenTransactionManager, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, UNICODE_STRING *, GUID *, ULONG)) \
    F(NtQueryInformationTransactionManager, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtSetInformationTransactionManager, (HANDLE, int, void *, ULONG)) \
    F(NtRecoverTransactionManager, (HANDLE)) \
    F(NtRollforwardTransactionManager, (HANDLE, LARGE_INTEGER *)) \
    F(NtCreateTransaction, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *)) \
    F(NtQueryInformationTransaction, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtCommitTransaction, (HANDLE, BOOLEAN)) \
    F(NtRollbackTransaction, (HANDLE, BOOLEAN)) \
    F(NtCreateResourceManager, (HANDLE *, ULONG, HANDLE, GUID *, OBJECT_ATTRIBUTES *, ULONG, UNICODE_STRING *)) \
    F(NtOpenResourceManager, (HANDLE *, ULONG, HANDLE, GUID *, OBJECT_ATTRIBUTES *)) \
    F(NtQueryInformationResourceManager, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtSetInformationResourceManager, (HANDLE, int, void *, ULONG)) \
    F(NtRecoverResourceManager, (HANDLE)) \
    F(NtGetNotificationResourceManager, (HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR)) \
    F(NtCreateEnlistment, (HANDLE *, ULONG, HANDLE, HANDLE, OBJECT_ATTRIBUTES *, ULONG, ULONG, void *)) \
    F(NtOpenEnlistment, (HANDLE *, ULONG, HANDLE, GUID *, OBJECT_ATTRIBUTES *)) \
    F(NtQueryInformationEnlistment, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtSetInformationEnlistment, (HANDLE, int, void *, ULONG)) \
    F(NtRecoverEnlistment, (HANDLE, void *)) \
    F(NtPrePrepareEnlistment, (HANDLE, LARGE_INTEGER *)) \
    F(NtPrepareEnlistment, (HANDLE, LARGE_INTEGER *)) \
    F(NtCommitEnlistment, (HANDLE, LARGE_INTEGER *)) \
    F(NtRollbackEnlistment, (HANDLE, LARGE_INTEGER *)) \
    F(NtPrePrepareComplete, (HANDLE, LARGE_INTEGER *)) \
    F(NtPrepareComplete, (HANDLE, LARGE_INTEGER *)) \
    F(NtCommitComplete, (HANDLE, LARGE_INTEGER *)) \
    F(NtReadOnlyEnlistment, (HANDLE, LARGE_INTEGER *)) \
    F(NtRollbackComplete, (HANDLE, LARGE_INTEGER *)) \
    F(NtSinglePhaseReject, (HANDLE, LARGE_INTEGER *)) \
    F(NtEnumerateTransactionObject, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtPropagationComplete, (HANDLE, ULONG, ULONG, void *)) \
    F(NtPropagationFailed, (HANDLE, ULONG, ULONG))
#define F(name, args) typedef S(NTAPI *T_##name) args; static T_##name name;
CALLS(F)
#undef F

static HANDLE tm, rm;
static GUID open_ids[2];
static const GUID first = {1, 2, 3}, second = {2, 2, 3}, third = {3}, fourth = {4};
#define SAY(x) printf("  %s: %08lx\n", #x, x)

static UNICODE_STRING us(const WCHAR *t) {
    UNICODE_STRING u;
    u.Buffer = (WCHAR *)t;
    u.Length = (USHORT)(2 * wcslen(t));
    u.MaximumLength = u.Length + 2;
    return u;
}
static OBJECT_ATTRIBUTES *named(const WCHAR *t) {
    static UNICODE_STRING u;
    static OBJECT_ATTRIBUTES a;
    u = us(t);
    InitializeObjectAttributes(&a, &u, 0, NULL, NULL);
    return &a;
}
static void notes(HANDLE r) {
    for (;;) {
        BYTE b[128];
        ULONG n = 7;
        LARGE_INTEGER z = {0};
        S s = NtGetNotificationResourceManager(r, b, sizeof b, &z, &n, 0, 0);
        TRANSACTION_NOTIFICATION *t = (void *)b;
        if (s) {
            printf("    then %08lx\n", s);
            return;
        }
        printf("    %x hears %lx, clock %lld, %lu more\n", (int)(ULONG_PTR)t->TransactionKey, t->TransactionNotification, t->TmVirtualClock.QuadPart, t->ArgumentLength);
        if (t->ArgumentLength == 32)
            memcpy(open_ids, t + 1, 32);
    }
}
static HANDLE begin(void) {
    HANDLE t = NULL;
    NtCreateTransaction(&t, 0x1f003f, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    return t;
}
static HANDLE enlist(HANDLE t, ULONG options, ULONG mask, ULONG_PTR key) {
    HANDLE h = NULL;
    S s = NtCreateEnlistment(&h, 0xf001f, rm, t, NULL, options, mask, (void *)key);
    printf("  enlist %x with %lx: %08lx\n", (int)key, mask, s);
    return h;
}
static void state(HANDLE t) {
    struct { GUID id; DWORD state, outcome; } b = {0};
    S s = NtQueryInformationTransaction(t, 0, &b, sizeof b, NULL);
    printf("  transaction %08lx outcome %lu, signaled %d\n", s, b.outcome, WaitForSingleObject(t, 0) == 0);
}
static LONG64 clock_of(HANDLE t) {
    struct { GUID id; LONG64 clock; } b = {0};
    NtQueryInformationTransactionManager(t, 0, &b, 24, NULL);
    return b.clock;
}
static HANDLE resource(HANDLE of, const GUID *id) {
    HANDLE h = NULL;
    GUID g = *id;
    NtCreateResourceManager(&h, 0x1f007f, of, &g, NULL, 1, NULL);
    return h;
}
static void done(HANDLE t, HANDLE a, HANDLE b) {
    if (a)
        CloseHandle(a);
    if (b)
        CloseHandle(b);
    CloseHandle(t);
    notes(rm);
}

static void managers(void) {
    puts("managers");
    HANDLE h;
    static const ULONG options[] = {0, 1, 2, 3, 5, 9, 0x11, 0x21, 8, 0x40, 0x41};
    for (int i = 0; i < 11; i++) {
        h = NULL;
        printf(" %lx %08lx", options[i], NtCreateTransactionManager(&h, 0xf003f, NULL, NULL, options[i], 0));
        if (h)
            CloseHandle(h);
    }
    puts("");
    UNICODE_STRING none = us(L""), dos = us(L"C:\\nothere\\x"), away = us(L"\\??\\C:\\nothere\\x");
    SAY(NtCreateTransactionManager(&h, 0xf003f, NULL, &none, 0, 0));
    SAY(NtCreateTransactionManager(&h, 0xf003f, NULL, &dos, 1, 0));
    SAY(NtCreateTransactionManager(&h, 0xf003f, NULL, &dos, 0, 0));
    SAY(NtCreateTransactionManager(&h, 0xf003f, NULL, &away, 0, 0));
    SAY(NtCreateTransactionManager((HANDLE *)8, 0xf003f, NULL, NULL, 1, 0));
    SAY(NtCreateTransactionManager(&h, 0xf003f, named(L"\\BaseNamedObjects\\x"), NULL, 1, 0));
    static const int sizes[] = {0, 8, 16, 24, 32, 64};
    for (int class = 0; class < 7; class++) {
        printf("  class %d:", class);
        for (int i = 0; i < 6; i++) {
            BYTE b[64];
            ULONG n = 7;
            S s = NtQueryInformationTransactionManager(tm, class, b, sizes[i], &n);
            printf(" %08lx/%lu", s, n);
        }
        puts("");
    }
    struct { GUID id; LONG64 clock; } b;
    NtQueryInformationTransactionManager(tm, 0, &b, 24, NULL);
    printf("  clock %lld\n", b.clock);
    SAY(NtSetInformationTransactionManager(tm, 1, &b, 16));
    SAY(NtSetInformationTransactionManager(tm, 3, &b, 0));
    SAY(NtSetInformationTransactionManager(tm, 3, &b, 16));
    SAY(NtRecoverTransactionManager(tm));
    SAY(NtRollforwardTransactionManager(tm, NULL));
    SAY(NtOpenTransactionManager(&h, 1, NULL, NULL, &b.id, 0));
    SAY(NtRecoverTransactionManager(h));
    CloseHandle(h);
    GUID other = {9};
    SAY(NtOpenTransactionManager(&h, 1, NULL, NULL, &other, 0));
    SAY(NtOpenTransactionManager(&h, 1, NULL, NULL, NULL, 0));
    SAY(NtOpenTransactionManager(&h, 1, NULL, &away, NULL, 0));
    HANDLE t = NULL;
    SAY(NtCreateTransaction(&t, 0x1f003f, NULL, NULL, tm, 0, 0, 0, NULL, NULL));
    printf("  wait for it: %lu %lu\n", WaitForSingleObject(tm, 0), GetLastError());
    puts("through the library");
    h = CreateTransactionManager(NULL, NULL, TRANSACTION_MANAGER_VOLATILE, 0);
    GUID id = {0};
    printf("  made %d", h != INVALID_HANDLE_VALUE);
    HMODULE ktm = GetModuleHandleA("ktmw32");
    BOOL(WINAPI * ask_id)(HANDLE, GUID *) = (void *)GetProcAddress(ktm, "GetTransactionManagerId");
    BOOL(WINAPI * ask_clock)(HANDLE, LARGE_INTEGER *) = (void *)GetProcAddress(ktm, "GetCurrentClockTransactionManager");
    printf(", id %d", ask_id(h, &id));
    HANDLE u = OpenTransactionManagerById(&id, TRANSACTIONMANAGER_ALL_ACCESS, 0);
    LONG64 clock = 0;
    BOOL ok = ask_clock(u, (LARGE_INTEGER *)&clock);
    printf(", opened %d, clock %d %lld", u != INVALID_HANDLE_VALUE, ok, clock);
    CloseHandle(u);
    CloseHandle(h);
    u = OpenTransactionManagerById(&id, TRANSACTIONMANAGER_ALL_ACCESS, 0);
    printf(", closed %d %lu\n", u != INVALID_HANDLE_VALUE, GetLastError());
}

static void resources(void) {
    puts("resource managers");
    HANDLE h = NULL;
    GUID id = second, mine = first;
    for (ULONG o = 0; o < 6; o++) {
        h = NULL;
        printf(" %lx %08lx", o, NtCreateResourceManager(&h, 0x1f007f, tm, &id, NULL, o, NULL));
        if (h)
            CloseHandle(h);
    }
    puts("");
    SAY(NtCreateResourceManager(&h, 0x1f007f, tm, NULL, NULL, 1, NULL));
    SAY(NtCreateResourceManager(&h, 0x1f007f, NULL, &id, NULL, 1, NULL));
    SAY(NtCreateResourceManager(&h, 0x1f007f, tm, &mine, NULL, 1, NULL));
    WCHAR big[80];
    for (int i = 0; i < 79; i++)
        big[i] = L'x';
    big[79] = 0;
    for (int i = 63; i < 66; i++) {
        UNICODE_STRING u = us(big);
        u.Length = (USHORT)(2 * i);
        h = NULL;
        printf("  text of %d: %08lx\n", i, NtCreateResourceManager(&h, 0x1f007f, tm, &id, NULL, 1, &u));
        if (h)
            CloseHandle(h);
    }
    UNICODE_STRING text = us(L"some text");
    NtCreateResourceManager(&h, 0x1f007f, tm, &id, NULL, 1, &text);
    static const int sizes[] = {0, 16, 22, 24, 38, 40, 64};
    for (int i = 0; i < 7; i++) {
        struct { GUID id; ULONG len; WCHAR t[30]; } b;
        ULONG n = 7;
        memset(&b, 0, sizeof b);
        S s = NtQueryInformationResourceManager(h, 0, &b, sizes[i], &n);
        printf("  in %d: %08lx/%lu id %lu len %lu \"%ls\"\n", sizes[i], s, n, b.id.Data1, b.len, b.t);
    }
    SAY(NtQueryInformationResourceManager(h, 1, big, 16, NULL));
    CloseHandle(h);
    SAY(NtOpenResourceManager(&h, 0x1f007f, tm, &mine, NULL));
    CloseHandle(h);
    SAY(NtOpenResourceManager(&h, 1, tm, &id, NULL));
    SAY(NtOpenResourceManager(&h, 1, tm, NULL, NULL));
    SAY(NtRecoverResourceManager(rm));
    printf("  signaled %d\n", WaitForSingleObject(rm, 0) == 0);
    notes(rm);
    printf("  signaled %d\n", WaitForSingleObject(rm, 0) == 0);
    SAY(NtPropagationComplete(rm, 0, 0, NULL));
    SAY(NtPropagationFailed(rm, 0, 0xc0000001));
}

static void steps(void) {
    puts("both steps");
    HANDLE t = begin(), a = enlist(t, 0, 0xe, 1), b, c, d;
    SAY(NtPrepareComplete(a, NULL));
    SAY(NtCommitComplete(a, NULL));
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtCommitTransaction(t, FALSE));
    state(t);
    b = enlist(t, 0, 0xe, 2);
    SAY(NtPrepareComplete(a, NULL));
    state(t);
    SAY(NtRollbackTransaction(t, FALSE));
    SAY(NtRollbackEnlistment(a, NULL));
    SAY(NtCommitComplete(a, NULL));
    SAY(NtCommitComplete(a, NULL));
    state(t);
    done(t, a, NULL);
    puts("one that decides alone");
    t = begin(), a = enlist(t, 0, 0x20f, 1);
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtRollbackTransaction(t, FALSE));
    SAY(NtReadOnlyEnlistment(a, NULL));
    SAY(NtCommitComplete(a, NULL));
    state(t);
    done(t, a, NULL);
    puts("one that does not want to");
    t = begin(), a = enlist(t, 0, 0x20f, 1);
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtSinglePhaseReject(a, NULL));
    SAY(NtPrePrepareComplete(a, NULL));
    SAY(NtPrepareComplete(a, NULL));
    SAY(NtCommitComplete(a, NULL));
    state(t);
    done(t, a, NULL);
    puts("the order");
    t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist(t, 0, 0x20e, 2), c = enlist(t, 0, 0xf, 3), d = enlist(t, 0, 0x20f, 4);
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtPrePrepareComplete(c, NULL));
    SAY(NtPrePrepareComplete(d, NULL));
    notes(rm);
    SAY(NtReadOnlyEnlistment(a, NULL));
    SAY(NtPrepareComplete(b, NULL));
    SAY(NtPrepareComplete(c, NULL));
    SAY(NtReadOnlyEnlistment(b, NULL));
    SAY(NtReadOnlyEnlistment(d, NULL));
    state(t);
    SAY(NtCommitComplete(c, NULL));
    state(t);
    SAY(NtCommitComplete(b, NULL));
    state(t);
    CloseHandle(a), CloseHandle(b);
    done(t, c, d);
    puts("masks without a step");
    t = begin(), a = enlist(t, 0, 9, 1), b = enlist(t, 0, 0xc, 2);
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtPrePrepareComplete(a, NULL));
    SAY(NtCommitComplete(b, NULL));
    state(t);
    done(t, a, b);
    puts("all only read");
    t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist(t, 0, 0xe, 2);
    SAY(NtReadOnlyEnlistment(a, NULL));
    SAY(NtReadOnlyEnlistment(a, NULL));
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtReadOnlyEnlistment(b, NULL));
    state(t);
    done(t, a, b);
    printf("  clock %lld\n", clock_of(tm));
}

static void undone(void) {
    puts("undone");
    HANDLE t = begin(), a = enlist(t, 0, 0xe, 1), b;
    SAY(NtRollbackTransaction(t, FALSE));
    state(t);
    SAY(NtRollbackTransaction(t, FALSE));
    SAY(NtRollbackComplete(a, NULL));
    SAY(NtRollbackComplete(a, NULL));
    done(t, a, NULL);
    puts("by one of them");
    t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist(t, 0, 0xe, 2);
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtPrepareComplete(a, NULL));
    SAY(NtRollbackEnlistment(b, NULL));
    state(t);
    SAY(NtCommitTransaction(t, FALSE));
    done(t, a, b);
    puts("by closing one");
    t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist(t, 0, 0xe, 2);
    CloseHandle(a);
    state(t);
    done(t, b, NULL);
    puts("closing one that is ready");
    t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist(t, 0, 0xe, 2);
    NtCommitTransaction(t, FALSE);
    NtPrepareComplete(a, NULL);
    CloseHandle(a);
    state(t);
    SAY(NtPrepareComplete(b, NULL));
    SAY(NtCommitComplete(b, NULL));
    state(t);
    done(t, b, NULL);
    puts("closing the transaction");
    t = begin(), a = enlist(t, 0, 0xe, 1);
    NtCommitTransaction(t, FALSE);
    CloseHandle(t);
    SAY(NtPrepareComplete(a, NULL));
    SAY(NtRollbackComplete(a, NULL));
    CloseHandle(a);
    notes(rm);
    puts("closing the resource manager");
    HANDLE keep = rm;
    rm = resource(tm, &third);
    t = begin(), a = enlist(t, 0, 0xe, 1);
    CloseHandle(rm);
    rm = keep;
    state(t);
    done(t, a, NULL);
    puts("its time is over");
    LARGE_INTEGER v;
    v.QuadPart = -500000;
    NtCreateTransaction(&t, 0x1f003f, NULL, NULL, NULL, 0, 0, 0, &v, NULL);
    a = enlist(t, 0, 0xe, 1);
    printf("  signaled %d\n", WaitForSingleObject(rm, 5000) == 0);
    state(t);
    done(t, a, NULL);
}

static DWORD WINAPI waiter(void *t) {
    return (DWORD)NtCommitTransaction(t, TRUE);
}
static void waits(void) {
    puts("waiting for the end");
    for (int i = 0; i < 2; i++) {
        HANDLE t = begin(), a = enlist(t, 0, 0xe, 1), th = CreateThread(NULL, 0, waiter, t, 0, NULL);
        DWORD code = 0;
        printf("  a notification comes %d\n", WaitForSingleObject(rm, 5000) == 0);
        if (i == 0) {
            SAY(NtPrepareComplete(a, NULL));
            printf("  still waits %d\n", WaitForSingleObject(th, 50) == WAIT_TIMEOUT);
            SAY(NtCommitComplete(a, NULL));
        } else
            SAY(NtRollbackEnlistment(a, NULL));
        printf("  over %d", WaitForSingleObject(th, 5000) == 0);
        GetExitCodeThread(th, &code);
        printf(" with %08lx\n", code);
        CloseHandle(th);
        done(t, a, NULL);
    }
}

static void clocks(void) {
    puts("clocks");
    HANDLE two = NULL, keep = rm;
    NtCreateTransactionManager(&two, 0xf003f, NULL, NULL, 1, 0);
    HANDLE away = resource(two, &second);
    LONG64 before = clock_of(tm);
    HANDLE t = begin(), a = enlist(t, 0, 0xe, 1);
    rm = away;
    HANDLE b = enlist(t, 0, 0xe, 2);
    rm = keep;
    LARGE_INTEGER v;
    NtCommitTransaction(t, FALSE);
    printf("  both %lld %lld\n", clock_of(tm) - before, clock_of(two) - before);
    v.QuadPart = before + 50;
    SAY(NtPrepareComplete(a, &v));
    v.QuadPart = -7;
    SAY(NtPrepareComplete(b, &v));
    printf("  both %lld %lld\n", clock_of(tm) - before, clock_of(two) - before);
    SAY(NtCommitComplete(a, (void *)8));
    SAY(NtCommitComplete(a, NULL));
    state(t);
    SAY(NtCommitComplete(b, NULL));
    state(t);
    notes(away);
    done(t, a, b);
    CloseHandle(away), CloseHandle(two);
}

static void above(void) {
    puts("one that leads");
    HANDLE t = begin(), up = enlist(t, 1, 0xf8, 9), a = enlist(t, 0, 0xf, 1), b = enlist(t, 1, 0xf8, 8);
    BYTE room[100];
    ULONG n = 0;
    SAY(NtQueryInformationTransaction(t, 3, room, 32, &n));
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtPrePrepareEnlistment(a, NULL));
    SAY(NtPrePrepareEnlistment(up, NULL));
    SAY(NtPrePrepareComplete(a, NULL));
    notes(rm);
    SAY(NtPrePrepareEnlistment(up, NULL));
    SAY(NtPrepareEnlistment(up, NULL));
    SAY(NtPrepareComplete(a, NULL));
    notes(rm);
    state(t);
    SAY(NtCommitEnlistment(up, NULL));
    state(t);
    SAY(NtCommitComplete(a, NULL));
    SAY(NtCommitComplete(up, NULL));
    state(t);
    done(t, up, a);
    puts("all at once");
    t = begin(), up = enlist(t, 1, 0xf8, 9), a = enlist(t, 0, 0xf, 1);
    SAY(NtCommitEnlistment(up, NULL));
    SAY(NtPrePrepareComplete(a, NULL));
    SAY(NtPrepareComplete(a, NULL));
    SAY(NtCommitComplete(a, NULL));
    done(t, up, a);
    puts("it undoes it");
    t = begin(), up = enlist(t, 1, 0xf8, 9), a = enlist(t, 0, 0xf, 1);
    SAY(NtRollbackEnlistment(up, NULL));
    SAY(NtRollbackComplete(up, NULL));
    SAY(NtRollbackComplete(a, NULL));
    done(t, up, a);
    puts("somebody else undoes it");
    t = begin(), a = enlist(t, 0, 0xe, 1), up = enlist(t, 1, 8, 9);
    SAY(NtCommitEnlistment(up, NULL));
    SAY(NtRollbackTransaction(t, FALSE));
    done(t, up, a);
    puts("it is asked");
    t = begin(), up = enlist(t, 1, 0x40000f8, 9);
    SAY(NtCommitTransaction(t, FALSE));
    notes(rm);
    SAY(NtCommitEnlistment(up, NULL));
    state(t);
    done(t, up, NULL);
}

static void masks(void) {
    puts("masks");
    static const ULONG more[] = {0, 0x200, 0xf0};
    for (int lead = 0; lead < 2; lead++)
        for (int k = 0; k < 3; k++) {
            printf("  %d %lx:", lead, more[k]);
            for (ULONG i = 0; i < 16; i++) {
                HANDLE t = begin(), h = NULL;
                S s = NtCreateEnlistment(&h, 0xf001f, rm, t, NULL, lead, i | more[k], NULL);
                printf(" %s", s == 0 ? "yes" : s == 0xc000000d ? "-" : "?");
                if (h)
                    CloseHandle(h);
                CloseHandle(t);
            }
            puts("");
        }
    LARGE_INTEGER z = {0};
    BYTE b[64];
    int n = 0;
    while (NtGetNotificationResourceManager(rm, b, sizeof b, &z, NULL, 0, 0) == 0)
        n++;
    printf("  %d notifications\n", n);
}

static void list(const char *what, HANDLE root, int kind, ULONG size) {
    LIST l;
    memset(&l, 0, sizeof l);
    ULONG n = 7;
    S s = NtEnumerateTransactionObject(root, kind, &l, size, &n);
    printf("  %s: %08lx/%lu, %lu", what, s, n, l.count);
    for (ULONG i = 0; i < l.count && i < 6; i++)
        printf(l.ids[i].Data1 < 100 ? " %lu" : " x", l.ids[i].Data1);
    puts("");
}
static void lists(void) {
    puts("lists");
    HANDLE a = resource(tm, &fourth), b = resource(tm, &third), t = begin(), e = enlist(t, 0, 0xe, 1);
    list("resource managers", tm, 2, sizeof(LIST));
    list("only two", tm, 2, 52);
    list("only one", tm, 2, 36);
    list("too small", tm, 2, 35);
    list("transactions", tm, 0, sizeof(LIST));
    list("enlistments", rm, 3, sizeof(LIST));
    list("enlistments of another", a, 3, sizeof(LIST));
    list("enlistments of a manager", tm, 3, sizeof(LIST));
    list("resource managers of nothing", NULL, 2, sizeof(LIST));
    list("a kind that is not there", tm, 4, sizeof(LIST));
    LIST l;
    ULONG n = 7;
    memset(&l, 0xff, sizeof l);
    printf("  behind the last: %08lx/%lu\n", NtEnumerateTransactionObject(tm, 2, &l, sizeof l, &n), n);
    puts("questions about an enlistment");
    static const int sizes[] = {0, 16, 44, 48, 52};
    BYTE x[600];
    for (int class = 0; class < 4; class++) {
        printf("  class %d:", class);
        for (int i = 0; i < 5; i++) {
            n = 7;
            S s = NtQueryInformationEnlistment(e, class, x, sizes[i], &n);
            printf(" %08lx/%lu", s, n);
        }
        puts("");
    }
    struct { GUID id, t, r; } about;
    GUID of = {0};
    NtQueryInformationEnlistment(e, 0, &about, sizeof about, NULL);
    GetTransactionId(t, &of);
    printf("  transaction %d resource manager %d\n", !memcmp(&of, &about.t, 16), !memcmp(&first, &about.r, 16));
    struct { ULONG count; GUID e, r, more[2]; } pair;
    printf("  the transaction says %08lx/", NtQueryInformationTransaction(t, 2, &pair, 36, &n));
    printf("%lu, %lu, the same %d\n", n, pair.count, !memcmp(&pair.e, &about.id, 16));
    HANDLE h = NULL;
    SAY(NtOpenEnlistment(&h, 0xf001f, rm, &about.id, NULL));
    CloseHandle(h);
    SAY(NtOpenEnlistment(&h, 0xf001f, a, &about.id, NULL));
    SAY(NtOpenEnlistment(&h, 0xf001f, rm, &of, NULL));
    SAY(NtRecoverEnlistment(e, NULL));
    for (int class = 0; class < 4; class++)
        printf("  set class %d: %08lx %08lx\n", class, NtSetInformationEnlistment(e, class, "abcdef", 0), NtSetInformationEnlistment(e, class, "abcdef", 6));
    memset(x, 0, sizeof x);
    printf("  kept: %08lx/", NtQueryInformationEnlistment(e, 1, x, 100, &n));
    printf("%lu \"%s\"\n", n, x);
    printf("  in 4: %08lx\n", NtQueryInformationEnlistment(e, 1, x, 4, &n));
    CloseHandle(a), CloseHandle(b);
    done(t, e, NULL);
}

static void again(const char *what, HANDLE e) {
    printf(" %s\n", what);
    SAY(NtRecoverEnlistment(e, (void *)5));
    SAY(NtRecoverResourceManager(rm));
    notes(rm);
}
static void recovery(void) {
    puts("recovery");
    HANDLE t = begin(), a = enlist(t, 0, 0xe, 1), b;
    struct { GUID id, t, r; } about;
    NtQueryInformationEnlistment(a, 0, &about, sizeof about, NULL);
    again("runs", a);
    NtCommitTransaction(t, FALSE);
    again("is asked", a);
    NtPrepareComplete(a, NULL);
    again("counts", a);
    printf("  the ids %d %d\n", !memcmp(&open_ids[0], &about.id, 16), !memcmp(&open_ids[1], &about.t, 16));
    NtCommitComplete(a, NULL);
    again("is over", a);
    done(t, a, NULL);
    t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist(t, 0, 0xe, 2);
    NtCommitTransaction(t, FALSE);
    NtPrepareComplete(a, NULL);
    again("is ready", a);
    SAY(NtRollbackEnlistment(a, NULL));
    SAY(NtReadOnlyEnlistment(a, NULL));
    NtRollbackEnlistment(b, NULL);
    again("is undone", a);
    done(t, a, b);
    t = begin(), a = enlist(t, 0, 0xe, 1);
    NtCommitTransaction(t, FALSE);
    NtPrepareComplete(a, NULL);
    CloseHandle(a);
    SAY(NtRecoverResourceManager(rm));
    done(t, NULL, NULL);
}

static HANDLE less(HANDLE h, ULONG access) {
    HANDLE l = NULL;
    DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &l, access, FALSE, 0);
    return l;
}
static void rights(void) {
    puts("rights");
    HANDLE t = begin(), e = enlist(t, 0, 0xe, 1), h, l;
    BYTE b[100];
    LIST c;
    LARGE_INTEGER z = {0};
    for (ULONG i = 1; i < 0x40; i <<= 1) {
        l = less(tm, i), h = NULL;
        GUID id = fourth, mine = first;
        memset(&c, 0, sizeof c);
        printf("  manager %lx: ask %08lx recover %08lx", i, NtQueryInformationTransactionManager(l, 0, b, 24, NULL), NtRecoverTransactionManager(l));
        printf(" make %08lx open %08lx list %08lx\n", NtCreateResourceManager(&h, 1, l, &id, NULL, 1, NULL), NtOpenResourceManager(&h, 1, l, &mine, NULL), NtEnumerateTransactionObject(l, 0, &c, sizeof c, NULL));
        CloseHandle(l);
    }
    for (ULONG i = 1; i < 0x80; i <<= 1) {
        l = less(rm, i), h = NULL;
        printf("  resource manager %lx: ask %08lx recover %08lx", i, NtQueryInformationResourceManager(l, 0, b, 100, NULL), NtRecoverResourceManager(l));
        printf(" enlist %08lx note %08lx\n", NtCreateEnlistment(&h, 0xf001f, l, t, NULL, 0, 0, NULL), NtGetNotificationResourceManager(l, b, 100, &z, NULL, 0, 0));
        CloseHandle(l);
    }
    for (ULONG i = 1; i < 0x20; i <<= 1) {
        l = less(e, i);
        printf("  enlistment %lx: ask %08lx recover %08lx lead %08lx", i, NtQueryInformationEnlistment(l, 0, b, 48, NULL), NtRecoverEnlistment(l, NULL), NtCommitEnlistment(l, NULL));
        printf(" ready %08lx reject %08lx\n", NtPrepareComplete(l, NULL), NtSinglePhaseReject(l, NULL));
        CloseHandle(l);
    }
    puts("no handle, and a class that is not there or a size that is wrong");
    printf("  managers %08lx %08lx, set %08lx %08lx\n", NtQueryInformationTransactionManager(NULL, 9, b, 24, NULL), NtQueryInformationTransactionManager(NULL, 0, b, 1, NULL),
           NtSetInformationTransactionManager(NULL, 9, b, 0), NtSetInformationTransactionManager(NULL, 3, b, 16));
    printf("  resource managers %08lx %08lx, set %08lx %08lx\n", NtQueryInformationResourceManager(NULL, 9, b, 24, NULL), NtQueryInformationResourceManager(NULL, 0, b, 1, NULL),
           NtSetInformationResourceManager(NULL, 9, b, 16), NtSetInformationResourceManager(NULL, 1, b, 1));
    printf("  enlistments %08lx %08lx, set %08lx %08lx\n", NtQueryInformationEnlistment(NULL, 9, b, 48, NULL), NtQueryInformationEnlistment(NULL, 0, b, 1, NULL),
           NtSetInformationEnlistment(NULL, 9, b, 16), NtSetInformationEnlistment(NULL, 1, b, 0));
    SAY(NtCommitTransaction(rm, TRUE));
    SAY(NtRecoverResourceManager(t));
    SAY(NtCommitComplete(rm, NULL));
    done(t, e, NULL);
}

static void ports(void) {
    puts("notifications at a port");
    HANDLE keep = rm, io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    rm = resource(tm, &second);
    BYTE b[64] = {0};
    TRANSACTION_NOTIFICATION *n = (void *)b;
    LARGE_INTEGER z = {0};
    SAY(NtGetNotificationResourceManager(rm, b, 64, &z, NULL, 1, 0));
    printf("  set %d\n", SetResourceManagerCompletionPort(rm, io, 0x77));
    printf("  again %d %lu\n", SetResourceManagerCompletionPort(rm, io, 0x77), GetLastError());
    HANDLE t = begin(), e = enlist(t, 0, 0xe, 3);
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *o = NULL;
    for (int i = 0; i < 2; i++) {
        SAY(NtGetNotificationResourceManager(rm, b, 64, NULL, NULL, 1, 0x1234));
        if (i == 0)
            NtCommitTransaction(t, FALSE);
        BOOL ok = GetQueuedCompletionStatus(io, &bytes, &key, &o, 5000);
        printf("  port %d, %lu bytes, key %x, word %x: %x hears %lx\n", ok, bytes, (int)key, (int)(ULONG_PTR)o, (int)(ULONG_PTR)n->TransactionKey, n->TransactionNotification);
        if (i == 0)
            NtRollbackTransaction(t, FALSE);
    }
    done(t, e, NULL);
    for (int i = 0; i < 40; i += 16) {
        ULONG need = 7;
        NtRecoverResourceManager(rm);
        S s = NtGetNotificationResourceManager(rm, b, i, &z, &need, 0, 0);
        printf("  in %d: %08lx %lu\n", i, s, need);
    }
    notes(rm);
    CloseHandle(rm), CloseHandle(io);
    rm = keep;
}

static HANDLE two, rm2;
static void another(void) {
    static int n = 1000;
    GUID g = {n++};
    two = NULL;
    NtCreateTransactionManager(&two, 0xf003f, NULL, NULL, 1, 0);
    rm2 = resource(two, &g);
}
static HANDLE enlist2(HANDLE t, ULONG options, ULONG mask, ULONG_PTR key) {
    HANDLE keep = rm, h;
    rm = rm2;
    h = enlist(t, options, mask, key);
    rm = keep;
    return h;
}
static int ends(HANDLE t) {
    return WaitForSingleObject(t, 0) == 0;
}
static HANDLE wait_thread(HANDLE t, HANDLE of) {
    HANDLE th = CreateThread(NULL, 0, waiter, t, 0, NULL);
    WaitForSingleObject(of, 5000);
    return th;
}
static void waited(HANDLE th) {
    DWORD code = 0;
    int over = WaitForSingleObject(th, 100) == 0;
    GetExitCodeThread(th, &code);
    printf("  the waiting commit: over %d with %08lx\n", over, code);
}

static void closings(void) {
    puts("closed when it only had to say that it is done");
    static const char *orders[] = {"mre", "mer", "rme", "rem", "emr", "erm"};
    for (int k = 0; k < 6; k++) {
        another();
        HANDLE t = begin(), e = enlist2(t, 0, 0xe, 2);
        NtCommitTransaction(t, FALSE);
        NtPrepareComplete(e, NULL);
        printf("  %s:", orders[k]);
        for (int i = 0; i < 3; i++) {
            CloseHandle(orders[k][i] == 'm' ? two : orders[k][i] == 'r' ? rm2 : e);
            printf(" %d", ends(t));
        }
        puts("");
        state(t);
        CloseHandle(t);
    }
    puts("two managers, one of them goes");
    for (int k = 0; k < 4; k++) {
        another();
        HANDLE t = begin(), a, b, th;
        if (k & 1)
            b = enlist2(t, 0, 0xe, 2), a = enlist(t, 0, 0xe, 1);
        else
            a = enlist(t, 0, 0xe, 1), b = enlist2(t, 0, 0xe, 2);
        th = wait_thread(t, rm);
        SAY(NtPrepareComplete(b, NULL));
        if (k < 2)
            SAY(NtPrepareComplete(a, NULL));
        CloseHandle(two);
        state(t);
        waited(th);
        if (k >= 2)
            SAY(NtPrepareComplete(a, NULL));
        SAY(NtCommitComplete(a, NULL));
        state(t);
        SAY(NtCommitComplete(b, NULL));
        SAY(NtRollbackComplete(b, NULL));
        state(t);
        notes(rm2);
        CloseHandle(rm2), CloseHandle(th);
        done(t, a, b);
    }
    puts("ready and gone");
    for (int k = 0; k < 4; k++) {
        another();
        HANDLE t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist2(t, 0, 0xe, 2);
        NtCommitTransaction(t, FALSE);
        SAY(NtPrepareComplete(b, NULL));
        if (k & 1)
            CloseHandle(two);
        if (k > 0)
            CloseHandle(rm2);
        if (k != 1)
            CloseHandle(b);
        state(t);
        SAY(NtPrepareComplete(a, NULL));
        SAY(NtCommitComplete(a, NULL));
        state(t);
        done(t, a, NULL);
    }
    puts("the manager goes while it runs");
    another();
    HANDLE t = begin(), a = enlist(t, 0, 0xe, 1), b = enlist2(t, 0, 0xe, 2);
    CloseHandle(two);
    state(t);
    enlist2(t, 0, 0xe, 3);
    SAY(NtRecoverResourceManager(rm2));
    notes(rm2);
    CloseHandle(rm2);
    done(t, a, b);
    puts("closed and opened again");
    another();
    GUID id = {0};
    struct { GUID id; ULONG len; WCHAR text[2]; } who;
    NtQueryInformationResourceManager(rm2, 0, &who, sizeof who, NULL);
    id = who.id;
    t = begin(), a = enlist2(t, 0, 0xe, 2);
    struct { GUID id, t, r; } about;
    NtQueryInformationEnlistment(a, 0, &about, sizeof about, NULL);
    NtCommitTransaction(t, FALSE);
    NtPrepareComplete(a, NULL);
    CloseHandle(rm2), CloseHandle(a);
    HANDLE r = NULL, e = NULL;
    SAY(NtCreateResourceManager(&r, 0x1f007f, two, &id, NULL, 1, NULL));
    SAY(NtOpenResourceManager(&r, 0x1f007f, two, &id, NULL));
    SAY(NtRecoverResourceManager(r));
    notes(r);
    SAY(NtOpenEnlistment(&e, 0xf001f, r, &about.id, NULL));
    SAY(NtRecoverEnlistment(e, (void *)5));
    notes(r);
    state(t);
    SAY(NtCommitComplete(e, NULL));
    state(t);
    CloseHandle(e), CloseHandle(r), CloseHandle(t), CloseHandle(two);
}

static void lost(void) {
    puts("the one that decides alone goes");
    for (int k = 0; k < 4; k++) {
        another();
        HANDLE t = begin(), a = k == 3 ? enlist2(t, 0, 0x100000e, 1) : NULL, b = enlist2(t, 0, 0x100020e, 2);
        if (a)
            SAY(NtReadOnlyEnlistment(a, NULL));
        HANDLE th = wait_thread(t, rm2);
        CloseHandle(k == 0 || k == 3 ? b : k == 1 ? rm2 : two);
        state(t);
        waited(th);
        SAY(NtCommitTransaction(t, FALSE));
        SAY(NtRollbackTransaction(t, FALSE));
        if (k != 0 && k != 3)
            SAY(NtCommitComplete(b, NULL));
        state(t);
        if (k != 1)
            notes(rm2), CloseHandle(rm2);
        if (k != 0 && k != 3)
            CloseHandle(b);
        if (a)
            CloseHandle(a);
        if (k != 2)
            CloseHandle(two);
        CloseHandle(th), CloseHandle(t);
    }
    puts("only its transaction is closed");
    HANDLE t = begin(), b = enlist(t, 0, 0x20e, 2);
    NtCommitTransaction(t, FALSE);
    CloseHandle(t);
    SAY(NtCommitComplete(b, NULL));
    CloseHandle(b);
    notes(rm);
    puts("the handle of a waiting commit is closed");
    for (int k = 0; k < 2; k++) {
        t = begin(), b = enlist(t, 0, 0xe, 1);
        HANDLE th = wait_thread(t, rm);
        if (k)
            NtPrepareComplete(b, NULL);
        CloseHandle(t);
        HANDLE u = begin();
        if (k)
            SAY(NtCommitComplete(b, NULL));
        waited(th);
        state(u);
        CloseHandle(th), CloseHandle(u), CloseHandle(b);
        notes(rm);
    }
}

static void above_more(void) {
    puts("one that leads, and everybody is ready");
    for (int k = 0; k < 4; k++) {
        another();
        HANDLE t = begin(), up = enlist2(t, 1, 0xf8, 9), b = enlist2(t, 0, 0xe, 2);
        SAY(NtRecoverResourceManager(rm2));
        SAY(NtPrepareEnlistment(up, NULL));
        SAY(NtRecoverResourceManager(rm2));
        SAY(NtPrepareComplete(b, NULL));
        notes(rm2);
        SAY(NtRecoverResourceManager(rm2));
        notes(rm2);
        SAY(NtRecoverEnlistment(up, (void *)7));
        SAY(NtRecoverEnlistment(b, (void *)6));
        SAY(NtRollbackTransaction(t, FALSE));
        if (k == 0)
            SAY(NtRollbackEnlistment(b, NULL));
        if (k == 1)
            SAY(NtRollbackEnlistment(up, NULL));
        if (k == 2)
            CloseHandle(up), up = NULL;
        if (k == 3)
            CloseHandle(two), two = NULL;
        state(t);
        if (up)
            SAY(NtCommitEnlistment(up, NULL));
        state(t);
        notes(rm2);
        SAY(NtRecoverResourceManager(rm2));
        notes(rm2);
        SAY(NtCommitComplete(b, NULL));
        SAY(NtRollbackComplete(b, NULL));
        if (up)
            SAY(NtRecoverEnlistment(up, (void *)7));
        notes(rm2);
        if (up)
            CloseHandle(up);
        CloseHandle(b), CloseHandle(t), CloseHandle(rm2);
        if (two)
            CloseHandle(two);
    }
    puts("the transaction is closed when all are ready");
    another();
    HANDLE t = begin(), up = enlist2(t, 1, 0xf8, 9), b = enlist2(t, 0, 0xe, 2);
    NtPrepareEnlistment(up, NULL);
    NtPrepareComplete(b, NULL);
    CloseHandle(t);
    SAY(NtCommitEnlistment(up, NULL));
    SAY(NtCommitComplete(b, NULL));
    notes(rm2);
    CloseHandle(up), CloseHandle(b), CloseHandle(rm2), CloseHandle(two);
    puts("it only leads for the first manager");
    another();
    t = begin(), b = enlist2(t, 0, 0xe, 2);
    up = enlist(t, 1, 0xf8, 9);
    CloseHandle(t), CloseHandle(b), CloseHandle(rm2), CloseHandle(two);
    printf("  its mask with");
    for (int i = 4; i < 32; i++) {
        t = begin(), up = NULL;
        if (NtCreateEnlistment(&up, 0xf001f, rm, t, NULL, 1, 8 | 1u << i, NULL) == 0)
            printf(" %x", 1u << i), CloseHandle(up);
        CloseHandle(t);
    }
    puts("");
    BYTE room[64];
    LARGE_INTEGER z = {0};
    while (NtGetNotificationResourceManager(rm, room, sizeof room, &z, NULL, 0, 0) == 0)
        ;
}

static void with_files(void) {
    puts("files");
    static const char *steps_of[] = {"runs", "asked for the first step", "asked to get ready", "ready, another is not", "asked to commit", "undone"};
    static const char early[] = "ktm-early.tmp", late[] = "ktm-late.tmp";
    HANDLE keep = rm;
    another();
    rm = rm2;
    for (int k = 0; k < 6; k++) {
        HANDLE t = begin(), b = NULL;
        HANDLE f = CreateFileTransactedA(early, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL, t, NULL, NULL);
        enlist(t, 1, 0xf8, 9);
        HANDLE a = enlist(t, 0, 0x20f, 1);
        if (k == 3)
            b = enlist(t, 0, 0xe, 2);
        if (k == 5)
            NtRollbackTransaction(t, FALSE);
        else if (k)
            NtCommitTransaction(t, FALSE);
        if (k > 1 && k < 5)
            NtPrePrepareComplete(a, NULL);
        if (k == 3 || k == 4)
            NtPrepareComplete(a, NULL);
        printf("  %s: ", steps_of[k]);
        DWORD n = 0;
        char room[4];
#define WAY(x) (SetLastError(0), (x) ? 0ul : GetLastError())
        printf("write %lu", WAY(WriteFile(f, "abc", 3, &n, NULL)));
        SetFilePointer(f, 0, NULL, FILE_BEGIN);
        printf(" read %lu", WAY(ReadFile(f, room, 3, &n, NULL)));
        printf(" end %lu", WAY(SetEndOfFile(f)));
        HANDLE g = CreateFileTransactedA(late, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL, t, NULL, NULL);
        printf(" make %lu", g == INVALID_HANDLE_VALUE ? GetLastError() : 0ul);
        if (g != INVALID_HANDLE_VALUE)
            CloseHandle(g);
        printf(" delete %lu\n", WAY(DeleteFileTransactedA(late, t)));
        CloseHandle(f);
        state(t);
        NtRollbackTransaction(t, FALSE);
        if (k == 4)
            SAY(NtCommitComplete(a, NULL));
        state(t);
        CloseHandle(a);
        if (b)
            CloseHandle(b);
        CloseHandle(t);
        DeleteFileA(early), DeleteFileA(late);
    }
    rm = keep;
}

int main(void) {
#define F(name, args) name = (T_##name)GetProcAddress(GetModuleHandleA("ntdll"), #name);
    CALLS(F)
    setvbuf(stdout, NULL, _IONBF, 0);
    NtCreateTransactionManager(&tm, 0xf003f, NULL, NULL, 1, 0);
    rm = resource(tm, &first);
    managers();
    resources();
    steps();
    undone();
    waits();
    clocks();
    above();
    masks();
    lists();
    recovery();
    rights();
    ports();
    closings();
    lost();
    above_more();
    with_files();
    return 0;
}
