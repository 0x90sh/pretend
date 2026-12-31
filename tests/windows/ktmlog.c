#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <ktmtypes.h>

typedef NTSTATUS S;
#define CALLS(F) \
    F(NtCreateTransactionManager, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, UNICODE_STRING *, ULONG, ULONG)) \
    F(NtOpenTransactionManager, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, UNICODE_STRING *, GUID *, ULONG)) \
    F(NtQueryInformationTransactionManager, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtRecoverTransactionManager, (HANDLE)) \
    F(NtRollforwardTransactionManager, (HANDLE, LARGE_INTEGER *)) \
    F(NtCreateTransaction, (HANDLE *, ULONG, OBJECT_ATTRIBUTES *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *)) \
    F(NtQueryInformationTransaction, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtCommitTransaction, (HANDLE, BOOLEAN)) \
    F(NtCreateResourceManager, (HANDLE *, ULONG, HANDLE, GUID *, OBJECT_ATTRIBUTES *, ULONG, UNICODE_STRING *)) \
    F(NtOpenResourceManager, (HANDLE *, ULONG, HANDLE, GUID *, OBJECT_ATTRIBUTES *)) \
    F(NtRecoverResourceManager, (HANDLE)) \
    F(NtGetNotificationResourceManager, (HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR)) \
    F(NtCreateEnlistment, (HANDLE *, ULONG, HANDLE, HANDLE, OBJECT_ATTRIBUTES *, ULONG, ULONG, void *)) \
    F(NtOpenEnlistment, (HANDLE *, ULONG, HANDLE, GUID *, OBJECT_ATTRIBUTES *)) \
    F(NtQueryInformationEnlistment, (HANDLE, int, void *, ULONG, ULONG *)) \
    F(NtSetInformationEnlistment, (HANDLE, int, void *, ULONG)) \
    F(NtRecoverEnlistment, (HANDLE, void *)) \
    F(NtPrepareComplete, (HANDLE, LARGE_INTEGER *)) \
    F(NtCommitComplete, (HANDLE, LARGE_INTEGER *))
#define F(name, args) typedef S(NTAPI *T_##name) args; static T_##name name;
CALLS(F)
#undef F

static HANDLE tm, rm;
static GUID open_ids[2];
static const GUID first = {1, 2, 3}, second = {2, 2, 3};
#define SAY(x) printf("  %s: %08lx\n", #x, x)

static UNICODE_STRING us(const WCHAR *t) {
    UNICODE_STRING u;
    u.Buffer = (WCHAR *)t;
    u.Length = (USHORT)(2 * wcslen(t));
    u.MaximumLength = u.Length + 2;
    return u;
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

static void files(void) {
    WIN32_FIND_DATAW d;
    HANDLE f = FindFirstFileW(L"ktmlog-*", &d);
    if (f == INVALID_HANDLE_VALUE) {
        puts("  no files");
        return;
    }
    do
        printf("  file %ls\n", d.cFileName);
    while (FindNextFileW(f, &d));
    FindClose(f);
}
static void away(void) {
    WCHAR name[80];
    DeleteFileW(L"ktmlog-one.blf");
    for (int i = 1; i < 6; i++) {
        swprintf(name, 80, L"ktmlog-oneContainer%020d", i);
        DeleteFileW(name);
    }
}

static UNICODE_STRING its_log;
static LONG64 clock_of_log(HANDLE of) {
    struct { GUID id; LONG64 clock; } b = {0};
    NtQueryInformationTransactionManager(of, 0, &b, 24, NULL);
    return b.clock;
}
static void ready(void) {
    GUID id = first;
    HANDLE h = NULL;
    tm = rm = NULL;
    printf("  manager %08lx", NtCreateTransactionManager(&h, 0xf003f, NULL, &its_log, 0, 0));
    tm = h, h = NULL;
    printf(" recovered %08lx", NtRecoverTransactionManager(tm));
    printf(" clock %lld", clock_of_log(tm));
    S s = NtOpenResourceManager(&h, 0x1f007f, tm, &id, NULL);
    printf(" resource manager %08lx", s);
    if (s)
        printf(" %08lx", NtCreateResourceManager(&h, 0x1f007f, tm, &id, NULL, 0, NULL));
    rm = h;
    puts("");
}
static void clocks(void) {
    puts("the clock begins again");
    for (int k = 0; k < 4; k++) {
        static const int to[] = {0, 3, 100, -5};
        ready();
        for (int i = 0; i < 3; i++) {
            HANDLE t = begin(), e = NULL;
            NtCreateEnlistment(&e, 0xf001f, rm, t, NULL, 0, 0xe, NULL);
            NtCommitTransaction(t, FALSE), NtPrepareComplete(e, NULL), NtCommitComplete(e, NULL);
            CloseHandle(e), CloseHandle(t);
        }
        printf("  clock %lld", clock_of_log(tm));
        CloseHandle(rm), CloseHandle(tm);
        NtCreateTransactionManager(&tm, 0xf003f, NULL, &its_log, 0, 0);
        LARGE_INTEGER v;
        v.QuadPart = to[k];
        printf(", then %lld", clock_of_log(tm));
        printf(", roll forward %08lx", NtRollforwardTransactionManager(tm, k ? &v : NULL));
        printf(" %lld\n", clock_of_log(tm));
        CloseHandle(tm);
    }
}
static void open_ones(void) {
    puts("what was still open");
    for (int k = 0; k < 4; k++) {
        ready();
        struct { GUID id, t, r; } about;
        HANDLE t = begin(), e = enlist(t, 0, 0xe, 1), f = k == 1 ? enlist(t, 0, 0xe, 2) : NULL;
        SAY(NtSetInformationEnlistment(e, 1, "abcdef", 7));
        NtQueryInformationEnlistment(e, 0, &about, sizeof about, NULL);
        NtCommitTransaction(t, FALSE);
        NtPrepareComplete(e, NULL);
        if (k == 2)
            NtCommitComplete(e, NULL);
        CloseHandle(tm);
        state(t);
        if (k == 3)
            SAY(NtCommitComplete(e, NULL));
        CloseHandle(rm), CloseHandle(e), CloseHandle(t);
        if (f)
            CloseHandle(f);
        ready();
        SAY(NtRecoverResourceManager(rm));
        notes(rm);
        e = NULL;
        S s = NtOpenEnlistment(&e, 0xf001f, rm, &about.id, NULL);
        printf("  the enlistment %08lx\n", s);
        if (s == 0) {
            char kept[16] = {0};
            ULONG n = 0;
            SAY(NtQueryInformationEnlistment(e, 1, kept, sizeof kept, &n));
            printf("  %lu bytes, %s\n", n, kept);
            SAY(NtRecoverEnlistment(e, (void *)7));
            notes(rm);
            SAY(NtCommitComplete(e, NULL));
            CloseHandle(e);
        }
        CloseHandle(rm), CloseHandle(tm);
        ready();
        CloseHandle(rm), CloseHandle(tm);
    }
    puts("the manager is closed first");
    ready();
    HANDLE t = begin(), e = enlist(t, 0, 0xe, 1), old = rm;
    CloseHandle(tm);
    state(t);
    ready();
    CloseHandle(rm), CloseHandle(tm);
    SAY(NtCommitTransaction(t, FALSE));
    notes(old);
    CloseHandle(e), CloseHandle(t), CloseHandle(old);
}
static void put(const WCHAR *name, const void *what, DWORD n) {
    HANDLE f = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, what, n, &n, NULL);
    CloseHandle(f);
}
static void other_files(void) {
    puts("files that are there already");
    static BYTE junk[65536];
    memset(junk, 7, sizeof junk);
    away();
    put(L"ktmlog-oneContainer00000000000000000002", "x", 1);
    for (int i = 0; i < 2; i++) {
        SAY(NtCreateTransactionManager(&tm, 0xf003f, NULL, &its_log, 0, 0));
        CloseHandle(tm);
    }
    files();
    for (int i = 0; i < 2; i++) {
        away();
        put(L"ktmlog-one.blf", junk, i ? sizeof junk : 0);
        SAY(NtCreateTransactionManager(&tm, 0xf003f, NULL, &its_log, 0, 0));
        files();
    }
    away();
}

int main(void) {
#define F(name, args) name = (T_##name)GetProcAddress(GetModuleHandleA("ntdll"), #name);
    CALLS(F)
    WCHAR dir[260], path[300], shown[300];
    GetCurrentDirectoryW(260, dir);
    swprintf(path, 300, L"\\??\\%ls\\ktmlog-one", dir);
    UNICODE_STRING log = us(path);
    HANDLE h = NULL, r;
    GUID mine = first, other = second;
    away();
    puts("a new one");
    SAY(NtOpenTransactionManager(&h, 0xf003f, NULL, &log, NULL, 0));
    SAY(NtCreateTransactionManager(&tm, 0xf003f, NULL, &log, 0, 0));
    files();
    SAY(NtCreateTransactionManager(&h, 0xf003f, NULL, &log, 0, 0));
    SAY(NtOpenTransactionManager(&h, 0xf003f, NULL, &log, NULL, 0));
    struct { GUID id; LONG64 clock; } a = {0}, b = {0};
    SAY(NtQueryInformationTransactionManager(tm, 0, &a, 24, NULL));
    NtQueryInformationTransactionManager(h, 0, &b, 24, NULL);
    printf("  the same %d, clock %lld\n", !memcmp(&a, &b, 24), a.clock);
    CloseHandle(h);
    GUID kept = {0}, again = {0};
    SAY(NtQueryInformationTransactionManager(tm, 1, &kept, 16, NULL));
    printf("  an id of its own %d\n", memcmp(&kept, &a.id, 16) != 0);
    struct { ULONG len; WCHAR t[400]; } name = {0};
    ULONG n = 0;
    SAY(NtQueryInformationTransactionManager(tm, 2, &name, sizeof name, &n));
    wcscpy(shown, path);
    printf("  its path %d, %d more\n", name.len == log.Length && !memcmp(name.t, shown, name.len), (int)(n - name.len));
    puts("before it is recovered");
    SAY(NtCreateResourceManager(&rm, 0x1f007f, tm, &mine, NULL, 0, NULL));
    SAY(NtCreateResourceManager(&r, 0x1f007f, tm, &other, NULL, 1, NULL));
    SAY(NtRecoverResourceManager(rm));
    SAY(NtOpenResourceManager(&h, 1, tm, &mine, NULL));
    HANDLE t = begin(), e = enlist(t, 0, 0xe, 1), f = enlist(t, 1, 0xf8, 2);
    HANDLE keep = rm, u = begin();
    rm = r;
    enlist(t, 1, 0xf8, 3);
    enlist(u, 1, 0xf8, 3);
    enlist(u, 0, 0xe, 3);
    rm = keep;
    CloseHandle(u), CloseHandle(t), CloseHandle(e), CloseHandle(f);
    notes(rm);
    puts("afterwards");
    SAY(NtRecoverTransactionManager(tm));
    LARGE_INTEGER v = {0};
    SAY(NtRollforwardTransactionManager(tm, &v));
    SAY(NtRecoverResourceManager(rm));
    SAY(NtOpenResourceManager(&h, 1, tm, &mine, NULL));
    CloseHandle(h);
    t = begin(), e = enlist(t, 0, 0xe, 1);
    SAY(NtCommitTransaction(t, FALSE));
    SAY(NtPrepareComplete(e, NULL));
    SAY(NtCommitComplete(e, NULL));
    state(t);
    notes(rm);
    CloseHandle(e), CloseHandle(t), CloseHandle(rm), CloseHandle(r), CloseHandle(tm);
    puts("once more");
    SAY(NtOpenTransactionManager(&tm, 0xf003f, NULL, NULL, &a.id, 0));
    SAY(NtOpenTransactionManager(&tm, 0xf003f, NULL, &log, NULL, 0));
    SAY(NtCreateTransactionManager(&tm, 0xf003f, NULL, &log, 0, 0));
    SAY(NtOpenTransactionManager(&h, 0xf003f, NULL, &log, NULL, 0));
    CloseHandle(h);
    NtQueryInformationTransactionManager(tm, 0, &b, 24, NULL);
    NtQueryInformationTransactionManager(tm, 1, &again, 16, NULL);
    printf("  the same %d, its log %d\n", !memcmp(&a.id, &b.id, 16), !memcmp(&kept, &again, 16));
    SAY(NtOpenResourceManager(&h, 1, tm, &mine, NULL));
    SAY(NtRecoverTransactionManager(tm));
    SAY(NtOpenResourceManager(&h, 1, tm, &mine, NULL));
    SAY(NtCreateResourceManager(&rm, 0x1f007f, tm, &mine, NULL, 0, NULL));
    SAY(NtRecoverResourceManager(rm));
    notes(rm);
    CloseHandle(rm), CloseHandle(tm);
    its_log = log;
    clocks();
    open_ones();
    other_files();
    files();
    return 0;
}
