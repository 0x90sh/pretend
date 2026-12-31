// libs: ktmw32
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ktmw32.h>

#define W ULONG_PTR
typedef LONG(NTAPI *One)(W);
typedef LONG(NTAPI *Two)(W, W);
typedef LONG(NTAPI *Four)(W, W, W, W);
typedef LONG(NTAPI *Five)(W, W, W, W, W);
typedef LONG(NTAPI *Six)(W, W, W, W, W, W);
typedef LONG(NTAPI *Ten)(W, W, W, W, W, W, W, W, W, W);

static char own[MAX_PATH];

static FARPROC nt(const char *n) {
    return GetProcAddress(GetModuleHandleA("ntdll"), n);
}
static void say(const char *what, int ok) {
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %d %lu\n", what, ok, e);
}
static void st(const char *what, LONG s) {
    printf("  %s: %08lx\n", what, s);
}
#define P(x) ((W)(x))

static void all(HANDLE given, GUID *id) {
    HANDLE h = NULL, t;
    DWORD outcome = 0;
    GUID got = {0};
    t = CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
    say("CreateTransaction", t != INVALID_HANDLE_VALUE);
    if (t != INVALID_HANDLE_VALUE)
        CloseHandle(t);
    t = OpenTransaction(TRANSACTION_ALL_ACCESS, id);
    say("OpenTransaction", t != INVALID_HANDLE_VALUE);
    if (t != INVALID_HANDLE_VALUE)
        CloseHandle(t);
    st("NtCreateTransaction with wrong options", ((Ten)nt("NtCreateTransaction"))(P(&h), 0x1f003f, 0, 0, 0, 99, 0, 0, 0, 0));
    st("NtCreateTransaction with a bad place", ((Ten)nt("NtCreateTransaction"))(8, 0x1f003f, 0, 0, 0, 0, 0, 0, 0, 0));
    h = NULL;
    st("NtCreateRegistryTransaction", ((Four)nt("NtCreateRegistryTransaction"))(P(&h), 0x1f003f, 0, 0));
    st("NtRollbackRegistryTransaction", ((Two)nt("NtRollbackRegistryTransaction"))(P(h), 0));
    CloseHandle(h);
    say("GetTransactionId", GetTransactionId(given, &got));
    say("GetTransactionInformation", GetTransactionInformation(given, &outcome, NULL, NULL, NULL, 0, NULL));

    LONG64 clock = 0;
    ULONG need = 0;
    UCHAR room[64];
    st("NtOpenTransactionManager", ((Six)nt("NtOpenTransactionManager"))(P(&h), 1, 0, 0, 0, 0));
    st("NtOpenTransactionManager with a bad place", ((Six)nt("NtOpenTransactionManager"))(8, 1, 0, 0, 0, 0));
    st("NtQueryInformationTransactionManager", ((Five)nt("NtQueryInformationTransactionManager"))(0, 0, P(room), 24, P(&need)));
    st("NtQueryInformationTransactionManager of a transaction", ((Five)nt("NtQueryInformationTransactionManager"))(P(given), 0, P(room), 24, P(&need)));
    st("NtSetInformationTransactionManager", ((Four)nt("NtSetInformationTransactionManager"))(0, 0, P(room), 24));
    st("NtRecoverTransactionManager", ((One)nt("NtRecoverTransactionManager"))(0));
    st("NtRollforwardTransactionManager", ((Two)nt("NtRollforwardTransactionManager"))(0, P(&clock)));
    st("NtRenameTransactionManager", ((Two)nt("NtRenameTransactionManager"))(0, 0));
    st("NtOpenResourceManager", ((Five)nt("NtOpenResourceManager"))(P(&h), 1, 0, P(&got), 0));
    st("NtOpenEnlistment", ((Five)nt("NtOpenEnlistment"))(P(&h), 1, 0, P(&got), 0));
    h = NULL;
    st("NtCreateTransactionManager with wrong options", ((Six)nt("NtCreateTransactionManager"))(P(&h), 0xf003f, 0, 0, 0x99, 0));

    say("RollbackTransactionAsync", RollbackTransactionAsync(given));
    say("CommitTransaction", CommitTransaction(given));
}

static int start(DWORD flags, SIZE_T size, HANDLE t, GUID *id, const char *more) {
    static ULONG_PTR room[64];
    char line[MAX_PATH + 200];
    STARTUPINFOEXA si = {{sizeof si}};
    PROCESS_INFORMATION pi = {0};
    SIZE_T n = sizeof room;
    COMPONENT_FILTER one[4] = {{flags}, {flags}, {flags}, {flags}};
    si.lpAttributeList = (void *)room;
    InitializeProcThreadAttributeList((void *)room, 1, 0, &n);
    printf("flags %lx in %d bytes\n", flags, (int)size);
    if (size)
        say("attribute", UpdateProcThreadAttribute((void *)room, 0, PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER, one, size, NULL, NULL));
    unsigned char *b = (void *)id;
    n = sprintf(line, "\"%s\" child %llu %s ", own, (unsigned long long)(ULONG_PTR)t, more);
    for (int i = 0; i < 16; i++)
        n += sprintf(line + n, "%02x", b[i]);
    fflush(stdout);
    BOOL r = CreateProcessA(own, line, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi);
    say("start", r);
    fflush(stdout);
    if (!r)
        return 0;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    printf("ended with %lx\n", code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return 1;
}

int main(int argc, char **argv) {
    GUID id = {0};
    GetModuleFileNameA(NULL, own, MAX_PATH);
    if (argc > 4 && !strcmp(argv[1], "child")) {
        HANDLE t = (HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 10);
        unsigned char *b = (void *)&id;
        for (int i = 0; i < 16; i++) {
            unsigned v = 0;
            sscanf(argv[4] + i * 2, "%2x", &v);
            b[i] = (unsigned char)v;
        }
        all(t, &id);
        if (!strcmp(argv[3], "again"))
            start(0, 0, t, &id, "last");
        fflush(stdout);
        return 0;
    }

    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    static const struct { DWORD flags; SIZE_T size; const char *more; } ways[] = {{1, 4, "again"}, {0, 4, "last"}, {0, 0, "last"}, {2, 4, "last"}, {3, 4, "last"}, {1, 8, "last"}, {1, 2, "last"}};
    for (int i = 0; i < 7; i++) {
        HANDLE t = CreateTransaction(&sa, NULL, 0, 0, 0, 0, L"for a child");
        GetTransactionId(t, &id);
        start(ways[i].flags, ways[i].size, t, &id, ways[i].more);
        say("roll back here", RollbackTransaction(t));
        CloseHandle(t);
    }
    return 0;
}
