// libs: ktmw32
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <ktmw32.h>

typedef NTSTATUS(NTAPI *Make)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *);
typedef NTSTATUS(NTAPI *Open)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, GUID *, HANDLE);
typedef NTSTATUS(NTAPI *Ask)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS(NTAPI *Set)(HANDLE, int, void *, ULONG);
typedef NTSTATUS(NTAPI *List)(HANDLE, int, void *, ULONG, ULONG *);

struct facts {
    DWORD level, flags;
    LONG64 timeout;
    DWORD outcome, len;
    WCHAR text[80];
};

static FARPROC nt(const char *name) {
    return GetProcAddress(GetModuleHandleA("ntdll"), name);
}
static void say(const char *what, int ok) {
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %s %lu\n", what, ok ? "yes" : "no", e);
}
static HANDLE begin(void) {
    return CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
}
static void made(const char *what, HANDLE t) {
    say(what, t != INVALID_HANDLE_VALUE);
    if (t != INVALID_HANDLE_VALUE)
        CloseHandle(t);
}
static void info(const char *what, HANDLE t) {
    DWORD outcome = 9, level = 9, flags = 9, ms = 9;
    WCHAR text[80] = L"?";
    BOOL ok = GetTransactionInformation(t, &outcome, &level, &flags, &ms, 80, text);
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %d %lu outcome %lu level %lu flags %lu timeout %lu \"%ls\", signaled %d\n", what, ok, e, outcome, level, flags, ms, text,
           WaitForSingleObject(t, 0) == 0);
}

static void life(void) {
    puts("commit");
    GUID g = {0}, other = {0};
    HANDLE t = CreateTransaction(NULL, NULL, 0, 0, 0, 0, L"a text"), u;
    info("fresh", t);
    say("id", GetTransactionId(t, &g));
    printf("  version %x of an id\n", g.Data3 >> 12);
    u = begin();
    GetTransactionId(u, &other);
    printf("  another one has another %d\n", memcmp(&g, &other, sizeof g) != 0);
    CloseHandle(u);
    WCHAR room[8];
    for (int i = 5; i < 9; i++) {
        BOOL ok = GetTransactionInformation(t, NULL, NULL, NULL, NULL, i, room);
        printf("  text in %d: %d %lu\n", i, ok, ok ? 0 : GetLastError());
    }
    u = OpenTransaction(TRANSACTION_ALL_ACCESS, &g);
    say("open by the id", u != INVALID_HANDLE_VALUE);
    say("commit by that", CommitTransaction(u));
    info("the other", t);
    say("commit again", CommitTransaction(t));
    say("roll back", RollbackTransaction(t));
    made("open it now", OpenTransaction(TRANSACTION_ALL_ACCESS, &g));
    CloseHandle(u);
    CloseHandle(t);
    made("open it when it is gone", OpenTransaction(TRANSACTION_ALL_ACCESS, &g));
    puts("roll back");
    t = begin();
    say("roll back", RollbackTransaction(t));
    info("then", t);
    say("again", RollbackTransaction(t));
    say("commit", CommitTransaction(t));
    CloseHandle(t);
    puts("without waiting");
    t = begin();
    say("commit", CommitTransactionAsync(t));
    printf("  signaled %d\n", WaitForSingleObject(t, 1000) == 0);
    info("then", t);
    CloseHandle(t);
    t = begin();
    say("roll back", RollbackTransactionAsync(t));
    printf("  signaled %d\n", WaitForSingleObject(t, 1000) == 0);
    say("again", RollbackTransactionAsync(t));
    CloseHandle(t);
}

static void making(void) {
    puts("arguments");
    WCHAR text[80];
    for (int i = 63; i < 66; i++) {
        char what[20];
        for (int k = 0; k < i; k++)
            text[k] = L'x';
        text[i] = 0;
        sprintf(what, "text of %d", i);
        made(what, CreateTransaction(NULL, NULL, 0, 0, 0, 0, text));
    }
    for (DWORD i = 1; i < 4; i++) {
        printf(" options %lu\n", i);
        made("make", CreateTransaction(NULL, NULL, i, 0, 0, 0, NULL));
    }
    HANDLE t = CreateTransaction(NULL, NULL, 0, 5, 0, 0, NULL);
    info("level 5", t);
    CloseHandle(t);
    t = CreateTransaction(NULL, NULL, 0, 0, 7, 0, NULL);
    info("flags 7", t);
    CloseHandle(t);
    GUID g = {0x12345678, 1, 2, {3, 4, 5, 6, 7, 8, 9, 10}}, got = {0};
    made("an own id for the library", CreateTransaction(NULL, &g, 0, 0, 0, 0, NULL));
    Make make = (Make)nt("NtCreateTransaction");
    Open open = (Open)nt("NtOpenTransaction");
    HANDLE u = NULL;
    t = NULL;
    printf("  an own id: %08lx\n", make(&t, 0x1f003f, NULL, &g, NULL, 0, 0, 0, NULL, NULL));
    GetTransactionId(t, &got);
    printf("  it is used %d\n", !memcmp(&g, &got, sizeof g));
    printf("  the same once more: %08lx\n", make(&u, 0x1f003f, NULL, &g, NULL, 0, 0, 0, NULL, NULL));
    CloseHandle(t);
    printf("  and when it is gone: %08lx\n", make(&t, 0x1f003f, NULL, &g, NULL, 0, 0, 0, NULL, NULL));
    CloseHandle(t);
    printf("  a bad place: %08lx\n", make((HANDLE *)8, 0x1f003f, NULL, NULL, NULL, 0, 0, 0, NULL, NULL));
    printf("  open with nothing: %08lx\n", open(&u, 1, NULL, NULL, NULL));
    printf("  open an unknown id: %08lx\n", open(&u, 1, NULL, &g, NULL));
}

static void asking(void) {
    puts("questions");
    Ask ask = (Ask)nt("NtQueryInformationTransaction");
    Set set = (Set)nt("NtSetInformationTransaction");
    HANDLE t = CreateTransaction(NULL, NULL, 0, 0, 0, 0, L"a longer text");
    static const int sizes[] = {0, 16, 24, 28, 32, 36, 49, 50, 60, 184};
    for (int class = 0; class < 7; class++) {
        printf("  class %d:", class);
        for (int i = 0; i < 10; i++) {
            struct facts f = {0};
            ULONG n = 7;
            NTSTATUS s = ask(t, class, &f, sizes[i], &n);
            printf(" %08lx", s);
            if ((ULONG)s != 0xc0000004)
                printf("/%lu", n);
        }
        puts("");
    }
    struct { GUID id; DWORD state, outcome; } b;
    ask(t, 0, &b, sizeof b, NULL);
    printf("  state %lu outcome %lu\n", b.state, b.outcome);
    puts("settings");
    say("nothing", SetTransactionInformation(t, 0, 0, 0, NULL));
    say("a short text", SetTransactionInformation(t, 0, 0, 0, L"new"));
    say("another text", SetTransactionInformation(t, 0, 0, 0, L"another"));
    say("level", SetTransactionInformation(t, 1, 0, 0, NULL));
    info("then", t);
    struct facts f = {3, 4, 0, 9, 6, L"abc"};
    for (int size = 0; size <= 40; size += 8)
        printf("  in %d: %08lx\n", size, set(t, 1, &f, size));
    info("then", t);
    f.len = 200;
    printf("  text longer than the place: %08lx\n", set(t, 1, &f, sizeof f));
    f.len = 6;
    f.timeout = -15000000;
    printf("  1.5 s: %08lx\n", set(t, 1, &f, sizeof f));
    ask(t, 1, &f, sizeof f, NULL);
    printf("  timeout %ld\n", (long)f.timeout);
    f.timeout = 0;
    static const int classes[] = {0, 2, 3, 5, 6};
    for (int i = 0; i < 5; i++)
        printf("  class %d: %08lx\n", classes[i], set(t, classes[i], &f, sizeof f));
    RollbackTransaction(t);
    printf("  when it is over: %08lx\n", set(t, 1, &f, sizeof f));
    CloseHandle(t);
}

static void timeouts(void) {
    puts("timeouts");
    HANDLE t = CreateTransaction(NULL, NULL, 0, 0, 0, 60, NULL);
    info("60 ms", t);
    printf("  over %d\n", WaitForSingleObject(t, 5000) == 0);
    info("then", t);
    say("commit", CommitTransaction(t));
    say("roll back", RollbackTransaction(t));
    CloseHandle(t);
    t = CreateTransaction(NULL, NULL, 0, 0, 0, INFINITE, NULL);
    info("no end", t);
    say("set it", SetTransactionInformation(t, 0, 0, 50, NULL));
    printf("  over %d\n", WaitForSingleObject(t, 5000) == 0);
    CloseHandle(t);
    t = CreateTransaction(NULL, NULL, 0, 0, 0, 100, NULL);
    say("set none", SetTransactionInformation(t, 0, 0, 0, NULL));
    info("the first one stays", t);
    printf("  over %d\n", WaitForSingleObject(t, 200) == 0);
    say("commit", CommitTransaction(t));
    CloseHandle(t);
}

static void rights(void) {
    puts("rights");
    GUID g;
    HANDLE t, u;
    for (int bit = 0; bit < 6; bit++) {
        DWORD access = 0x1f003f & ~(1 << bit);
        int did[4];
        for (int i = 0; i < 4; i++) {
            t = begin();
            DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &u, access, FALSE, 0);
            did[i] = i == 0 ? GetTransactionId(u, &g) : i == 1 ? SetTransactionInformation(u, 0, 0, 0, L"a text") : i == 2 ? CommitTransaction(u) : RollbackTransaction(u);
            CloseHandle(u);
            CloseHandle(t);
        }
        printf("  without %x: ask %d set %d commit %d roll back %d\n", 1 << bit, did[0], did[1], did[2], did[3]);
    }
    puts("other objects");
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    say("commit an event", CommitTransaction(e));
    say("ask an event", GetTransactionInformation(e, NULL, NULL, NULL, NULL, 0, NULL));
    CloseHandle(e);
    say("commit nothing", CommitTransaction(NULL));
    List list = (List)nt("NtEnumerateTransactionObject");
    char room[64] = {0};
    ULONG n = 0;
    t = begin();
    printf("  list of a transaction: %08lx\n", list(t, 0, room, 36, &n));
    union { UNICODE_STRING text; char room[256]; } name = {0};
    typedef NTSTATUS(NTAPI *Object)(HANDLE, int, void *, ULONG, ULONG *);
    Object object = (Object)nt("NtQueryObject");
    object(t, 1, &name, sizeof name, &n);
    printf("  its name has %u bytes", name.text.Length);
    object(t, 2, &name, sizeof name, &n);
    printf(", its type is %.*ls\n", name.text.Length / 2, name.text.Buffer);
    CloseHandle(t);
}

int main(void) {
    life();
    making();
    asking();
    timeouts();
    rights();
    return 0;
}
