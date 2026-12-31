// libs: ktmw32 advapi32
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <ktmw32.h>

typedef NTSTATUS(NTAPI *Make)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS(NTAPI *Open)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *);
typedef NTSTATUS(NTAPI *End)(HANDLE, ULONG);
typedef NTSTATUS(NTAPI *Key)(HANDLE);
typedef NTSTATUS(NTAPI *Rename)(HANDLE, UNICODE_STRING *);
typedef NTSTATUS(NTAPI *Set)(HANDLE, int, void *, ULONG);

static HKEY base;

static FARPROC nt(const char *name) {
    return GetProcAddress(GetModuleHandleA("ntdll"), name);
}
static HANDLE begin(void) {
    HANDLE t = NULL;
    ((Make)nt("NtCreateRegistryTransaction"))(&t, 0x1f003f, NULL, 0);
    return t;
}
static void st(const char *what, NTSTATUS s) {
    printf("  %s: %08lx\n", what, s);
}
static void commit(HANDLE t) {
    st("commit", ((End)nt("NtCommitRegistryTransaction"))(t, 0));
}
static void back(HANDLE t) {
    st("roll back", ((End)nt("NtRollbackRegistryTransaction"))(t, 0));
}
static void er(const char *what, LONG e) {
    printf("  %s: %ld\n", what, e);
}
static HKEY make(const char *what, HKEY up, const char *name, HANDLE t) {
    HKEY k = NULL;
    DWORD d = 0;
    LONG e = t ? RegCreateKeyTransactedA(up, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &d, t, NULL)
               : RegCreateKeyExA(up, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &d);
    if (what)
        printf("  %s: %ld, %s\n", what, e, d == 1 ? "new" : d == 2 ? "there" : "-");
    return k;
}
static HKEY open(const char *what, HKEY up, const char *name, HANDLE t) {
    HKEY k = NULL;
    LONG e = t ? RegOpenKeyTransactedA(up, name, 0, KEY_ALL_ACCESS, &k, t, NULL) : RegOpenKeyExA(up, name, 0, KEY_ALL_ACCESS, &k);
    if (what)
        er(what, e);
    return k;
}
static void shut(HKEY k) {
    if (k)
        RegCloseKey(k);
}
static LONG set(HKEY k, const char *name, DWORD v) {
    return RegSetValueExA(k, name, 0, REG_DWORD, (BYTE *)&v, 4);
}
static LONG del(const char *name, HANDLE t) {
    return t ? RegDeleteKeyTransactedA(base, name, 0, 0, t, NULL) : RegDeleteKeyA(base, name);
}
static void show(const char *what, HKEY k) {
    char n[64];
    DWORD l, v, vl, kind;
    LONG e;
    printf("  %s:", what);
    for (DWORD i = 0; l = 64, (e = RegEnumKeyExA(k, i, n, &l, NULL, NULL, NULL, NULL)) == 0; i++)
        printf(" %s", n);
    if (e != ERROR_NO_MORE_ITEMS) {
        printf(" error %ld\n", e);
        return;
    }
    printf(" |");
    for (DWORD i = 0; l = 64, vl = 4, (e = RegEnumValueA(k, i, n, &l, NULL, &kind, (BYTE *)&v, &vl)) == 0; i++)
        printf(" %s=%lu", n, v);
    puts("");
}
static void look(const char *what, const char *name, HANDLE t) {
    HKEY k = NULL;
    LONG e = t ? RegOpenKeyTransactedA(base, name, 0, KEY_READ, &k, t, NULL) : RegOpenKeyExA(base, name, 0, KEY_READ, &k);
    if (e)
        er(what, e);
    else
        show(what, k);
    shut(k);
}
static void clean(HANDLE t) {
    CloseHandle(t);
    RegDeleteTreeA(base, NULL);
}

static void fresh(int good) {
    printf("new key, %s\n", good ? "commit" : "roll back");
    HANDLE t = begin();
    HKEY k = make("make", base, "a", t), up = open("the one above", base, "", t);
    er("set", set(k, "v", 1));
    shut(make("one below it, without the transaction", k, "s", NULL));
    show("inside", k);
    look("inside, by name", "a", t);
    look("outside", "a", NULL);
    show("above outside", base);
    show("above inside", up);
    if (good)
        commit(t);
    else
        back(t);
    show("the handle afterwards", k);
    er("set", set(k, "w", 1));
    show("the one above", up);
    look("outside", "a", NULL);
    shut(open("open in it", base, "", t));
    commit(t);
    back(t);
    shut(k);
    shut(up);
    clean(t);
}
static void values(void) {
    puts("values");
    HKEY k = make(NULL, base, "b", NULL);
    set(k, "one", 1);
    set(k, "two", 2);
    set(k, "three", 3);
    HANDLE t = begin();
    HKEY in = open("open", base, "b", t);
    er("change", set(in, "two", 22));
    er("delete", RegDeleteValueA(in, "one"));
    er("delete it again", RegDeleteValueA(in, "one"));
    er("new", set(in, "four", 4));
    show("inside", in);
    show("outside", k);
    commit(t);
    show("outside", k);
    shut(in);
    CloseHandle(t);
    puts("others write other keys meanwhile");
    t = begin();
    in = open("open", base, "b", t);
    show("inside", in);
    er("set outside", set(k, "five", 5));
    HKEY x = make("new one outside", k, "s", NULL);
    er("set in it", set(x, "v", 1));
    shut(x);
    show("inside", in);
    shut(make("one inside", in, "z", t));
    shut(make("another outside", k, "u", NULL));
    er("set outside", set(k, "six", 6));
    show("inside", in);
    commit(t);
    show("outside", k);
    shut(in);
    shut(k);
    clean(t);
}
static void deleted(void) {
    puts("deleted keys");
    HKEY k = make(NULL, base, "d", NULL);
    set(k, "v", 1);
    shut(make(NULL, k, "s", NULL));
    HANDLE t = begin();
    HKEY in = open("open", base, "d", t);
    er("with something below", del("d", t));
    er("that", del("d\\s", t));
    er("now", del("d", t));
    show("the handle inside", in);
    look("inside", "d", t);
    look("outside", "d", NULL);
    commit(t);
    look("outside", "d", NULL);
    show("the old handle", k);
    er("set", set(k, "v", 3));
    shut(in);
    shut(k);
    clean(t);
    puts("and made again");
    k = make(NULL, base, "d", NULL);
    set(k, "v", 1);
    t = begin();
    in = open("open", base, "d", t);
    st("delete by the handle", ((Key)nt("NtDeleteKey"))(in));
    shut(in);
    in = make("make", base, "d", t);
    set(in, "new", 1);
    look("outside", "d", NULL);
    commit(t);
    look("outside", "d", NULL);
    show("the old handle", k);
    shut(in);
    shut(k);
    clean(t);
    puts("deleted, then rolled back");
    shut(make(NULL, base, "d", NULL));
    t = begin();
    in = open("open", base, "d", t);
    er("delete", del("d", t));
    show("the handle", in);
    back(t);
    show("the handle", in);
    look("outside", "d", NULL);
    shut(in);
    clean(t);
}

enum { NEW, OTHER, VALUE, ABOVE, DELETE_IT, DELETE_SUB, DEEPER, READ, ACTS };
static const char *names[] = {"make p\\new", "make p\\other", "a value of p", "a value above p", "delete p", "delete p\\s", "make p\\s\\x", "open p"};
static LONG act(int a, HANDLE t) {
    static const char *path[] = {"p\\new", "p\\other", "p", "", "p", "p\\s", "p\\s\\x", "p"};
    HKEY k = NULL;
    LONG e = 0;
    if (a == DELETE_IT)
        del("p\\s", t);
    if (a == DELETE_IT || a == DELETE_SUB)
        return del(path[a], t);
    if (a == NEW || a == OTHER || a == DEEPER)
        k = make(NULL, base, path[a], t);
    else
        k = open(NULL, base, path[a], t);
    if (!k)
        return -1;
    if (a == VALUE || a == ABOVE)
        e = set(k, "v", 1);
    shut(k);
    return e;
}
static void pairs(void) {
    puts("who wins: inside, then outside | in one, then in another");
    End end = (End)nt("NtCommitRegistryTransaction");
    for (int a = 0; a < ACTS; a++) {
        for (int b = 0; b < ACTS; b++) {
            shut(make(NULL, base, "p\\s", NULL));
            HANDLE t = begin(), u;
            act(a, t);
            LONG e = act(b, NULL);
            printf("  %s, %s: %ld %08lx |", names[a], names[b], e, end(t, 0));
            clean(t);
            shut(make(NULL, base, "p\\s", NULL));
            t = begin();
            u = begin();
            act(a, t);
            e = act(b, u);
            NTSTATUS one = end(t, 0), two = end(u, 0);
            printf(" %ld %08lx %08lx\n", e, one, two);
            CloseHandle(u);
            clean(t);
        }
    }
}

static void handles(void) {
    puts("which handle counts");
    shut(make(NULL, base, "e", NULL));
    HANDLE t = begin(), u = begin();
    HKEY in = open("open", base, "e", t), k = NULL;
    shut(make("below it, without a transaction", in, "n", NULL));
    look("outside", "e", NULL);
    look("inside", "e", t);
    er("open below it in another one", RegOpenKeyTransactedA(in, "n", 0, KEY_READ, &k, u, NULL));
    er("open below it in the same", RegOpenKeyTransactedA(in, "n", 0, KEY_READ, &k, t, NULL));
    shut(k);
    er("delete below it, without a transaction", RegDeleteKeyA(in, "n"));
    show("inside", in);
    shut(in);
    CloseHandle(u);
    puts("wrong handles");
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    er("an event", RegOpenKeyTransactedA(base, "e", 0, KEY_READ, &k, e, NULL));
    CloseHandle(e);
    er("a closed one", RegOpenKeyTransactedA(base, "e", 0, KEY_READ, &k, e, NULL));
    er("none", RegOpenKeyTransactedA(base, "e", 0, KEY_READ, &k, NULL, NULL));
    er("-1", RegOpenKeyTransactedA(base, "e", 0, KEY_READ, &k, INVALID_HANDLE_VALUE, NULL));
    puts("rights");
    for (int bit = 0; bit < 6; bit++) {
        DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &u, 0x1f003f & ~(1 << bit), FALSE, 0);
        k = NULL;
        LONG r = RegOpenKeyTransactedA(base, "e", 0, KEY_READ, &k, u, NULL);
        shut(k);
        CloseHandle(u);
        HANDLE one = begin();
        DuplicateHandle(GetCurrentProcess(), one, GetCurrentProcess(), &u, 0x1f003f & ~(1 << bit), FALSE, 0);
        NTSTATUS a = ((End)nt("NtRollbackRegistryTransaction"))(u, 0);
        CloseHandle(u);
        CloseHandle(one);
        one = begin();
        DuplicateHandle(GetCurrentProcess(), one, GetCurrentProcess(), &u, 0x1f003f & ~(1 << bit), FALSE, 0);
        printf("  without %x: open %ld, roll back %08lx, commit %08lx\n", 1 << bit, r, a, ((End)nt("NtCommitRegistryTransaction"))(u, 0));
        CloseHandle(u);
        CloseHandle(one);
    }
    clean(t);
}
static void others(void) {
    puts("other changes of a key");
    HKEY k = make(NULL, base, "f", NULL);
    HANDLE t = begin();
    HKEY in = open("open", base, "f", t), v = NULL;
    UNICODE_STRING n = {2, 4, L"g"};
    LONG64 when = 1;
    st("rename", ((Rename)nt("NtRenameKey"))(in, &n));
    st("time", ((Set)nt("NtSetInformationKey"))(in, 0, &when, 8));
    er("volatile", RegCreateKeyTransactedA(in, "v", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &v, NULL, t, NULL));
    shut(v);
    er("flush", RegFlushKey(in));
    commit(t);
    show("outside", k);
    shut(in);
    CloseHandle(t);

    puts("who watches it");
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    er("watch", RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, e, TRUE));
    t = begin();
    in = open("open", base, "f", t);
    er("set", set(in, "v", 1));
    printf("  told after it %d\n", WaitForSingleObject(e, 50) == 0);
    FILETIME a, b, c, d;
    RegQueryInfoKeyA(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &a);
    Sleep(40);
    er("set", set(in, "v", 2));
    RegQueryInfoKeyA(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &b);
    RegQueryInfoKeyA(in, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &c);
    commit(t);
    RegQueryInfoKeyA(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &d);
    printf("  told after the commit %d\n", WaitForSingleObject(e, 50) == 0);
    printf("  time outside %ld, inside %ld, after the commit %ld\n", CompareFileTime(&b, &a), CompareFileTime(&c, &a), CompareFileTime(&d, &a));
    CloseHandle(e);
    shut(in);
    CloseHandle(t);

    puts("closed without a commit");
    t = begin();
    in = open("open", base, "f", t);
    er("set", set(in, "v", 3));
    CloseHandle(t);
    show("inside", in);
    show("outside", k);
    shut(in);
    shut(k);
    RegDeleteTreeA(base, NULL);
}
static void objects(void) {
    puts("the objects");
    HANDLE t = begin(), u = NULL, v = NULL;
    printf("  signaled %d\n", WaitForSingleObject(t, 0) == 0);
    st("make with options", ((Make)nt("NtCreateRegistryTransaction"))(&u, 0x1f003f, NULL, 1));
    st("commit with flags", ((End)nt("NtCommitRegistryTransaction"))(t, 1));
    st("roll back with flags", ((End)nt("NtRollbackRegistryTransaction"))(t, 1));
    st("commit as one of the kernel", ((End)nt("NtCommitTransaction"))(t, 1));
    CloseHandle(t);
    u = CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
    commit(u);
    CloseHandle(u);
    WCHAR name[80];
    DWORD session = 0;
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES o;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    swprintf(name, 80, L"\\Sessions\\%lu\\BaseNamedObjects\\pdtest-tx", session);
    n.Buffer = name;
    n.Length = n.MaximumLength = (USHORT)(wcslen(name) * 2);
    InitializeObjectAttributes(&o, &n, OBJ_CASE_INSENSITIVE, NULL, NULL);
    t = u = NULL;
    st("with a name", ((Make)nt("NtCreateRegistryTransaction"))(&t, 0x1f003f, &o, 0));
    st("open it", ((Open)nt("NtOpenRegistryTransaction"))(&u, 0x1f003f, &o));
    st("the name again", ((Make)nt("NtCreateRegistryTransaction"))(&v, 0x1f003f, &o, 0));
    HKEY k = make("make a key in it", base, "g", t);
    set(k, "v", 1);
    shut(k);
    CloseHandle(t);
    commit(u);
    look("outside", "g", NULL);
    CloseHandle(u);
    st("open it when it is gone", ((Open)nt("NtOpenRegistryTransaction"))(&u, 0x1f003f, &o));
    RegDeleteTreeA(base, NULL);
}

int main(void) {
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    HKEY hive = NULL, top = HKEY_CURRENT_USER;
    GetTempPathW(MAX_PATH, dir);
    wcscat(dir, L"pdtest-tx");
    CreateDirectoryW(dir, NULL);
    swprintf(path, MAX_PATH, L"%s\\own.hiv", dir);
    if (RegLoadAppKeyW(path, &hive, KEY_ALL_ACCESS, 0, 0) == 0)
        top = hive;
    const char *name = hive ? "top" : "Software\\pdtest";
    if (RegCreateKeyExA(top, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &base, NULL))
        return 1;
    fresh(0);
    fresh(1);
    values();
    deleted();
    pairs();
    handles();
    others();
    objects();
    shut(base);
    er("delete all", RegDeleteTreeA(top, name));
    shut(hive);
    WIN32_FIND_DATAW d;
    swprintf(path, MAX_PATH, L"%s\\*", dir);
    HANDLE f = FindFirstFileW(path, &d);
    do {
        if (d.cFileName[0] == '.')
            continue;
        swprintf(path, MAX_PATH, L"%s\\%s", dir, d.cFileName);
        SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(path);
    } while (FindNextFileW(f, &d));
    FindClose(f);
    printf("  nothing is left: %d\n", RemoveDirectoryW(dir));
    return 0;
}
