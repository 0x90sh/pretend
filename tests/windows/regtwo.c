// libs: advapi32
#include <stdio.h>
#include <windows.h>
typedef LONG NTSTATUS;
typedef struct {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
} US;
typedef struct {
    ULONG Length;
    HANDLE Root;
    US *Name;
    ULONG Attributes;
    void *Sd, *Qos;
} OA;
typedef struct {
    union {
        NTSTATUS Status;
        void *P;
    };
    ULONG_PTR Information;
} IOSB;
typedef NTSTATUS(NTAPI *F)(HANDLE, ULONG, OA *, HANDLE, void *, void *, IOSB *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
static F multi;
static HANDLE e, done;
static IOSB io;

static void set(HKEY k, DWORD v) { RegSetValueExA(k, "v", 0, REG_DWORD, (BYTE *)&v, 4); }
static int fired(void) { return WaitForSingleObject(e, 50) == 0; }
static HKEY make(const char *p) {
    HKEY k = 0;
    RegCreateKeyA(HKEY_CURRENT_USER, p, &k);
    return k;
}
static NTSTATUS go(HKEY k, ULONG n, HKEY other, const wchar_t *name, BOOLEAN tree) {
    US u = {(USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2), (PWSTR)name};
    OA o = {sizeof o, other, &u, 0x40, 0, 0};
    io.Status = 0x77;
    return multi(k, n, &o, e, 0, 0, &io, 5, tree, 0, 0, 1);
}
static void there(void) {
    SetEvent(done);
    ExitThread(7);
}
static DWORD WINAPI waits(void *p) {
    WaitForSingleObject(e, INFINITE);
    return 1;
}
int main(void) {
    multi = (F)GetProcAddress(GetModuleHandleA("ntdll"), "NtNotifyChangeMultipleKeys");
    HKEY a = make("Software\\pdtest\\a"), b = make("Software\\Classes\\pdtest.two"), c = make("Software\\Classes\\pdtest.two\\sub"), root;
    RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes", 0, KEY_READ, &root);
    e = CreateEventA(0, 0, 0, 0), done = CreateEventA(0, 0, 0, 0);
    printf("second: %lx", go(a, 1, root, L"pdtest.two", 0));
    printf(" %d", fired());
    set(b, 1);
    printf(" %d %lx\n", fired(), io.Status);
    set(a, 1);
    printf("late: %lx", go(a, 1, root, L"pdtest.two", 0));
    printf(" %d %lx\n", fired(), io.Status);
    a = make("Software\\pdtest\\a");
    printf("below: %lx", go(a, 1, root, L"pdtest.two", 0));
    set(c, 1);
    printf(" %d\n", fired());
    a = make("Software\\pdtest\\a");
    printf("tree: %lx", go(a, 1, root, L"pdtest.two", 1));
    set(c, 2);
    printf(" %d\n", fired());
    a = make("Software\\pdtest\\a");
    printf("none: %lx, two: %lx, same hive: %lx\n", go(a, 1, root, L"pdtest.none", 0), go(a, 2, root, L"pdtest.two", 0), go(a, 1, a, L"", 0));
    RegCloseKey(b), RegCloseKey(c);
    printf("gone: %lx", go(a, 1, root, L"pdtest.two", 0));
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\pdtest.two");
    printf(" %d %lx\n", fired(), io.Status);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\pdtest");

    HANDLE t = CreateThread(0, 0, waits, 0, 0, 0);
    Sleep(60);
    CONTEXT x = {.ContextFlags = CONTEXT_CONTROL};
    SuspendThread(t);
    GetThreadContext(t, &x);
#ifdef _WIN64
    x.Rip = (DWORD64)there, x.Rsp = (x.Rsp & ~15ull) - 0x208;
#else
    x.Eip = (DWORD)there, x.Esp = (x.Esp & ~15u) - 0x204;
#endif
    printf("new place: %d", SetThreadContext(t, &x));
    ResumeThread(t);
    printf(" at once %lx", WaitForSingleObject(done, 100));
    SetEvent(e);
    printf(" after the wait %lx\n", WaitForSingleObject(t, 2000));
    return 0;
}
