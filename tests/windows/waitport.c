// A waitable ALPC port (flag 0x40000): every message signals once, as with a semaphore, and a
// receive from an empty port returns at once. Without the flag it waits.
// libs: ntdll user32
#include <windows.h>
#include <stdio.h>
#include <winternl.h>
typedef struct {
    ULONG flags;
    SECURITY_QUALITY_OF_SERVICE qos;
    SIZE_T most, pool, section, view, total;
    ULONG dup, reserved;
} Attr;
typedef struct {
    USHORT data, all, type, info;
    HANDLE pid, tid;
    ULONG id;
    SIZE_T view;
    BYTE text[0x200];
} Letter;
typedef LONG(NTAPI *Create)(HANDLE *, OBJECT_ATTRIBUTES *, Attr *);
typedef LONG(NTAPI *Connect)(HANDLE *, UNICODE_STRING *, OBJECT_ATTRIBUTES *, Attr *, ULONG, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef LONG(NTAPI *Accept)(HANDLE *, HANDLE, ULONG, OBJECT_ATTRIBUTES *, Attr *, void *, void *, void *, BOOLEAN);
typedef LONG(NTAPI *Send)(HANDLE, ULONG, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
static Create create;
static Connect join;
static Accept take;
static Send send_wait;
static UNICODE_STRING name;
static HANDLE line, joined;
static DWORD WINAPI client(void *flags) {
    Attr a = {(ULONG)(ULONG_PTR)flags | 0x30000, {sizeof a.qos, SecurityImpersonation, 1, 0}, 0x200};
    joined = 0;
    LONG r = join(&line, &name, 0, &a, 0x20000, 0, 0, 0, 0, 0, 0);
    if (!r) joined = line;
    return r;
}
static LONG fetch(HANDLE h, Letter *l, int ms) {
    SIZE_T n = sizeof *l;
    LARGE_INTEGER t;
    t.QuadPart = ms * -10000ll;
    memset(l, 0, sizeof *l);
    return send_wait(h, 0, 0, 0, l, &n, 0, &t);
}
static void look(ULONG flag) {
    OBJECT_ATTRIBUTES o;
    InitializeObjectAttributes(&o, &name, 0, 0, 0);
    Attr a = {flag | 0x30000, {sizeof a.qos, SecurityImpersonation, 1, 0}, 0x200};
    HANDLE server = 0, talk = 0;
    Letter l, m = {0};
    printf("flag %lx: %lx\n", flag, create(&server, &o, &a));
    if (flag) printf("  empty: wait %lx\n", WaitForSingleObject(server, 0));
    printf("  nothing to take: %lx\n", fetch(server, &l, 20));
    HANDLE t = CreateThread(0, 0, client, (void *)(ULONG_PTR)flag, 0, 0);
    LONG r = 0;
    if (flag) r = WaitForSingleObject(server, 2000), printf("  somebody comes: wait %lx, still %lx\n", r, WaitForSingleObject(server, 0));
    r = fetch(server, &l, 2000);
    printf("  taken: %lx type %d\n", r, l.type & 0xff);
    if (flag) printf("  empty again: wait %lx\n", WaitForSingleObject(server, 0));
    r = take(&talk, server, 0, 0, &a, 0, &l, 0, TRUE);
    WaitForSingleObject(t, 2000);
    printf("  accepted: %lx, line %d\n", r, joined != 0);
    if (flag) printf("  the line: wait %lx\n", WaitForSingleObject(line, 0));
    printf("  nothing for the client: %lx\n", fetch(line, &l, 20));
    m.data = 4, m.all = (USHORT)(FIELD_OFFSET(Letter, text) + 4), m.text[0] = 'x';
    r = send_wait(talk, 0x10000, &m, 0, 0, 0, 0, 0);
    printf("  sent: %lx", r);
    if (flag) printf(", wait %lx", WaitForSingleObject(line, 1000));
    r = fetch(line, &l, 1000);
    printf(", taken %lx %c", r, l.text[0]);
    if (flag) printf(", wait %lx", WaitForSingleObject(line, 0));
    printf("\n");
    if (flag) {
        for (int i = 0; i < 3; i++) send_wait(talk, 0x10000, &m, 0, 0, 0, 0, 0);
        printf("  three:");
        for (int i = 0; i < 4; i++) printf(" %lx", WaitForSingleObject(line, 0));
        printf(", taken");
        for (int i = 0; i < 4; i++) printf(" %lx", fetch(line, &l, 20));
        for (int i = 0; i < 3; i++) send_wait(talk, 0x10000, &m, 0, 0, 0, 0, 0);
        printf("\n  three, taken first:");
        for (int i = 0; i < 4; i++) printf(" %lx", fetch(line, &l, 20));
        printf(", wait");
        for (int i = 0; i < 4; i++) printf(" %lx", WaitForSingleObject(line, 0));
        for (int i = 0; i < 2; i++) send_wait(talk, 0x10000, &m, 0, 0, 0, 0, 0);
        printf("\n  two, one taken:");
        printf(" %lx, wait", fetch(line, &l, 20));
        for (int i = 0; i < 3; i++) printf(" %lx", WaitForSingleObject(line, 0));
        printf(", taken %lx", fetch(line, &l, 20));
        printf(" %lx\n", fetch(line, &l, 20));
    }
    CloseHandle(talk), CloseHandle(server), CloseHandle(line);
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    HMODULE nt = GetModuleHandleA("ntdll");
    create = (Create)GetProcAddress(nt, "NtAlpcCreatePort"), join = (Connect)GetProcAddress(nt, "NtAlpcConnectPort");
    take = (Accept)GetProcAddress(nt, "NtAlpcAcceptConnectPort"), send_wait = (Send)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    WCHAR text[80];
    wsprintfW(text, L"\\RPC Control\\pd-waitport-%u", GetCurrentProcessId());
    RtlInitUnicodeString(&name, text);
    look(0x40000);
    look(0);
    return 0;
}
