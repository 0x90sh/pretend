#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE Root; USTR *Name; ULONG Attr; PVOID Sd, Qos; } OA;
static HANDLE log_file;
static CRITICAL_SECTION log_lock;
static __declspec(thread) int log_deep;
static ULONGLONG log_start;
static void out(const char *f, ...) {
    static char b[1 << 20];
    va_list a;
    EnterCriticalSection(&log_lock);
    int n = sprintf(b, "%6llu %5lu ", GetTickCount64() - log_start, GetCurrentThreadId());
    va_start(a, f);
    n += _vsnprintf(b + n, sizeof b - n - 2, f, a);
    va_end(a);
    b[n++] = '\n';
    DWORD w;
    WriteFile(log_file, b, n, &w, 0);
    LeaveCriticalSection(&log_lock);
}
static char *hex(const BYTE *p, SIZE_T n) {
    static __declspec(thread) char b[300000];
    SIZE_T o = 0;
    if (n > 60000) n = 60000;
    for (SIZE_T i = 0; i < n; i++) o += sprintf(b + o, "%02x%s", p[i], i % 4 == 3 ? " " : "");
    b[o] = 0;
    return b;
}
static void msg(const char *what, HANDLE port, ULONG flags, const BYTE *m) {
    if (!m) return;
    USHORT data = *(USHORT *)m, total = *(USHORT *)(m + 2), type = *(USHORT *)(m + 4);
    out("%s port %llx flags %lx type %x data %x total %x pid %llu tid %llu id %lx cb %lx view %llx: %s", what, (ULONGLONG)port, flags, type, data, total, *(ULONGLONG *)(m + 8), *(ULONGLONG *)(m + 16), *(ULONG *)(m + 24), *(ULONG *)(m + 28), *(ULONGLONG *)(m + 32), hex(m + 40, data));
}
static void attrs(const char *what, const BYTE *a, int recv) {
    if (!a) return;
    ULONG all = *(ULONG *)a, valid = *(ULONG *)(a + 4);
    const BYTE *p = a + 8;
    char b[4000];
    int n = sprintf(b, "%s attrs %lx valid %lx", what, all, valid);
    if (all & 0x80000000) { if (valid & 0x80000000) n += sprintf(b + n, " security[%lx %llx %llx]", *(ULONG *)p, *(ULONGLONG *)(p + 8), *(ULONGLONG *)(p + 16)); p += 0x18; }
    if (all & 0x40000000) {
        if (valid & 0x40000000) {
            n += sprintf(b + n, " view[%lx %llx %llx %llx]", *(ULONG *)p, *(ULONGLONG *)(p + 8), *(ULONGLONG *)(p + 16), *(ULONGLONG *)(p + 24));
            const BYTE *v = *(const BYTE **)(p + 16);
            SIZE_T s = *(SIZE_T *)(p + 24);
            if (v && !(*(ULONG *)p & 0x10000)) out("%s view data: %s", what, hex(v, s > 0x3000 ? 0x3000 : s));
        }
        p += 0x20;
    }
    if (all & 0x20000000) { if (valid & 0x20000000 || !recv) n += sprintf(b + n, " context[%llx %llx %lx %lx %lx]", *(ULONGLONG *)p, *(ULONGLONG *)(p + 8), *(ULONG *)(p + 16), *(ULONG *)(p + 20), *(ULONG *)(p + 24)); p += 0x20; }
    if (all & 0x10000000) { if (valid & 0x10000000) n += sprintf(b + n, " handle[%lx %llx %lx %lx]", *(ULONG *)p, *(ULONGLONG *)(p + 8), *(ULONG *)(p + 16), *(ULONG *)(p + 20)); p += 0x18; }
    if (all & 0x08000000) { if (valid & 0x08000000) n += sprintf(b + n, " token[%llx %llx %llx]", *(ULONGLONG *)p, *(ULONGLONG *)(p + 8), *(ULONGLONG *)(p + 16)); p += 0x18; }
    if (all & 0x04000000) { if (valid & 0x04000000) n += sprintf(b + n, " direct[%llx]", *(ULONGLONG *)p); p += 8; }
    if (all & 0x02000000) { if (valid & 0x02000000) n += sprintf(b + n, " work[%llx]", *(ULONGLONG *)p); p += 8; }
    out("%s", b);
}
typedef NTSTATUS(NTAPI *F)(ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG, ULONGLONG);
static F real[24];
static const char *names[] = {"NtAlpcSendWaitReceivePort", "NtAlpcConnectPort", "NtAlpcAcceptConnectPort", "NtAlpcCreatePort", "NtAlpcQueryInformation", "NtAlpcSetInformation",
    "NtAlpcOpenSenderProcess", "NtAlpcOpenSenderThread", "NtAlpcImpersonateClientOfPort", "NtAlpcQueryInformationMessage", "NtAlpcCancelMessage", "NtAlpcDisconnectPort",
    "NtAlpcCreatePortSection", "NtAlpcDeletePortSection", "NtAlpcCreateSectionView", "NtAlpcDeleteSectionView", "NtAlpcCreateResourceReserve", "NtAlpcDeleteResourceReserve",
    "NtAlpcCreateSecurityContext", "NtAlpcDeleteSecurityContext", "NtAlpcConnectPortEx", "NtAlpcImpersonateClientContainerOfPort", "NtAlpcRevokeSecurityContext"};
#define ARGS ULONGLONG a, ULONGLONG b, ULONGLONG c, ULONGLONG d, ULONGLONG e, ULONGLONG f, ULONGLONG g, ULONGLONG h, ULONGLONG i, ULONGLONG j, ULONGLONG k
#define PASS a, b, c, d, e, f, g, h, i, j, k
static NTSTATUS NTAPI h_send(ARGS) {
    if (!log_deep++) {
        msg("send", (HANDLE)a, (ULONG)b, (BYTE *)c);
        if (c) attrs("send", (BYTE *)d, 0);
    }
    NTSTATUS s = real[0](PASS);
    if (log_deep == 1) {
        if (e) {
            if (s >= 0 && s != 0x102) { msg("recv", (HANDLE)a, (ULONG)b, (BYTE *)e); attrs("recv", (BYTE *)g, 1); }
            else out("recv port %llx flags %lx status %lx", a, (ULONG)b, s);
        } else out("sent port %llx status %lx", a, s);
        if (c && d) attrs("after", (BYTE *)d, 0);
    }
    log_deep--;
    return s;
}
static NTSTATUS NTAPI h_connect(ARGS) {
    NTSTATUS s = real[1](PASS);
    USTR *u = (USTR *)b;
    out("connect %.*ls flags %lx port %llx status %lx, port attrs %s", u ? u->Length / 2 : 0, u ? u->Buffer : L"", (ULONG)e, a ? *(ULONGLONG *)a : 0, s, d ? hex((BYTE *)d, 0x48) : "-");
    if (g) msg("connect message", 0, 0, (BYTE *)g);
    if (g) attrs("connect out", (BYTE *)i, 0);
    return s;
}
static NTSTATUS NTAPI h_connect_ex(ARGS) {
    NTSTATUS s = real[20](PASS);
    OA *o = (OA *)b;
    out("connect ex %.*ls flags %lx port %llx status %lx, port attrs %s", o && o->Name ? o->Name->Length / 2 : 0, o && o->Name ? o->Name->Buffer : L"", (ULONG)e, a ? *(ULONGLONG *)a : 0, s, d ? hex((BYTE *)d, 0x48) : "-");
    return s;
}
static NTSTATUS NTAPI h_accept(ARGS) {
    msg("accept message", (HANDLE)b, (ULONG)c, (BYTE *)g);
    if (g) attrs("accept", (BYTE *)h, 0);
    char *p = e ? hex((BYTE *)e, 0x48) : "-";
    NTSTATUS s = real[2](PASS);
    out("accept port %llx new %llx flags %lx context %llx yes %d status %lx attrs %s", b, a ? *(ULONGLONG *)a : 0, (ULONG)c, f, (int)(i & 255), s, p);
    return s;
}
static NTSTATUS NTAPI h_create(ARGS) {
    NTSTATUS s = real[3](PASS);
    OA *o = (OA *)b;
    out("create port %llx %.*ls status %lx attrs %s", a ? *(ULONGLONG *)a : 0, o && o->Name ? o->Name->Length / 2 : 0, o && o->Name ? o->Name->Buffer : L"", s, c ? hex((BYTE *)c, 0x48) : "-");
    return s;
}
static NTSTATUS NTAPI h_query(ARGS) {
    NTSTATUS s = real[4](PASS);
    out("query port %llx class %lu size %lu status %lx: %s", a, (ULONG)b, (ULONG)d, s, c && s >= 0 ? hex((BYTE *)c, d > 64 ? 64 : d) : "");
    return s;
}
static NTSTATUS NTAPI h_set(ARGS) {
    out("set port %llx class %lu size %lu: %s", a, (ULONG)b, (ULONG)d, c ? hex((BYTE *)c, d) : "");
    NTSTATUS s = real[5](PASS);
    out("set status %lx", s);
    return s;
}
static NTSTATUS NTAPI h_query_message(ARGS) {
    NTSTATUS s = real[9](PASS);
    out("query message port %llx id %lx class %lu size %lu status %lx: %s", a, b ? *(ULONG *)(b + 24) : 0, (ULONG)c, (ULONG)e, s, d && s >= 0 ? hex((BYTE *)d, e > 64 ? 64 : e) : "");
    return s;
}
#define PLAIN(n) static NTSTATUS NTAPI h_##n(ARGS) { NTSTATUS s = real[n](PASS); out("%s(%llx, %llx, %llx, %llx, %llx, %llx) status %lx", names[n], a, b, c, d, e, f, s); return s; }
PLAIN(6) PLAIN(7) PLAIN(8) PLAIN(10) PLAIN(11) PLAIN(12) PLAIN(13) PLAIN(14) PLAIN(15) PLAIN(16) PLAIN(17) PLAIN(18) PLAIN(19) PLAIN(21) PLAIN(22)
static F hooks[] = {h_send, h_connect, h_accept, h_create, h_query, h_set, h_6, h_7, h_8, h_query_message, h_10, h_11, h_12, h_13, h_14, h_15, h_16, h_17, h_18, h_19, h_connect_ex, h_21, h_22};
static void log_alpc(const char *role) {
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    strcat(dir, "pd-com");
    CreateDirectoryA(dir, 0);
    sprintf(path, "%s\\%s-%lu.txt", dir, role, GetCurrentProcessId());
    log_file = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    InitializeCriticalSection(&log_lock);
    log_start = GetTickCount64();
    BYTE *room = VirtualAlloc(0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    for (int n = 0; n < sizeof hooks / sizeof *hooks; n++) {
        BYTE *p = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll"), names[n]);
        if (!p) continue;
        memcpy(room, p, 32);
        real[n] = (F)room;
        room += 32;
        DWORD old;
        VirtualProtect(p, 16, PAGE_EXECUTE_READWRITE, &old);
        p[0] = 0x48, p[1] = 0xb8;
        *(void **)(p + 2) = (void *)hooks[n];
        p[10] = 0xff, p[11] = 0xe0;
        VirtualProtect(p, 16, old, &old);
    }
}
