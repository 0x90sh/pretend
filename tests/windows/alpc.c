// libs: ntdll advapi32
// Two processes that talk over an ALPC port: connecting, requests with and without waiting, long
// messages, passed handles, the identity of the client, and disconnects.
#include <windows.h>
#include <stdio.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE Root; USTR *Name; ULONG Attr; PVOID Sd, Qos; } OA;
typedef struct { USHORT Data, Total, Type, Info; HANDLE Pid, Tid; ULONG Id; SIZE_T View; } HEAD;
typedef struct { ULONG Flags; SECURITY_QUALITY_OF_SERVICE Qos; SIZE_T Most, Bandwidth, Pool, Section, View, Total; ULONG Dup; ULONG Pad; } PORT;
typedef struct { ULONG All, Valid; } ATTRS;
typedef struct { ULONG Flags; HANDLE Section; void *Base; SIZE_T Size; } VIEW;
typedef struct { void *Port, *Message; ULONG Seq, Id, Callback; } CONTEXTS;
typedef struct { ULONG Flags; HANDLE Handle; ULONG Kind, Access; } HANDLES;
typedef struct { LUID Token, Logon, Modified; } TOKENS;
#define A_VIEW 0x40000000
#define A_CONTEXT 0x20000000
#define A_HANDLE 0x10000000
#define A_TOKEN 0x08000000
#define SYNC 0x20000
#define RELEASE 0x10000

NTSTATUS NTAPI NtAlpcCreatePort(HANDLE *, OA *, PORT *);
NTSTATUS NTAPI NtAlpcConnectPort(HANDLE *, USTR *, OA *, PORT *, ULONG, PSID, HEAD *, SIZE_T *, ATTRS *, ATTRS *, LARGE_INTEGER *);
NTSTATUS NTAPI NtAlpcAcceptConnectPort(HANDLE *, HANDLE, ULONG, OA *, PORT *, void *, HEAD *, ATTRS *, BOOLEAN);
NTSTATUS NTAPI NtAlpcSendWaitReceivePort(HANDLE, ULONG, HEAD *, ATTRS *, HEAD *, SIZE_T *, ATTRS *, LARGE_INTEGER *);
NTSTATUS NTAPI NtAlpcDisconnectPort(HANDLE, ULONG);
NTSTATUS NTAPI NtAlpcSetInformation(HANDLE, ULONG, void *, ULONG);
NTSTATUS NTAPI NtAlpcQueryInformationMessage(HANDLE, HEAD *, ULONG, void *, ULONG, ULONG *);
NTSTATUS NTAPI NtAlpcImpersonateClientOfPort(HANDLE, HEAD *, void *);
NTSTATUS NTAPI NtAlpcOpenSenderProcess(HANDLE *, HANDLE, HEAD *, ULONG, ACCESS_MASK, OA *);
NTSTATUS NTAPI NtAlpcOpenSenderThread(HANDLE *, HANDLE, HEAD *, ULONG, ACCESS_MASK, OA *);
NTSTATUS NTAPI NtAlpcCancelMessage(HANDLE, ULONG, CONTEXTS *);
NTSTATUS NTAPI NtAlpcCreatePortSection(HANDLE, ULONG, HANDLE, SIZE_T, HANDLE *, SIZE_T *);
NTSTATUS NTAPI NtAlpcCreateSectionView(HANDLE, ULONG, VIEW *);
NTSTATUS NTAPI AlpcInitializeMessageAttribute(ULONG, ATTRS *, SIZE_T, SIZE_T *);
void *NTAPI AlpcGetMessageAttribute(ATTRS *, ULONG);
NTSTATUS NTAPI NtClose(HANDLE);

typedef struct { HEAD h; char text[400]; } NOTE;
typedef union { ATTRS a; char room[400]; } ROOM;

static const char *who;
static HANDLE turn[2];
static ULONG me, other;
static void pass(int to) { SetEvent(turn[to]); }
static void await(int mine) { if (WaitForSingleObject(turn[mine], 20000)) printf("%s: nobody comes\n", who); }

static LARGE_INTEGER *in_ms(int ms) {
    static LARGE_INTEGER t;
    t.QuadPart = -10000LL * ms;
    return &t;
}
static void answer(NOTE *m, const char *s) {
    strcpy(m->text, s);
    m->h.Data = (USHORT)strlen(s) + 1;
    m->h.Total = m->h.Data + sizeof(HEAD);
}
static void put(NOTE *m, const char *s) {
    memset(m, 0, sizeof *m);
    answer(m, s);
}
static ATTRS *room(ROOM *r, ULONG which) {
    SIZE_T n;
    memset(r, 0, sizeof *r);
    AlpcInitializeMessageAttribute(which, &r->a, sizeof *r, &n);
    return &r->a;
}
static void show(HANDLE port, const char *what, NTSTATUS s, NOTE *m, SIZE_T size, ATTRS *a) {
    printf("%s: %s %lx", who, what, s);
    if (s < 0 || s == 0x102) { printf("\n"); return; }
    ULONG pid = (ULONG)(ULONG_PTR)m->h.Pid;
    printf(" type %x data %u, %d more, %d in all, from %s", m->h.Type, m->h.Data, m->h.Total - m->h.Data - (int)sizeof(HEAD), (int)(size - m->h.Total),
           pid == me ? "me" : pid == other ? "the other" : pid ? "somebody" : "nobody");
    if (m->h.Data && (m->h.Type & 0xff) != 5) printf(" '%.*s'", m->h.Data, m->text);
    if (a) {
        printf(" valid %lx", a->Valid);
        if (a->Valid & A_CONTEXT) {
            CONTEXTS *c = AlpcGetMessageAttribute(a, A_CONTEXT);
            if (c->Port == port) printf(" context of the port");
            else printf(" context %x", (int)(ULONG_PTR)c->Port);
            printf(" %x nr %lu id %d", (int)(ULONG_PTR)c->Message, c->Seq, c->Id == m->h.Id);
        }
    }
    printf("\n");
}
static NTSTATUS get(HANDLE port, NOTE *m, ROOM *r, ULONG which, int ms, const char *what) {
    SIZE_T n = sizeof *m;
    memset(m, 0, sizeof *m);
    NTSTATUS s = NtAlpcSendWaitReceivePort(port, 0, 0, 0, &m->h, &n, which ? room(r, which) : 0, in_ms(ms));
    show(port, what, s, m, n, which ? &r->a : 0);
    return s;
}
static NTSTATUS reply(HANDLE port, NOTE *m, const char *s, ATTRS *a) {
    answer(m, s);
    return NtAlpcSendWaitReceivePort(port, RELEASE, &m->h, a, 0, 0, 0, 0);
}
static PORT how(void) {
    PORT p = {0};
    p.Flags = 0x10000 | 0x20000 | 0x80000;
    p.Qos.Length = sizeof p.Qos;
    p.Qos.ImpersonationLevel = SecurityImpersonation;
    p.Qos.EffectiveOnly = 1;
    p.Most = 0x1000;
    p.Section = p.View = p.Total = 0x100000;
    p.Pool = 0x100000;
    p.Dup = 0xffffffff;
    return p;
}

static void who_asks(HANDLE door, HANDLE line, NOTE *m, ROOM *r) {
    HANDLE h, t = 0;
    OA o = {sizeof o};
    printf("server: act as it %lx", NtAlpcImpersonateClientOfPort(line, &m->h, 0));
    printf(" token %d", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t));
    TOKEN_STATISTICS ts = {0};
    DWORD len;
    GetTokenInformation(t, TokenStatistics, &ts, sizeof ts, &len);
    TOKENS *from = AlpcGetMessageAttribute(&r->a, A_TOKEN);
    printf(" kind %d level %d, logon %d\n", ts.TokenType, ts.ImpersonationLevel, (r->a.Valid & A_TOKEN) && !memcmp(&ts.AuthenticationId, &from->Logon, 8));
    CloseHandle(t);
    RevertToSelf();
    for (int i = 1; i < 4; i++) {
        BYTE b[200] = {0};
        BOOL nobody = FALSE;
        NTSTATUS e = NtAlpcImpersonateClientOfPort(line, &m->h, (void *)(ULONG_PTR)i);
        if (!e && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) {
            GetTokenInformation(t, TokenUser, b, sizeof b, &len);
            nobody = IsWellKnownSid(((TOKEN_USER *)b)->User.Sid, WinAnonymousSid);
            GetTokenInformation(t, TokenStatistics, &ts, sizeof ts, &len);
            CloseHandle(t);
        }
        RevertToSelf();
        printf("server: act as it with %d: %lx level %d nobody %d\n", i, e, ts.ImpersonationLevel, nobody);
    }
    NTSTATUS s = NtAlpcOpenSenderProcess(&h, door, &m->h, 0, PROCESS_QUERY_LIMITED_INFORMATION, &o);
    printf("server: its process %lx %d\n", s, s ? 0 : GetProcessId(h) == other);
    s = NtAlpcOpenSenderThread(&h, door, &m->h, 0, THREAD_QUERY_LIMITED_INFORMATION, &o);
    printf("server: its thread %lx %d\n", s, s ? 0 : GetThreadId(h) == (DWORD)(ULONG_PTR)m->h.Tid);
    BYTE sid[100], user[200];
    ULONG need = 0;
    s = NtAlpcQueryInformationMessage(door, &m->h, 0, sid, sizeof sid, &need);
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    GetTokenInformation(t, TokenUser, user, sizeof user, &len);
    printf("server: its user %lx %d\n", s, !s && EqualSid(sid, ((TOKEN_USER *)user)->User.Sid));
}
static void long_ones(HANDLE door, HANDLE line) {
    NOTE m;
    ROOM r, q;
    get(door, &m, &r, A_VIEW | A_CONTEXT, 20000, "long");
    VIEW *v = AlpcGetMessageAttribute(&r.a, A_VIEW), *w;
    if (r.a.Valid & A_VIEW) {
        printf("server: view flags %lx size %x '%.5s' '%.5s'\n", v->Flags, (int)v->Size, (char *)v->Base, (char *)v->Base + 0x4ffb);
        room(&q, A_VIEW);
        w = AlpcGetMessageAttribute(&q.a, A_VIEW);
        w->Flags = 0x10000;
        q.a.Valid = A_VIEW;
        printf("server: give it back %lx\n", reply(door, &m, "read", &q.a));
        printf("server: gone %d\n", IsBadReadPtr(v->Base, 1));
    }
    get(door, &m, &r, A_CONTEXT, 20000, "long answer");
    HANDLE sect = 0;
    SIZE_T real = 0;
    NTSTATUS s = NtAlpcCreatePortSection(line, 0, 0, 0x5000, &sect, &real);
    printf("server: section %lx %x\n", s, (int)real);
    room(&q, A_VIEW);
    w = AlpcGetMessageAttribute(&q.a, A_VIEW);
    w->Section = sect;
    w->Size = 0x5000;
    s = NtAlpcCreateSectionView(line, 0, w);
    printf("server: view %lx %d %x\n", s, w->Base != 0, (int)w->Size);
    if (s) return;
    memset(w->Base, 'z', 0x5000);
    void *base = w->Base;
    w->Flags |= 0x20000;
    q.a.Valid = A_VIEW;
    printf("server: long back %lx\n", reply(line, &m, "here", &q.a));
    printf("server: still mine %d\n", !IsBadReadPtr(base, 1));
}
static void server(USTR *name) {
    HANDLE door, line = 0, line2 = 0, h;
    NOTE m, k;
    ROOM r;
    OA o = {sizeof o, 0, name, 0x40};
    PORT p = how();
    printf("server: create %lx\n", NtAlpcCreatePort(&door, &o, &p));
    printf("server: once more %lx\n", NtAlpcCreatePort(&h, &o, &p));
    get(door, &m, &r, 0, 0, "nobody there yet");
    pass(1);

    get(door, &m, &r, A_CONTEXT | A_TOKEN, 20000, "knock");
    answer(&m, "come in");
    NTSTATUS s = NtAlpcAcceptConnectPort(&line, door, 0, 0, &p, (void *)0x1234, &m.h, 0, 1);
    printf("server: accept %lx %d\n", s, line != 0);

    SIZE_T n;
    WaitForSingleObject(turn[0], 20000);
    for (int i = 0; i < 2; i++) {
        n = i ? 8 : sizeof(HEAD) + 4;
        memset(&k, 0, sizeof k);
        s = NtAlpcSendWaitReceivePort(door, 0, 0, 0, &k.h, &n, 0, in_ms(20000));
        printf("server: little room %lx, needs %d, type %x\n", s, (int)n - (int)sizeof(HEAD), k.h.Type);
    }
    get(door, &m, &r, A_CONTEXT, 20000, "question");
    printf("server: answer %lx\n", reply(door, &m, "seven", 0));
    printf("server: answer again %lx\n", reply(door, &m, "eight", 0));

    get(door, &m, &r, A_CONTEXT, 20000, "first");
    get(line, &k, &r, A_CONTEXT, 100, "at the line");
    if (!k.h.Type) get(door, &k, &r, A_CONTEXT, 20000, "second");
    printf("server: answer two %lx\n", reply(line, &k, "two", 0));
    answer(&m, "one");
    n = sizeof k;
    s = NtAlpcSendWaitReceivePort(door, RELEASE, &m.h, 0, &k.h, &n, room(&r, A_CONTEXT), in_ms(20000));
    show(door, "answer one and wait", s, &k, n, &r.a);
    printf("server: answer a word %lx\n", reply(door, &k, "oh", 0));

    put(&m, "news");
    printf("server: news %lx\n", NtAlpcSendWaitReceivePort(line, RELEASE, &m.h, 0, 0, 0, 0, 0));
    put(&m, "to myself");
    printf("server: at the door %lx\n", NtAlpcSendWaitReceivePort(door, RELEASE, &m.h, 0, 0, 0, 0, 0));
    get(door, &m, &r, A_CONTEXT, 20000, "from myself");
    pass(1);

    get(door, &m, &r, A_CONTEXT | A_TOKEN, 20000, "who");
    who_asks(door, line, &m, &r);
    reply(door, &m, "you", 0);
    long_ones(door, line);

    get(door, &m, &r, A_HANDLE | A_CONTEXT, 20000, "handle");
    if (r.a.Valid & A_HANDLE) {
        HANDLES *x = AlpcGetMessageAttribute(&r.a, A_HANDLE);
        printf("server: flags %lx kind %lx access %lx set %d\n", x->Flags, x->Kind, x->Access, SetEvent(x->Handle));
        CloseHandle(x->Handle);
    }
    reply(door, &m, "set", 0);

    for (int i = 0; i < 2; i++) {
        get(door, &m, &r, A_CONTEXT, 20000, "knock");
        printf("server: refuse %lx\n", NtAlpcAcceptConnectPort(&line2, door, 0, 0, &p, 0, &m.h, 0, 0));
        pass(1);
    }
    await(0);
    get(door, &m, &r, A_CONTEXT, 20000, "knock");
    answer(&m, "fine");
    printf("server: accept %lx\n", NtAlpcAcceptConnectPort(&line2, door, 0, 0, &p, (void *)0x99, &m.h, 0, 1));
    get(door, &m, &r, A_CONTEXT, 20000, "a question");
    printf("server: put away %lx\n", NtAlpcSendWaitReceivePort(door, RELEASE, &m.h, 0, 0, 0, 0, 0));
    pass(1);
    get(door, &m, &r, A_CONTEXT, 20000, "it leaves");
    get(door, &m, &r, A_CONTEXT, 100, "and then");
    printf("server: close the line %lx\n", NtClose(line2));
    pass(1);

    get(door, &m, &r, A_CONTEXT, 20000, "never mind");
    pass(1);
    get(door, &k, &r, A_CONTEXT, 100, "taken back");
    printf("server: answer %lx\n", reply(door, &m, "too late", 0));
    pass(1);

    for (int i = 0; i < 2; i++) {
        get(door, &m, &r, A_CONTEXT, 20000, "knock");
        printf("server: accept %lx\n", NtAlpcAcceptConnectPort(&line2, door, 0, 0, &p, (void *)0x77, &m.h, 0, 1));
        get(door, &m, &r, A_CONTEXT, 20000, "question");
        printf("server: close the line %lx\n", NtClose(line2));
        printf("server: answer %lx\n", reply(door, &m, "nobody", 0));
        get(door, &m, &r, A_CONTEXT, 100, "what comes");
        pass(1);
    }

    get(door, &m, &r, A_CONTEXT, 20000, "last question");
    printf("server: hang up %lx\n", NtAlpcDisconnectPort(line, 0));
    printf("server: answer %lx\n", reply(door, &m, "nobody", 0));
    get(door, &m, &r, A_CONTEXT, 100, "what comes");
    pass(1);
    await(0);
    printf("server: close the line %lx\n", NtClose(line));
    pass(1);
    get(door, &m, &r, A_CONTEXT, 20000, "knock");
    printf("server: accept %lx\n", NtAlpcAcceptConnectPort(&line2, door, 0, 0, &p, (void *)0x66, &m.h, 0, 1));
    printf("server: close the door %lx\n", NtClose(door));
    pass(1);
    await(0);
    get(line2, &m, &r, A_CONTEXT, 100, "at the line");
}

static NTSTATUS ask(HANDLE port, const char *s, ATTRS *out, ROOM *r, ULONG which, NOTE *k, const char *what) {
    NOTE m;
    SIZE_T n = sizeof *k;
    put(&m, s);
    memset(k, 0, sizeof *k);
    NTSTATUS e = NtAlpcSendWaitReceivePort(port, SYNC, &m.h, out, &k->h, &n, which ? room(r, which) : 0, in_ms(20000));
    show(port, what, e, k, n, which ? &r->a : 0);
    return e;
}
static ATTRS *mark(ROOM *r, int n) {
    room(r, A_CONTEXT);
    r->a.Valid = A_CONTEXT;
    ((CONTEXTS *)AlpcGetMessageAttribute(&r->a, A_CONTEXT))->Message = (void *)(ULONG_PTR)n;
    return &r->a;
}
static void with_things(HANDLE port) {
    NOTE k;
    ROOM r, q;
    HANDLE sect = 0;
    SIZE_T real = 0;
    NTSTATUS s = NtAlpcCreatePortSection(port, 0, 0, 0x5000, &sect, &real);
    printf("client: section %lx %x\n", s, (int)real);
    room(&q, A_VIEW);
    VIEW *v = AlpcGetMessageAttribute(&q.a, A_VIEW);
    v->Section = sect;
    v->Size = 0x5000;
    s = NtAlpcCreateSectionView(port, 0, v);
    printf("client: view %lx %d %x\n", s, v->Base != 0, (int)v->Size);
    if (s) return;
    memset(v->Base, 'v', 0x5000);
    char *base = v->Base;
    q.a.Valid = A_VIEW;
    ask(port, "see there", &q.a, &r, A_VIEW, &k, "answer");
    printf("client: mine %d\n", !IsBadReadPtr(base, 1));
    ask(port, "say much", 0, &r, A_VIEW, &k, "answer");
    v = AlpcGetMessageAttribute(&r.a, A_VIEW);
    if (r.a.Valid & A_VIEW) {
        printf("client: view flags %lx size %x '%.5s'\n", v->Flags, (int)v->Size, (char *)v->Base);
        v->Flags = 0x10000;
        base = v->Base;
        printf("client: give it back %lx", NtAlpcSendWaitReceivePort(port, RELEASE, &k.h, &r.a, 0, 0, 0, 0));
        printf(" gone %d\n", IsBadReadPtr(base, 1));
    }
    HANDLE e = CreateEventA(0, 1, 0, 0);
    room(&q, A_HANDLE);
    HANDLES *x = AlpcGetMessageAttribute(&q.a, A_HANDLE);
    x->Flags = 0x10000;
    x->Handle = e;
    q.a.Valid = A_HANDLE;
    ask(port, "take this", &q.a, &r, 0, &k, "answer");
    printf("client: is set %lx\n", WaitForSingleObject(e, 0));
}
static void client(USTR *name) {
    HANDLE port = 0, port2 = 0, iocp;
    NOTE m, k;
    ROOM r, q;
    PORT p = how();
    SIZE_T n = sizeof m;
    USTR none = {48, 48, L"\\RPC Control\\pd-not-there"};
    printf("client: nothing there %lx\n", NtAlpcConnectPort(&port, &none, 0, &p, SYNC, 0, 0, 0, 0, 0, in_ms(5000)));
    put(&m, "may I");
    NTSTATUS s = NtAlpcConnectPort(&port, name, 0, &p, SYNC, 0, &m.h, &n, 0, 0, in_ms(20000));
    show(port, "connect", s, &m, n, 0);
    printf("client: ask and wait without room for the answer %lx\n", NtAlpcSendWaitReceivePort(port, SYNC, &m.h, 0, 0, 0, 0, in_ms(1000)));
    printf("client: wait without a question %lx\n", NtAlpcSendWaitReceivePort(port, SYNC, 0, 0, &m.h, &n, 0, in_ms(1000)));

    pass(0);
    ask(port, "how many", mark(&q, 0x77), &r, A_CONTEXT, &k, "answer");
    CONTEXTS *c = AlpcGetMessageAttribute(&q.a, A_CONTEXT);
    printf("client: mark afterwards %x nr %lu id %d\n", (int)(ULONG_PTR)c->Message, c->Seq, c->Id == k.h.Id);

    put(&m, "a");
    s = NtAlpcSendWaitReceivePort(port, 0, &m.h, mark(&q, 0x11), 0, 0, 0, 0);
    printf("client: ask a %lx, number %d\n", s, m.h.Id != 0);
    put(&m, "b");
    s = NtAlpcSendWaitReceivePort(port, 0, &m.h, mark(&q, 0x22), 0, 0, 0, 0);
    printf("client: ask b %lx\n", s);
    iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    struct { ULONG_PTR key; HANDLE port; } bell = {0x55, iocp};
    printf("client: bell %lx\n", NtAlpcSetInformation(port, 2, &bell, sizeof bell));
    for (int i = 0; i < 2; i++) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = 0;
        BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 20000);
        printf("client: bell rings %d key %x\n", ok, (int)key);
        get(port, &m, &r, A_CONTEXT, 0, "an answer");
    }
    get(port, &m, &r, A_CONTEXT, 0, "no more");
    put(&m, "by the way");
    printf("client: a word %lx\n", NtAlpcSendWaitReceivePort(port, RELEASE, &m.h, 0, 0, 0, 0, 0));
    await(1);
    get(port, &m, &r, A_CONTEXT, 20000, "news");

    ask(port, "who am I", 0, &r, 0, &k, "answer");
    with_things(port);

    s = NtAlpcConnectPort(&port2, name, 0, &p, SYNC, 0, 0, 0, 0, 0, in_ms(20000));
    await(1);
    printf("client: sent away %lx\n", s);
    s = NtAlpcConnectPort(&port2, name, 0, &p, 0, 0, 0, 0, 0, 0, 0);
    await(1);
    printf("client: knock %lx\n", s);
    if (!s) {
        get(port2, &m, &r, A_CONTEXT, 20000, "sent away");
        put(&m, "still");
        printf("client: ask all the same %lx\n", NtAlpcSendWaitReceivePort(port2, 0, &m.h, 0, 0, 0, 0, 0));
        NtClose(port2);
    }
    put(&m, "me too");
    s = NtAlpcConnectPort(&port2, name, 0, &p, 0, 0, &m.h, 0, 0, 0, 0);
    printf("client: knock %lx\n", s);
    put(&k, "early");
    printf("client: ask too early %lx\n", NtAlpcSendWaitReceivePort(port2, 0, &k.h, 0, 0, 0, 0, 0));
    pass(0);
    get(port2, &m, &r, A_CONTEXT, 20000, "let in");
    put(&m, "bye");
    printf("client: ask %lx\n", NtAlpcSendWaitReceivePort(port2, 0, &m.h, 0, 0, 0, 0, 0));
    await(1);
    get(port2, &m, &r, A_CONTEXT, 100, "an answer");
    printf("client: close %lx\n", NtClose(port2));
    await(1);

    put(&m, "hm");
    s = NtAlpcSendWaitReceivePort(port, 0, &m.h, mark(&q, 0x33), 0, 0, 0, 0);
    await(1);
    printf("client: ask %lx, take it back %lx\n", s, NtAlpcCancelMessage(port, 0, AlpcGetMessageAttribute(&q.a, A_CONTEXT)));
    await(1);
    get(port, &m, &r, A_CONTEXT, 100, "and then");

    for (int i = 0; i < 2; i++) {
        s = NtAlpcConnectPort(&port2, name, 0, &p, SYNC, 0, 0, 0, 0, 0, in_ms(20000));
        printf("client: knock %lx\n", s);
        if (i) {
            put(&m, "and now");
            printf("client: ask %lx\n", NtAlpcSendWaitReceivePort(port2, 0, &m.h, mark(&q, 0x44), 0, 0, 0, 0));
        } else ask(port2, "and now", 0, &r, A_CONTEXT, &k, "no answer");
        await(1);
        get(port2, &m, &r, A_CONTEXT, 100, "what comes");
        get(port2, &m, &r, A_CONTEXT, 100, "and then");
        put(&m, "hello");
        printf("client: ask %lx\n", NtAlpcSendWaitReceivePort(port2, 0, &m.h, 0, 0, 0, 0, 0));
        printf("client: close %lx\n", NtClose(port2));
    }

    ask(port, "are you there", 0, &r, A_CONTEXT, &k, "no answer");
    await(1);
    put(&m, "hello");
    printf("client: ask %lx\n", NtAlpcSendWaitReceivePort(port, 0, &m.h, 0, 0, 0, 0, 0));
    get(port, &m, &r, A_CONTEXT, 100, "what comes");
    get(port, &m, &r, A_CONTEXT, 100, "and then");
    pass(0);
    await(1);
    get(port, &m, &r, A_CONTEXT, 100, "what comes later");
    printf("client: close %lx\n", NtClose(port));
    s = NtAlpcConnectPort(&port2, name, 0, &p, SYNC, 0, 0, 0, 0, 0, in_ms(5000));
    printf("client: knock %lx\n", s);
    await(1);
    put(&m, "hello");
    printf("client: ask %lx\n", NtAlpcSendWaitReceivePort(port2, 0, &m.h, 0, 0, 0, 0, 0));
    get(port2, &m, &r, A_CONTEXT, 100, "what comes");
    pass(0);
    s = NtAlpcConnectPort(&port2, name, 0, &p, SYNC, 0, 0, 0, 0, 0, in_ms(5000));
    printf("client: knock %lx\n", s);
}

int main(int argc, char **argv) {
    static WCHAR name[] = L"\\RPC Control\\pd-test-alpc";
    static char file[MAX_PATH], line[MAX_PATH + 50];
    USTR u = {sizeof name - 2, sizeof name, name};
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    me = GetCurrentProcessId();
    name[wcslen(name) - 1] += sizeof(void *);
    for (int i = 0; i < 2; i++) {
        sprintf(line, "pd-test-alpc-%d-%d", (int)sizeof(void *), i);
        turn[i] = CreateEventA(0, 0, 0, line);
    }
    if (argc > 1) {
        who = "client";
        other = atoi(argv[1]);
        await(1);
        client(&u);
        return 0;
    }
    who = "server";
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    GetModuleFileNameA(0, file, MAX_PATH);
    sprintf(line, "\"%s\" %lu", file, me);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    SetHandleInformation(si.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    if (!CreateProcessA(file, line, 0, 0, TRUE, 0, 0, 0, &si, &pi)) return 1;
    other = pi.dwProcessId;
    server(&u);
    WaitForSingleObject(pi.hProcess, 20000);
    printf("server: over\n");
    return 0;
}
