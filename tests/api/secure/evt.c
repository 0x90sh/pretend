// libs: wevtapi advapi32
#include "../api.h"
#include <winevt.h>

static BYTE big[1 << 18];
#define V ((EVT_VARIANT *)big)
#define GENERAL L"Microsoft-Windows-Kernel-General"
#define NONE L"*[System[EventID=1 and EventID=2]]"

static const char *form(const wchar_t *t) {
    static char out[8192];
    int n = 0, quote = 0, tag = 0, last = 0;
    for (; *t && n < sizeof out - 8; t++) {
        int c = *t < 128 ? *t : '?', plain = tag && !quote;
        if (c == '<') tag = 1;
        if (tag && c == '\'') quote = !quote, last = 0;
        if (c == '>' && !quote) tag = 0, plain = 1, last = 0;
        if (plain || c == '<' || c == '\'') out[n++] = c, last = 0;
        else if (!last) out[n++] = '#', last = 1;
    }
    out[n] = 0;
    return out;
}
static const char *low(const wchar_t *t) {
    static char out[4096];
    int n = 0;
    for (; *t && n < sizeof out - 1; t++) out[n++] = *t < 128 ? tolower(*t) : '?';
    out[n] = 0;
    return out;
}
static void value(const char *what, int i, BOOL ok) {
    DWORD e = GetLastError();
    if (!ok) return say("%s %d: error %lu", what, i, e);
    switch (V->Type) {
    case EvtVarTypeString: return say("%s %d: %s", what, i, low(V->StringVal));
    case EvtVarTypeGuid: return say("%s %d: guid %08lx", what, i, V->GuidVal->Data1);
    case EvtVarTypeUInt32: return say("%s %d: %lx", what, i, V->UInt32Val);
    case EvtVarTypeUInt64: return say("%s %d: 64 bit %llx", what, i, V->UInt64Val);
    default: return say("%s %d: type %lx", what, i, V->Type);
    }
}
static EVT_HANDLE publisher(const wchar_t *name) { return EvtOpenPublisherMetadata(NULL, name, NULL, 0x409, 0); }

T(EvtOpenPublisherMetadata) {
    EVT_HANDLE p;
    say_e("general", p = publisher(GENERAL));
    say_e("close", EvtClose(p));
    say_e("guid", p = publisher(L"{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}"));
    EvtClose(p);
    say_e("unknown", publisher(L"pdtest"));
    say_e("nobody", publisher(NULL));
    say_e("empty", publisher(L""));
    say_e("flags", EvtOpenPublisherMetadata(NULL, GENERAL, NULL, 0x409, 5));
    say_e("a source of the older kind", p = publisher(L"SideBySide"));
    EvtClose(p);
    say_e("close nothing", EvtClose(NULL));
}
T(EvtGetPublisherMetadataProperty) {
    const wchar_t *names[] = {GENERAL, L"Microsoft-Windows-Eventlog", L"Service Control Manager", L"Microsoft-Windows-TaskScheduler", L"SideBySide", L"MsiInstaller"};
    DWORD used;
    for (int n = 0; n < 6; n++) {
        EVT_HANDLE p = publisher(names[n]);
        say("%ls", names[n]);
        for (int i = 0; i < EvtPublisherMetadataPropertyIdEND; i++) {
            SetLastError(0);
            value("property", i, EvtGetPublisherMetadataProperty(p, i, 0, sizeof big, V, &used));
        }
        say_e("no room", EvtGetPublisherMetadataProperty(p, 1, 0, 8, V, &used));
        say_e("beyond", EvtGetPublisherMetadataProperty(p, 99, 0, sizeof big, V, &used));
        EvtClose(p);
    }
    say_e("nothing", EvtGetPublisherMetadataProperty(NULL, 0, 0, sizeof big, V, &used));
}
static void arrays(const wchar_t *name, int all) {
    static const int first[] = {6, 12, 16, 21, 25}, many[] = {6, 4, 5, 4, 4};
    DWORD used, n;
    EVT_HANDLE p = publisher(name);
    say("%ls", name);
    for (int k = 0; k < 5; k++) {
        SetLastError(0);
        if (!EvtGetPublisherMetadataProperty(p, first[k], 0, sizeof big, V, &used)) {
            say("list %d: error %lu", first[k], GetLastError());
            continue;
        }
        EVT_HANDLE a = V->EvtHandleVal;
        n = 0;
        say_e("size", EvtGetObjectArraySize(a, &n));
        say("list %d: %lu", first[k], n);
        for (DWORD i = 0; i < n && i < (DWORD)all; i++)
            for (int j = 1; j < many[k]; j++) {
                SetLastError(0);
                value(" ", first[k] + j, EvtGetObjectArrayProperty(a, first[k] + j, i, 0, sizeof big, V, &used));
            }
        if (k == 1) {
            say_e("beyond", EvtGetObjectArrayProperty(a, first[k] + 1, n, 0, sizeof big, V, &used));
            say_e("of another list", EvtGetObjectArrayProperty(a, 17, 0, 0, sizeof big, V, &used));
        }
        EvtClose(a);
    }
    EvtClose(p);
}
T(EvtGetObjectArraySize) {
    DWORD n = 7;
    say_e("nothing", EvtGetObjectArraySize(NULL, &n));
    arrays(GENERAL, 40);
}
T(EvtGetObjectArrayProperty) {
    arrays(L"Service Control Manager", 40);
    arrays(L"Microsoft-Windows-Eventlog", 40);
    arrays(L"Microsoft-Windows-TaskScheduler", 40);
    arrays(L"Microsoft-Windows-Security-Auditing", 12);
    arrays(L"Microsoft-Windows-PowerShell", 40);
    arrays(L"SideBySide", 40);
}
static void events(const wchar_t *name, int most) {
    DWORD used;
    EVT_HANDLE p = publisher(name), e = EvtOpenEventMetadataEnum(p, 0), c;
    int n = 0, templates = 0;
    unsigned long long sum = 0;
    say("%ls: %d %lu", name, e != NULL, e ? 0 : GetLastError());
    while (e && (c = EvtNextEventMetadata(e, 0))) {
        for (int i = 0; i < EvtEventMetadataPropertyIdEND; i++) {
            SetLastError(0);
            BOOL ok = EvtGetEventMetadataProperty(c, i, 0, sizeof big, V, &used);
            if (n < most) value(i ? " " : "event", i, ok);
            if (ok && V->Type == EvtVarTypeUInt32) sum = sum * 31 + V->UInt32Val;
            if (ok && V->Type == EvtVarTypeString)
                for (const wchar_t *t = V->StringVal; *t; t++) templates += *t == '\n', sum = sum * 31 + *t;
        }
        n++;
        EvtClose(c);
    }
    say("%d events, %d lines, sum %llx, error %lu", n, templates, sum, GetLastError());
    EvtClose(e), EvtClose(p);
}
T(EvtOpenEventMetadataEnum) {
    EVT_HANDLE p = publisher(GENERAL);
    say_e("flags", EvtOpenEventMetadataEnum(p, 3));
    say_e("nothing", EvtOpenEventMetadataEnum(NULL, 0));
    EvtClose(p);
    p = publisher(L"SideBySide");
    say_e("a source of the older kind", EvtOpenEventMetadataEnum(p, 0));
    EvtClose(p);
}
T(EvtNextEventMetadata) {
    events(GENERAL, 0);
    events(L"Service Control Manager", 0);
    events(L"Microsoft-Windows-Security-Auditing", 0);
    events(L"Microsoft-Windows-TaskScheduler", 0);
}
T(EvtGetEventMetadataProperty) {
    events(GENERAL, 8);
    events(L"Service Control Manager", 6);
    events(L"Microsoft-Windows-Eventlog", 6);
}
static void format(EVT_HANDLE p, const char *what, DWORD id, DWORD flags) {
    wchar_t t[2048] = L"";
    DWORD used = 0;
    SetLastError(0);
    BOOL ok = EvtFormatMessage(p, NULL, id, 0, NULL, flags, 2048, t, &used);
    say("%s: %d %lu, %lu letters, %ls", what, ok, GetLastError(), used, t);
}
static EVT_HANDLE newest(const wchar_t *log, const wchar_t *query) {
    EVT_HANDLE h = EvtQuery(NULL, log, query, EvtQueryChannelPath | EvtQueryReverseDirection), e = NULL;
    DWORD n = 0;
    if (!EvtNext(h, 1, &e, 1000, 0, &n)) say("no event, error %lu", GetLastError());
    EvtClose(h);
    return e;
}
#define PLAIN L"*[System[Provider[@Name='Microsoft-Windows-Security-SPP'] and (EventID=16384)]]"
#define BYTES L"*[System[Provider[@Name='MsiInstaller'] and (EventID=1035)]]"
#define OLD L"*[System[Provider[@Name='ESENT'] and (EventID=326)]]"
#define OWN L"*[System[Provider[@Name='Microsoft-Windows-RestartManager'] and (EventID=10000)]]"
T(EvtFormatMessage) {
    EVT_HANDLE p = publisher(GENERAL);
    format(p, "time", 0xb1000001, EvtFormatMessageId);
    format(p, "level", 0x50000004, EvtFormatMessageId);
    format(p, "no such number", 0x12345, EvtFormatMessageId);
    format(p, "without an event", 1, EvtFormatMessageEvent);
    wchar_t t[8];
    DWORD used = 0;
    say_e("without a publisher", EvtFormatMessage(NULL, NULL, 0x50000004, 0, NULL, EvtFormatMessageId, 512, (wchar_t *)big, &used));
    say_e("no room", EvtFormatMessage(p, NULL, 0xb1000001, 0, NULL, EvtFormatMessageId, 8, t, &used));
    say("%lu", used);
    EVT_VARIANT v[2] = {0};
    v[0].Type = v[1].Type = EvtVarTypeString, v[0].StringVal = L"one", v[1].StringVal = L"two";
    wchar_t b[512] = L"";
    say_e("with values", EvtFormatMessage(p, NULL, 0xb1000001, 2, v, EvtFormatMessageId, 512, b, &used));
    say("%ls", b);
    EvtClose(p);
    p = publisher(L"Service Control Manager");
    format(p, "service", 0x40001b7c, EvtFormatMessageId);
    EvtClose(p);
    static const wchar_t *who[] = {L"Microsoft-Windows-Security-SPP", L"MsiInstaller", L"ESENT", L"Microsoft-Windows-RestartManager"}, *which[] = {PLAIN, BYTES, OLD, OWN};
    for (int i = 0; i < 4; i++) {
        EVT_HANDLE e = newest(L"Application", which[i]);
        for (int k = 0; k < 2; k++) {
            say("%ls%s", who[i], k ? " without its description" : "");
            p = k ? NULL : publisher(who[i]);
            for (int f = 1; f < 10; f++) {
                memset(big, 0, 4096);
                SetLastError(0);
                BOOL ok = EvtFormatMessage(p, e, 0, 0, NULL, f, sizeof big / 2, (wchar_t *)big, &used);
                if (ok && f > 1 && f < 8 && !k) say("%d: %ls", f, (wchar_t *)big);
                else say("%d: %d %lu", f, ok, ok ? 0 : GetLastError());
            }
            EvtClose(p);
        }
        EvtClose(e);
    }
}
static EVT_HANDLE ask(const char *what, const wchar_t *path, const wchar_t *query, DWORD flags) {
    SetLastError(0);
    EVT_HANDLE h = EvtQuery(NULL, path, query, flags);
    say("%s: %s %lu", what, h ? "yes" : "no", h ? 0 : GetLastError());
    return h;
}
T(EvtQuery) {
    static const wchar_t *good[] = {L"*", L"Event", L"*[System[EventID=1]]", L"*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
        L"Event/System[EventID=4624]", L"*[System/Provider/@Name='x']", L"*[EventData[Data[@Name='a']='b']]", L"*[EventData[Data='b']]", L"*[UserData/x/y > 5]",
        L"*[System[Provider[@Name='a' or @Name='b'] and band(Keywords,36028797018963968)]]", L"Event[System[EventRecordID>=7]]", L"*[System[EventID!=1]] ",
        L"*[System[TimeCreated[@SystemTime>='2020-01-01T00:00:00.000Z']]]", L"*[System[Level=0x4]]", L"*[System and EventData]", L"*[System[(EventID=1 or EventID=2 or EventID=3)]]"};
    static const wchar_t *bad[] = {L"nonsense[", L"*[", L"*[System[EventID=]]", L"*[System[EventID='x]]", L"*[System[EventID=1]", L"*]", L"", L"*[System[Level=a]]", L"5", L"*[System[foo(EventID)=1]]",
        L"*[System[EventID=1 and]]", L"//x", L"Event | Event", L"*[not(System)]", L"*[position()<5]", L"*[System[EventID<1 or Level*2=4]]", L"*[System[EventID==1]]"};
    for (int i = 0; i < sizeof good / sizeof *good; i++) {
        char n[16];
        sprintf(n, "good %d", i);
        EvtClose(ask(n, L"Application", good[i], EvtQueryChannelPath));
    }
    for (int i = 0; i < sizeof bad / sizeof *bad; i++) {
        char n[16];
        sprintf(n, "bad %d", i);
        EvtClose(ask(n, L"Application", bad[i], EvtQueryChannelPath));
    }
    EvtClose(ask("no question", L"Application", NULL, EvtQueryChannelPath));
    EvtClose(ask("backwards", L"System", L"*", EvtQueryChannelPath | EvtQueryReverseDirection));
    ask("no such log", L"pdtest", L"*", EvtQueryChannelPath);
    ask("no such file", L"C:\\pdtest\\none.evtx", L"*", EvtQueryFilePath);
    ask("no file of a log", L"C:\\Windows\\win.ini", L"*", EvtQueryFilePath);
    ask("neither", L"System", L"*", 0);
    ask("both", L"System", L"*", 3);
    ask("nothing", NULL, NULL, EvtQueryChannelPath);
    ask("for debugging", L"Microsoft-Windows-Kernel-Process/Analytic", L"*", EvtQueryChannelPath);
    EvtClose(ask("a list", NULL, L"<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*</Select><Select Path=\"Application\">*[System[Level=2]]</Select><Suppress Path=\"System\">*[System[EventID=1]]</Suppress></Query></QueryList>", EvtQueryChannelPath));
    ask("a list with a hole", NULL, L"<QueryList><Query Id=\"0\"><Select Path=\"pdtest\">*</Select></Query></QueryList>", EvtQueryChannelPath);
    EvtClose(ask("tolerant", NULL, L"<QueryList><Query Id=\"0\"><Select Path=\"System\">*</Select><Select Path=\"pdtest\">*</Select></Query></QueryList>", EvtQueryChannelPath | EvtQueryTolerateQueryErrors));
    ask("a list without select", NULL, L"<QueryList><Query Id=\"0\"></Query></QueryList>", EvtQueryChannelPath);
    ask("broken list", NULL, L"<QueryList><Query Id=\"0\">", EvtQueryChannelPath);
}
T(EvtNext) {
    EVT_HANDLE h = EvtQuery(NULL, L"System", L"*", EvtQueryChannelPath), e[8] = {0};
    DWORD n = 0;
    say_e("five", EvtNext(h, 5, e, 1000, 0, &n));
    say("%lu, %d %d", n, e[4] != NULL, e[5] != NULL);
    for (int i = 0; i < 5; i++) EvtClose(e[i]);
    say_e("none at once", EvtNext(h, 0, e, 1000, 0, &n));
    EvtClose(h);
    h = EvtQuery(NULL, L"System", NONE, EvtQueryChannelPath);
    n = 9;
    say_e("nothing fits", EvtNext(h, 5, e, 1000, 0, &n));
    say("%lu", n);
    EvtClose(h);
    say_e("nothing", EvtNext(NULL, 5, e, 1000, 0, &n));
}
T(EvtRender) {
    DWORD used = 0, n = 0;
    const wchar_t *all[] = {PLAIN, BYTES, OWN};
    for (int i = 0; i < 3; i++) {
        EVT_HANDLE e = newest(L"Application", all[i]);
        memset(big, 0, 4096);
        say_e("xml", EvtRender(NULL, e, EvtRenderEventXml, sizeof big, big, &used, &n));
        say("%d, %lu, %s", used == 2 * wcslen((wchar_t *)big) + 2, n, form((wchar_t *)big));
        EVT_HANDLE c = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
        say_e("no room", EvtRender(c, e, EvtRenderEventValues, 8, big, &used, &n));
        say_e("system", EvtRender(c, e, EvtRenderEventValues, sizeof big, big, &used, &n));
        for (DWORD k = 0; k < n; k++) say("%lu: type %lx", k, V[k].Type);
        say("%ls, event %u, level %u, task %u", V[0].StringVal, V[2].UInt16Val, V[4].ByteVal, V[5].UInt16Val);
        say("in %ls", V[14].StringVal);
        EvtClose(c);
        c = EvtCreateRenderContext(0, NULL, EvtRenderContextUser);
        say_e("user", EvtRender(c, e, EvtRenderEventValues, sizeof big, big, &used, &n));
        for (DWORD k = 0; k < n; k++) say("%lu: type %lx", k, V[k].Type);
        EvtClose(c);
        const wchar_t *paths[] = {L"Event/System/Provider/@Name", L"Event/System/EventID", L"Event/EventData/Data", L"Event/System/nothing", L"Event/System/Level"};
        say_e("paths", c = EvtCreateRenderContext(5, paths, EvtRenderContextValues));
        say_e("values", EvtRender(c, e, EvtRenderEventValues, sizeof big, big, &used, &n));
        for (DWORD k = 0; k < n; k++) say("%lu: type %lx", k, V[k].Type);
        EvtClose(c), EvtClose(e);
    }
}
T(EvtCreateRenderContext) {
    const wchar_t *some[] = {L"Event/System[", L"Event/EventData/Data[2]", L"Event/EventData/Data[@Name='a']", L"Event/System", L"Event", L"*", L"Event/System/Provider/@*"};
    for (int i = 0; i < 7; i++) say_e("one path", EvtCreateRenderContext(1, some + i, EvtRenderContextValues));
    say_e("no paths", EvtCreateRenderContext(0, NULL, EvtRenderContextValues));
    say_e("beyond", EvtCreateRenderContext(0, NULL, 7));
}
T(EvtGetEventInfo) {
    EVT_HANDLE e = newest(L"Application", PLAIN);
    DWORD used;
    for (int i = 0; i < 3; i++) {
        SetLastError(0);
        BOOL ok = EvtGetEventInfo(e, i, sizeof big, V, &used);
        say("%d: %d %lu, type %lx count %lu", i, ok, ok ? 0 : GetLastError(), V->Type, V->Count);
    }
    EvtClose(e);
}
T(EvtGetQueryInfo) {
    EVT_HANDLE h = EvtQuery(NULL, L"System", L"*", EvtQueryChannelPath);
    DWORD used;
    for (int i = 0; i < 3; i++) {
        SetLastError(0);
        BOOL ok = EvtGetQueryInfo(h, i, sizeof big, V, &used);
        say("%d: %d %lu, type %lx count %lu", i, ok, ok ? 0 : GetLastError(), V->Type, V->Count);
        if (ok && i == 0) say("%ls", V->StringArr[0]);
        if (ok && i == 1) say("%lu", V->UInt32Arr[0]);
    }
    EvtClose(h);
}
static const char *step(EVT_HANDLE h) {
    static char out[64];
    EVT_HANDLE e = NULL, c = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
    DWORD n = 0, used;
    static UINT64 before;
    if (!EvtNext(h, 1, &e, 1000, 0, &n)) return sprintf(out, "nothing, error %lu", GetLastError()), out;
    EvtRender(c, e, EvtRenderEventValues, sizeof big, big, &used, &n);
    sprintf(out, "%s", V[9].UInt64Val == before ? "the same" : V[9].UInt64Val > before ? "a later one" : "an earlier one");
    before = V[9].UInt64Val;
    EvtClose(c), EvtClose(e);
    return out;
}
T(EvtSeek) {
    EVT_HANDLE h = EvtQuery(NULL, L"System", L"*", EvtQueryChannelPath);
    step(h);
    say("next: %s", step(h));
    say_e("first", EvtSeek(h, 0, NULL, 0, EvtSeekRelativeToFirst));
    say("%s", step(h));
    say_e("last", EvtSeek(h, 0, NULL, 0, EvtSeekRelativeToLast));
    say("%s", step(h));
    say("%s", step(h));
    say_e("three from the end", EvtSeek(h, -3, NULL, 0, EvtSeekRelativeToLast));
    say("%s", step(h));
    say_e("back", EvtSeek(h, -2, NULL, 0, EvtSeekRelativeToCurrent));
    say("%s", step(h));
    say_e("before the first", EvtSeek(h, -5, NULL, 0, EvtSeekRelativeToFirst));
    say_e("before the first, strict", EvtSeek(h, -5, NULL, 0, EvtSeekRelativeToFirst | EvtSeekStrict));
    say_e("wrong", EvtSeek(h, 0, NULL, 0, 0));
    EvtClose(h);
}
T(EvtCreateBookmark) {
    EVT_HANDLE b, h = EvtQuery(NULL, L"System", L"*", EvtQueryChannelPath), e = NULL;
    DWORD n, used;
    say_e("new", b = EvtCreateBookmark(NULL));
    say_e("empty one", EvtRender(NULL, b, EvtRenderBookmark, sizeof big, big, &used, &n));
    say("%s", form((wchar_t *)big));
    EvtNext(h, 1, &e, 1000, 0, &n);
    say_e("set", EvtUpdateBookmark(b, e));
    say_e("shown", EvtRender(NULL, b, EvtRenderBookmark, sizeof big, big, &used, &n));
    say("%s", form((wchar_t *)big));
    EVT_HANDLE c;
    say_e("from text", c = EvtCreateBookmark((wchar_t *)big));
    step(h), step(h);
    say_e("seek", EvtSeek(h, 0, c, 0, EvtSeekRelativeToBookmark));
    say("%s", step(h));
    say_e("the one behind", EvtSeek(h, 1, c, 0, EvtSeekRelativeToBookmark));
    say("%s", step(h));
    EvtClose(b), EvtClose(c), EvtClose(e), EvtClose(h);
    say_e("nonsense", EvtCreateBookmark(L"<x/>"));
}
static volatile LONG called, failed;
static DWORD WINAPI hear(EVT_SUBSCRIBE_NOTIFY_ACTION what, void *me, EVT_HANDLE e) {
    InterlockedIncrement(what == EvtSubscribeActionDeliver ? &called : &failed);
    return 0;
}
T(EvtSubscribe) {
    HANDLE s = CreateEventW(NULL, TRUE, TRUE, NULL);
    EVT_HANDLE e[2] = {0}, h;
    DWORD n = 0;
    say_e("from the first on", h = EvtSubscribe(NULL, s, L"System", L"*", NULL, NULL, NULL, EvtSubscribeStartAtOldestRecord));
    say("signal %lx", WaitForSingleObject(s, 2000));
    say_e("next", EvtNext(h, 2, e, 0, 0, &n));
    say("%lu", n);
    EvtClose(e[0]), EvtClose(e[1]), EvtClose(h);
    say_e("only new ones", h = EvtSubscribe(NULL, s, L"System", NONE, NULL, NULL, NULL, EvtSubscribeToFutureEvents));
    say_e("next", EvtNext(h, 2, e, 0, 0, &n));
    ResetEvent(s);
    say("signal %lx", WaitForSingleObject(s, 200));
    EvtClose(h);
    say_e("with a function", h = EvtSubscribe(NULL, NULL, L"Application", PLAIN, NULL, NULL, hear, EvtSubscribeStartAtOldestRecord));
    for (int i = 0; i < 50 && !called; i++) Sleep(100);
    say("called %d, failed %ld", called > 0, failed);
    EvtClose(h);
    say_e("no way to hear", EvtSubscribe(NULL, NULL, L"System", L"*", NULL, NULL, NULL, EvtSubscribeToFutureEvents));
    say_e("both ways", EvtSubscribe(NULL, s, L"System", L"*", NULL, NULL, hear, EvtSubscribeToFutureEvents));
    say_e("no such log", EvtSubscribe(NULL, s, L"pdtest", L"*", NULL, NULL, NULL, EvtSubscribeToFutureEvents));
    say_e("bad question", EvtSubscribe(NULL, s, L"System", L"*[", NULL, NULL, NULL, EvtSubscribeToFutureEvents));
    say_e("no start", EvtSubscribe(NULL, s, L"System", L"*", NULL, NULL, NULL, 0));
    say_e("bookmark missing", EvtSubscribe(NULL, s, L"System", L"*", NULL, NULL, NULL, EvtSubscribeStartAfterBookmark));
    say_e("for debugging", EvtSubscribe(NULL, s, L"Microsoft-Windows-Kernel-Process/Analytic", L"*", NULL, NULL, NULL, EvtSubscribeToFutureEvents));
}
static wchar_t *here(const wchar_t *name) {
    static wchar_t p[2][512];
    static int k;
    wchar_t *t = p[k++ & 1];
    GetFullPathNameW(name, 512, t, NULL);
    return t;
}
T(EvtExportLog) {
    WCHAR *f = here(L"pdtest.evtx");
    DeleteFileW(f);
    say_e("export", EvtExportLog(NULL, L"System", NONE, f, EvtExportLogChannelPath));
    say_e("a second time", EvtExportLog(NULL, L"System", NONE, f, EvtExportLogChannelPath));
    HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    BYTE b[0x1200] = {0};
    DWORD n = 0;
    ReadFile(h, b, sizeof b, &n, NULL);
    say("%lu bytes of %lu", n, GetFileSize(h, NULL));
    say("%.7s, version %u.%u, chunks %u, head %u", b, *(WORD *)(b + 38), *(WORD *)(b + 36), *(WORD *)(b + 42), *(DWORD *)(b + 32));
    say("chunk %.7s, first %llu, head %u, last %u, free %u", b + 0x1000, *(UINT64 *)(b + 0x1008), *(DWORD *)(b + 0x1028), *(DWORD *)(b + 0x102c), *(DWORD *)(b + 0x1030));
    CloseHandle(h);
    EVT_HANDLE q = ask("question to the file", f, L"*", EvtQueryFilePath), e = NULL;
    say_e("next", EvtNext(q, 1, &e, 0, 0, &n));
    EvtClose(q);
    EVT_HANDLE l;
    say_e("open", l = EvtOpenLog(NULL, f, EvtOpenFilePath));
    DWORD used;
    for (int i = 3; i < 8; i++) {
        if (i == 4) continue;
        SetLastError(0);
        BOOL ok = EvtGetLogInfo(l, i, sizeof big, V, &used);
        say("info %d: %d type %lx, %llx", i, ok, V->Type, V->Type == EvtVarTypeUInt64 ? V->UInt64Val : V->UInt32Val);
    }
    EvtClose(l);
    say_e("deleted", DeleteFileW(f));
    say_e("no such log", EvtExportLog(NULL, L"pdtest", L"*", f, EvtExportLogChannelPath));
    say_e("bad question", EvtExportLog(NULL, L"System", L"*[", f, EvtExportLogChannelPath));
    say_e("no folder", EvtExportLog(NULL, L"System", NONE, L"C:\\pdtest\\none\\a.evtx", EvtExportLogChannelPath));
    say_e("no name", EvtExportLog(NULL, L"System", NONE, NULL, EvtExportLogChannelPath));
    say_e("flags", EvtExportLog(NULL, L"System", NONE, f, 0));
    say("%lx", GetFileAttributesW(f));
}
// never on an existing log, that would erase its events
T(EvtClearLog) {
    say_e("no such log", EvtClearLog(NULL, L"pdtest-none", NULL, 0));
    say_e("nothing", EvtClearLog(NULL, NULL, NULL, 0));
    say_e("empty", EvtClearLog(NULL, L"", NULL, 0));
}
T(EvtOpenLog) {
    EVT_HANDLE h;
    say_e("system", h = EvtOpenLog(NULL, L"System", EvtOpenChannelPath));
    EvtClose(h);
    say_e("no such log", EvtOpenLog(NULL, L"pdtest", EvtOpenChannelPath));
    say_e("no such file", EvtOpenLog(NULL, L"C:\\pdtest\\none.evtx", EvtOpenFilePath));
    say_e("neither", EvtOpenLog(NULL, L"System", 0));
}
T(EvtGetExtendedStatus) {
    wchar_t t[512] = L"";
    DWORD used = 0;
    EvtQuery(NULL, L"System", L"*[", EvtQueryChannelPath);
    say("%lu, %d", EvtGetExtendedStatus(512, t, &used), used > 10 && t[0]);
    say("%lu", EvtGetExtendedStatus(2, t, &used));
}
