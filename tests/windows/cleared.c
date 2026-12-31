// Emulator only: clears the application event log.
// elevated
// libs: advapi32 wevtapi
// says: writes: yes yes
// says: the newest, read the old way: 42, pdtest, two words
// says: found by its source: 2
// says: the newest: 43, level 2, "second"
// says: heard while listening: 44
// says: clears with a copy: yes, left 0
// says: in the copy: 3
// says: the System log knows who cleared: 104
// says: a log that is not there: 15007
// says: clears the old way: yes, left 0
#include <windows.h>
#include <winevt.h>
#include <stdio.h>

static BYTE b[0x10000];
static int count(const WCHAR *path, const WCHAR *what, DWORD flags) {
    EVT_HANDLE q = EvtQuery(NULL, path, what, flags), e;
    DWORD n;
    int c = 0;
    if (!q) return -(int)GetLastError();
    while (EvtNext(q, 1, &e, 1000, 0, &n)) c++, EvtClose(e);
    EvtClose(q);
    return c;
}
static EVT_VARIANT *system_part(EVT_HANDLE e) {
    static EVT_HANDLE c;
    DWORD n, k;
    if (!c) c = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
    return EvtRender(c, e, EvtRenderEventValues, sizeof b, b, &n, &k) ? (EVT_VARIANT *)b : NULL;
}
static volatile LONG heard;
static DWORD WINAPI hear(EVT_SUBSCRIBE_NOTIFY_ACTION a, void *x, EVT_HANDLE e) {
    if (a == EvtSubscribeActionDeliver) heard = system_part(e)[EvtSystemEventID].UInt16Val;
    return 0;
}
static const char *yes(BOOL b) { return b ? "yes" : "no"; }
int main(void) {
    const WCHAR *mine = L"*[System[Provider[@Name='pdtest']]]";
    const WCHAR *words[] = {L"two words"}, *second[] = {L"second"};
    HKEY k;
    RegCreateKeyW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\pdtest", &k);
    HANDLE w = RegisterEventSourceW(NULL, L"pdtest"), r = OpenEventLogW(NULL, L"Application");
    printf("writes: %s", yes(ReportEventW(w, EVENTLOG_INFORMATION_TYPE, 0, 42, NULL, 1, 0, words, NULL)));
    DWORD n, need;
    ReadEventLogW(r, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ, 0, b, sizeof b, &n, &need);
    EVENTLOGRECORD *old = (EVENTLOGRECORD *)b;
    DWORD id = old->EventID;
    WCHAR source[40], text[40];
    lstrcpynW(source, (WCHAR *)(old + 1), 40);
    lstrcpynW(text, (WCHAR *)(b + old->StringOffset), 40);
    printf(" %s\n", yes(ReportEventW(w, EVENTLOG_ERROR_TYPE, 0, 43, NULL, 1, 0, second, NULL)));
    printf("the newest, read the old way: %lu, %ls, %ls\n", id, source, text);
    printf("found by its source: %d\n", count(L"Application", mine, EvtQueryChannelPath));

    EVT_HANDLE q = EvtQuery(NULL, L"Application", mine, EvtQueryChannelPath | EvtQueryReverseDirection), e;
    EvtNext(q, 1, &e, 1000, 0, &n);
    EVT_VARIANT *v = system_part(e);
    printf("the newest: %u, level %u, ", v[EvtSystemEventID].UInt16Val, v[EvtSystemLevel].ByteVal);
    EVT_HANDLE c = EvtCreateRenderContext(0, NULL, EvtRenderContextUser);
    EvtRender(c, e, EvtRenderEventValues, sizeof b, b, &n, &need);
    printf("\"%ls\"\n", ((EVT_VARIANT *)b)->StringVal);
    EvtClose(c), EvtClose(e), EvtClose(q);

    EVT_HANDLE s = EvtSubscribe(NULL, NULL, L"Application", mine, NULL, NULL, hear, EvtSubscribeToFutureEvents);
    ReportEventW(w, EVENTLOG_WARNING_TYPE, 0, 44, NULL, 1, 0, words, NULL);
    for (int i = 0; i < 100 && !heard; i++) Sleep(50);
    printf("heard while listening: %ld\n", heard);
    EvtClose(s);

    WCHAR to[MAX_PATH];
    GetTempPathW(MAX_PATH, to);
    lstrcatW(to, L"pdtest.evtx");
    printf("clears with a copy: %s, ", yes(EvtClearLog(NULL, L"Application", to, 0)));
    printf("left %d\n", count(L"Application", mine, EvtQueryChannelPath));
    printf("in the copy: %d\n", count(to, mine, EvtQueryFilePath));
    q = EvtQuery(NULL, L"System", L"*[System[EventID=104]]", EvtQueryChannelPath | EvtQueryReverseDirection);
    EvtNext(q, 1, &e, 1000, 0, &n);
    printf("the System log knows who cleared: %u\n", system_part(e)[EvtSystemEventID].UInt16Val);
    EvtClose(e), EvtClose(q);
    printf("a log that is not there: %lu\n", EvtClearLog(NULL, L"pdtest-none", NULL, 0) ? 0 : GetLastError());

    ReportEventW(w, EVENTLOG_WARNING_TYPE, 0, 45, NULL, 1, 0, words, NULL);
    printf("clears the old way: %s, ", yes(ClearEventLogW(r, NULL)));
    GetNumberOfEventLogRecords(r, &n);
    printf("left %lu\n", n);
    CloseEventLog(r);
    DeregisterEventSource(w);
    return 0;
}
