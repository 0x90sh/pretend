// libs: wtsapi32 advapi32 user32
#include <windows.h>
#include <wtsapi32.h>
#include <stdio.h>

static const char *const STATES[] = {"active", "connected", "connect query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init"};
static WCHAR me[256], pc[256];

static const char *kind(const WCHAR *s) {
    return !*s ? "empty" : !_wcsicmp(s, me) ? "the user" : !_wcsicmp(s, pc) ? "the computer" : !_wcsicmp(s, L"Console") ? "Console" : !_wcsicmp(s, L"Services") ? "Services" : "other";
}
static void text(DWORD id, const char *what, WTS_INFO_CLASS c) {
    WCHAR *s = 0;
    DWORD n = 0;
    SetLastError(0);
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, c, &s, &n)) {
        printf("  %s: %s, size fits %d\n", what, kind(s), n == (wcslen(s) + 1) * 2);
        WTSFreeMemory(s);
    } else
        printf("  %s: error %lu\n", what, GetLastError());
}
static void number(DWORD id, const char *what, WTS_INFO_CLASS c) {
    char *p = 0;
    DWORD n = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, c, (WCHAR **)&p, &n)) {
        printf("  %s: %lu bytes, %lu\n", what, n, n >= 4 ? *(DWORD *)p : n == 2 ? *(WORD *)p : (DWORD)*p);
        WTSFreeMemory(p);
    } else
        printf("  %s: error %lu\n", what, GetLastError());
}

int main(void) {
    DWORD n = 256, mine = 99, count = 0;
    GetUserNameW(me, &n);
    n = 256;
    GetComputerNameW(pc, &n);
    ProcessIdToSessionId(GetCurrentProcessId(), &mine);
    printf("mine is the console: %d\n", mine == WTSGetActiveConsoleSessionId());

    WTS_SESSION_INFOW *s = 0;
    BOOL ok = WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &s, &count);
    printf("list %d %lu\n", ok, ok ? 0 : GetLastError());
    for (DWORD i = 0; ok && i < count; i++)
        if (s[i].SessionId == 0 || s[i].SessionId == mine)
            printf("  %s: %ls, %s\n", s[i].SessionId ? "mine" : "0", s[i].pWinStationName, STATES[s[i].State]);
    WTSFreeMemory(s);
    printf("version 2: %d", WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 2, &s, &count));
    printf(" %lu\n", GetLastError());

    WTS_SESSION_INFO_1W *x = 0;
    DWORD level = 1;
    ok = WTSEnumerateSessionsExW(WTS_CURRENT_SERVER_HANDLE, &level, 0, &x, &count);
    printf("long list %d %lu\n", ok, ok ? 0 : GetLastError());
    for (DWORD i = 0; ok && i < count; i++)
        if (x[i].SessionId == 0 || x[i].SessionId == mine)
            printf("  %s: %ls, %s, user %s, domain %s, host %d, farm %d\n", x[i].SessionId ? "mine" : "0", x[i].pSessionName, STATES[x[i].State],
                   x[i].pUserName ? kind(x[i].pUserName) : "none", x[i].pDomainName ? kind(x[i].pDomainName) : "none", x[i].pHostName != 0, x[i].pFarmName != 0);
    if (ok) WTSFreeMemoryExW(WTSTypeSessionInfoLevel1, x, count);

    for (int i = 0; i < 2; i++) {
        DWORD id = i ? 0 : WTS_CURRENT_SESSION;
        printf(i ? "session 0\n" : "my session\n");
        text(id, "user", WTSUserName);
        text(id, "domain", WTSDomainName);
        text(id, "station", WTSWinStationName);
        text(id, "client", WTSClientName);
        text(id, "program", WTSInitialProgram);
        text(id, "folder", WTSWorkingDirectory);
        number(id, "state", WTSConnectState);
        number(id, "protocol", WTSClientProtocolType);
        number(id, "remote", WTSIsRemoteSession);
        number(id, "build", WTSClientBuildNumber);
        WTSINFOW *w = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, WTSSessionInfo, (WCHAR **)&w, &n)) {
            printf("  info: %lu bytes, %s, station %s, user %s, domain %s, logged on %d, now %d\n", n, STATES[w->State], kind(w->WinStationName), kind(w->UserName),
                   kind(w->Domain), w->LogonTime.QuadPart != 0, w->CurrentTime.QuadPart != 0);
            WTSFreeMemory(w);
        } else
            printf("  info: error %lu\n", GetLastError());
        WTSINFOEXW *e = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, WTSSessionInfoEx, (WCHAR **)&e, &n)) {
            WTSINFOEX_LEVEL1_W *l = &e->Data.WTSInfoExLevel1;
            printf("  more: %lu bytes, level %lu, %s, flags %ld, station %s, user %s, domain %s\n", n, e->Level, STATES[l->SessionState], l->SessionFlags,
                   kind(l->WinStationName), kind(l->UserName), kind(l->DomainName));
            WTSFreeMemory(e);
        } else
            printf("  more: error %lu\n", GetLastError());
    }
    text(77, "no such session", WTSUserName);

    WTS_PROCESS_INFOW *p = 0;
    ok = WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &p, &count);
    printf("processes %d %lu\n", ok, ok ? 0 : GetLastError());
    for (DWORD i = 0; ok && i < count; i++)
        if (p[i].ProcessId == GetCurrentProcessId()) printf("  me: %ls, session fits %d, owner %d\n", p[i].pProcessName, p[i].SessionId == mine, p[i].pUserSid && IsValidSid(p[i].pUserSid));
    WTSFreeMemory(p);

    HANDLE token;
    printf("token: %d", WTSQueryUserToken(mine, &token));
    printf(" %lu\n", GetLastError());
    HWND h = CreateWindowW(L"STATIC", L"x", 0, 0, 0, 9, 9, HWND_MESSAGE, 0, 0, 0);
    printf("notes: %d", WTSRegisterSessionNotification(h, NOTIFY_FOR_THIS_SESSION));
    printf(" %d", WTSRegisterSessionNotification(0, NOTIFY_FOR_THIS_SESSION));
    printf(" %lu", GetLastError());
    printf(" %d", WTSUnRegisterSessionNotification(h));
    printf(" %d", WTSUnRegisterSessionNotification(h));
    printf(" %lu\n", GetLastError());
    return 0;
}
