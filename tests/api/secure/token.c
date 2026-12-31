// libs: advapi32
#include "api.h"
#include <sddl.h>

static HANDLE own(DWORD access) {
    HANDLE t = NULL;
    OpenProcessToken(GetCurrentProcess(), access, &t);
    return t;
}
static const char *sid_kind(PSID s) {
    static char b[200];
    char *t = NULL;
    if (!s || !ConvertSidToStringSidA(s, &t)) return "none";
    strcpy(b, strncmp(t, "S-1-5-21-", 9) ? t : "an account");
    if (!strncmp(t, "S-1-5-5-", 8)) strcpy(b, "the logon");
    LocalFree(t);
    return b;
}

T(OpenProcessToken) {
    HANDLE t = NULL;
    say_e("query", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t));
    DWORD f = 9;
    say("handle %d, not inherited %d", t != NULL, GetHandleInformation(t, &f) && f == 0);
    CloseHandle(t);
    say_e("everything", OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t));
    CloseHandle(t);
    say_e("most a program can have", OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &t));
    CloseHandle(t);
    say_e("no process", OpenProcessToken(NULL, TOKEN_QUERY, &t));
    HANDLE p = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    say_e("a handle that may not", OpenProcessToken(p, TOKEN_QUERY, &t));
    CloseHandle(p);
    p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    say_e("a handle that may", OpenProcessToken(p, TOKEN_QUERY, &t));
    CloseHandle(t), CloseHandle(p);
}
T(OpenThreadToken) {
    HANDLE t = (HANDLE)5;
    say_e("none", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &t));
    say("out %d", t == NULL);
    say_e("act as oneself", ImpersonateSelf(SecurityImpersonation));
    say_e("now", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &t));
    SECURITY_IMPERSONATION_LEVEL l = 0;
    TOKEN_TYPE k = 0;
    DWORD n;
    say_e("level", GetTokenInformation(t, TokenImpersonationLevel, &l, sizeof l, &n));
    say_e("type", GetTokenInformation(t, TokenType, &k, sizeof k, &n));
    say("%d %d", l, k);
    CloseHandle(t);
    say_e("back", RevertToSelf());
    say_e("gone", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t));
}
T(GetTokenInformation) {
    HANDLE t = own(TOKEN_QUERY);
    BYTE b[4096];
    DWORD n = 0;
    say_e("size", GetTokenInformation(t, TokenUser, NULL, 0, &n));
    say("%d", n == sizeof(TOKEN_USER) + 28);
    say_e("user", GetTokenInformation(t, TokenUser, b, sizeof b, &n));
    TOKEN_USER *u = (TOKEN_USER *)b;
    say("%s %lu, behind it %d", sid_kind(u->User.Sid), u->User.Attributes, (BYTE *)u->User.Sid == b + sizeof(TOKEN_USER));
    say_e("groups", GetTokenInformation(t, TokenGroups, b, sizeof b, &n));
    TOKEN_GROUPS *g = (TOKEN_GROUPS *)b;
    const char *look[] = {"S-1-1-0", "S-1-5-32-545", "S-1-5-32-544", "S-1-5-4", "S-1-5-11", "the logon", "S-1-16-8192"};
    for (int k = 0; k < 7; k++)
        for (DWORD i = 0; i < g->GroupCount; i++)
            if (!strcmp(sid_kind(g->Groups[i].Sid), look[k])) say("%s %lx", look[k], g->Groups[i].Attributes);
    say_e("owner", GetTokenInformation(t, TokenOwner, b, sizeof b, &n));
    say("%s", sid_kind(((TOKEN_OWNER *)b)->Owner));
    say_e("group", GetTokenInformation(t, TokenPrimaryGroup, b, sizeof b, &n));
    say("%s", sid_kind(((TOKEN_PRIMARY_GROUP *)b)->PrimaryGroup));
    say_e("integrity", GetTokenInformation(t, TokenIntegrityLevel, b, sizeof b, &n));
    say("%s %lx %lu", sid_kind(((TOKEN_MANDATORY_LABEL *)b)->Label.Sid), ((TOKEN_MANDATORY_LABEL *)b)->Label.Attributes, n - (DWORD)sizeof(TOKEN_MANDATORY_LABEL));
    struct {
        const char *name;
        TOKEN_INFORMATION_CLASS c;
    } facts[] = {{"elevation", TokenElevation}, {"elevation type", TokenElevationType}, {"type", TokenType}, {"appcontainer", TokenIsAppContainer}, {"virtual", TokenVirtualizationAllowed}, {"virtual now", TokenVirtualizationEnabled}, {"ui access", TokenUIAccess}, {"restricted", TokenHasRestrictions}, {"policy", TokenMandatoryPolicy}, {"inert", TokenSandBoxInert}, {"session", TokenSessionId}};
    for (int i = 0; i < 11; i++) {
        DWORD v = 99;
        say_e(facts[i].name, GetTokenInformation(t, facts[i].c, &v, 4, &n));
        if (facts[i].c != TokenSessionId) say("%lu %lu", v, n);
    }
    DWORD v;
    say_e("level of a primary one", GetTokenInformation(t, TokenImpersonationLevel, &v, 4, &n));
    say_e("too small", GetTokenInformation(t, TokenElevation, &v, 2, &n));
    say("%lu", n);
    say_e("unknown", GetTokenInformation(t, (TOKEN_INFORMATION_CLASS)200, &v, 4, &n));
    HANDLE full = NULL;
    say_e("the other half", GetTokenInformation(t, TokenLinkedToken, &full, sizeof full, &n));
    TOKEN_STATISTICS s;
    say_e("facts", GetTokenInformation(t, TokenStatistics, &s, sizeof s, &n));
    say("%d %lu %d", s.TokenType, n, s.GroupCount > 8);
    TOKEN_SOURCE src;
    CloseHandle(t);
    t = own(TOKEN_QUERY);
    say_e("source without the right", GetTokenInformation(t, TokenSource, &src, sizeof src, &n));
    CloseHandle(t);
    t = own(TOKEN_QUERY_SOURCE);
    say_e("source", GetTokenInformation(t, TokenSource, &src, sizeof src, &n));
    say("%.8s", src.SourceName);
    CloseHandle(t);
    say_e("no token", GetTokenInformation(NULL, TokenUser, b, sizeof b, &n));
}
T(SetTokenInformation) {
    HANDLE t = own(TOKEN_ALL_ACCESS), d = NULL;
    DuplicateTokenEx(t, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &d);
    SID_IDENTIFIER_AUTHORITY a = SECURITY_MANDATORY_LABEL_AUTHORITY;
    TOKEN_MANDATORY_LABEL l = {{NULL, SE_GROUP_INTEGRITY}};
    AllocateAndInitializeSid(&a, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &l.Label.Sid);
    say_e("low", SetTokenInformation(d, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(l.Label.Sid)));
    BYTE b[100];
    DWORD n;
    say_e("ask", GetTokenInformation(d, TokenIntegrityLevel, b, sizeof b, &n));
    say("%s", sid_kind(((TOKEN_MANDATORY_LABEL *)b)->Label.Sid));
    *GetSidSubAuthority(l.Label.Sid, 0) = SECURITY_MANDATORY_HIGH_RID;
    say_e("up again", SetTokenInformation(d, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(l.Label.Sid)));
    FreeSid(l.Label.Sid);
    DWORD v = 1;
    say_e("virtual", SetTokenInformation(d, TokenVirtualizationEnabled, &v, 4));
    say_e("session", SetTokenInformation(d, TokenSessionId, &v, 4));
    say_e("type", SetTokenInformation(d, TokenType, &v, 4));
    CloseHandle(d), CloseHandle(t);
    t = own(TOKEN_QUERY);
    say_e("no right", SetTokenInformation(t, TokenVirtualizationEnabled, &v, 4));
    CloseHandle(t);
}
T(LookupPrivilegeValueW) {
    LUID l = {77, 77};
    const WCHAR *all[] = {L"SeDebugPrivilege", L"SeShutdownPrivilege", L"SeBackupPrivilege", L"SeLoadDriverPrivilege", L"SeTcbPrivilege", L"SeChangeNotifyPrivilege", L"SeCreateSymbolicLinkPrivilege", L"SeNothingPrivilege", L"sedebugprivilege", L""};
    for (int i = 0; i < 10; i++) {
        l.LowPart = 77;
        say_e("ask", LookupPrivilegeValueW(NULL, all[i], &l));
        say("%ls %lu %ld", all[i], l.LowPart, l.HighPart);
    }
    WCHAR w[64];
    DWORD n = 64;
    l.HighPart = 0, l.LowPart = 20;
    say_e("back", LookupPrivilegeNameW(NULL, &l, w, &n));
    say("%ls %lu", w, n);
    n = 4;
    say_e("too small", LookupPrivilegeNameW(NULL, &l, w, &n));
    say("%lu", n);
    l.LowPart = 99;
    n = 64;
    say_e("none", LookupPrivilegeNameW(NULL, &l, w, &n));
}
T(LookupPrivilegeValueA) {
    LUID l = {77, 77};
    say_e("ask", LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &l));
    say("%lu %ld", l.LowPart, l.HighPart);
    say_e("empty system", LookupPrivilegeValueA("", "SeSecurityPrivilege", &l));
    say("%lu", l.LowPart);
    say_e("wrong", LookupPrivilegeValueA(NULL, "Debug", &l));
}
T(AdjustTokenPrivileges) {
    HANDLE t = own(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY);
    TOKEN_PRIVILEGES p = {1}, old = {9};
    DWORD n = 77;
    LookupPrivilegeValueA(NULL, "SeShutdownPrivilege", &p.Privileges[0].Luid);
    p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(5);
    say("%d", AdjustTokenPrivileges(t, FALSE, &p, sizeof old, &old, &n));
    say("error %lu, before %lu %lu %lx, %lu bytes", GetLastError(), old.PrivilegeCount, old.Privileges[0].Luid.LowPart, old.Privileges[0].Attributes, n);
    SetLastError(5);
    say("again %d", AdjustTokenPrivileges(t, FALSE, &p, sizeof old, &old, &n));
    say("error %lu, before %lu, %lu bytes", GetLastError(), old.PrivilegeCount, n);
    PRIVILEGE_SET s = {1, PRIVILEGE_SET_ALL_NECESSARY, {{p.Privileges[0].Luid, 0}}};
    BOOL yes = 9;
    say_e("have it", PrivilegeCheck(t, &s, &yes));
    say("%d", yes);
    p.Privileges[0].Attributes = 0;
    say_e("off", AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL));
    LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &p.Privileges[0].Luid);
    p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(5);
    say("one we do not have %d", AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL));
    say("error %lu", GetLastError());
    say_e("place without size", AdjustTokenPrivileges(t, FALSE, &p, sizeof old, &old, NULL));
    CloseHandle(t);
    t = own(TOKEN_QUERY);
    say_e("no right", AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL));
    CloseHandle(t);
}
T(GetUserNameW) {
    WCHAR w[257], e[257];
    DWORD n = 257;
    say_e("name", GetUserNameW(w, &n));
    say("%d %d", n == wcslen(w) + 1, GetEnvironmentVariableW(L"USERNAME", e, 257) == n - 1 && !_wcsicmp(w, e));
    DWORD need = n;
    n = 1;
    say_e("too small", GetUserNameW(w, &n));
    say("%d", n == need);
    n = 0;
    say_e("size", GetUserNameW(NULL, &n));
    say("%d", n == need);
}
T(GetUserNameA) {
    char a[257], e[257];
    DWORD n = 257;
    say_e("name", GetUserNameA(a, &n));
    say("%d %d", n == strlen(a) + 1, GetEnvironmentVariableA("USERNAME", e, 257) == n - 1 && !_stricmp(a, e));
    n = 1;
    say_e("too small", GetUserNameA(a, &n));
    say("%d", n > 1);
}
T(DuplicateToken) {
    HANDLE t = own(TOKEN_DUPLICATE | TOKEN_QUERY), d = NULL;
    say_e("identification", DuplicateToken(t, SecurityIdentification, &d));
    SECURITY_IMPERSONATION_LEVEL l = 9;
    TOKEN_TYPE k = 9;
    DWORD n;
    GetTokenInformation(d, TokenImpersonationLevel, &l, 4, &n);
    GetTokenInformation(d, TokenType, &k, 4, &n);
    say("%d %d", l, k);
    HANDLE e = NULL;
    say_e("again but higher", DuplicateToken(d, SecurityImpersonation, &e));
    CloseHandle(d), CloseHandle(t);
    t = own(TOKEN_QUERY);
    say_e("no right", DuplicateToken(t, SecurityImpersonation, &d));
    CloseHandle(t);
}
T(DuplicateTokenEx) {
    HANDLE t = own(TOKEN_ALL_ACCESS), d = NULL, e = NULL;
    say_e("primary", DuplicateTokenEx(t, TOKEN_QUERY, NULL, SecurityAnonymous, TokenPrimary, &d));
    TOKEN_TYPE k = 9;
    DWORD n;
    GetTokenInformation(d, TokenType, &k, 4, &n);
    say("%d", k);
    say_e("it may only be asked", DuplicateTokenEx(d, 0, NULL, SecurityImpersonation, TokenPrimary, &e));
    CloseHandle(d);
    say_e("other type", DuplicateTokenEx(t, TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, NULL, SecurityImpersonation, TokenImpersonation, &d));
    say_e("same rights", DuplicateTokenEx(d, 0, NULL, SecurityIdentification, TokenImpersonation, &e));
    GetTokenInformation(e, TokenType, &k, 4, &n);
    say("%d", k);
    TOKEN_STATISTICS a, b;
    GetTokenInformation(t, TokenStatistics, &a, sizeof a, &n), GetTokenInformation(d, TokenStatistics, &b, sizeof b, &n);
    say("same logon %d, own number %d", !memcmp(&a.AuthenticationId, &b.AuthenticationId, 8), memcmp(&a.TokenId, &b.TokenId, 8) != 0);
    CloseHandle(d), CloseHandle(e), CloseHandle(t);
    say_e("no token", DuplicateTokenEx(NULL, 0, NULL, SecurityImpersonation, TokenPrimary, &d));
}
T(SetThreadToken) {
    HANDLE t = own(TOKEN_ALL_ACCESS), d, now;
    say_e("a primary one", SetThreadToken(NULL, t));
    DuplicateTokenEx(t, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &d);
    say_e("set", SetThreadToken(NULL, d));
    say_e("there", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &now));
    CloseHandle(now);
    HANDLE me = GetCurrentThread();
    say_e("take away", SetThreadToken(&me, NULL));
    say_e("gone", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &now));
    CloseHandle(d), CloseHandle(t);
}
T(RevertToSelf) {
    say_e("nothing to go back from", RevertToSelf());
    ImpersonateSelf(SecurityImpersonation);
    say_e("back", RevertToSelf());
}
T(CheckTokenMembership) {
    struct {
        const char *name;
        WELL_KNOWN_SID_TYPE k;
    } all[] = {{"everyone", WinWorldSid}, {"users", WinBuiltinUsersSid}, {"administrators", WinBuiltinAdministratorsSid}, {"system", WinLocalSystemSid}, {"interactive", WinInteractiveSid}, {"guests", WinBuiltinGuestsSid}, {"network", WinNetworkSid}};
    BYTE s[SECURITY_MAX_SID_SIZE];
    for (int i = 0; i < 7; i++) {
        DWORD n = sizeof s;
        BOOL in = 9;
        CreateWellKnownSid(all[i].k, NULL, s, &n);
        say_e(all[i].name, CheckTokenMembership(NULL, s, &in));
        say("%d", in);
    }
    HANDLE t = own(TOKEN_ALL_ACCESS);
    BOOL in;
    say_e("a primary token", CheckTokenMembership(t, s, &in));
    CloseHandle(t);
}
T(MapGenericMask) {
    GENERIC_MAPPING g = {FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    DWORD all[] = {GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL, GENERIC_READ | GENERIC_WRITE, 5, 0, MAXIMUM_ALLOWED | GENERIC_READ};
    for (int i = 0; i < 8; i++) {
        DWORD m = all[i];
        MapGenericMask(&m, &g);
        say("%lx %lx", all[i], m);
    }
}
T(AccessCheck) {
    HANDLE t = own(TOKEN_ALL_ACCESS), d;
    GENERIC_MAPPING g = {KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS};
    PRIVILEGE_SET p;
    struct {
        const char *name, *sd;
        DWORD want;
    } all[] = {
        {"everyone may read", "O:SYG:SYD:(A;;KR;;;WD)", KEY_READ},
        {"but not write", "O:SYG:SYD:(A;;KR;;;WD)", KEY_WRITE},
        {"no list", "O:SYG:SY", KEY_ALL_ACCESS},
        {"empty list", "O:SYG:SYD:", KEY_READ},
        {"refused first", "O:SYG:SYD:(D;;KR;;;WD)(A;;KA;;;WD)", KEY_READ},
        {"allowed first", "O:SYG:SYD:(A;;KA;;;WD)(D;;KR;;;WD)", KEY_READ},
        {"administrators only", "O:SYG:SYD:(A;;KA;;;BA)", KEY_READ},
        {"the most", "O:SYG:SYD:(A;;KR;;;WD)(A;;0x2;;;BU)", MAXIMUM_ALLOWED},
        {"a higher level", "O:SYG:SYD:(A;;KA;;;WD)S:(ML;;NW;;;HI)", KEY_SET_VALUE},
        {"read from below", "O:SYG:SYD:(A;;KA;;;WD)S:(ML;;NW;;;HI)", KEY_QUERY_VALUE},
        {"nothing wanted", "O:SYG:SYD:", 0},
        {"the most, more than there is", "O:SYG:SYD:(A;;0x1ff;;;WD)", MAXIMUM_ALLOWED},
        {"the most, no list", "O:SYG:SY", MAXIMUM_ALLOWED},
    };
    DuplicateToken(t, SecurityIdentification, &d);
    for (int i = 0; i < 13; i++) {
        PSECURITY_DESCRIPTOR sd = NULL;
        DWORD n = sizeof p, got = 99;
        BOOL ok = 9;
        ConvertStringSecurityDescriptorToSecurityDescriptorA(all[i].sd, 1, &sd, NULL);
        say_e(all[i].name, AccessCheck(sd, d, all[i].want, &g, &p, &n, &got, &ok));
        SetLastError(0);
        say("%d %lx", ok, got);
        LocalFree(sd);
    }
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD n = sizeof p, got;
    BOOL ok;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("O:SYG:SYD:(A;;KR;;;WD)", 1, &sd, NULL);
    say_e("generic", AccessCheck(sd, d, GENERIC_READ, &g, &p, &n, &got, &ok));
    say_e("a primary token", AccessCheck(sd, t, KEY_READ, &g, &p, &n, &got, &ok));
    LocalFree(sd);
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;KR;;;WD)", 1, &sd, NULL);
    say_e("no owner", AccessCheck(sd, d, KEY_READ, &g, &p, &n, &got, &ok));
    LocalFree(sd);
    CloseHandle(d), CloseHandle(t);
}
T(AccessCheckByType) {
    HANDLE t = own(TOKEN_ALL_ACCESS), d;
    GENERIC_MAPPING g = {KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS};
    PRIVILEGE_SET p;
    BYTE all[SECURITY_MAX_SID_SIZE], system[SECURITY_MAX_SID_SIZE];
    DWORD a = sizeof all, s = sizeof system;
    CreateWellKnownSid(WinWorldSid, NULL, all, &a);
    CreateWellKnownSid(WinLocalSystemSid, NULL, system, &s);
    DuplicateToken(t, SecurityIdentification, &d);
    PSECURITY_DESCRIPTOR sd = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("O:SYG:SYD:(A;;KR;;;PS)", 1, &sd, NULL);
    PSID who[] = {NULL, all, system};
    for (int i = 0; i < 3; i++) {
        DWORD n = sizeof p, got = 99;
        BOOL ok = 9;
        BOOL r = AccessCheckByType(sd, who[i], d, KEY_READ, NULL, 0, &g, &p, &n, &got, &ok);
        say("the object stands for %d: %d %d %lx", i, r, ok, got);
    }
    LocalFree(sd);
    CloseHandle(d), CloseHandle(t);
}
T(CreateProcessAsUserW) {
    HANDLE t = own(TOKEN_ALL_ACCESS), d;
    WCHAR me[MAX_PATH + 40];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    wcscat(me, L" none");
    STARTUPINFOW s = {sizeof s};
    PROCESS_INFORMATION p = {0};
    s.dwFlags = STARTF_USESTDHANDLES;
    say_e("with an own token", CreateProcessAsUserW(t, NULL, me, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &s, &p));
    if (p.hProcess) {
        DWORD c = 9;
        say("%lu", WaitForSingleObject(p.hProcess, 20000));
        GetExitCodeProcess(p.hProcess, &c);
        say("%lu", c);
        CloseHandle(p.hProcess), CloseHandle(p.hThread);
    }
    DuplicateTokenEx(t, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &d);
    p.hProcess = NULL;
    say_e("with a copy", CreateProcessAsUserW(d, NULL, me, NULL, NULL, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &s, &p));
    if (p.hProcess) TerminateProcess(p.hProcess, 3), CloseHandle(p.hProcess), CloseHandle(p.hThread);
    CloseHandle(d);
    d = own(TOKEN_QUERY);
    say_e("no right", CreateProcessAsUserW(d, NULL, me, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &s, &p));
    say_e("no file", CreateProcessAsUserW(t, L"nothing.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &s, &p));
    CloseHandle(d), CloseHandle(t);
}
static DWORD WINAPI client(void *name) {
    HANDLE h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n;
    char b[4];
    WriteFile(h, "hi", 2, &n, NULL);
    ReadFile(h, b, 1, &n, NULL);
    CloseHandle(h);
    return 0;
}
T(ImpersonateNamedPipeClient) {
    char name[80], b[8];
    DWORD n;
    sprintf(name, "\\\\.\\pipe\\pdtest-secure-%lu", GetCurrentProcessId());
    HANDLE p = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 64, 64, 0, NULL), t, tok;
    say_e("nobody there", ImpersonateNamedPipeClient(p));
    t = CreateThread(NULL, 0, client, name, 0, NULL);
    ConnectNamedPipe(p, NULL);
    ReadFile(p, b, 2, &n, NULL);
    say_e("act as the client", ImpersonateNamedPipeClient(p));
    say_e("token", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok));
    SECURITY_IMPERSONATION_LEVEL l = 9;
    GetTokenInformation(tok, TokenImpersonationLevel, &l, 4, &n);
    say("%d", l);
    CloseHandle(tok);
    RevertToSelf();
    WriteFile(p, "x", 1, &n, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t), CloseHandle(p);
    say_e("no pipe", ImpersonateNamedPipeClient(NULL));
}
