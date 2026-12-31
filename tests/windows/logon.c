// Emulator only: logs on with accounts of the system.
// libs: advapi32 netapi32
// elevated
// says: own, empty: 0 1326
// says: own, guessed: 0 1326
// says: nobody: 0 1326
// says: made: 0
// says: wrong: 0 1326
// says: right: 1 0
// says: service: 0 1385
// says: token: kind 1 of pdtester
// says: acts: 1 as pdtester
// says: network: 1 0
// says: token: kind 2
#include <windows.h>
#include <lm.h>
#include <stdio.h>

static HANDLE on(const char *what, const wchar_t *user, const wchar_t *domain, const wchar_t *word, DWORD how) {
    HANDLE t = 0;
    BOOL ok = LogonUserW(user, domain, word, how, LOGON32_PROVIDER_DEFAULT, &t);
    printf("%s: %d %lu\n", what, ok, ok ? 0 : GetLastError());
    return t;
}
int main(void) {
    wchar_t me[100];
    DWORD n = 100;
    GetUserNameW(me, &n);
    on("own, empty", me, L".", L"", LOGON32_LOGON_NETWORK);
    on("own, guessed", me, NULL, L"password1", LOGON32_LOGON_INTERACTIVE);
    on("nobody", L"pdnobody", L".", L"x", LOGON32_LOGON_INTERACTIVE);
    USER_INFO_1 u = {L"pdtester", L"Secret 1", 0, USER_PRIV_USER, NULL, NULL, UF_SCRIPT, NULL};
    printf("made: %lu\n", NetUserAdd(NULL, 1, (BYTE *)&u, NULL));
    on("wrong", L"pdtester", L".", L"secret 1", LOGON32_LOGON_INTERACTIVE);
    HANDLE t = on("right", L"pdtester", L".", L"Secret 1", LOGON32_LOGON_INTERACTIVE);
    on("service", L"pdtester", L".", L"Secret 1", LOGON32_LOGON_SERVICE);
    TOKEN_TYPE kind = 0;
    BYTE b[200];
    if (!GetTokenInformation(t, TokenType, &kind, sizeof kind, &n) || !GetTokenInformation(t, TokenUser, b, sizeof b, &n)) printf("token: %lu\n", GetLastError());
    wchar_t name[100], domain[100];
    DWORD a = 100, d = 100;
    SID_NAME_USE use;
    LookupAccountSidW(NULL, ((TOKEN_USER *)b)->User.Sid, name, &a, domain, &d, &use);
    printf("token: kind %d of %ls\n", kind, name);
    printf("acts: %d", ImpersonateLoggedOnUser(t));
    n = 100;
    GetUserNameW(name, &n);
    printf(" as %ls\n", name);
    RevertToSelf();
    t = on("network", L"pdtester", L".", L"Secret 1", LOGON32_LOGON_NETWORK);
    GetTokenInformation(t, TokenType, &kind, sizeof kind, &n);
    printf("token: kind %d\n", kind);
    return 0;
}
