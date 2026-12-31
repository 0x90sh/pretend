// libs: advapi32 userenv netapi32 rpcrt4
#include "api.h"
#include <lm.h>
#include <rpc.h>
#include <userenv.h>

static HANDLE own(DWORD access) {
    HANDLE t = NULL;
    OpenProcessToken(GetCurrentProcess(), access, &t);
    return t;
}
static const WCHAR *in(const WCHAR *env, const WCHAR *name) {
    size_t n = wcslen(name);
    for (; env && *env; env += wcslen(env) + 1)
        if (!_wcsnicmp(env, name, n) && env[n] == '=') return env + n + 1;
    return NULL;
}
T(GetUserProfileDirectoryW) {
    HANDLE t = own(TOKEN_QUERY);
    WCHAR w[MAX_PATH], e[MAX_PATH];
    DWORD n = MAX_PATH;
    say_e("ask", GetUserProfileDirectoryW(t, w, &n));
    GetEnvironmentVariableW(L"USERPROFILE", e, MAX_PATH);
    say("%d %d", !_wcsicmp(w, e), n == wcslen(w) + 1);
    DWORD need = n;
    n = 3;
    say_e("too small", GetUserProfileDirectoryW(t, w, &n));
    say("%d", n == need);
    n = 0;
    say_e("size", GetUserProfileDirectoryW(t, NULL, &n));
    say("%d", n == need);
    CloseHandle(t);
    n = MAX_PATH;
    say_e("no token", GetUserProfileDirectoryW(NULL, w, &n));
    say_e("all users", (n = MAX_PATH, GetAllUsersProfileDirectoryW(w, &n)));
    say("%ls", w);
}
T(CreateEnvironmentBlock) {
    HANDLE t = own(TOKEN_QUERY | TOKEN_DUPLICATE);
    WCHAR *env = NULL, *copy;
    say_e("for the user", CreateEnvironmentBlock((void **)&env, t, FALSE));
    const WCHAR *names[] = {L"USERNAME", L"USERPROFILE", L"APPDATA", L"LOCALAPPDATA", L"SystemRoot", L"TEMP", L"Path", L"ComSpec", L"PROCESSOR_ARCHITECTURE", L"ProgramData", L"COMPUTERNAME", L"pdtest"};
    for (int i = 0; i < 12; i++) {
        WCHAR own[4000];
        const WCHAR *v = in(env, names[i]);
        own[0] = 0;
        GetEnvironmentVariableW(names[i], own, 4000);
        say("%ls %d %d", names[i], v != NULL, v && (i == 5 || i == 6 || i == 8 || !_wcsicmp(own, v)));
    }
    int order = 1;
    for (const WCHAR *a = env, *b; a && *a && *(b = a + wcslen(a) + 1); a = b) {
        size_t x = wcscspn(a, L"="), y = wcscspn(b, L"=");
        if (CompareStringOrdinal(a, (int)x, b, (int)y, TRUE) == CSTR_GREATER_THAN) order = 0;
    }
    say("order %d", order);
    DestroyEnvironmentBlock(env);
    say_e("for the system", CreateEnvironmentBlock((void **)&env, NULL, FALSE));
    say("%d %d", in(env, L"SystemRoot") != NULL, in(env, L"APPDATA") == NULL);
    DestroyEnvironmentBlock(env);
    SetEnvironmentVariableW(L"pdtest", L"1");
    say_e("with the own", CreateEnvironmentBlock((void **)&copy, t, TRUE));
    say("%d", in(copy, L"pdtest") != NULL);
    DestroyEnvironmentBlock(copy);
    CloseHandle(t);
}
T(DestroyEnvironmentBlock) {
    WCHAR *env = NULL;
    CreateEnvironmentBlock((void **)&env, NULL, FALSE);
    say_e("one", DestroyEnvironmentBlock(env));
    say_e("none", DestroyEnvironmentBlock(NULL));
}
T(NetApiBufferFree) {
    void *p = NULL;
    DWORD n = 0;
    say("%lu", NetApiBufferAllocate(100, &p));
    say("%lu", NetApiBufferSize(p, &n));
    say("%d", n >= 100);
    say("%lu", NetApiBufferFree(p));
    say("NULL %lu", NetApiBufferFree(NULL));
    WKSTA_INFO_100 *w = NULL;
    say("%lu", NetWkstaGetInfo(NULL, 100, (BYTE **)&w));
    WCHAR pc[64];
    n = 64;
    GetComputerNameW(pc, &n);
    say("%lu %d %lu.%lu", w->wki100_platform_id, !_wcsicmp(pc, w->wki100_computername), w->wki100_ver_major, w->wki100_ver_minor);
    NetApiBufferFree(w);
    WCHAR me[64];
    n = 64;
    GetUserNameW(me, &n);
    USER_INFO_1 *u = NULL;
    say("%lu", NetUserGetInfo(NULL, me, 1, (BYTE **)&u));
    if (u) say("%d %d %lu %d", !_wcsicmp(me, u->usri1_name), u->usri1_password == NULL, u->usri1_priv, (u->usri1_flags & UF_NORMAL_ACCOUNT) != 0);
    NetApiBufferFree(u);
    say("nobody %lu", NetUserGetInfo(NULL, L"pdtest-none", 1, (BYTE **)&u));
    LOCALGROUP_INFO_0 *g = NULL;
    DWORD got = 0, all = 0;
    say("%lu", NetLocalGroupEnum(NULL, 0, (BYTE **)&g, MAX_PREFERRED_LENGTH, &got, &all, NULL));
    say("%d %d", got > 5, got == all);
    NetApiBufferFree(g);
    NETSETUP_JOIN_STATUS j = 0;
    WCHAR *d = NULL;
    say("%lu", NetGetJoinInformation(NULL, &d, &j));
    say("%d", j == NetSetupWorkgroupName || j == NetSetupDomainName);
    NetApiBufferFree(d);
}
T(UuidCreate) {
    UUID a, b;
    say("%ld", UuidCreate(&a));
    say("%ld", UuidCreate(&b));
    say("%d %x %x", memcmp(&a, &b, 16) != 0, a.Data3 >> 12, a.Data4[0] >> 6);
}
T(UuidToStringW) {
    UUID a = {0x5a1c7e02, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}}, b;
    RPC_WSTR w = NULL;
    say("%ld", UuidToStringW(&a, &w));
    say("%ls", (WCHAR *)w);
    say("%ld", UuidFromStringW(w, &b));
    say("%d", !memcmp(&a, &b, 16));
    RpcStringFreeW(&w);
    say("%ld", UuidFromStringW((RPC_WSTR)L"5a1c7e02", &b));
}
T(RpcStringFreeW) {
    RPC_WSTR w = NULL, p = NULL, e = NULL;
    say("%ld", RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"pdtest", NULL, &w));
    say("%ls", (WCHAR *)w);
    say("%ld", RpcStringBindingParseW(w, NULL, &p, NULL, &e, NULL));
    say("%ls %ls", (WCHAR *)p, (WCHAR *)e);
    RpcStringFreeW(&p), RpcStringFreeW(&e);
    say("%ld", RpcStringFreeW(&w));
    say("%d", w == NULL);
    say("%ld", RpcStringFreeW(&w));
}
