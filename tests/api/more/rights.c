// libs: advapi32 authz secur32 wtsapi32 userenv
#include "api.h"
#include <sddl.h>
#include <aclapi.h>
#include <authz.h>
#include <ntsecapi.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <wincred.h>

static PSID level(DWORD rid) {
    static BYTE b[4][SECURITY_MAX_SID_SIZE];
    static int at;
    SID_IDENTIFIER_AUTHORITY a = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID s = b[at++ & 3];
    InitializeSid(s, &a, 1), *GetSidSubAuthority(s, 0) = rid;
    return s;
}
T(AddMandatoryAce) {
    BYTE b[200];
    ACL *a = (ACL *)b;
    InitializeAcl(a, sizeof b, ACL_REVISION);
    say_e("low, not to be written", AddMandatoryAce(a, ACL_REVISION, 0, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, level(SECURITY_MANDATORY_LOW_RID)));
    say_e("high, for what is below", AddMandatoryAce(a, ACL_REVISION, CONTAINER_INHERIT_ACE, SYSTEM_MANDATORY_LABEL_NO_READ_UP, level(SECURITY_MANDATORY_HIGH_RID)));
    say("%d entries", a->AceCount);
    for (int i = 0; i < a->AceCount; i++) {
        SYSTEM_MANDATORY_LABEL_ACE *e;
        GetAce(a, i, (void **)&e);
        say("kind %x, flags %x, %d bytes, mask %lx, level %lx", e->Header.AceType, e->Header.AceFlags, e->Header.AceSize, e->Mask, *GetSidSubAuthority((PSID)&e->SidStart, 0));
    }
    SECURITY_DESCRIPTOR d;
    char *text = NULL;
    InitializeSecurityDescriptor(&d, SECURITY_DESCRIPTOR_REVISION), SetSecurityDescriptorSacl(&d, TRUE, a, FALSE);
    BOOL ok = ConvertSecurityDescriptorToStringSecurityDescriptorA(&d, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, &text, NULL);
    say("%s", ok ? text : "none");
    LocalFree(text);
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    BYTE all[SECURITY_MAX_SID_SIZE];
    InitializeSid(all, &world, 1), *GetSidSubAuthority(all, 0) = 0;
    say_e("everyone is no level", AddMandatoryAce(a, ACL_REVISION, 0, 1, all));
    say_e("unknown bits", AddMandatoryAce(a, ACL_REVISION, 0, 0x100, level(SECURITY_MANDATORY_LOW_RID)));
    InitializeAcl(a, sizeof(ACL) + 8, ACL_REVISION);
    say_e("no room", AddMandatoryAce(a, ACL_REVISION, 0, 1, level(SECURITY_MANDATORY_LOW_RID)));
}
T(MakeSelfRelativeSD) {
    SECURITY_DESCRIPTOR d;
    BYTE acl[100], out[200];
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    BYTE system[SECURITY_MAX_SID_SIZE];
    DWORD n = 0;
    InitializeSid(system, &nt, 1), *GetSidSubAuthority(system, 0) = SECURITY_LOCAL_SYSTEM_RID;
    InitializeAcl((ACL *)acl, sizeof acl, ACL_REVISION), AddAccessAllowedAce((ACL *)acl, ACL_REVISION, GENERIC_ALL, system);
    InitializeSecurityDescriptor(&d, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&d, system, FALSE), SetSecurityDescriptorDacl(&d, TRUE, (ACL *)acl, FALSE);
    say_e("how long", MakeSelfRelativeSD(&d, NULL, &n));
    say("%lu", n);
    say_e("in one piece", MakeSelfRelativeSD(&d, out, &n));
    SECURITY_DESCRIPTOR_CONTROL c = 0;
    DWORD v = 0;
    GetSecurityDescriptorControl(out, &c, &v);
    say("valid %d, control %x, revision %lu, %lu bytes", IsValidSecurityDescriptor(out), c, v, GetSecurityDescriptorLength(out));
    PSID o = NULL;
    BOOL def;
    GetSecurityDescriptorOwner(out, &o, &def);
    say("the owner is inside %d, the same %d", (BYTE *)o > out && (BYTE *)o < out + n, o && EqualSid(o, system));
    char *text = NULL;
    ConvertSecurityDescriptorToStringSecurityDescriptorA(out, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, NULL);
    say("%s", text ? text : "none");
    LocalFree(text);
    DWORD m = n;
    BYTE again[200];
    say_e("one that is in one piece already", MakeSelfRelativeSD(out, again, &m));
}

static int freed;
static BOOL CALLBACK check(AUTHZ_CLIENT_CONTEXT_HANDLE c, ACE_HEADER *a, void *p, BOOL *fits) { *fits = TRUE; return TRUE; }
static BOOL CALLBACK groups(AUTHZ_CLIENT_CONTEXT_HANDLE c, void *p, SID_AND_ATTRIBUTES **a, DWORD *n, SID_AND_ATTRIBUTES **b, DWORD *m) {
    *a = *b = NULL, *n = *m = 0;
    say("  asked for groups, given %d", p != NULL);
    return TRUE;
}
static void CALLBACK free_groups(SID_AND_ATTRIBUTES *a) { freed++; }
static BYTE everyone[SECURITY_MAX_SID_SIZE];
static BOOL client(AUTHZ_RESOURCE_MANAGER_HANDLE m, AUTHZ_CLIENT_CONTEXT_HANDLE *c, void *p) {
    LUID none = {0};
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    InitializeSid(everyone, &world, 1), *GetSidSubAuthority(everyone, 0) = 0;
    return AuthzInitializeContextFromSid(AUTHZ_SKIP_TOKEN_GROUPS, everyone, m, NULL, none, p, c);
}
static void ask(AUTHZ_CLIENT_CONTEXT_HANDLE c, const char *who, DWORD want) {
    PSECURITY_DESCRIPTOR d = NULL;
    AUTHZ_ACCESS_REQUEST q = {want};
    DWORD got = 0, e = 99;
    AUTHZ_ACCESS_REPLY r = {1, &got, NULL, &e};
    ConvertStringSecurityDescriptorToSecurityDescriptorA("O:SYG:SYD:(A;;0x3;;;WD)", SDDL_REVISION_1, &d, NULL);
    SetLastError(0);
    BOOL ok = AuthzAccessCheck(0, c, &q, NULL, d, NULL, 0, &r, NULL);
    say("%s: %d, may %lx, error %lu", who, ok, got, ok ? e : GetLastError());
    LocalFree(d);
}
T(AuthzInitializeResourceManager) {
    AUTHZ_RESOURCE_MANAGER_HANDLE m = NULL, other = NULL;
    AUTHZ_CLIENT_CONTEXT_HANDLE c = NULL;
    say_e("plain", AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, NULL, NULL, NULL, L"Pd", &m));
    say_e("somebody", client(m, &c, NULL));
    ask(c, "allowed", 1), ask(c, "too much", 4);
    AuthzFreeContext(c), c = NULL;
    say_e("freed", AuthzFreeResourceManager(m));
    say_e("with an own say", AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, check, groups, free_groups, NULL, &other));
    say_e("somebody", client(other, &c, &freed));
    AuthzFreeContext(c);
    say_e("freed", AuthzFreeResourceManager(other));
    say_e("unknown flags", AuthzInitializeResourceManager(0x8000, NULL, NULL, NULL, NULL, &m));
    say_e("no place", AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, NULL, NULL, NULL, NULL, NULL));
}
T(AuthzFreeContext) {
    AUTHZ_RESOURCE_MANAGER_HANDLE m = NULL;
    AUTHZ_CLIENT_CONTEXT_HANDLE a = NULL, b = NULL;
    LUID none = {0};
    AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, NULL, NULL, NULL, NULL, &m);
    client(m, &a, NULL);
    say_e("one made from it", AuthzInitializeContextFromAuthzContext(0, a, NULL, none, NULL, &b));
    say_e("the first is freed", AuthzFreeContext(a));
    ask(b, "the second still answers", 3);
    say_e("the second is freed", AuthzFreeContext(b));
    say_e("NULL", AuthzFreeContext(NULL));
    AuthzFreeResourceManager(m);
}

T(WTSQueryUserToken) {
    HANDLE t = (HANDLE)5;
    say_e("this session", WTSQueryUserToken(WTSGetActiveConsoleSessionId(), &t));
    say("untouched %d", t == (HANDLE)5);
    say_e("no such session", WTSQueryUserToken(54321, &t));
    say_e("no place", WTSQueryUserToken(WTSGetActiveConsoleSessionId(), NULL));
}
T(LsaConnectUntrusted) {
    HANDLE h = NULL, g = NULL;
    say("%lx", LsaConnectUntrusted(&h));
    say("something %d", h != NULL);
    NTSTATUS r = LsaConnectUntrusted(&g);
    say("another one %lx, not the same %d", r, g != h);
    say("closed %lx", LsaDeregisterLogonProcess(h));
    say("closed %lx", LsaDeregisterLogonProcess(g));
}
static NTSTATUS package(HANDLE h, const char *name, ULONG *id) {
    LSA_STRING s = {(USHORT)strlen(name), (USHORT)(strlen(name) + 1), (char *)name};
    return LsaLookupAuthenticationPackage(h, &s, id);
}
T(LsaLookupAuthenticationPackage) {
    HANDLE h = NULL;
    ULONG a = 999, b = 999, c = 999, d = 999;
    LsaConnectUntrusted(&h);
    NTSTATUS r = package(h, MSV1_0_PACKAGE_NAME, &a);
    say("%lx %d", r, a != 999);
    r = package(h, MICROSOFT_KERBEROS_NAME_A, &b);
    say("%lx %d", r, b != 999);
    r = package(h, "Negotiate", &c);
    say("%lx, three different ones %d", r, a != b && b != c && a != c);
    package(h, MSV1_0_PACKAGE_NAME, &d);
    say("the same again %d", a == d);
    r = package(h, "Pd Package", &d);
    say("unknown %lx, %lx", r, LsaNtStatusToWinError(r));
    LsaDeregisterLogonProcess(h);
}
T(LsaFreeReturnBuffer) {
    HANDLE h = NULL;
    ULONG id = 0, n = 0;
    TOKEN_STATISTICS t;
    HANDLE own;
    SECURITY_LOGON_SESSION_DATA *d = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &own);
    GetTokenInformation(own, TokenStatistics, &t, sizeof t, &n);
    CloseHandle(own);
    NTSTATUS r = LsaGetLogonSessionData(&t.AuthenticationId, &d);
    say("%lx, about this one %d, has a user %d", r, d && !memcmp(&d->LogonId, &t.AuthenticationId, sizeof(LUID)), d && d->UserName.Length > 0);
    say("given back %lx", LsaFreeReturnBuffer(d));
    LUID *all = NULL;
    r = LsaEnumerateLogonSessions(&n, &all);
    int mine = 0;
    for (ULONG i = 0; i < n; i++) mine += !memcmp(all + i, &t.AuthenticationId, sizeof(LUID));
    say("%lx, one of them is this %d", r, mine);
    say("given back %lx", LsaFreeReturnBuffer(all));
    LUID none = {0x12345, 0x777};
    d = NULL;
    say("no such logon %lx", LsaGetLogonSessionData(&none, &d));
    say("nothing %lx", LsaFreeReturnBuffer(NULL));
}
T(CredReadW) {
    CREDENTIALW *c = (void *)5;
    say_e("unknown name", CredReadW(L"PdTest/none/here", CRED_TYPE_GENERIC, 0, &c));
    say_e("unknown name of a domain", CredReadW(L"PdTest-none", CRED_TYPE_DOMAIN_PASSWORD, 0, &c));
    say_e("no such kind", CredReadW(L"PdTest/none/here", 77, 0, &c));
    say_e("flags", CredReadW(L"PdTest/none/here", CRED_TYPE_GENERIC, 1, &c));
    say_e("empty name", CredReadW(L"", CRED_TYPE_GENERIC, 0, &c));
    say_e("NULL", CredReadW(NULL, CRED_TYPE_GENERIC, 0, &c));
}
T(LeaveCriticalPolicySection) {
    SetLastError(0);
    HANDLE h = EnterCriticalPolicySection(FALSE);
    say("entered %d", h != NULL);
    say_e("left", LeaveCriticalPolicySection(h));
    h = EnterCriticalPolicySection(FALSE);
    say("and once more %d", h != NULL);
    say_e("left", LeaveCriticalPolicySection(h));
    say_e("NULL", LeaveCriticalPolicySection(NULL));
}
T(EnumServicesStatusExW) {
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    DWORD need = 0, n = 0, on = 0, total = 0, runs = 0, rpc = 0;
    say("%d", m != NULL);
    say_e("how much room", EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &n, &on, NULL));
    say("some %d, none yet %lu", need > 0, n);
    BYTE *b = malloc(256 * 1024);
    BOOL ok;
    on = 0;
    do {
        SetLastError(0);
        ok = EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, b, 256 * 1024, &need, &n, &on, NULL);
        ENUM_SERVICE_STATUS_PROCESSW *s = (void *)b;
        for (DWORD i = 0; i < n; i++) {
            total++, runs += s[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
            rpc += !_wcsicmp(s[i].lpServiceName, L"RpcSs") && s[i].ServiceStatusProcess.dwProcessId != 0;
        }
    } while (!ok && GetLastError() == ERROR_MORE_DATA && n);
    say("%d, some run %d, not all %d, one is RpcSs %lu", ok, runs > 0, runs < total, rpc);
    on = 0;
    say_e("a group that is not there", EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, b, 256 * 1024, &need, &n, &on, L"Pd no such group"));
    say_e("no such level", EnumServicesStatusExW(m, 7, SERVICE_WIN32, SERVICE_STATE_ALL, b, 256 * 1024, &need, &n, &on, NULL));
    say_e("no kind", EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, 0, SERVICE_STATE_ALL, b, 256 * 1024, &need, &n, &on, NULL));
    free(b);
    CloseServiceHandle(m);
    say_e("NULL", EnumServicesStatusExW(NULL, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &n, &on, NULL));
}
