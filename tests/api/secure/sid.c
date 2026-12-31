// libs: advapi32
#include "api.h"
#include <aclapi.h>
#include <sddl.h>

static PSID known(WELL_KNOWN_SID_TYPE k) {
    static BYTE all[4][SECURITY_MAX_SID_SIZE];
    static int i;
    DWORD n = SECURITY_MAX_SID_SIZE;
    PSID s = all[++i & 3];
    CreateWellKnownSid(k, NULL, s, &n);
    return s;
}
static const char *text(PSID s) {
    static char b[4][200];
    static int i;
    char *t = NULL, *o = b[++i & 3];
    strcpy(o, s && ConvertSidToStringSidA(s, &t) ? t : "none");
    if (!strncmp(o, "S-1-5-21-", 9)) strcpy(o, "an account");
    LocalFree(t);
    return o;
}

T(AllocateAndInitializeSid) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID s = NULL;
    say_e("administrators", AllocateAndInitializeSid(&nt, 2, 32, 544, 0, 0, 0, 0, 0, 0, &s));
    say("%s", text(s));
    FreeSid(s);
    say_e("eight parts", AllocateAndInitializeSid(&nt, 8, 1, 2, 3, 4, 5, 6, 7, 8, &s));
    say("%s", text(s));
    FreeSid(s);
    say_e("nine", AllocateAndInitializeSid(&nt, 9, 1, 2, 3, 4, 5, 6, 7, 8, &s));
    say_e("none", AllocateAndInitializeSid(&nt, 0, 1, 2, 3, 4, 5, 6, 7, 8, &s));
    say("%s", text(s));
    FreeSid(s);
}
T(FreeSid) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID s = NULL;
    AllocateAndInitializeSid(&nt, 1, 18, 0, 0, 0, 0, 0, 0, 0, &s);
    say("%d", FreeSid(s) == NULL);
}
T(EqualSid) {
    say("%d %d", EqualSid(known(WinWorldSid), known(WinWorldSid)), EqualSid(known(WinWorldSid), known(WinLocalSystemSid)));
    say("same start %d", EqualSid(known(WinBuiltinUsersSid), known(WinBuiltinAdministratorsSid)));
    say("prefix %d", EqualPrefixSid(known(WinBuiltinUsersSid), known(WinBuiltinAdministratorsSid)));
}
T(GetLengthSid) {
    say("%lu %lu %lu", GetLengthSid(known(WinWorldSid)), GetLengthSid(known(WinBuiltinUsersSid)), GetSidLengthRequired(5));
}
T(CopySid) {
    BYTE b[64];
    memset(b, 0xcc, sizeof b);
    say_e("copy", CopySid(sizeof b, b, known(WinBuiltinUsersSid)));
    say_bytes("sid", b, 20);
    say_e("too small", CopySid(8, b, known(WinBuiltinUsersSid)));
}
T(IsValidSid) {
    BYTE b[SECURITY_MAX_SID_SIZE] = {1, 1, 0, 0, 0, 0, 0, 5, 18};
    say("%d", IsValidSid(b));
    b[0] = 2;
    say("other revision %d", IsValidSid(b));
    b[0] = 1, b[1] = 16;
    say("too many parts %d", IsValidSid(b));
    say("NULL %d", IsValidSid(NULL));
}
T(GetSidSubAuthority) {
    PSID s = known(WinBuiltinAdministratorsSid);
    say("%lu %lu", *GetSidSubAuthority(s, 0), *GetSidSubAuthority(s, 1));
    say("place %d", (BYTE *)GetSidSubAuthority(s, 1) == (BYTE *)s + 12);
    say_bytes("authority", GetSidIdentifierAuthority(s), 6);
}
T(GetSidSubAuthorityCount) {
    say("%d %d", *GetSidSubAuthorityCount(known(WinBuiltinAdministratorsSid)), *GetSidSubAuthorityCount(known(WinWorldSid)));
}
T(ConvertSidToStringSidW) {
    WCHAR *w = NULL;
    say_e("text", ConvertSidToStringSidW(known(WinBuiltinAdministratorsSid), &w));
    say("%ls", w);
    LocalFree(w);
    SID_IDENTIFIER_AUTHORITY great = {{1, 2, 3, 4, 5, 6}};
    PSID s;
    AllocateAndInitializeSid(&great, 1, 0xffffffff, 0, 0, 0, 0, 0, 0, 0, &s);
    say_e("great authority", ConvertSidToStringSidW(s, &w));
    say("%ls", w);
    LocalFree(w);
    FreeSid(s);
    BYTE bad[12] = {3, 1};
    say_e("no sid", ConvertSidToStringSidW(bad, &w));
    say_e("no place", ConvertSidToStringSidW(known(WinWorldSid), NULL));
}
T(ConvertStringSidToSidW) {
    PSID s = NULL;
    const WCHAR *all[] = {L"S-1-5-32-544", L"BA", L"SY", L"WD", L"S-1-5", L"S-2-5-1", L"", L"hello", L"S-1-0x5-20", L"s-1-1-0", L"S-1-5-32-544 ", L"BU"};
    for (int i = 0; i < 12; i++) {
        s = NULL;
        say("%ls", all[i]);
        say_e("sid", ConvertStringSidToSidW(all[i], &s));
        say("%s", text(s));
        LocalFree(s);
    }
    say_e("NULL", ConvertStringSidToSidW(NULL, &s));
}
T(CreateWellKnownSid) {
    BYTE b[SECURITY_MAX_SID_SIZE];
    for (int k = 0; k <= 119; k++) {
        DWORD n = sizeof b;
        SetLastError(0);
        BOOL ok = CreateWellKnownSid((WELL_KNOWN_SID_TYPE)k, NULL, b, &n);
        say("%d: %s %lu", k, ok ? text(b) : "no", GetLastError());
    }
    DWORD n = 4;
    say_e("too small", CreateWellKnownSid(WinWorldSid, NULL, b, &n));
    say("%lu", n);
    say("is it %d %d", IsWellKnownSid(known(WinWorldSid), WinWorldSid), IsWellKnownSid(known(WinWorldSid), WinLocalSid));
}
T(LookupAccountSidW) {
    WCHAR w[128], d[128];
    WELL_KNOWN_SID_TYPE all[] = {WinWorldSid, WinLocalSystemSid, WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinInteractiveSid, WinLocalServiceSid, WinHighLabelSid, WinCreatorOwnerSid};
    for (int i = 0; i < 8; i++) {
        DWORD n = 128, m = 128;
        SID_NAME_USE u = 0;
        w[0] = d[0] = 0;
        say_e("ask", LookupAccountSidW(NULL, known(all[i]), w, &n, d, &m, &u));
        say("%d use %d, %d %d, domain %d", all[i], u, n == wcslen(w), m == wcslen(d), d[0] != 0);
    }
    DWORD n = 0, m = 0;
    SID_NAME_USE u;
    say_e("sizes", LookupAccountSidW(NULL, known(WinBuiltinAdministratorsSid), NULL, &n, NULL, &m, &u));
    say("%d %d", n > 1, m > 1);
    BYTE b[64];
    HANDLE t;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    BYTE info[200];
    GetTokenInformation(t, TokenUser, info, sizeof info, &n);
    CloseHandle(t);
    n = m = 128;
    say_e("the user", LookupAccountSidW(NULL, ((TOKEN_USER *)info)->User.Sid, w, &n, d, &m, &u));
    WCHAR me[128], pc[64];
    GetEnvironmentVariableW(L"USERNAME", me, 128), GetEnvironmentVariableW(L"USERDOMAIN", pc, 64);
    say("%d %d %d", u, !_wcsicmp(w, me), !_wcsicmp(d, pc));
    CopySid(64, b, known(WinBuiltinUsersSid));
    *GetSidSubAuthority(b, 1) = 12345;
    n = m = 128;
    say_e("nobody", LookupAccountSidW(NULL, b, w, &n, d, &m, &u));
}
T(LookupAccountNameW) {
    BYTE s[SECURITY_MAX_SID_SIZE];
    WCHAR d[128], me[128], both[260], pc[64];
    DWORD n = sizeof s, m = 128;
    SID_NAME_USE u = 0;
    GetEnvironmentVariableW(L"USERNAME", me, 128), GetEnvironmentVariableW(L"USERDOMAIN", pc, 64);
    say_e("the user", LookupAccountNameW(NULL, me, s, &n, d, &m, &u));
    say("%s %lu %d %d", text(s), n, u, !_wcsicmp(d, pc));
    swprintf(both, 260, L"%ls\\%ls", pc, me);
    n = sizeof s, m = 128;
    say_e("with the computer", LookupAccountNameW(NULL, both, s, &n, d, &m, &u));
    say("%s %d", text(s), u);
    n = sizeof s, m = 128;
    say_e("the computer", LookupAccountNameW(NULL, pc, s, &n, d, &m, &u));
    say("%s %d", text(s), u);
    n = sizeof s, m = 128;
    say_e("a service", LookupAccountNameW(NULL, L"NT SERVICE\\TrustedInstaller", s, &n, d, &m, &u));
    say("%s %d %ls", text(s), u, d);
    n = sizeof s, m = 128;
    say_e("nobody", LookupAccountNameW(NULL, L"pdtest nobody", s, &n, d, &m, &u));
    n = m = 0;
    say_e("sizes", LookupAccountNameW(NULL, me, NULL, &n, NULL, &m, &u));
    say("%lu %d", n, m > 1);
}
T(InitializeAcl) {
    union {
        ACL a;
        BYTE b[64];
    } x;
    memset(&x, 0xcc, sizeof x);
    say_e("make", InitializeAcl(&x.a, sizeof x, ACL_REVISION));
    say("%d %d %d %d, valid %d", x.a.AclRevision, x.a.AclSize, x.a.AceCount, x.a.Sbz1, IsValidAcl(&x.a));
    say_e("too small", InitializeAcl(&x.a, 7, ACL_REVISION));
    say_e("revision", InitializeAcl(&x.a, 64, 1));
    say_e("too big", InitializeAcl(&x.a, 0x20000, ACL_REVISION));
}
T(AddAccessAllowedAce) {
    union {
        ACL a;
        BYTE b[48];
    } x;
    InitializeAcl(&x.a, sizeof x, ACL_REVISION);
    say_e("one", AddAccessAllowedAce(&x.a, ACL_REVISION, 0x1ff, known(WinBuiltinUsersSid)));
    say("%d", x.a.AceCount);
    say_bytes("ace", x.b + 8, 24);
    say_e("no room", AddAccessAllowedAce(&x.a, ACL_REVISION, 0x1ff, known(WinBuiltinUsersSid)));
    BYTE bad[12] = {9, 1};
    say_e("no sid", AddAccessAllowedAce(&x.a, ACL_REVISION, 1, bad));
    say_e("revision", AddAccessAllowedAce(&x.a, 1, 1, known(WinWorldSid)));
}
T(GetAce) {
    union {
        ACL a;
        BYTE b[100];
    } x;
    ACCESS_ALLOWED_ACE *e = NULL;
    InitializeAcl(&x.a, sizeof x, ACL_REVISION);
    AddAccessAllowedAce(&x.a, ACL_REVISION, 1, known(WinWorldSid));
    AddAccessDeniedAce(&x.a, ACL_REVISION, 2, known(WinBuiltinUsersSid));
    say_e("first", GetAce(&x.a, 0, (void **)&e));
    say("%d %d %d %lx %s", e->Header.AceType, e->Header.AceFlags, e->Header.AceSize, e->Mask, text(&e->SidStart));
    say_e("second", GetAce(&x.a, 1, (void **)&e));
    say("%d %d %lx %s", e->Header.AceType, e->Header.AceSize, e->Mask, text(&e->SidStart));
    say_e("third", GetAce(&x.a, 2, (void **)&e));
    say_e("delete", DeleteAce(&x.a, 0));
    GetAce(&x.a, 0, (void **)&e);
    say("%d %d", x.a.AceCount, e->Header.AceType);
}
T(GetAclInformation) {
    union {
        ACL a;
        BYTE b[100];
    } x;
    InitializeAcl(&x.a, sizeof x, ACL_REVISION);
    AddAccessAllowedAce(&x.a, ACL_REVISION, 1, known(WinWorldSid));
    ACL_SIZE_INFORMATION s;
    ACL_REVISION_INFORMATION r;
    say_e("sizes", GetAclInformation(&x.a, &s, sizeof s, AclSizeInformation));
    say("%lu %lu %lu", s.AceCount, s.AclBytesInUse, s.AclBytesFree);
    say_e("revision", GetAclInformation(&x.a, &r, sizeof r, AclRevisionInformation));
    say("%lu", r.AclRevision);
    say_e("too small", GetAclInformation(&x.a, &s, 4, AclSizeInformation));
    say_e("class", GetAclInformation(&x.a, &s, sizeof s, (ACL_INFORMATION_CLASS)7));
}
static void show(ACL *a) {
    say("%d entries, %d bytes", a ? a->AceCount : -1, a ? a->AclSize : 0);
    for (int i = 0; a && i < a->AceCount; i++) {
        ACCESS_ALLOWED_ACE *e;
        GetAce(a, i, (void **)&e);
        say("  %d %x %lx %s", e->Header.AceType, e->Header.AceFlags, e->Mask, text(&e->SidStart));
    }
}
T(SetEntriesInAclW) {
    EXPLICIT_ACCESSW e[3] = {{GENERIC_READ, GRANT_ACCESS, SUB_CONTAINERS_AND_OBJECTS_INHERIT}, {DELETE, DENY_ACCESS}, {GENERIC_ALL, SET_ACCESS}};
    BYTE users[SECURITY_MAX_SID_SIZE], all[SECURITY_MAX_SID_SIZE];
    CopySid(sizeof users, users, known(WinBuiltinUsersSid)), CopySid(sizeof all, all, known(WinWorldSid));
    BuildTrusteeWithSidW(&e[0].Trustee, users);
    BuildTrusteeWithSidW(&e[1].Trustee, all);
    BuildTrusteeWithSidW(&e[2].Trustee, users);
    ACL *a = NULL, *b = NULL, *c = NULL;
    say("%lu", SetEntriesInAclW(2, e, NULL, &a));
    show(a);
    say("%lu", SetEntriesInAclW(1, e + 2, a, &b));
    show(b);
    e[0].grfAccessMode = REVOKE_ACCESS;
    say("%lu", SetEntriesInAclW(1, e, b, &c));
    show(c);
    LocalFree(a), LocalFree(b), LocalFree(c);
    a = (ACL *)1;
    say("none %lu", SetEntriesInAclW(0, NULL, NULL, &a));
    say("%d", a == NULL);
    EXPLICIT_ACCESSW n = {GENERIC_READ, GRANT_ACCESS};
    n.Trustee.TrusteeForm = TRUSTEE_IS_NAME;
    n.Trustee.ptstrName = L"pdtest nobody";
    say("nobody %lu", SetEntriesInAclW(1, &n, NULL, &a));
    n.Trustee.ptstrName = L"CURRENT_USER";
    say("the user %lu", SetEntriesInAclW(1, &n, NULL, &a));
    show(a);
    LocalFree(a);
}
T(BuildTrusteeWithSidW) {
    TRUSTEEW t;
    memset(&t, 0xcc, sizeof t);
    PSID s = known(WinWorldSid);
    BuildTrusteeWithSidW(&t, s);
    say("%d %d %d %d %d", t.pMultipleTrustee == NULL, t.MultipleTrusteeOperation, t.TrusteeForm, t.TrusteeType, (void *)t.ptstrName == s);
}
T(BuildExplicitAccessWithNameW) {
    EXPLICIT_ACCESSW e;
    memset(&e, 0xcc, sizeof e);
    WCHAR who[] = L"Everyone";
    BuildExplicitAccessWithNameW(&e, who, GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
    say("%lx %d %lu %d %d %d", e.grfAccessPermissions, e.grfAccessMode, e.grfInheritance, e.Trustee.TrusteeForm, e.Trustee.TrusteeType, e.Trustee.ptstrName == who);
}
