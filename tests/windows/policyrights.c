// Emulator only: grants account rights.
// elevated
// libs: advapi32
// says: open 0
// says: give 0
// says: unknown right c0000060
// says: has 0: SeServiceLogonRight SeLockMemoryPrivilege
// says: take 0
// says: has 0: SeLockMemoryPrivilege
#include <stdio.h>
#include <windows.h>
#include <ntsecapi.h>

static LSA_UNICODE_STRING text(const wchar_t *s) {
    LSA_UNICODE_STRING x = {(USHORT)(wcslen(s) * 2), (USHORT)(wcslen(s) * 2 + 2), (wchar_t *)s};
    return x;
}
static void has(LSA_HANDLE h, PSID sid) {
    LSA_UNICODE_STRING *r;
    ULONG n = 0;
    printf("has %lx:", LsaEnumerateAccountRights(h, sid, &r, &n));
    for (ULONG i = 0; i < n; i++) printf(" %.*ls", r[i].Length / 2, r[i].Buffer);
    puts("");
}

int main(void) {
    LSA_OBJECT_ATTRIBUTES a = {sizeof a};
    LSA_HANDLE h;
    char users[64];
    DWORD n = sizeof users;
    CreateWellKnownSid(WinBuiltinUsersSid, NULL, users, &n);
    printf("open %lx\n", LsaOpenPolicy(NULL, &a, POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT, &h));
    LSA_UNICODE_STRING r[] = {text(L"SeServiceLogonRight"), text(L"SeLockMemoryPrivilege")}, bad = text(L"SeNothingRight");
    printf("give %lx\n", LsaAddAccountRights(h, users, r, 2));
    printf("unknown right %lx\n", LsaAddAccountRights(h, users, &bad, 1));
    has(h, users);
    printf("take %lx\n", LsaRemoveAccountRights(h, users, FALSE, r, 1));
    has(h, users);
    LsaClose(h);
    return 0;
}
