// libs: advapi32
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <windows.h>
#include <ntsecapi.h>

static LSA_UNICODE_STRING text(const wchar_t *s) {
    LSA_UNICODE_STRING x = {(USHORT)(wcslen(s) * 2), (USHORT)(wcslen(s) * 2 + 2), (wchar_t *)s};
    return x;
}

int main(void) {
    LSA_OBJECT_ATTRIBUTES a = {sizeof a};
    LSA_HANDLE h;
    char users[64];
    DWORD n = sizeof users;
    CreateWellKnownSid(WinBuiltinUsersSid, NULL, users, &n);
    static const ACCESS_MASK want[] = {0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x801, 0x810, 0x10000, 0x20000,
                                       0x40000, 0x1000000, 0x2000000, 0x80000000, 0x40000000, 0x20000000, 0x10000000, 0xf0fff};
    for (int i = 0; i < sizeof want / sizeof *want; i++) {
        NTSTATUS s = LsaOpenPolicy(NULL, &a, want[i], &h);
        printf("open %lx: %lx", want[i], s);
        if (!s) {
            void *p;
            printf(", domain %lx", LsaQueryInformationPolicy(h, PolicyAccountDomainInformation, &p));
            printf(", audit %lx", LsaQueryInformationPolicy(h, PolicyAuditEventsInformation, &p));
            printf(", role %lx", LsaQueryInformationPolicy(h, PolicyLsaServerRoleInformation, &p));
            LSA_UNICODE_STRING *r = NULL;
            ULONG count = 9;
            printf(", rights %lx", LsaEnumerateAccountRights(h, users, &r, &count));
            printf(" %lu", count);
            printf(", no new ones %lx", LsaAddAccountRights(h, users, NULL, 0));
            LsaClose(h);
        }
        puts("");
    }
    WELL_KNOWN_SID_TYPE known[] = {WinBuiltinUsersSid, WinWorldSid, WinLocalSystemSid, WinNetworkServiceSid, WinBuiltinAdministratorsSid, WinNullSid, WinInteractiveSid};
    static wchar_t names[9][200] = {[7] = L"nobodyxyz", [8] = L"NT SERVICE\\TrustedInstaller"};
    LSA_UNICODE_STRING list[9];
    for (int i = 0; i < 7; i++) {
        char sid[64];
        wchar_t name[80], domain[80];
        DWORD size = sizeof sid, c = 80, d = 80;
        SID_NAME_USE use;
        CreateWellKnownSid(known[i], NULL, sid, &size);
        LookupAccountSidW(NULL, sid, name, &c, domain, &d, &use);
        swprintf(names[i], 200, *domain ? L"%ls\\%ls" : L"%ls%ls", domain, name);
    }
    LsaOpenPolicy(NULL, &a, POLICY_LOOKUP_NAMES, &h);
    LSA_REFERENCED_DOMAIN_LIST *domains;
    LSA_TRANSLATED_SID *sids;
    for (int i = 0; i < 9; i++) {
        list[i] = text(names[i]);
        domains = NULL, sids = NULL;
        NTSTATUS s = LsaLookupNames(h, 1, &list[i], &domains, &sids);
        printf("name %d: %lx, kind %d, number %lx, domain %ld of %lu\n", i, s, sids[0].Use, sids[0].RelativeId, sids[0].DomainIndex, domains->Entries);
    }
    NTSTATUS s = LsaLookupNames(h, 9, list, &domains, &sids);
    printf("all: %lx, %lu domains\n", s, domains->Entries);
    for (int i = 0; i < 9; i++) printf("  kind %d, number %lx, domain %ld\n", sids[i].Use, sids[i].RelativeId, sids[i].DomainIndex);
    printf("none: %lx\n", LsaLookupNames(h, 0, list, &domains, &sids));
    LsaClose(h);
    return 0;
}
