// libs: netapi32 advapi32
#include <windows.h>
#include <lm.h>
#include <sddl.h>
#include <stdio.h>

static BYTE pc[SECURITY_MAX_SID_SIZE];
static wchar_t *text(const wchar_t *s) { return s ? *s ? L"text" : L"empty" : L"none"; }
static int rid_of(PSID s) { return (int)*GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1); }
static const wchar_t *name_of(int rid, int builtin) {
    static wchar_t n[4][100];
    static int k;
    wchar_t d[100], *r = n[k++ & 3];
    BYTE s[SECURITY_MAX_SID_SIZE];
    DWORD a = 100, b = 100;
    SID_NAME_USE u;
    if (builtin) {
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID p;
        AllocateAndInitializeSid(&nt, 2, 32, rid, 0, 0, 0, 0, 0, 0, &p);
        CopySid(sizeof s, s, p);
    } else {
        CopySid(sizeof s, s, pc);
        UCHAR c = (*GetSidSubAuthorityCount(s))++;
        *GetSidSubAuthority(s, c) = rid;
    }
    if (!LookupAccountSidW(NULL, s, r, &a, d, &b, &u)) wcscpy(r, L"nobody-of-this-name");
    return r;
}
static int number_of(const wchar_t *name) {
    BYTE s[SECURITY_MAX_SID_SIZE];
    wchar_t d[100];
    DWORD a = sizeof s, b = 100;
    SID_NAME_USE u;
    return LookupAccountNameW(NULL, name, s, &a, d, &b, &u) ? rid_of(s) : -1;
}
static int up(const void *a, const void *b) { return *(int *)a - *(int *)b; }

static void one_user(int rid) {
    const wchar_t *n = name_of(rid, 0);
    printf("-- user %d\n", rid);
    DWORD levels[] = {0, 1, 2, 3, 4, 10, 11, 20, 23, 5, 99};
    for (int i = 0; i < _countof(levels); i++) {
        BYTE *b = NULL;
        DWORD r = NetUserGetInfo(NULL, n, levels[i], &b);
        printf("level %lu: %lu", levels[i], r);
        if (r) {
            printf("\n");
            continue;
        }
        if (levels[i] == 0) printf(" same name %d", !_wcsicmp(((USER_INFO_0 *)b)->usri0_name, n));
        if (levels[i] == 1) {
            USER_INFO_1 *u = (void *)b;
            printf(" password %ls priv %lu home %ls comment %ls", text(u->usri1_password), u->usri1_priv, text(u->usri1_home_dir), text(u->usri1_comment));
            printf(" flags %lx script %ls", u->usri1_flags, text(u->usri1_script_path));
        }
        if (levels[i] == 3) {
            USER_INFO_3 *u = (void *)b;
            printf(" auth %lx full %ls parms %ls stations %ls", u->usri3_auth_flags, text(u->usri3_full_name), text(u->usri3_parms), text(u->usri3_workstations));
            printf(" expires %lx storage %lx units %lu", u->usri3_acct_expires, u->usri3_max_storage, u->usri3_units_per_week);
            printf(" hours %02x%02x bad %lu server %ls", u->usri3_logon_hours[0], u->usri3_logon_hours[20], u->usri3_bad_pw_count, text(u->usri3_logon_server));
            printf(" country %lu page %lu id %lu group %lu", u->usri3_country_code, u->usri3_code_page, u->usri3_user_id, u->usri3_primary_group_id);
            printf(" profile %ls drive %ls expired %lu", text(u->usri3_profile), text(u->usri3_home_dir_drive), u->usri3_password_expired);
        }
        if (levels[i] == 4) printf(" sid %d", rid_of(((USER_INFO_4 *)b)->usri4_user_sid));
        if (levels[i] == 10) printf(" %ls %ls", text(((USER_INFO_10 *)b)->usri10_usr_comment), text(((USER_INFO_10 *)b)->usri10_full_name));
        if (levels[i] == 20) printf(" id %lu flags %lx", ((USER_INFO_20 *)b)->usri20_user_id, ((USER_INFO_20 *)b)->usri20_flags);
        if (levels[i] == 23) printf(" sid %d flags %lx", rid_of(((USER_INFO_23 *)b)->usri23_user_sid), ((USER_INFO_23 *)b)->usri23_flags);
        printf("\n");
        NetApiBufferFree(b);
    }
    BYTE *b = NULL;
    DWORD got = 0, all = 0;
    DWORD r = NetUserGetLocalGroups(NULL, n, 0, 0, &b, MAX_PREFERRED_LENGTH, &got, &all);
    printf("local groups %lu of %lu:", r, all);
    for (DWORD i = 0; i < got; i++) printf(" %d", number_of(((LOCALGROUP_USERS_INFO_0 *)b)[i].lgrui0_name));
    got = 0;
    r = NetUserGetGroups(NULL, n, 1, &b, MAX_PREFERRED_LENGTH, &got, &all);
    printf("\ngroups %lu of %lu:", r, all);
    for (DWORD i = 0; i < got; i++) printf(" %d %lx", number_of(((GROUP_USERS_INFO_1 *)b)[i].grui1_name), ((GROUP_USERS_INFO_1 *)b)[i].grui1_attributes);
    printf("\n");
}
static void members(int rid) {
    BYTE *b;
    DWORD got = 0, all = 0;
    printf("-- group %d\n", rid);
    for (DWORD l = 0; l < 5; l++) {
        DWORD r = NetLocalGroupGetMembers(NULL, name_of(rid, 1), l, &b, MAX_PREFERRED_LENGTH, &got, &all, NULL);
        printf("level %lu: %lu", l, r);
        if (!r) {
            printf(" %lu of %lu", got, all);
            for (DWORD i = 0; i < got; i++) {
                if (l == 0) printf(" %d", rid_of(((LOCALGROUP_MEMBERS_INFO_0 *)b)[i].lgrmi0_sid));
                if (l == 1) printf(" kind %d", ((LOCALGROUP_MEMBERS_INFO_1 *)b)[i].lgrmi1_sidusage);
                if (l == 2) printf(" %d", wcschr(((LOCALGROUP_MEMBERS_INFO_2 *)b)[i].lgrmi2_domainandname, '\\') != NULL);
                if (l == 3) printf(" %d", wcschr(((LOCALGROUP_MEMBERS_INFO_3 *)b)[i].lgrmi3_domainandname, '\\') != NULL);
            }
        }
        printf("\n");
    }
}

int main(void) {
    wchar_t me[100], dom[100];
    DWORD n = 100, a = sizeof pc, b = 100;
    SID_NAME_USE use;
    GetComputerNameW(me, &n);
    printf("this computer %d", LookupAccountNameW(NULL, me, pc, &a, dom, &b, &use));
    printf(" kind %d\n", use);
    one_user(501);
    one_user(503);
    BYTE *p = NULL;
    printf("unknown user %lu\n", NetUserGetInfo(NULL, L"nobody-of-this-name", 1, &p));

    DWORD got = 0, all = 0, go = 0, r = NetUserEnum(NULL, 20, FILTER_NORMAL_ACCOUNT, &p, MAX_PREFERRED_LENGTH, &got, &all, &go);
    int seen = 0;
    for (DWORD i = 0; i < got; i++) {
        USER_INFO_20 *u = (USER_INFO_20 *)p + i;
        seen += u->usri20_user_id == 500 || u->usri20_user_id == 501 || u->usri20_user_id == 503;
    }
    printf("users %lu all %d seen %d go on %lu\n", r, got == all, seen, go);
    printf("wrong level %lu\n", NetUserEnum(NULL, 77, 0, &p, 60, &got, &all, NULL));

    members(546);
    members(581);
    printf("no such group %lu\n", NetLocalGroupGetMembers(NULL, L"nobody-of-this-name", 0, &p, MAX_PREFERRED_LENGTH, &got, &all, NULL));
    r = NetLocalGroupGetInfo(NULL, name_of(545, 1), 1, &p);
    printf("group info %lu %ls\n", r, r ? L"" : text(((LOCALGROUP_INFO_1 *)p)->lgrpi1_comment));
    r = NetLocalGroupEnum(NULL, 1, &p, MAX_PREFERRED_LENGTH, &got, &all, NULL);
    int have[64], k = 0;
    for (DWORD i = 0; i < got; i++) {
        int id = number_of(((LOCALGROUP_INFO_1 *)p)[i].lgrpi1_name);
        if (id >= 544 && id < 584 && k < 64) have[k++] = id;
    }
    qsort(have, k, sizeof *have, up);
    printf("groups %lu %d:", r, got == all);
    for (int i = 0; i < k; i++) printf(" %d", have[i]);
    r = NetGroupEnum(NULL, 2, &p, MAX_PREFERRED_LENGTH, &got, &all, NULL);
    printf("\nglobal groups %lu:", r);
    for (DWORD i = 0; !r && i < got; i++) printf(" %lu %lx", ((GROUP_INFO_2 *)p)[i].grpi2_group_id, ((GROUP_INFO_2 *)p)[i].grpi2_attributes);
    printf("\n");
    NET_DISPLAY_USER *du;
    r = NetQueryDisplayInformation(NULL, 1, 0, 100, MAX_PREFERRED_LENGTH, &got, (void **)&du);
    for (DWORD i = 0; (r == 0 || r == ERROR_MORE_DATA) && i < got; i++)
        if (du[i].usri1_user_id == 501) printf("shown user 501 flags %lx %ls %ls\n", du[i].usri1_flags, text(du[i].usri1_comment), text(du[i].usri1_full_name));
    printf("display %lu\n", r);
    for (DWORD l = 0; l < 5; l++) {
        r = NetUserModalsGet(NULL, l, &p);
        printf("rules %lu: %lu", l, r);
        USER_MODALS_INFO_0 *m0 = (void *)p;
        USER_MODALS_INFO_1 *m1 = (void *)p;
        USER_MODALS_INFO_2 *m2 = (void *)p;
        USER_MODALS_INFO_3 *m3 = (void *)p;
        if (!r && l == 0) printf(" %lu %lx %lx %lx %lu", m0->usrmod0_min_passwd_len, m0->usrmod0_max_passwd_age, m0->usrmod0_min_passwd_age, m0->usrmod0_force_logoff, m0->usrmod0_password_hist_len);
        if (!r && l == 1) printf(" %lu %ls", m1->usrmod1_role, text(m1->usrmod1_primary));
        if (!r && l == 2) printf(" %d %d", !_wcsicmp(m2->usrmod2_domain_name, me), EqualSid(m2->usrmod2_domain_id, pc));
        if (!r && l == 3) printf(" %lu %lu %lu", m3->usrmod3_lockout_duration, m3->usrmod3_lockout_observation_window, m3->usrmod3_lockout_threshold);
        printf("\n");
    }
    return 0;
}
