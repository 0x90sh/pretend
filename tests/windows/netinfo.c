// libs: netapi32 advapi32
#include <windows.h>
#include <lm.h>
#include <dsrole.h>
#include <stdio.h>

static WCHAR host[64];
static const char *is_host(const WCHAR *s) { return !s ? "null" : !_wcsicmp(s, host) ? "this computer" : "other"; }
static const char *text(const WCHAR *s) { return !s ? "null" : *s ? "text" : "empty"; }

int main(void) {
    DWORD n = 64, r;
    void *p;
    GetComputerNameW(host, &n);

    r = NetWkstaGetInfo(NULL, 100, (BYTE **)&p);
    WKSTA_INFO_100 *a = p;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("100: %lu platform %lu %s group %s %lu.%lu\n", r, a->wki100_platform_id, is_host(a->wki100_computername), text(a->wki100_langroup), a->wki100_ver_major, a->wki100_ver_minor);
    NetApiBufferFree(p);
    r = NetWkstaGetInfo(NULL, 101, (BYTE **)&p);
    WKSTA_INFO_101 *b = p;
    printf("101: %lu %s root %s\n", r, is_host(b->wki101_computername), text(b->wki101_lanroot));
    r = NetWkstaGetInfo(NULL, 102, (BYTE **)&p);
    printf("102: %lu %s somebody %d\n", r, r ? "" : is_host(((WKSTA_INFO_102 *)p)->wki102_computername), r ? 0 : ((WKSTA_INFO_102 *)p)->wki102_logged_on_users > 0);
    r = NetWkstaGetInfo(NULL, 502, (BYTE **)&p);
    if (!r) {
        DWORD *w = (DWORD *)p;
        printf("502:");
        for (int i = 0; i < sizeof(WKSTA_INFO_502) / 4; i++)
            printf(" %lx", w[i]);
        printf("\n");
    }
    int levels[] = {0, 502, 103, 1013};
    for (int i = 0; i < 4; i++)
        printf("workstation %d: %lu\n", levels[i], NetWkstaGetInfo(NULL, levels[i], (BYTE **)&p));
    r = NetWkstaGetInfo(host, 100, (BYTE **)&p);
    printf("by name %lu\n", r);

    WCHAR *group;
    NETSETUP_JOIN_STATUS status;
    r = NetGetJoinInformation(NULL, &group, &status);
    printf("join %lu %s known %d\n", r, text(group), status == NetSetupWorkgroupName || status == NetSetupDomainName);
    fflush(stdout);

    for (int level = 100; level < 104; level++) {
        p = NULL;
        r = NetServerGetInfo(NULL, level, (BYTE **)&p);
        printf("server %d: %lu", level, r);
        SERVER_INFO_101 *s = p;
        if (!r)
            printf(" platform %lu %s", s->sv101_platform_id, is_host(s->sv101_name));
        if (!r && level == 101)
            printf(" %lu.%lu type %lx comment %s", s->sv101_version_major, s->sv101_version_minor, s->sv101_type & 0x1003, text(s->sv101_comment));
        printf("\n");
    }

    DWORD got, all, go = 0;
    for (int level = 0; level < 3; level++) {
        go = 0;
        r = NetShareEnum(NULL, level, (BYTE **)&p, MAX_PREFERRED_LENGTH, &got, &all, &go);
        printf("shares %d: %lu same %d go %lu", level, r, got == all, go);
        if (!r) {
            for (DWORD i = 0; i < got; i++) {
                SHARE_INFO_2 *f = (SHARE_INFO_2 *)p + i;
                if (level == 2) {
                    if (!wcscmp(f->shi2_netname, L"IPC$") || !wcscmp(f->shi2_netname, L"C$"))
                        printf(" [%ls %lx %s permissions %lx most %lx now %lu path %ls %s]", f->shi2_netname, f->shi2_type, text(f->shi2_remark), f->shi2_permissions, f->shi2_max_uses, f->shi2_current_uses, f->shi2_path, text(f->shi2_passwd));
                    continue;
                }
                WCHAR *name = level ? ((SHARE_INFO_1 *)p)[i].shi1_netname : ((SHARE_INFO_0 *)p)[i].shi0_netname;
                if (!wcscmp(name, L"ADMIN$") || !wcscmp(name, L"C$") || !wcscmp(name, L"IPC$"))
                    printf(" %ls", name);
                if (level && !wcscmp(name, L"IPC$"))
                    printf(" %lx %s", ((SHARE_INFO_1 *)p)[i].shi1_type, text(((SHARE_INFO_1 *)p)[i].shi1_remark));
            }
        }
        printf("\n");
    }
    for (int level = 0; level < 3; level++) {
        r = NetShareGetInfo(NULL, L"IPC$", level, (BYTE **)&p);
        printf("share %d: %lu", level, r);
        if (!r && level == 1)
            printf(" %ls %lx %s", ((SHARE_INFO_1 *)p)->shi1_netname, ((SHARE_INFO_1 *)p)->shi1_type, text(((SHARE_INFO_1 *)p)->shi1_remark));
        printf("\n");
    }
    WCHAR *who[] = {L"IPC$", L"C$"};
    int more[] = {501, 502, 503, 1004, 1005, 1006, 1501, 3, 1007};
    for (int i = 0; i < 2; i++) {
        printf("%ls:", who[i]);
        for (int k = 0; k < 9; k++) {
            r = NetShareGetInfo(NULL, who[i], more[k], (BYTE **)&p);
            printf(" %d: %lu", more[k], r);
            if (!r && (more[k] == 1005 || more[k] == 1006))
                printf(" %lx", *(DWORD *)p);
            if (!r && more[k] == 501)
                printf(" %lx %lx", ((SHARE_INFO_501 *)p)->shi501_type, ((SHARE_INFO_501 *)p)->shi501_flags);
            SHARE_INFO_502 *f = p;
            if (!r && more[k] == 502)
                printf(" %lx %lx %ls %s %lu %d", f->shi502_type, f->shi502_max_uses, f->shi502_path, text(f->shi502_passwd), f->shi502_reserved, f->shi502_security_descriptor != 0);
            SHARE_INFO_503 *g = p;
            if (!r && more[k] == 503)
                printf(" %lx %ls %ls %lu %d", g->shi503_type, g->shi503_path, g->shi503_servername, g->shi503_reserved, g->shi503_security_descriptor != 0);
        }
        printf("\n");
    }
    for (int k = 0; k < 9; k++) {
        go = 0;
        r = NetShareEnum(NULL, more[k], (BYTE **)&p, MAX_PREFERRED_LENGTH, &got, &all, &go);
        printf("all %d: %lu\n", more[k], r);
    }
    int own[] = {0, 1, 1101, 2, 5};
    WCHAR me[64];
    n = 64;
    GetUserNameW(me, &n);
    for (int i = 0; i < 5; i++) {
        r = NetWkstaUserGetInfo(NULL, own[i], (BYTE **)&p);
        printf("me %d: %lu", own[i], r);
        if (!r && own[i] < 2)
            printf(" same %d", !wcscmp(((WKSTA_USER_INFO_1 *)p)->wkui1_username, me));
        if (!r && own[i] == 1)
            printf(" domain %s others %s", text(((WKSTA_USER_INFO_1 *)p)->wkui1_logon_domain), text(((WKSTA_USER_INFO_1 *)p)->wkui1_oth_domains));
        printf("\n");
    }
    printf("no such share %lu\n", NetShareGetInfo(NULL, L"nothing77", 1, (BYTE **)&p));

    TIME_OF_DAY_INFO *t;
    FILETIME ft;
    r = NetRemoteTOD(NULL, (BYTE **)&t);
    GetSystemTimeAsFileTime(&ft);
    ULONGLONG now = ((ULONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime) / 10000000 - 11644473600ull;
    printf("time %lu near %d step %lu\n", r, now - t->tod_elapsedt < 5, t->tod_tinterval);

    int kinds[] = {10, 0, 1, 2, 502};
    for (int i = 0; i < 5; i++) {
        go = 0;
        printf("sessions %d: %lu\n", kinds[i], NetSessionEnum(NULL, NULL, NULL, kinds[i], (BYTE **)&p, MAX_PREFERRED_LENGTH, &got, &all, &go));
    }
    for (int level = 0; level < 3; level++) {
        go = 0;
        printf("users of it %d: %lu\n", level, NetWkstaUserEnum(NULL, level, (BYTE **)&p, MAX_PREFERRED_LENGTH, &got, &all, &go));
    }

    DSROLE_PRIMARY_DOMAIN_INFO_BASIC *d;
    r = DsRoleGetPrimaryDomainInformation(NULL, DsRolePrimaryDomainInfoBasic, (BYTE **)&d);
    printf("role %lu client %d flat %s\n", r, d->MachineRole < 2, text(d->DomainNameFlat));
    DSROLE_UPGRADE_STATUS_INFO *u;
    r = DsRoleGetPrimaryDomainInformation(NULL, DsRoleUpgradeStatus, (BYTE **)&u);
    printf("upgrade %lu %lu %d\n", r, u->OperationState, u->PreviousServerState);
    DSROLE_OPERATION_STATE_INFO *o;
    r = DsRoleGetPrimaryDomainInformation(NULL, DsRoleOperationState, (BYTE **)&o);
    printf("operation %lu %d\n", r, o->OperationState);
    printf("role 9: %lu\n", DsRoleGetPrimaryDomainInformation(NULL, 9, (BYTE **)&o));

    WCHAR *dc;
    printf("controller %lu\n", NetGetDCName(NULL, L"NOWHERE77", (BYTE **)&dc) != 0);
    const char *pipes[] = {"wkssvc", "srvsvc", "lsarpc", "samr", "nothing77"};
    for (int i = 0; i < 5; i++) {
        char path[64];
        sprintf(path, "\\\\.\\pipe\\%s", pipes[i]);
        BOOL w = WaitNamedPipeA(path, 100);
        HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        printf("%s: wait %d open %d", pipes[i], w, h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE, flags = 0, out = 0;
            printf(" mode %d", SetNamedPipeHandleState(h, &mode, NULL, NULL));
            printf(" kind %d", GetNamedPipeInfo(h, &flags, NULL, NULL, NULL));
            printf(" %lx", flags);
            CloseHandle(h);
        }
        printf("\n");
    }
    return 0;
}
