// libs: ntdll advapi32
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
NTSTATUS NTAPI NtNotifyChangeMultipleKeys(HANDLE, ULONG, OBJECT_ATTRIBUTES *, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
NTSTATUS NTAPI NtNotifyChangeKey(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
#define ROOT "Software\\pdtest"
static HKEY top;
static int count;
static HKEY open(void) {
    HKEY k = 0;
    RegOpenKeyExA(HKEY_CURRENT_USER, ROOT, 0, KEY_READ, &k);
    return k;
}
static void change(int what) {
    HKEY k, deep;
    char name[32];
    sprintf(name, "n%d", count++);
    RegCreateKeyA(top, "deep", &deep);
    if (what == 0) RegSetValueExA(top, name, 0, REG_SZ, (BYTE *)"x", 2);
    if (what == 1 && !RegCreateKeyA(top, name, &k)) RegCloseKey(k);
    if (what == 2) RegSetValueExA(deep, name, 0, REG_SZ, (BYTE *)"x", 2);
    if (what == 3 && !RegCreateKeyA(deep, name, &k)) RegCloseKey(k);
    RegCloseKey(deep);
}
static const char *names[] = {"value", "key", "value below", "key below"};
static void watch(const DWORD (*calls)[2], int n) {
    HKEY k = open();
    HANDLE e[4] = {0};
    IO_STATUS_BLOCK s[4];
    printf("calls");
    for (int i = 0; i < n; i++) {
        e[i] = CreateEventA(0, 1, 0, 0);
        s[i].Status = 0x777;
        NTSTATUS r = NtNotifyChangeKey(k, e[i], 0, 0, &s[i], calls[i][0], (BOOLEAN)calls[i][1], 0, 0, TRUE);
        printf(" %lx%s=%lx", calls[i][0], calls[i][1] ? " all" : "", r);
    }
    printf("\n");
    for (int c = 0; c < 4; c++) {
        change(c);
        printf("  %s:", names[c]);
        for (int i = 0; i < n; i++) {
            BOOL now = WaitForSingleObject(e[i], c == 0 && i == 0 ? 60 : 10) == 0;
            printf(" %s", now ? "heard" : "-");
            if (now) printf("(%lx)", s[i].Status);
            if (now) ResetEvent(e[i]);
        }
        printf("\n");
        for (int i = 0; i < n; i++)
            if (s[i].Status != 0x777 && s[i].Status != 0x103) {
                s[i].Status = 0x777;
                NtNotifyChangeKey(k, e[i], 0, 0, &s[i], calls[i][0], (BOOLEAN)calls[i][1], 0, 0, TRUE);
            }
    }
    RegCloseKey(k);
    printf("  closed:");
    for (int i = 0; i < n; i++) printf(" %s(%lx)", WaitForSingleObject(e[i], 30) == 0 ? "heard" : "-", s[i].Status);
    printf("\n");
}
static void both(const char *steps) {
    HKEY a, b, x, root;
    RegCreateKeyA(top, "deep", &a);
    RegCreateKeyA(HKEY_CURRENT_USER, "Software\\Classes\\pdtest.multi", &b);
    RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes", 0, KEY_READ, &root);
    HANDLE e[4];
    IO_STATUS_BLOCK s[4];
    int n = 0;
    printf("%s:", steps);
    for (const char *p = steps; *p; p++) {
        char name[32];
        sprintf(name, "n%d", count++);
        if (strchr("014nv", *p)) {
            BOOL two = *p < 'a';
            UNICODE_STRING u;
            OBJECT_ATTRIBUTES o;
            RtlInitUnicodeString(&u, L"pdtest.multi");
            InitializeObjectAttributes(&o, &u, OBJ_CASE_INSENSITIVE, root, 0);
            e[n] = CreateEventA(0, 0, 0, 0);
            ULONG filter = two ? *p - '0' : *p == 'n' ? 1 : 4;
            printf(" [%lx]", NtNotifyChangeMultipleKeys(a, two, two ? &o : 0, e[n], 0, 0, &s[n], filter, 0, 0, 0, TRUE));
            n++;
            continue;
        }
        if (*p == 'a') RegSetValueExA(a, name, 0, REG_SZ, (BYTE *)"x", 2);
        if (*p == 'b') RegSetValueExA(b, name, 0, REG_SZ, (BYTE *)"x", 2);
        if (*p == 'c' && !RegCreateKeyA(a, name, &x)) RegCloseKey(x);
        if (*p == 'd' && !RegCreateKeyA(b, name, &x)) RegCloseKey(x);
        printf(" %c", *p);
        for (int i = 0; i < n; i++) printf("%d", WaitForSingleObject(e[i], 20) == 0);
    }
    printf("\n");
    RegCloseKey(a), RegCloseKey(b), RegCloseKey(root);
}
int main(void) {
    RegDeleteTreeA(HKEY_CURRENT_USER, ROOT);
    RegCreateKeyA(HKEY_CURRENT_USER, ROOT, &top);
    HKEY d;
    RegCreateKeyA(top, "deep", &d);
    RegCloseKey(d);
    const DWORD N = REG_NOTIFY_CHANGE_NAME, V = REG_NOTIFY_CHANGE_LAST_SET;
    DWORD a[][2] = {{0, 0}}, b[][2] = {{0, 0}, {V, 0}}, c[][2] = {{0, 0}, {N, 0}}, e[][2] = {{0, 0}, {V, 1}}, f[][2] = {{0, 1}, {V, 0}};
    DWORD g[][2] = {{0, 0}, {V, 0}, {N, 0}}, h[][2] = {{N, 0}, {V, 0}}, i[][2] = {{N, 0}, {V, 1}}, j[][2] = {{V, 1}, {N, 0}}, l[][2] = {{0, 0}, {0, 0}, {V, 1}};
    watch(a, 1);
    watch(b, 2);
    watch(c, 2);
    watch(e, 2);
    watch(f, 2);
    watch(g, 3);
    watch(h, 2);
    watch(i, 2);
    watch(j, 2);
    watch(l, 3);
    const char *all[] = {"0bdac", "04bdbac", "0vbdbac", "v0bda", "04vbda", "n4bdbac", "4nbdbac", "41bdbac", "14bdbac", "40bdbac", "004bdbac",
                         "4b4b", "4bb4b", "4ba4", "4a4b", "4ab4b", "vb4b", "4bvba", "4bd1d", "4cc4"};
    for (int i = 0; i < sizeof all / sizeof *all; i++) both(all[i]);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\pdtest.multi");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\pdtest.multi");
    RegCloseKey(top);
    printf("gone: %ld\n", RegDeleteTreeA(HKEY_CURRENT_USER, ROOT));
    RegDeleteKeyA(HKEY_CURRENT_USER, ROOT);
    return 0;
}
