#include <windows.h>
#include <stdio.h>
typedef LONG (NTAPI *Q)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *S)(ULONG, PVOID, ULONG, PULONG);

static S sys;
static LONG NTAPI ask_system(HANDLE h, ULONG class, PVOID b, ULONG size, PULONG need) { return sys(class, b, size, need); }

static void sizes(const char *name, Q q, HANDLE h, int class) {
    unsigned char b[0x420];
    LONG last = 0; ULONG had = 0; int from = -1, first = 1;
    printf("%s %d:", name, class);
    for (int size = 0; size <= 0x404; size += size < 0x80 ? 4 : 0x40) {
        ULONG need = 0xcccccccc;
        memset(b, 0, sizeof b);
        LONG r = q(h, class, b, size, &need);
        int name = q == (Q)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess") && (class == 27 || class == 43 || class == 60);
        if (name && need != 0xcccccccc) need = 0x9999;
        if (first || r != last || need != had) {
            printf(" %x=%08lx", name && size ? 0x9999 : size, r);
            if (need != 0xcccccccc) printf("/%lx", need);
        }
        first = 0; last = r; had = need;
    }
    printf("\n");
}
int main(void) {
    HMODULE n = GetModuleHandleA("ntdll.dll");
    Q p = (Q)GetProcAddress(n, "NtQueryInformationProcess"), t = (Q)GetProcAddress(n, "NtQueryInformationThread");
    S s = (S)GetProcAddress(n, "NtQuerySystemInformation");
    static const int pc[] = {0, 1, 2, 3, 4, 7, 12, 18, 20, 23, 24, 26, 27, 29, 30, 31, 34, 36, 37, 38, 39, 43, 60, 10, 15, 21, 42, 44, 61, 65, 66, 67, 72, 76, 81, 82, 84, 85, 87, 88, 96, 97, 110, 111, 114, 115};
    static const int tc[] = {0, 1, 9, 12, 14, 16, 17, 20, 35, 6, 21, 34, 37, 39, 44, 49, 58, 59};
    static const int sc[] = {2, 3, 6, 13, 14, 15, 19, 24, 28, 55, 60, 69, 72, 76, 90, 95, 98, 99, 103, 106, 107, 123, 148, 160, 162, 165, 167, 175, 178, 182, 185, 194, 201, 206, 209, 215, 221, 231, 232, 235, 236, 237, 247, 256};
    for (int i = 0; i < sizeof pc / sizeof *pc; i++) sizes("process", p, (HANDLE)-1, pc[i]);
    for (int i = 0; i < sizeof tc / sizeof *tc; i++) sizes("thread", t, (HANDLE)-2, tc[i]);
    sys = s;
    for (int i = 0; i < sizeof sc / sizeof *sc; i++) sizes("system", ask_system, 0, sc[i]);
    for (int size = 0; size <= 4; size++) {
        unsigned char b[8]; ULONG need = 0;
        memset(b, 0xcc, 8);
        LONG r = t((HANDLE)-2, 17, b, size, &need);
        printf("hidden %d: %08lx %x %lx\n", size, r, b[0], need);
        memset(b, 0xcc, 8); need = 0;
        r = s(35, b, size, &need);
        printf("kernel debugger %d: %08lx %x %x %lx\n", size, r, b[0], b[1], need);
        memset(b, 0xcc, 8); need = 0;
        r = s(221, b, size, &need);
        printf("shadow stacks %d: %08lx %x %lx\n", size, r, b[0], need);
    }
    for (int i = 0; i < 4; i++) {
        static const int c[] = {7, 30, 31, 0};
        ULONG_PTR b[8];
        memset(b, 0xcc, sizeof b);
        LONG r = p((HANDLE)-1, c[i], b, c[i] == 31 ? 4 : c[i] ? sizeof *b : 6 * sizeof *b, (PULONG)b);
        printf("shared %d: %08lx %x\n", c[i], r, (unsigned)b[0]);
    }
    unsigned char b[64]; ULONG need;
    printf("odd buffer %08lx\n", p((HANDLE)-1, 7, b + 1, sizeof(void *), &need));
    printf("odd length %08lx\n", p((HANDLE)-1, 7, b, sizeof(void *), (PULONG)1));
    printf("no buffer %08lx\n", p((HANDLE)-1, 7, (void *)8, sizeof(void *), &need));
    printf("no buffer, wrong size %08lx\n", p((HANDLE)-1, 7, (void *)8, 5, &need));
    printf("bad handle %08lx\n", p((HANDLE)0x1234560, 7, b, sizeof(void *), &need));
    printf("bad handle, odd buffer %08lx\n", p((HANDLE)0x1234560, 7, b + 1, sizeof(void *), &need));
    printf("bad class %08lx\n", p((HANDLE)-1, 999, b, 4, &need));
    printf("thread odd buffer %08lx\n", t((HANDLE)-2, 0, b + 2, 48, &need));
    printf("system odd buffer %08lx\n", s(0, b + 2, 64, &need));
    static const int cs[] = {0, 7, 27, 30, 31, 37};
    static const int ts[] = {0, 1, 17};
    static const int ss[] = {0, 3, 35};
    char *page = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    static ULONG_PTR room[0x100];
    ULONG_PTR to[] = {(ULONG_PTR)room, (ULONG_PTR)room + 1, 1, 8, (ULONG_PTR)page, 0};
    for (int k = 0; k < 12; k++) {
        const char *kind = k < 6 ? "process" : k < 9 ? "thread" : "system";
        int c = k < 6 ? cs[k] : k < 9 ? ts[k - 6] : ss[k - 9];
        ULONG good = 0;
        for (good = 1; good < 0x400; good++) {
            LONG r = k < 6 ? p((HANDLE)-1, c, room, good, &need) : k < 9 ? t((HANDLE)-2, c, room, good, &need) : s(c, room, good, &need);
            if (r >= 0 || r == (LONG)0xc0000353) break;
        }
        for (int wrong = 0; wrong < 2; wrong++) {
            printf("%s %d %s:", kind, c, wrong ? "wrong size" : "right size");
            for (int i = 0; i < 6; i++) {
                for (int j = 0; j < 6; j++) {
                    ULONG_PTR second = j < 2 ? to[j] + 0x400 : to[j];
                    ULONG size = wrong ? good + 1 : good;
                    LONG r = k < 6 ? p((HANDLE)-1, c, (PVOID)to[i], size, (PULONG)second) : k < 9 ? t((HANDLE)-2, c, (PVOID)to[i], size, (PULONG)second) : s(c, (PVOID)to[i], size, (PULONG)second);
                    printf(" %lx", r & 0xffff0000 ? (r & 0xffff) | (r >> 28 & 0xf) << 16 : r);
                }
                printf(" |");
            }
            printf("\n");
        }
    }
    for (int i = 0; i < 3; i++) {
        static const int c[] = {7, 30, 31};
        ULONG_PTR v = 0x1234567812345678;
        LONG r = p((HANDLE)-1, c[i], &v, c[i] == 31 ? 4 : sizeof v, (PULONG)1);
        printf("bad length %d: %08lx %s\n", c[i], r, v == (ULONG_PTR)0x1234567812345678 ? "untouched" : "changed");
    }
    for (int j = 0; j < 6; j++) {
        ULONG_PTR second = j < 2 ? to[j] + 0x400 : to[j];
        printf("nothing %d: %08lx %08lx %08lx %08lx\n", j, p((HANDLE)-1, 30, 0, 0, (PULONG)second), p((HANDLE)-1, 7, 0, 0, (PULONG)second), t((HANDLE)-2, 17, 0, 0, (PULONG)second), s(35, 0, 0, (PULONG)second));
    }
    return 0;
}
