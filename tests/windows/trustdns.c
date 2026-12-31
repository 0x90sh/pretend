#include <windows.h>
#include <stdio.h>
int main(void) {
    HMODULE m = LoadLibraryA("dnsapi");
    int(WINAPI * on)(void) = (void *)GetProcAddress(m, "DnsIsZtEnabled");
    DWORD(WINAPI * get)(ULONG64, DWORD, void *, void **) = (void *)GetProcAddress(m, "DnsGetZtSettings");
    printf("on %d\n", on ? on() : -1);
    for (int f = 1; f <= 8; f *= 2)
        for (int a = 0; a < 4; a++) {
            DWORD cookie[8] = {0};
            void *p = 0;
            DWORD e = get(f, a, a & 1 ? 0 : cookie, &p);
            printf("%d %d: %lu", f, a, e);
            if (!e && p) {
                ULONG64 *q = p;
                printf(" v%lu %llx |", (ULONG)q[0], q[1]);
                for (int i = 2; sizeof(p) == 8 && i < 10; i++) printf(" %d", (i == 4 || i == 6) ? (int)(ULONG)q[i] : q[i] != 0);
                ULONG *first = *(ULONG **)&q[2];
                for (int i = 0; i < 16; i++) printf(" %lx", first[i]);
            }
            printf(" cookie %lu %d %lu\n", cookie[0], cookie[1] != 0, cookie[5]);
        }
    return 0;
}
