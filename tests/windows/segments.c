#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG(NTAPI *Ask)(ULONG, void *, ULONG, ULONG *);

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    Ask ask = (Ask)GetProcAddress(GetModuleHandleA("ntdll"), "NtQuerySystemInformation");
    int kinds[] = {0, 62, 114};
    for (int i = 0; i < 3; i++) {
        unsigned char b[64] = {0};
        ULONG n = 0;
        LONG s = ask(kinds[i], b, sizeof(void *) == 8 ? 64 : 44, &n);
        size_t low = 0, high = 0;
        int at = sizeof(void *) == 8 ? 0x20 : 0x1c;
        memcpy(&low, b + at, sizeof low);
        memcpy(&high, b + at + sizeof low, sizeof high);
        printf("%d: %08lx, %lu bytes, from %zx to %zx\n", kinds[i], s, n, low, high);
    }
    for (int kind = 0; kind < 2; kind++) {
        HANDLE h = HeapCreate(kind ? 0x100 : 0, 0, 0);
        ULONG how = 9;
        SIZE_T got = 0;
        BOOL ok = HeapQueryInformation(h, HeapCompatibilityInformation, &how, sizeof how, &got);
        printf("heap %d: %d, query %d, %lu\n", kind, h != NULL, ok, how);
        size_t sizes[] = {1, 16, 100, 1000, 5000, 20000, 200000, 3000000};
        void *p[8][20];
        int bad = 0;
        for (int i = 0; i < 8; i++)
            for (int k = 0; k < 20; k++) {
                p[i][k] = HeapAlloc(h, 0, sizes[i]);
                if (p[i][k])
                    memset(p[i][k], i * 20 + k, sizes[i]);
                else
                    bad++;
            }
        for (int i = 0; i < 8; i++)
            for (int k = 0; k < 20; k += 2)
                bad += !HeapFree(h, 0, p[i][k]);
        for (int i = 0; i < 8; i++)
            for (int k = 1; k < 20; k += 2) {
                unsigned char *c = p[i][k], w = (unsigned char)(i * 20 + k);
                bad += c[0] != w || c[sizes[i] - 1] != w || HeapSize(h, 0, c) != sizes[i];
            }
        printf("wrong %d, valid %d, ", bad, HeapValidate(h, 0, NULL));
        printf("destroyed %d\n", HeapDestroy(h));
    }
    return 0;
}
