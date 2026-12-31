#include <stdio.h>
#include <stdlib.h>

#ifdef _MSC_VER
#define KEEP __declspec(noinline)
#else
#define KEEP __attribute__((noinline))
#endif

static volatile int used;

KEEP int inner(volatile int *p, int n) {
    int v = p[n];
    used += v;
    return v + 7;
}
KEEP int middle(int n) {
    int v = inner((volatile int *)(size_t)(n * 0x500), n + 4);
    used += v;
    return v;
}
int main(int argc, char **argv) {
    char b[64] = "";
    FILE *f = fopen(argc > 1 ? argv[1] : "note.txt", "r");
    if (!f) {
        puts("no note");
        return 4;
    }
    if (!fgets(b, sizeof b, f)) b[0] = 0;
    fclose(f);
    printf("the note says %s\n", b);
    fflush(stdout);
    if (b[0] == 'g') return 0;
    return middle(1);
}
