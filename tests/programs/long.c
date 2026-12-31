#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
__declspec(dllexport)
#endif
unsigned state = 1;

static unsigned next(void) {
    state ^= state << 13;
    state ^= state >> 17;
    return state ^= state << 5;
}

int main(void) {
    char name[64];
    if (!fgets(name, sizeof name, stdin)) return 1;
    name[strcspn(name, "\r\n")] = 0;
    char *parts[40];
    unsigned sum = 0;
    for (int i = 0; i < 40; i++) {
        size_t n = 1000 + next() % 60000;
        parts[i] = malloc(n);
        for (size_t k = 0; k < n; k++) parts[i][k] = (char)(next() + name[k % (strlen(name) + 1)]);
        for (int r = 0; r < 20; r++)
            for (size_t k = 1; k < n; k++) sum = sum * 31 + (unsigned char)(parts[i][k] ^= parts[i][k - 1]);
        if (i % 3 == 2) free(parts[i - 1]);
        if (i % 10 == 9) {
            FILE *f = fopen("long.txt", "ab");
            fprintf(f, "%d %08x\n", i, sum);
            fclose(f);
            printf("%d %08x\n", i, sum);
            fflush(stdout);
        }
    }
    printf("%s: %08x\n", name, sum);
    return 0;
}
