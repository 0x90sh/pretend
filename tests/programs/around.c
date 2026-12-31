#include <stdio.h>
#include <string.h>

int main(int n, char **v) {
    for (int i = 1; i < n; i++) {
        char a[6] = "", b[6] = "";
        FILE *f = fopen(v[i], "rb");
        if (!f) {
            printf("%s is not there\n", v[i]);
            continue;
        }
        fread(a, 1, 5, f);
        fseek(f, -5, SEEK_END);
        fread(b, 1, 5, f);
        printf("%s has %ld bytes, %s to %s\n", v[i], ftell(f), a, b);
        fclose(f);
    }
    return 0;
}
