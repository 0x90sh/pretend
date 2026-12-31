#include <stdio.h>

int main(int argc, char **argv) {
    int c = getchar();
    if (c < '0') return puts("no digit"), 1;
    printf("%0100d %d %0100d\n", 0, argc > 1 ? c : c > '5', 0);
    return 0;
}
