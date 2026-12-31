#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    char *p = malloc(100000);
    memset(p, 'x', 1000);
    printf("hello %d %s %zu\n", argc, argc > 1 ? argv[1] : "-", strlen(p));
    char line[100];
    if (fgets(line, 100, stdin)) printf("read: %s", line);
    return 7;
}
