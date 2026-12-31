// Overflows a buffer and jumps to an invalid address. Built with gcc -O1 -U_FORTIFY_SOURCE.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
struct item { char name[16]; void (*show)(struct item *); };
static void show(struct item *i) { printf("item %s\n", i->name); }
int main(int argc, char **argv) {
    struct item *i = malloc(sizeof *i);
    i->show = show;
    char line[128];
    if (argc > 1) {
        long r = syscall(216, "abc", 7);
        printf("answer %ld\n", r);
    }
    if (!fgets(line, sizeof line, stdin)) return 2;
    line[strcspn(line, "\n")] = 0;
    strcpy(i->name, line);
    i->show(i);
    int r = rand() % 100;
    printf("random %d\n", r);
    return 0;
}
