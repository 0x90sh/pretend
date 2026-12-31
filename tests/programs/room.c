/* The input decides how much stack printf allocates, which is not a decision about a jump. */
#include <stdio.h>
#include <string.h>

static char line[64];

static int right(const char *s) {
    if (strlen(s) != 8)
        return 0;
    return s[0] == 'R' && s[7] == '!';
}

int main(void) {
    if (!fgets(line, sizeof line, stdin))
        return 2;
    line[strcspn(line, "\n")] = 0;
    printf("%s %.3f\n", line, strlen(line) * 2.5);
    puts(right(line) ? "right" : "wrong");
    return 0;
}
