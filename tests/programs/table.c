#include <stdio.h>
#include <string.h>

int count;

__attribute__((noinline)) int weigh(const char *t)
{
    count++;
    return (int)strlen(t) * 3;
}

int main(int n, char **v)
{
    if (n > 3) {
        fprintf(stderr, "too many arguments: %d\n", n);
        return 2;
    }
    int sum = 0;
    for (int i = 0; i < n + 2; i++) {
        sum += weigh(i & 1 ? "a heavy parcel" : "a letter");
        printf("weighed %d of them\n", count);
    }
    puts(sum > 100 ? "that is too much" : "that is fine");
    return 0;
}
