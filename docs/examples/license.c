#include <stdio.h>
#include <string.h>

static int valid(const char *key)
{
    unsigned hash = 0x1505;
    int i;
    if (strlen(key) != 14 || key[4] != '-' || key[9] != '-')
        return 0;
    for (i = 0; key[i]; i++) {
        if (i != 4 && i != 9 && !(key[i] >= 'A' && key[i] <= 'Z' || key[i] >= '0' && key[i] <= '9'))
            return 0;
        hash = (hash << 5 | hash >> 27) ^ key[i];
    }
    return (hash & 0xffff) == 0xbeef;
}
int main(int argc, char **argv)
{
    if (argc < 2 || !valid(argv[1])) {
        puts("Invalid license key.");
        return 1;
    }
    puts("License accepted. Welcome!");
    return 0;
}
