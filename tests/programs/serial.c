#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define PLACE __declspec(dllexport) __declspec(noinline)
#else
#define PLACE __attribute__((noinline))
#endif

static const char letters[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

PLACE void registered(const char *who) { printf("registered: %s\n", who); }

static int group(const char *s, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        const char *p = strchr(letters, s[i]);
        if (!p || !*p) return 0;
        v = v * 32 + (unsigned)(p - letters);
    }
    *out = v;
    return 1;
}

int main(int argc, char **argv) {
    unsigned a, b, c;
    if (argc < 2 || strlen(argv[1]) != 14) {
        puts("usage: serial AAAA-BBBB-CCCC");
        return 2;
    }
    const char *s = argv[1];
    if (s[4] != '-' || s[9] != '-') {
        puts("no serial number");
        return 1;
    }
    if (!group(s, &a) || !group(s + 5, &b) || !group(s + 10, &c)) {
        puts("a letter that is not used");
        return 1;
    }
    if (a % 97 != 13) {
        puts("not from us");
        return 1;
    }
    if ((b ^ a >> 3) % 1000 != 321) {
        puts("wrong edition");
        return 1;
    }
    if (c != ((a * 7 + b * 13) ^ 0x5a5a5) % (1u << 20)) {
        puts("does not add up");
        return 1;
    }
    registered(s);
    return 0;
}
