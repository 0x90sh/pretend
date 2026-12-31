/* The example of the README for many runs from one moment: a door that compares its password letter by letter. */
#include <stdio.h>
#include <string.h>

static const unsigned char lock[16] = {
    0x1e, 0x1a, 0x04, 0x20, 0x51, 0x22, 0x25, 0x0f,
    0x21, 0x11, 0x0d, 0x14, 0x10, 0x10, 0x18, 0x5b,
};

int main(void) {
    char text[64];
    int i;
    if (!fgets(text, sizeof text, stdin)) return 2;
    for (i = 0; i < 16; i++)
        if ((text[i] ^ 0x6d) + i != lock[i]) { puts("closed"); return 1; }
    puts("open");
    return 0;
}
