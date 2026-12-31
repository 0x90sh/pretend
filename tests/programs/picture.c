/* Reads a small image format and trusts the width in the file, which overflows the row buffer. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct image {
    unsigned short width, height;
    unsigned char row[24];
    void (*done)(struct image *);
};

static void report(struct image *i)
{
    printf("%u x %u\n", i->width, i->height);
}
int main(int argc, char **argv)
{
    unsigned char head[8];
    FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
    struct image *i = calloc(1, sizeof *i);
    unsigned y;
    if (!f || fread(head, 1, 8, f) != 8 || memcmp(head, "PIC1", 4)) {
        puts("not a picture");
        return 1;
    }
    i->done = report;
    i->width = head[4] | head[5] << 8;
    i->height = head[6] | head[7] << 8;
    for (y = 0; y < i->height; y++)
        if (fread(i->row, 1, i->width, f) != i->width)
            break;
    i->done(i);
    return 0;
}
