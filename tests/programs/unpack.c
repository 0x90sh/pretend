/* Three unpackers whose control bytes choose between literals and back references: `bits` has 8
   decisions per byte, `table` dispatches through function pointers, `cases` packs operation and length
   into 3 and 5 bits. Reads the packed data from stdin. */
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

unsigned char in[4096], out[8192], *from, *end;
unsigned at;

NOINLINE int bits(void) {
    unsigned flags = 0, left = 0;
    while (from < end) {
        if (!left) {
            flags = *from++;
            left = 8;
            continue;
        }
        if (flags & 1) {
            out[at++] = *from++;
        } else {
            unsigned back = from[0], n = from[1];
            from += 2;
            if (back > at || at + n > sizeof out) return -1;
            while (n--) {
                out[at] = out[at - back];
                at++;
            }
        }
        flags >>= 1;
        left--;
    }
    return 0;
}

NOINLINE int letters(unsigned n) {
    while (n-- && from < end) out[at++] = *from++;
    return 0;
}
NOINLINE int copy(unsigned n) {
    unsigned back = *from++;
    if (back > at || at + n > sizeof out) return -1;
    for (; n; n--, at++) out[at] = out[at - back];
    return 0;
}
NOINLINE int fill(unsigned n) {
    int c = *from++;
    while (n--) out[at++] = (unsigned char)c;
    return 0;
}
int (*const does[4])(unsigned) = {letters, copy, fill, letters};

NOINLINE int table(void) {
    while (from + 1 < end) {
        unsigned op = from[0], n = from[1];
        from += 2;
        if (does[op & 3](n)) return -1;
    }
    return 0;
}

NOINLINE int cases(void) {
    while (from < end) {
        unsigned n = *from & 31;
        switch (*from++ >> 5) {
        case 0: memcpy(out + at, from, n); from += n; break;
        case 1: memmove(out + at, out + at - *from++, n); break;
        case 2: memset(out + at, *from++, n); break;
        case 3: memset(out + at, ' ', n); break;
        case 4: memcpy(out + at, "lamp", 4); n = 4; break;
        case 5: at -= n; n = 0; break;
        default: return -1;
        }
        at += n;
    }
    return 0;
}

NOINLINE void done(const unsigned char *text) {
    printf("%s\n", text);
}

int main(int n, char **v) {
#ifdef _WIN32
    _setmode(0, _O_BINARY);
#endif
    from = in;
    end = in + fread(in, 1, sizeof in, stdin);
    if (!strcmp(v[1], "table") ? table() : !strcmp(v[1], "cases") ? cases() : bits()) {
        puts("damaged");
        return 1;
    }
    done(out);
    return 0;
}
