/* Two functions whose code elsewhere.py takes away: it stands in sections of its own, and their old
   places keep a jump and bytes without meaning. The jump of `second` goes to one more jump in the
   middle of what is left of `first`. `turn` is an ordinary function that the moved code calls. */
#define SHOWN __declspec(dllexport) __declspec(noinline)
#define AWAY(name) __declspec(code_seg(name)) __declspec(noinline)

int calls;

__declspec(noinline) unsigned turn(unsigned x) { return x * 0x01000193 ^ x >> 15; }

AWAY(".one") unsigned first_moved(const unsigned char *s, unsigned n) {
    unsigned h = 0x811c9dc5, i;
    calls++;
    for (i = 0; i < n; i++) h = turn(h ^ s[i]);
    return h;
}

AWAY(".two") unsigned second_moved(const unsigned *list, unsigned n, unsigned (*f)(unsigned)) {
    unsigned sum = 0, i;
    for (i = 0; i < n; i++) if (list[i] & 1) sum += f(list[i]); else sum -= list[i];
    return sum;
}

/* The code before the call only makes room and has no addresses that the loader would change. */
#define ROOM(a, b) ((((a) * 0x1234567 ^ (b) * 0x7654321) + ((a) >> 3 | (b) << 5)) * (((a) ^ 0x13579bd) - (b) * 0x2468ace) ^ (a) * (b) % 0x10001)

SHOWN unsigned first(const unsigned char *s, unsigned n) {
    unsigned r = ROOM(n, n ^ 0x5a5a5a5a);
    return first_moved(s, n) ^ r;
}

SHOWN unsigned second(const unsigned *list, unsigned n, unsigned (*f)(unsigned)) {
    unsigned r = ROOM(n, n ^ 0x3c3c3c3c);
    return second_moved(list, n, f) ^ r;
}
