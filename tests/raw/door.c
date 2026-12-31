#define LINE ((volatile unsigned char *)0x10000000)

int check(const char *p, int n);
int fib(int n);
void put(const char *s);
int get(char *b, int n);

int _start(void) {
    char b[32];
    put("password? ");
    int n = get(b, sizeof b);
    if (!check(b, n)) {
        put("wrong\n");
        return 1;
    }
    put("welcome\n");
    return fib(10);
}

__attribute__((noinline)) void put(const char *s) {
    while (*s)
        LINE[0] = *s++;
}
__attribute__((noinline)) int get(char *b, int n) {
    int i = 0;
    while (i < n) {
        while (!(LINE[5] & 1))
            ;
        char c = LINE[0];
        if (c == '\n')
            break;
        b[i++] = c;
    }
    return i;
}
static const unsigned char want[8] = {0x28, 0x6f, 0x6d, 0x37, 0x3c, 0x6f, 0x33, 0x30};
__attribute__((noinline)) int mix(int c, int i) {
    return (c ^ 0x5a) + i;
}
__attribute__((noinline)) int check(const char *p, int n) {
    if (n != 8)
        return 0;
    for (int i = 0; i < 8; i++)
        if (mix(p[i], i) != want[i])
            return 0;
    return 1;
}
__attribute__((noinline)) int fib(int n) {
    return n < 2 ? n : fib(n - 1) + fib(n - 2);
}
