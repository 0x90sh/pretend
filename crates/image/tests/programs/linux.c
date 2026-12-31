struct point {
    int x, y;
};
static long call(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
static void number(int n) {
    char text[16];
    int at = 15;
    text[at] = '\n';
    do text[--at] = '0' + n % 10;
    while (n /= 10);
    call(1, 1, (long)(text + at), 16 - at);
}
volatile int seed = 5;
__attribute__((section(".junk,\"axR\",@progbits#"))) const char junk[20000] = {1};

__attribute__((noinline)) int check(int value) {
    return value + seed;
}
__attribute__((noinline)) int weigh(struct point *p, int factor) {
    return check(p->x * factor + p->y);
}
__attribute__((noinline)) int twist(int value) {
    return value ^ seed ^ 77;
}
int (*volatile table[2])(struct point *p, int factor) = {weigh, weigh};

__attribute__((force_align_arg_pointer)) void _start(void) {
    struct point p = {4, 3};
    number(weigh(&p, 10));
    number(table[seed & 1](&p, 11));
    number(twist(seed));
    call(60, seed, 0, 0);
}
