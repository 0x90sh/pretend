#include <stdio.h>
#include <windows.h>

struct point { int x, y; };

#pragma section(".junk", read, execute)
#ifdef EXPORTED
__declspec(dllexport)
#endif
__attribute__((used)) __declspec(allocate(".junk")) const char junk[20000] = {1};

volatile int seed = 3;
__declspec(thread) int calls;

__declspec(noinline) int check(int value) {
    calls++;
    if (value == 1077) RaiseException(0xe0001234, 0, 0, 0);
    return value + seed;
}
__declspec(noinline) int weigh(struct point *p, int factor) {
    return check(p->x * factor + p->y);
}
__declspec(noinline) int twist(int value) {
    return (value ^ 0x55) + seed * (value | 7);
}
int (*volatile table[2])(struct point *, int) = {weigh, weigh};

__declspec(noinline) void show(int a, int b, int c) {
    printf("%d %d %d\n", a, b, c);
}

__declspec(dllexport) void run(void) {
    struct point p = {seed + 1, 5};
    show(weigh(&p, 10), table[1](&p, 11), twist(1));
    __try {
        p.y = 37;
        printf("%d\n", weigh(&p, 10));
    } __except (GetExceptionCode() == 0xe0001234) {
        printf("caught after %d calls\n", calls);
    }
    fflush(stdout);
}
#ifndef DLL
int main(void) {
    run();
    return 0;
}
#endif
