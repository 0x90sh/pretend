struct point {
    int x, y;
};
volatile int seed = 5;

__declspec(noinline) int check(int value) {
    return value + seed;
}
__declspec(noinline) int weigh(struct point *p, int factor) {
    return check(p->x * factor + p->y);
}
long __stdcall DriverEntry(void *driver, void *path) {
    struct point p = {4, 3};
    return weigh(&p, driver ? 10 : 11);
}
