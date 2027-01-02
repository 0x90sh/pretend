/* A driver that cannot start. */
static int first(int n) { return n * 3 + 1; }
int (*volatile work)(int) = first;

long DriverEntry(void *driver, void *path) { return work(5) == 16 ? (long)0xC0000001 : 0; }
