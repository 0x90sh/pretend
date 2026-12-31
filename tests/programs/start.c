#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif
int main(int c, char **v) {
    for (int i = 1; i < c; i++) printf("[%s]", v[i]);
    char *k = getenv("KEY");
    char h[100] = "?";
#ifdef _WIN32
    DWORD n = 100; GetComputerNameA(h, &n);
    SYSTEM_INFO s; GetSystemInfo(&s);
    int cores = s.dwNumberOfProcessors;
#else
    gethostname(h, 100);
    int cores = sysconf(_SC_NPROCESSORS_ONLN);
#endif
    time_t t = time(0);
    char d[40]; strftime(d, 40, "%Y-%m-%d %H:%M", gmtime(&t));
    printf(" KEY=%s HOME=%s host=%s %s\n", k ? k : "none", getenv("COMPUTERNAME") ? getenv("COMPUTERNAME") : getenv("HOME"), h, d);
    printf("cores=%d\n", cores);
    for (int i = 1; i < c; i++) {
        FILE *f = fopen(v[i], "rb");
        char t[100] = {0};
        if (f) fread(t, 1, 99, f), printf("%s: %s\n", v[i], t);
    }
    if (c > 1 && atoi(v[1]) == 7319) puts("open");
    return c;
}
