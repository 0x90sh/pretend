#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
#define REST() Sleep(2000)
#else
#include <unistd.h>
#define REST() sleep(2)
#endif

int main(int n, char **v) {
    long looks = 0, most = n > 1 ? atol(v[1]) : 0;
    while (!most || looks < most) {
        REST();
        looks++;
    }
    printf("%ld looks\n", looks);
    return 0;
}
