/* Two threads that call library functions for a long time, some of them for many instructions, so that
   a replay in parts begins and ends inside of calls. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define THREAD DWORD WINAPI
#define APART __declspec(dllexport, noinline)
#else
#include <pthread.h>
#include <unistd.h>
#include <wchar.h>
#define THREAD void *
#define APART __attribute__((noinline))
#endif

#define N 200000
#define ROUNDS 24
static char text[2][N + 1];
static unsigned total[2];

APART unsigned work(unsigned x, unsigned n) {
    while (n--) x = x * 1103515245 + 12345 + (x >> 7);
    return x;
}

static THREAD runs(void *p) {
    int me = p != 0;
    static wchar_t wide[2][N + 1];
    for (int i = 0; i < ROUNDS; i++) {
        memset(text[me], 'a' + i % 26, N);
        total[me] = work(total[me] + i, 300000 + 100000 * me);
#ifdef _WIN32
        for (int k = 0; k < 6; k++) total[me] += MultiByteToWideChar(CP_UTF8, 0, text[me], N, wide[me], N);
        Sleep(1 + me);
#else
        for (int k = 0; k < 6; k++) total[me] += mbstowcs(wide[me], text[me], N);
        usleep(1 + me);
#endif
    }
    return 0;
}

int main(void) {
#ifdef _WIN32
    HANDLE t = CreateThread(0, 0, runs, (void *)1, 0, 0);
    runs(0);
    WaitForSingleObject(t, INFINITE);
    printf("%lu: ", GetCurrentProcessId() ? 1ul : 0ul);
#else
    pthread_t t;
    pthread_create(&t, 0, runs, (void *)1);
    runs(0);
    pthread_join(t, 0);
    printf("%d: ", getpid() > 0);
#endif
    printf("%08x %08x\n", total[0], total[1]);
    return 0;
}
