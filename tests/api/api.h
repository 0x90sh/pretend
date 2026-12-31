// One block per function of functions.txt, as in `T(GetFileSize) { say("%lu", GetFileSize(h, NULL));
// }`. The blocks run natively and in the emulator and must print the same.
#pragma once
#include <winsock2.h>
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct test {
    const char *name;
    void (*run)(void);
};
#pragma section("tests$a", read)
#pragma section("tests$m", read)
#pragma section("tests$z", read)
__declspec(allocate("tests$a")) static const struct test *const first = 0;
__declspec(allocate("tests$z")) static const struct test *const last = 0;
#define T(name)                                                                                    \
    static void t_##name(void);                                                                    \
    static const struct test s_##name = {#name, t_##name};                                         \
    __declspec(allocate("tests$m")) const struct test *const r_##name = &s_##name;                 \
    static void t_##name(void)

static void say(const char *format, ...) {
    DWORD e = GetLastError();
    va_list a;
    va_start(a, format);
    printf("  ");
    vprintf(format, a);
    printf("\n");
    va_end(a);
    SetLastError(e);
}
#define say_e(what, ok) (SetLastError(0), (ok) ? say("%s: yes", what) : say("%s: no, error %lu", what, GetLastError()))
static void say_bytes(const char *what, const void *p, size_t n) {
    printf("  %s:", what);
    for (size_t i = 0; i < n; i++) printf(" %02x", ((const unsigned char *)p)[i]);
    printf("\n");
}

// test.exe [first block [alone]]
int main(int argc, char **argv) {
    int on = argc < 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    for (const struct test *const *p = &first; p < &last; p++) {
        if (!*p) continue;
        on |= argc > 1 && !strcmp((*p)->name, argv[1]);
        if (!on) continue;
        if (argc > 2) {
            (*p)->run();
            ExitProcess(0);
        }
        printf("[%s\n", (*p)->name);
        __try {
            (*p)->run();
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("  crashed %lx\n", GetExceptionCode());
        }
        printf("]\n");
    }
    ExitProcess(0);
}
