#include <signal.h>

static inline void returns(void *at, int n) {
#if defined __x86_64__ || defined __i386__
    unsigned char c[8] = {0xb8, n, n >> 8, n >> 16, n >> 24, 0xc3, 0x90, 0x90};
#elif defined __aarch64__
    unsigned c[2] = {0x52800000 | (n & 0xffff) << 5, 0xd65f03c0};
#elif defined __mips__
    unsigned c[2] = {0x03e00008, 0x24020000 | (n & 0xffff)};
#elif defined __powerpc__
    unsigned c[2] = {0x38600000 | (n & 0xffff), 0x4e800020};
#elif defined __s390x__
    unsigned c[2] = {0xa7290000 | (n & 0xffff), 0x07fe0707};
#elif defined __sparc__
    unsigned c[2] = {0x81c3e008, 0x90102000 | (n & 0xfff)};
#elif defined __m68k__
    unsigned short c[4] = {0x203c, n >> 16, n, 0x4e75};
#endif
    __builtin_memcpy(at, c, 8);
    __builtin___clear_cache((char *)at, (char *)at + 8);
}
// MIPS and SPARC number some signals differently, here all use the numbers of x86
static inline int num(int s) {
    static const int all[] = {SIGHUP,    SIGINT,  SIGQUIT, SIGILL,  SIGTRAP, SIGABRT, SIGBUS,  SIGFPE,  SIGKILL, SIGUSR1,
                              SIGSEGV,   SIGUSR2, SIGPIPE, SIGALRM, SIGTERM, 0,       SIGCHLD, SIGCONT, SIGSTOP, SIGTSTP,
                              SIGTTIN,   SIGTTOU, SIGURG,  SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGWINCH, SIGIO, SIGPWR, SIGSYS};
    for (int i = 0; i < 31; i++)
        if (s && all[i] == s)
            return i + 1;
    return s;
}
