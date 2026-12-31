// Reads 16 bytes, moves them with block instructions, changes and compares them. Every step is a
// function of its own, so that a test can ask about each.
#define OWN __attribute__((noinline))
#define Q(x) #x
#define S(x) Q(x)

#if defined(__x86_64__)
#define CALL "syscall"
#define REGS(n, a, b, c) register long N asm("rax") = n, A asm("rdi") = a, B asm("rsi") = b, C asm("rdx") = c
#define LOST "rcx", "r11", "memory"
#define READ 0
#define WRITE 1
#define EXIT 60
#elif defined(__aarch64__)
#define CALL "svc #0"
#define REGS(n, a, b, c) register long N asm("x8") = n, A asm("x0") = a, B asm("x1") = b, C asm("x2") = c
#elif defined(__riscv)
#define CALL "ecall"
#define REGS(n, a, b, c) register long N asm("a7") = n, A asm("a0") = a, B asm("a1") = b, C asm("a2") = c
#elif defined(__arm__)
#define CALL "svc #0"
#define REGS(n, a, b, c) register long N asm("r7") = n, A asm("r0") = a, B asm("r1") = b, C asm("r2") = c
#elif defined(__s390x__)
#define CALL "svc 0"
#define REGS(n, a, b, c) register long N asm("r1") = n, A asm("r2") = a, B asm("r3") = b, C asm("r4") = c
#elif defined(__powerpc__)
#define CALL "sc"
#define REGS(n, a, b, c) register long N asm("r0") = n, A asm("r3") = a, B asm("r4") = b, C asm("r5") = c
#define LOST "cr0", "memory"
#elif defined(__mips__)
#define CALL "syscall"
#define REGS(n, a, b, c) register long N asm("$2") = n, A asm("$4") = a, B asm("$5") = b, C asm("$6") = c
#endif
#ifndef LOST
#define LOST "memory"
#endif
#if defined(__aarch64__) || defined(__riscv)
#define READ 63
#define WRITE 64
#define EXIT 93
#elif !defined(READ)
#define READ 3
#define WRITE 4
#define EXIT 1
#endif

static long ask(long n, long a, long b, long c) {
    REGS(n, a, b, c);
#if defined(__x86_64__) || defined(__mips__)
    asm volatile(CALL : "+r"(N) : "r"(A), "r"(B), "r"(C) : LOST);
    return N;
#else
    asm volatile(CALL : "+r"(A), "+r"(N) : "r"(B), "r"(C) : LOST);
    return A;
#endif
}

char in[16] __attribute__((aligned(16))), copy[16] __attribute__((aligned(16))), out[16] __attribute__((aligned(16)));

OWN void move(char *to, const char *from) {
#if defined(__x86_64__)
    long n = 16;
    asm volatile("rep movsb" : "+D"(to), "+S"(from), "+c"(n) : : "memory");
#elif defined(__aarch64__)
    asm volatile("ldp x9, x10, [%1]\n stp x9, x10, [%0]" : : "r"(to), "r"(from) : "x9", "x10", "memory");
#elif defined(__riscv)
    asm volatile("ld t0, 0(%1)\n fld ft0, 8(%1)\n sd t0, 0(%0)\n fsd ft0, 8(%0)" : : "r"(to), "r"(from) : "t0", "ft0", "memory");
#elif defined(__arm__)
    asm volatile("ldm %1, {r4, r5, r6, r8}\n stm %0, {r4, r5, r6, r8}" : : "r"(to), "r"(from) : "r4", "r5", "r6", "r8", "memory");
#elif defined(__s390x__)
    asm volatile("mvc 0(16,%0), 0(%1)" : : "a"(to), "a"(from) : "memory");
#elif defined(__powerpc__)
    asm volatile("lmw 28, 0(%1)\n stmw 28, 0(%0)" : : "b"(to), "b"(from) : "r28", "r29", "r30", "r31", "memory");
#elif defined(__mips__)
    asm volatile("ldc1 $f0, 0(%1)\n lw $8, 8(%1)\n lw $9, 12(%1)\n sdc1 $f0, 0(%0)\n sw $8, 8(%0)\n sw $9, 12(%0)" : : "r"(to), "r"(from) : "$f0", "$f1", "$8", "$9", "memory");
#endif
}
OWN void change(char *to, const char *from) {
    for (int i = 0; i < 16; i++)
        to[i] = (from[i] ^ 0x5a) + i;
}
static const unsigned char want[16] = {60, 54, 56, 57, 57, 50, 128, 53, 58, 72, 132, 67, 47, 59, 77, 56};
OWN int same(const char *a, const unsigned char *b) {
    int n = 0;
    while (n < 16 && (unsigned char)a[n] == b[n])
        n++;
    return n;
}
OWN long get(char *to) {
    return ask(READ, 0, (long)to, 16);
}
OWN void say(int good) {
    ask(WRITE, 1, (long)(good ? "good\n" : "bad!\n"), 5);
}

__attribute__((used)) void _start(void) {
    long n = get(in);
    move(copy, in);
    change(out, copy);
    n = n == 16 ? same(out, want) : -1;
    say(n == 16);
    ask(EXIT, n != 16, 0, 0);
    __builtin_trap();
}
