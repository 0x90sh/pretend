// SysTick, the interrupt controller and the priorities of a Cortex-M4. Records the order of events,
// which has to follow the ARMv7-M manual, chapter B1.5.
#define LINE (*(volatile unsigned *)0x40000000)
#define REG(a) (*(volatile unsigned *)(0xe000e000 + (a)))
#define CSR REG(0x10)
#define ICSR REG(0xd04)
#define PEND(n) (REG(0xf00) = (n))

static volatile unsigned ticks, slow;
static volatile float half = 0.5f;

static void put(char c) { LINE = c; }
static void say(const char *s) {
    while (*s)
        put(*s++);
}
static void number(unsigned n) {
    if (n > 9)
        number(n / 10);
    put('0' + n % 10);
}

void tick(void) {
    half = half * 1.5f - half * 0.5f;
    if (++ticks % 100 == 0)
        ICSR = 1 << 28;
}
void later(void) { slow++; }
void three(void) {
    put('[');
    PEND(5);
    put(']');
}
void five(void) { put('5'); }
__attribute__((naked)) void call(void) {
    __asm__("tst lr, #4\n ite eq\n mrseq r0, msp\n mrsne r0, psp\n ldr r1, [r0]\n adds r1, #1\n str r1, [r0]\n bx lr");
}
static int one_more(int n) {
    register int r __asm__("r0") = n;
    __asm__ volatile("svc 7" : "+r"(r)::"r1", "r2", "r3", "r12", "lr", "cc", "memory");
    return r;
}
volatile unsigned fault;
__attribute__((naked)) void bad(void) {
    __asm__("ldr r0, [sp, #24]\n adds r0, #2\n str r0, [sp, #24]\n mrs r0, ipsr\n"
            "movw r1, :lower16:fault\n movt r1, :upper16:fault\n str r0, [r1]\n bx lr");
}

__attribute__((noinline)) static unsigned work(void) {
    unsigned a = 1, odd = 0;
    float f = 1;
    for (int i = 0; i < 9000; i++) {
        __asm__ volatile("");
        a = a * 1664525 + 1013904223;
        if (a >> 31)
            odd++;
        f = f * 0.75f + (float)(a >> 28);
    }
    return a ^ odd ^ (unsigned)(f * 1000);
}

int main(void) {
    REG(0xd88) |= 15 << 20;
    unsigned alone = work();
    REG(0xd20) = 0xe0f00000;
    REG(0x14) = 199;
    REG(0x18) = 0;
    CSR = 7;
    say(work() == alone ? "same " : "other ");
    number(ticks > 200 && slow == ticks / 100);
    unsigned t = ticks;
    while (ticks - t < 5000)
        __asm__("wfi");
    say(" slept ");
    number(ticks - t);
    CSR = 0;

    REG(0x100) = 1 << 3 | 1 << 5;
    ((volatile unsigned char *)&REG(0x400))[3] = 0x80;
    ((volatile unsigned char *)&REG(0x400))[5] = 0x40;
    put(' ');
    __asm__("cpsid i");
    PEND(3);
    PEND(5);
    put('a');
    __asm__("cpsie i");
    put('b');
    unsigned base = 0x40;
    __asm__("msr basepri, %0" ::"r"(base));
    PEND(5);
    put('c');
    __asm__("msr basepri, %0" ::"r"(0));
    put('d');
    PEND(7);
    put('e');
    REG(0x100) = 1 << 7;
    put('f');
    put(' ');
    number(one_more(41));
    __asm__("udf #0");
    put(' ');
    number(fault);
    REG(0xd24) = 1 << 18;
    __asm__("udf #0");
    number(fault);
    say(" done\n");
    REG(0xd10) = 2;
    CSR = 7;
    __asm__("wfi");
    say("never\n");
    for (;;)
        ;
}
void seven(void) { put('7'); }

__attribute__((section(".vectors"), used)) void *const vectors[16 + 8] = {
    (void *)0x20008000, main, bad, bad, bad, bad, bad, 0, 0, 0, 0, call, bad, 0, later, tick, bad, bad, bad, three, bad, five, bad, seven,
};
