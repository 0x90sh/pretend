typedef unsigned int u32;
#define SERIAL ((volatile u32 *)0x40011000)
#define CLOCK ((volatile u32 *)0x40023800)
#define LED ((volatile unsigned short *)0x40020010)

static u32 ticks = 5, words[8];
static const char hello[] = "started\n";

static void put(char c) {
    while (!(SERIAL[0] & 0x80))
        ;
    SERIAL[1] = c;
}
static void print(const char *s) {
    while (*s)
        put(*s++);
}
static void hex(u32 v) {
    for (int i = 28; i >= 0; i -= 4)
        put("0123456789abcdef"[v >> i & 15]);
    put('\n');
}
__attribute__((noreturn)) void start(void) {
    extern u32 data_from[], data_to[], data_end[], bss_end[];
    for (u32 *a = data_from, *b = data_to; b < data_end;)
        *b++ = *a++;
    for (u32 *b = data_end; b < bss_end;)
        *b++ = 0;
    CLOCK[0] |= 1;
    while (!(CLOCK[0] & 2))
        ;
    print(hello);
    for (u32 i = 0; i < ticks; i++) {
        *LED ^= 1 << i;
        words[i & 7] += i * CLOCK[2];
        hex(words[i & 7]);
    }
    __asm__ volatile("mrs r0, control\n msr psp, %0\n movs r1, #2\n msr control, r1\n isb\n push {r0, r4}\n pop {r0, r4}" : : "r"(0x20000400) : "r0", "r1");
    __asm__ volatile("svc 5");
    print("done\n");
    for (;;)
        __asm__ volatile("wfi");
}
extern u32 stack_top[];
__attribute__((section(".vectors"), used)) void *const vectors[] = {stack_top, start};
