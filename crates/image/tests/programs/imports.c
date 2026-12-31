#ifdef LIBRARY
int three(void) {
    return 3;
}
int four(void) {
    return 4;
}
#else
int three(void);
__attribute__((noinline)) int pick(void) {
    return three();
}
__attribute__((force_align_arg_pointer)) void _start(void) {
    int code = pick();
#ifdef __x86_64__
    __asm__ volatile("syscall" : : "a"(60), "D"(code));
#else
    __asm__ volatile("int $0x80" : : "a"(1), "b"(code));
#endif
    for (;;)
        ;
}
#endif
