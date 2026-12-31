/* The code that wrap.py puts in front of a program: `first` decrypts `second`, and `second` decrypts the program, loads
   its imports or segments, and jumps to its first instruction with the stack as it was. Runs at any address, uses no
   data of its own. */
#ifdef _WIN32
#include <windows.h>
#pragma comment(linker, "/ENTRY:first /SUBSYSTEM:CONSOLE /NODEFAULTLIB /INCLUDE:second /MERGE:.pdata=.rdata")
#define SECOND __pragma(code_seg(".two"))
typedef struct { unsigned to, from, size, protect; } Part;
typedef struct {
    unsigned entry, imports, second, second_size, key, parts;
    Part part[8];
    HMODULE (WINAPI *load)(const char *);
    FARPROC (WINAPI *find)(HMODULE, const char *);
} Job;
typedef int (*Next)(Job *, char *);

int second(Job *, char *);

int first(Job *j, char *base) {
    unsigned char *p = (unsigned char *)base + j->second, key = (unsigned char)j->key;
    unsigned i;
    for (i = 0; i < j->second_size; i++) {
        p[i] ^= key;
        key = (unsigned char)(key * 5 + 3);
    }
    return ((Next)(void *)p)(j, base);
}

SECOND int second(Job *j, char *base) {
    unsigned k, i;
    IMAGE_IMPORT_DESCRIPTOR *d;
    for (k = 0; k < j->parts; k++) {
        unsigned char *to = (unsigned char *)base + j->part[k].to, *from = (unsigned char *)base + j->part[k].from;
        for (i = 0; i < j->part[k].size; i++) to[i] = (unsigned char)(from[i] ^ (j->key >> i % 4 * 8) ^ i * 7);
    }
    for (d = (IMAGE_IMPORT_DESCRIPTOR *)(base + j->imports); d->Name; d++) {
        HMODULE lib = j->load(base + d->Name);
        ULONG_PTR *slot = (ULONG_PTR *)(base + d->FirstThunk);
        for (; *slot; slot++)
            *slot = (ULONG_PTR)j->find(lib, (LONG_PTR)*slot < 0 ? (const char *)(*slot & 0xffff) : base + *slot + 2);
    }
    return ((int (*)(void))(base + j->entry))();
}
#else
typedef unsigned long word;
typedef struct { word to, from, size, whole, prot; } Part;
typedef struct { word entry, second, second_size, key, head, count, parts; Part part[8]; } Job;

static inline word call6(word n, word a, word b, word c, word d, word e, word f) {
    register word r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "+a"(n) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return n;
}

__asm__(".globl _start\n_start: mov %rsp, %rdi\n lea job(%rip), %rsi\n call first\n mov %rax, %rsp\n mov %rdx, %rax\n xor %edx, %edx\n jmp *%rax");
extern Job job;
typedef struct { word sp, at; } Go;

__attribute__((section(".two"), noinline)) Go second(word *sp, Job *j) {
    for (word k = 0; k < j->parts; k++) {
        Part *p = &j->part[k];
        word from = p->to & ~4095ul, len = (p->to + p->whole - from + 4095) & ~4095ul;
        unsigned char *to = (unsigned char *)p->to, *src = (unsigned char *)j + p->from;
        call6(9, from, len, 3, 0x32, -1ul, 0);
        for (word i = 0; i < p->size; i++) to[i] = src[i] ^ (unsigned char)(j->key >> i % 4 * 8) ^ (unsigned char)(i * 7);
        call6(10, from, len, p->prot, 0, 0, 0);
    }
    word *a = sp + 1 + sp[0] + 1;
    while (*a++) {}
    for (; a[0]; a += 2) {
        if (a[0] == 3) a[1] = j->head;
        if (a[0] == 5) a[1] = j->count;
        if (a[0] == 9) a[1] = j->entry;
    }
    return (Go){(word)sp, j->entry};
}

Go first(word *sp, Job *j) {
    unsigned char *p = (unsigned char *)j + j->second, key = j->key;
    for (word i = 0; i < j->second_size; i++) {
        p[i] ^= key;
        key = key * 5 + 3;
    }
    return ((Go(*)(word *, Job *))p)(sp, j);
}
__asm__(".section .job,\"awx\"\n.balign 16\njob: .quad 0\n.previous");
#endif
