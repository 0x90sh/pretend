#include <windows.h>
#include <stdio.h>
#include <string.h>

static unsigned char *code;
static int step_count;

static LONG seen(EXCEPTION_POINTERS *p) {
    EXCEPTION_RECORD *r = p->ExceptionRecord;
    CONTEXT *c = p->ContextRecord;
#ifdef _WIN64
    ULONG_PTR ip = c->Rip;
#else
    ULONG_PTR ip = c->Eip;
#endif
    printf("%08lx flags %lx at +%d ip +%d ef %lx cf %lx", r->ExceptionCode, r->ExceptionFlags,
        (int)((unsigned char *)r->ExceptionAddress - code), (int)((unsigned char *)ip - code), c->EFlags & 0x10fd5, c->ContextFlags);
    for (DWORD i = 0; i < r->NumberParameters; i++) printf(" [%Ix]", r->ExceptionInformation[i]);
    return EXCEPTION_EXECUTE_HANDLER;
}

static const unsigned char start[] = {0x68, 0x02, 0x02, 0, 0, 0x9d};

static void run(const char *name, const char *bytes, int n) {
    memset(code, 0xcc, 64);
    memcpy(code, bytes, n);
    code[n] = 0xc3;
    FlushInstructionCache(GetCurrentProcess(), code, 64);
    printf("%s: ", name);
    __try {
        ((void (*)(void))(code - sizeof(start)))();
        printf("nothing");
    } __except (seen(GetExceptionInformation())) {
    }
    printf("\n");
}
#define RUN(name, bytes) run(name, bytes, sizeof(bytes) - 1)

static LONG CALLBACK stepper(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if (++step_count < 5) p->ContextRecord->EFlags |= 0x100;
    return EXCEPTION_CONTINUE_EXECUTION;
}

int main(void) {
    code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(code, start, sizeof(start));
    code += sizeof(start);
    RUN("int3", "\xcc");
    RUN("cd 03", "\xcd\x03");
    RUN("int1", "\xf1");
    RUN("cd 01", "\xcd\x01");
    RUN("int 2d", "\x31\xc0\xcd\x2d\x90");
    RUN("int 2d eax 1", "\xb8\x01\x00\x00\x00\xcd\x2d\x90");
    RUN("int 2c", "\xcd\x2c");
    RUN("int 04", "\xcd\x04");
    RUN("int 10", "\xcd\x10");
    RUN("int 80", "\xcd\x80");
    RUN("ud2", "\x0f\x0b");
    RUN("hlt", "\xf4");
    RUN("cli", "\xfa");
    RUN("in", "\xec");
    RUN("out", "\xe6\x80");
    RUN("rdmsr", "\x0f\x32");
    RUN("mov cr0", "\x0f\x20\xc0");
    RUN("mov dr0", "\x0f\x21\xc0");
    RUN("wbinvd", "\x0f\x09");
    RUN("lgdt", "\x0f\x01\x10");
    RUN("div 0", "\x31\xc9\xf7\xf1");
    RUN("div big", "\xba\x05\x00\x00\x00\xb9\x01\x00\x00\x00\xf7\xf1");
    RUN("idiv big", "\xba\x00\x00\x00\x80\x31\xc0\xb9\xff\xff\xff\xff\xf7\xf9");
    RUN("div8 0", "\xb8\x01\x00\x00\x00\x31\xc9\xf6\xf1");
#ifdef _WIN64
    RUN("read 0", "\x31\xc0\x8b\x00");
    RUN("write 10", "\xb8\x10\x00\x00\x00\x89\x00");
    RUN("jump 20", "\x51\x48\xc7\xc0\x20\x00\x00\x00\x48\x8b\x00");
    RUN("bad address", "\x48\xb8\x00\x00\x00\x00\x00\x00\xaa\xaa\x8b\x00");
    RUN("bad address write", "\x48\xb8\x00\x00\x00\x00\x00\x00\xaa\xaa\x89\x00");
    RUN("kernel address", "\x48\xb8\x00\x00\x00\x00\x00\x80\xff\xff\x8b\x00");
    RUN("movaps odd", "\x48\x8d\x44\x24\xe1\x0f\x28\x00");
    RUN("lock nop", "\xf0\x90");
    RUN("mov ss", "\xb8\x33\x00\x00\x00\x8e\xd0");
    RUN("trap flag", "\x9c\x81\x0c\x24\x00\x01\x00\x00\x9d\x90\x90");
    RUN("int3 in the middle", "\x90\x90\xcc\x90");
#else
    RUN("read 0", "\x31\xc0\x8b\x00");
    RUN("write 10", "\xb8\x10\x00\x00\x00\x89\x00");
    RUN("into", "\xb8\xff\xff\xff\x7f\x40\xce");
    RUN("bound", "\x6a\x01\x6a\x00\xb8\x05\x00\x00\x00\x62\x04\x24\x58\x58");
    RUN("trap flag", "\x9c\x81\x0c\x24\x00\x01\x00\x00\x9d\x90\x90");
    RUN("movaps odd", "\x8d\x44\x24\xe1\x0f\x28\x00");
#endif
    RUN("sse divide", "\x0f\xae\x5c\x24\xfc\x81\x64\x24\xfc\x7f\xfd\xff\xff\x0f\xae\x54\x24\xfc\x0f\x57\xc0\x0f\x57\xc9\x0f\x5e\xc1");
    _mm_setcsr(0x1f80);
    RUN("sse zero divide", "\xc7\x44\x24\xfc\x80\x1d\x00\x00\x0f\xae\x54\x24\xfc\xc7\x44\x24\xf8\x00\x00\x80\x3f\xf3\x0f\x10\x44\x24\xf8\x0f\x57\xc9\xf3\x0f\x5e\xc1");
    _mm_setcsr(0x1f80);
    RUN("x87 zero divide", "\xc7\x44\x24\xfc\x7b\x03\x00\x00\xd9\x6c\x24\xfc\xd9\xe8\xd9\xee\xde\xf9\x9b");

    {
        DWORD old;
        unsigned char *p = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        VirtualProtect(p, 4096, PAGE_READONLY, &old);
        printf("old %lx\n", old);
        __try { p[5] = 1; } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? printf("read only %Ix +%d\n", GetExceptionInformation()->ExceptionRecord->ExceptionInformation[0], (int)(GetExceptionInformation()->ExceptionRecord->ExceptionInformation[1] - (ULONG_PTR)p)), 1 : 0) {}
        VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        __try { p[7] = 1; } __except (printf("guard %lx n %lu %Ix +%d\n", GetExceptionCode(), GetExceptionInformation()->ExceptionRecord->NumberParameters, GetExceptionInformation()->ExceptionRecord->ExceptionInformation[0], (int)(GetExceptionInformation()->ExceptionRecord->ExceptionInformation[1] - (ULONG_PTR)p)), 1) {}
        p[7] = 2;
        printf("after guard %d\n", p[7]);
        VirtualProtect(p, 4096, PAGE_NOACCESS, &old);
        printf("old %lx\n", old);
        __try { printf("%d", p[7]); } __except (printf("none %lx\n", GetExceptionCode()), 1) {}
        VirtualFree(p, 0, MEM_RELEASE);
        __try { ((void (*)(void))p)(); } __except (printf("run freed %lx %Ix\n", GetExceptionCode(), GetExceptionInformation()->ExceptionRecord->ExceptionInformation[0]), 1) {}
    }
    __try { RaiseException(0xe0001234, 0, 2, (ULONG_PTR[]){1, 2}); } __except (printf("raised %lx flags %lx n %lu\n", GetExceptionCode(), GetExceptionInformation()->ExceptionRecord->ExceptionFlags, GetExceptionInformation()->ExceptionRecord->NumberParameters), 1) {}
    AddVectoredExceptionHandler(1, stepper);
    RUN("steps", "\x9c\x81\x0c\x24\x00\x01\x00\x00\x9d\x90\x90\x90\x90\x90\x90\x90\x90");
    printf("%d steps\n", step_count);
    return 0;
}
