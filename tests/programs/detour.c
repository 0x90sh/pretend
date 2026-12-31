/* Uses the import table in every way that compilers know. detour.py leads all of these places through code in
   the section .far, where the body of `mix` is as well. The routine for exceptions of `guarded` is only named
   in the tables for exceptions. */
#include <stdio.h>
#include <windows.h>
#pragma section(".far", read, execute)
#define SHOWN __declspec(dllexport) __declspec(noinline)

__declspec(allocate(".far")) const char room[0x4000] = "room for detour.py";

__declspec(code_seg(".far")) __declspec(noinline) unsigned mix_moved(unsigned a, unsigned b) {
    unsigned i;
    for (i = 0; i < 5; i++) a = (a ^ b) * 0x01000193 + i, b = b >> 3 | b << 29;
    return a ^ b;
}

SHOWN unsigned mix(unsigned a, unsigned b) { return mix_moved(a, b) ^ (a * 0x1234567 + (b >> 3)) * (b ^ 0x13579bd); }

SHOWN int with(int (WINAPI *f)(const char *), const char *s) { return f(s) + 1; }

SHOWN unsigned lengths(const char **list, int n) {
    unsigned sum = 0;
    int i;
    for (i = 0; i < n; i++) sum = sum * 31 + lstrlenA(list[i]);
    SetLastError(sum);
    return GetLastError();
}

/* the address of an import goes into a register */
SHOWN int one_more(const char *s) { return with(lstrlenA, s) * 3; }

/* a jump at the end */
SHOWN int WINAPI size_of(const char *s) { return lstrlenA(s); }

SHOWN unsigned guarded(volatile unsigned *p) {
    __try {
        return *p;
    } __except (1) {
        return 0x5a5a;
    }
}

/* filled in at the start and read only afterwards, as the runtime of the compiler does it */
#pragma section(".once", read, write)
__declspec(allocate(".once")) int (WINAPI *measure)(const char *) = 0;
__declspec(allocate(".once")) unsigned started = 0;

SHOWN unsigned late(const char *s) { return measure ? measure(s) * 16 + started : 0; }

int main(int argc, char **argv) {
    const char *list[] = {"one", "", "three", "fourteen"};
    unsigned x = 7;
    DWORD old;
    measure = (int (WINAPI *)(const char *))GetProcAddress(GetModuleHandleA("kernel32.dll"), "lstrlenA");
    started = argc + 2;
    VirtualProtect(&measure, sizeof measure, PAGE_READONLY, &old);
    printf("%x %x %d", mix(argc + 40, 0xbeef), lengths(list, 4), size_of("some text"));
    printf(" %d %x %x", one_more("four"), guarded(&x), guarded((unsigned *)(size_t)(argc + 15)));
    printf(" %x\n", late("seven"));
    return 0;
}
