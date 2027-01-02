/* A program that hides what it calls: every import is looked up by a hash of its name, and the table of hashes is
   encrypted. See "Imports behind a hash" in the guide. It is harmless: it prints the name of the computer, or writes
   it to the file that is given. `table` and `resolve` are exported, so that they can be used in commands. */
#include <windows.h>
#include <stdio.h>

#define NAMED __declspec(dllexport)
#define APART __declspec(noinline)
#define CALL(type, n) ((type)resolve(table[n]))

enum { COMPUTER, PROCESS, CREATE, WRITE, FLUSH, CLOSE, COUNT };

NAMED unsigned table[COUNT] = {0xa4128c05, 0x39facea9, 0x0145dc2e, 0x96fbf11b, 0xeafd21e2, 0x811f2ac9};
static unsigned key;

static unsigned hash(const char *s) {
    unsigned h = 0;
    while (*s) h = (h << 9 | h >> 23) + (*s++ ^ h >> 3);
    return h;
}

NAMED APART void *resolve(unsigned entry) {
    char *base = (char *)GetModuleHandleA("kernel32.dll");
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *e = (void *)(base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    DWORD *names = (DWORD *)(base + e->AddressOfNames), *at = (DWORD *)(base + e->AddressOfFunctions), i;
    WORD *order = (WORD *)(base + e->AddressOfNameOrdinals);
    for (i = 0; i < e->NumberOfNames; i++)
        if (hash(base + names[i]) == (entry ^ key)) return base + at[order[i]];
    return 0;
}

int main(int argc, char **argv) {
    char name[64] = "";
    DWORD n = sizeof name, i;
    HANDLE f;
    for (i = 0; i < 20; i++) key = key * 0x19f4a2d5 + 0x3b;
    CALL(BOOL(WINAPI *)(char *, DWORD *), COMPUTER)(name, &n);
    if (argc < 2) {
        printf("process %lu on %s\n", CALL(DWORD(WINAPI *)(void), PROCESS)(), name);
        return 0;
    }
    f = CALL(HANDLE(WINAPI *)(char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE), CREATE)(argv[1], GENERIC_WRITE, 0, 0, CREATE_NEW, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return 1;
    CALL(BOOL(WINAPI *)(HANDLE, char *, DWORD, DWORD *, void *), WRITE)(f, name, n, &n, 0);
    CALL(BOOL(WINAPI *)(HANDLE), FLUSH)(f);
    CALL(BOOL(WINAPI *)(HANDLE), CLOSE)(f);
    return 0;
}
