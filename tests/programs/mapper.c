/* Loads a library from an encrypted copy without LoadLibrary: sections, relocations, imports, entry point. Then it wipes
   the headers and the decrypted copy, and calls an export of the library. The encrypted library is behind the marker
   in this file (added by the test), or in the file of the first argument. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

__declspec(noinline) void decrypt(unsigned char *to, const unsigned char *from, unsigned n) {
    unsigned key = 0x1D872B41, i;
    for (i = 0; i < n; i++) {
        key = key * 0x19660D + 0x3C6EF35F;
        to[i] = (unsigned char)(from[i] ^ key >> 24);
    }
}

__declspec(noinline) char *place(unsigned char *d) {
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(d + ((IMAGE_DOS_HEADER *)d)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    IMAGE_DATA_DIRECTORY *dir = nt->OptionalHeader.DataDirectory;
    char *base = VirtualAlloc(0, nt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    unsigned i;
    IMAGE_BASE_RELOCATION *r;
    IMAGE_IMPORT_DESCRIPTOR *m;
    memcpy(base, d, nt->OptionalHeader.SizeOfHeaders);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) memcpy(base + s[i].VirtualAddress, d + s[i].PointerToRawData, s[i].SizeOfRawData);
    r = (IMAGE_BASE_RELOCATION *)(base + dir[5].VirtualAddress);
    for (; dir[5].Size && r->SizeOfBlock; r = (IMAGE_BASE_RELOCATION *)((char *)r + r->SizeOfBlock)) {
        WORD *w = (WORD *)(r + 1);
        for (i = 0; i < (r->SizeOfBlock - 8) / 2; i++)
            if (w[i] >> 12) *(ULONG_PTR *)(base + r->VirtualAddress + (w[i] & 4095)) += (ULONG_PTR)base - nt->OptionalHeader.ImageBase;
    }
    for (m = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir[1].VirtualAddress); m->Name; m++) {
        HMODULE lib = LoadLibraryA(base + m->Name);
        ULONG_PTR *slot = (ULONG_PTR *)(base + m->FirstThunk);
        for (; *slot; slot++) *slot = (ULONG_PTR)GetProcAddress(lib, (LONG_PTR)*slot < 0 ? (char *)(*slot & 0xffff) : base + *slot + 2);
        memset(base + m->Name, 0, strlen(base + m->Name));
    }
    return base;
}

int main(int n, char **v) {
    unsigned size = 0, entry;
    unsigned char *from, *d;
    char *base, path[260];
    FILE *f;
    IMAGE_NT_HEADERS *nt;
    IMAGE_EXPORT_DIRECTORY *e;
    int (*work)(int);
    GetModuleFileNameA(0, path, sizeof path);
    f = fopen(n > 1 ? v[1] : path, "rb");
    if (!f) return 2;
    if (n < 2) {
        fseek(f, -4, SEEK_END);
        fread(&size, 4, 1, f);
        fseek(f, -4 - (long)size, SEEK_END);
    } else {
        fseek(f, 0, SEEK_END);
        size = ftell(f);
        fseek(f, 0, SEEK_SET);
    }
    from = malloc(size);
    d = malloc(size);
    fread(from, 1, size, f);
    fclose(f);
    decrypt(d, from, size);
    if (d[0] != 'M') return 3;
    base = place(d);
    nt = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    e = (IMAGE_EXPORT_DIRECTORY *)(base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    work = (int (*)(int))(base + ((DWORD *)(base + e->AddressOfFunctions))[0]);
    entry = nt->OptionalHeader.AddressOfEntryPoint;
    memset(base, 0, nt->OptionalHeader.SizeOfHeaders);
    memset(d, 0, size);
    memset(from, 0, size);
    ((BOOL(WINAPI *)(HINSTANCE, DWORD, void *))(base + entry))((HINSTANCE)base, DLL_PROCESS_ATTACH, 0);
    printf("the library says %d\n", work(5));
    return 0;
}
