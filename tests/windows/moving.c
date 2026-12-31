// Images whose relocation table is missing or broken: where Windows loads them and whether they run.
// Forced relocation is switched off for these processes.
// link: /BASE:0x63000000
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>

typedef LONG NTSTATUS;
NTSTATUS NTAPI NtQueryInformationProcess(HANDLE, ULONG, void *, ULONG, ULONG *);
#pragma comment(lib, "ntdll")

static unsigned char *file, *copy;
static DWORD size;
static IMAGE_NT_HEADERS *nt;
static IMAGE_SECTION_HEADER *part;

static DWORD at(DWORD rva) {
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (rva >= part[i].VirtualAddress && rva < part[i].VirtualAddress + part[i].SizeOfRawData) return rva - part[i].VirtualAddress + part[i].PointerToRawData;
    return 0;
}
static BOOL start(const char *exe, char *line, DWORD flags, PROCESS_INFORMATION *p) {
    static char list[256];
    SIZE_T n = sizeof list;
    DWORD64 policy = PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_OFF;
    STARTUPINFOEXA s = {{sizeof s}};
    s.lpAttributeList = (void *)list;
    InitializeProcThreadAttributeList(s.lpAttributeList, 1, 0, &n);
    UpdateProcThreadAttribute(s.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &policy, sizeof policy, NULL, NULL);
    fflush(stdout);
    return CreateProcessA(exe, line, NULL, NULL, TRUE, flags | EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &s.StartupInfo, p);
}
static void one(const char *name) {
    FILE *f = fopen("moved.exe", "wb");
    fwrite(copy, 1, size, f);
    fclose(f);
    PROCESS_INFORMATION p;
    char line[] = "moved.exe child";
    printf("%s\n", name);
    if (start("moved.exe", line, CREATE_SUSPENDED, &p)) {
        void *info[6];
        char *peb, *base = 0;
        NtQueryInformationProcess(p.hProcess, 0, info, sizeof info, NULL);
        peb = info[1];
        ReadProcessMemory(p.hProcess, peb + 2 * sizeof(void *), &base, sizeof base, NULL);
        DWORD code;
        ResumeThread(p.hThread);
        WaitForSingleObject(p.hProcess, INFINITE);
        GetExitCodeProcess(p.hProcess, &code);
        char end[20];
        sprintf(end, code >> 30 == 3 ? "a crash" : "%#lx", code);
        printf("  program: %s, ended with %s\n", (ULONG_PTR)base == 0x63000000 ? "where it wants to be" : "moved", end);
        CloseHandle(p.hThread);
        CloseHandle(p.hProcess);
    } else
        printf("  program: refused %lu\n", GetLastError());
    HMODULE l = LoadLibraryExA("moved.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (l) {
        void **p = (void **)GetProcAddress(l, "pointer");
        printf("  library: %s, pointer %s\n", (ULONG_PTR)l == 0x63000000 ? "where it wants to be" : "moved", *p == (void *)p ? "right" : "wrong");
        FreeLibrary(l);
    } else
        printf("  library: refused %lu\n", GetLastError());
    fflush(stdout);
    memcpy(copy, file, size);
}

__declspec(dllexport) void *pointer = &pointer;

int main(int n, char **a) {
    if (n > 1 && !strcmp(a[1], "child")) return pointer == (void *)&pointer ? 7 : 8;
    char me[MAX_PATH], line[MAX_PATH + 10];
    GetModuleFileNameA(NULL, me, sizeof me);
    if (n == 1) {
        PROCESS_INFORMATION p;
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        sprintf(line, "\"%s\" all", me);
        if (!start(me, line, 0, &p)) return 1;
        WaitForSingleObject(p.hProcess, INFINITE);
        return 0;
    }
    HANDLE f = CreateFileA(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    size = GetFileSize(f, NULL);
    file = malloc(size);
    copy = malloc(size);
    ReadFile(f, file, size, &size, NULL);
    CloseHandle(f);
    memcpy(copy, file, size);
    nt = (void *)(copy + ((IMAGE_DOS_HEADER *)copy)->e_lfanew);
    part = IMAGE_FIRST_SECTION(nt);
    IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    IMAGE_BASE_RELOCATION *r = (void *)(copy + at(d->VirtualAddress));
    IMAGE_SECTION_HEADER *data = part;
    while (strcmp((char *)data->Name, ".data")) data++;

    one("as it was made");
    memset(r, 0, d->Size);
    one("a table of zeros");
    d->VirtualAddress = data->VirtualAddress + data->SizeOfRawData;
    one("a table where the file has no bytes");
    d->VirtualAddress = nt->OptionalHeader.SizeOfImage + 0x1000;
    one("a table outside of the program");
    d->Size = 0x7fffffff;
    one("a table that is too long");
    d->VirtualAddress = d->Size = 0;
    one("no table");
    d->VirtualAddress = 0;
    one("a table without a place");
    d->Size = 0;
    one("a table without a size");
    d->Size = 4;
    one("a table of four bytes");
    d->Size = r->SizeOfBlock;
    one("only the first block");
    memset((char *)r + r->SizeOfBlock, 0, d->Size - r->SizeOfBlock);
    one("zeros behind the first block");
    r->SizeOfBlock = 4;
    one("a block of four bytes");
    r->SizeOfBlock = 8;
    one("a block of eight bytes");
    r->SizeOfBlock += 1;
    one("a block of an odd size");
    r->SizeOfBlock = 0x7ffffff0;
    one("a block that is too long");
    r->VirtualAddress = nt->OptionalHeader.SizeOfImage + 0x5000;
    one("a block for a page outside");
    r->VirtualAddress += 4;
    one("a block for no whole page");
    *(WORD *)(r + 1) = 0xf000 | *(WORD *)(r + 1) & 0xfff;
    one("a kind that nobody knows");
    *(WORD *)(r + 1) = 0x5000 | *(WORD *)(r + 1) & 0xfff;
    one("a kind for other processors");
    nt->FileHeader.Characteristics |= IMAGE_FILE_RELOCS_STRIPPED;
    one("a mark that it cannot move");
    nt->OptionalHeader.DllCharacteristics &= ~IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    one("no wish to be moved");
    DeleteFileA("moved.exe");
    return 0;
}
