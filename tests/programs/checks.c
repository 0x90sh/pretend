/* Checks its surroundings in the ways that answers have to explain: `gate` ends several tests in one
   yes or no, `chain` puts them into one condition, `asks` looks for files and compares names, `world`
   prints what the machine says about itself, `rules` interprets a list of limits for the bytes of its
   input, `back` writes from the end to the beginning, `fall` crashes, `map` loads a library by hand
   and calls it, `long` calculates for a while before it asks, `keys` reads one missing key again and
   again, `enter` reaches a function by a return instead of a call. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <lm.h>
#include <dsrole.h>
#define SECURITY_WIN32
#include <security.h>
#pragma comment(lib, "advapi32")
#pragma comment(lib, "netapi32")
#pragma comment(lib, "secur32")
#pragma comment(lib, "user32")
#define NOINLINE __declspec(noinline)

static NOINLINE int is_member(void) {
    WCHAR *name = 0;
    NETSETUP_JOIN_STATUS how = 0;
    if (NetGetJoinInformation(0, &name, &how)) return 0;
    NetApiBufferFree(name);
    return how == NetSetupDomainName;
}

static NOINLINE int allowed(void) {
    SYSTEM_INFO cpu;
    MEMORYSTATUSEX ram = { sizeof ram };
    SYSTEMTIME now;
    char name[64];
    DWORD n = sizeof name;
    GetSystemInfo(&cpu);
    if (cpu.dwNumberOfProcessors < 2) return 0;
    if (!GlobalMemoryStatusEx(&ram) || ram.ullTotalPhys < 6000000000ull) return 0;
    GetLocalTime(&now);
    if (now.wYear > 2025) return 0;
    if (!is_member()) return 0;
    if (!GetComputerNameA(name, &n) || lstrcmpiA(name, "LEDGER-01")) return 0;
    if (GetFileAttributesA("C:\\ProgramData\\Ledger\\ledger.dat") == INVALID_FILE_ATTRIBUTES) return 0;
    return 1;
}

static NOINLINE void hidden_part(void) { puts("the hidden part"); }

static NOINLINE void chain(void) {
    char room[64];
    if (GetTickCount64() > 60000 && GetEnvironmentVariableA("LEDGER_HOME", room, sizeof room) && GetSystemMetrics(SM_CXSCREEN) > 100) hidden_part();
    puts("the chain is over");
}

static void asks(void) {
    static const char *files[] = { "Bitwarden\\data.json", "KeePass\\KeePass.config.xml", "Chrome\\Login Data", "Edge\\Login Data", "wallet.dat", ".ssh\\id_rsa" };
    static const char *names[] = { "ollydbg.exe", "x64dbg.exe", "wireshark.exe" };
    static const char *seen[] = { "explorer.exe", "svchost.exe", "notepad.exe", "winlogon.exe" };
    char room[MAX_PATH], volume[MAX_PATH + 1];
    ULARGE_INTEGER left, all, free_;
    DWORD serial, most, flags;
    int i, k;
    for (i = 0; i < 6; i++) {
        wsprintfA(room, "C:\\Users\\Public\\%s", files[i]);
        if (GetFileAttributesA(room) != INVALID_FILE_ATTRIBUTES) puts(room);
    }
    for (i = 0; i < 4; i++)
        for (k = 0; k < 3; k++)
            if (!lstrcmpiA(seen[i], names[k])) puts("watched");
    CreateMutexA(0, 0, "Local\\checks_once");
    GetEnvironmentVariableA("ProgramFiles", room, sizeof room);
    GetDiskFreeSpaceExA("C:\\", &left, &all, &free_);
    GetVolumeInformationW(L"C:\\", 0, 0, &serial, &most, &flags, 0, 0);
    GetFullPathNameA("short.txt", sizeof room, room, 0);
    GetVolumeInformationA("C:\\", volume, sizeof volume, &serial, 0, 0, 0, 0);
    Sleep(1500);
}

static void world(char **more) {
    WCHAR *name = 0;
    NETSETUP_JOIN_STATUS how = 0;
    DSROLE_PRIMARY_DOMAIN_INFO_BASIC *role = 0;
    MEMORYSTATUSEX ram = { sizeof ram };
    char text[256] = "", sid[256], domain[256] = "";
    DWORD n = sizeof text, s = sizeof sid, d = sizeof domain;
    SID_NAME_USE use;
    ULONG u = sizeof text;
    NetGetJoinInformation(0, &name, &how);
    printf("joined %ls %d\n", name, how);
    if (!DsRoleGetPrimaryDomainInformation(0, DsRolePrimaryDomainInfoBasic, (BYTE **)&role))
        printf("role %d flat %ls dns %ls\n", role->MachineRole, role->DomainNameFlat, role->DomainNameDns ? role->DomainNameDns : L"none");
    printf("variables %s %s\n", getenv("USERDOMAIN"), getenv("USERDNSDOMAIN") ? getenv("USERDNSDOMAIN") : "none");
    GetComputerNameExA(ComputerNameDnsDomain, text, &n);
    printf("dns domain [%s]\n", text);
    GetUserNameExA(NameSamCompatible, text, &u);
    printf("user %s\n", text);
    LookupAccountNameA(0, getenv("USERNAME"), sid, &s, domain, &d, &use);
    printf("account of %s\n", domain);
    GlobalMemoryStatusEx(&ram);
    printf("memory %llu MB\n", ram.ullTotalPhys >> 20);
    if (GetPhysicallyInstalledSystemMemory(&ram.ullTotalPhys)) printf("installed %llu MB\n", ram.ullTotalPhys >> 10);
    printf("up %llu min\n", GetTickCount64() / 60000);
    for (; *more; more++) {
        WIN32_FIND_DATAA found;
        SYSTEMTIME at;
        HANDLE f = FindFirstFileA(*more, &found);
        if (f == INVALID_HANDLE_VALUE) {
            printf("%s error %lu\n", *more, GetLastError());
            continue;
        }
        FileTimeToSystemTime(&found.ftLastWriteTime, &at);
        printf("%s %04d-%02d-%02d %lu bytes\n", found.cFileName, at.wYear, at.wMonth, at.wDay, found.nFileSizeLow);
        FindClose(f);
        if (!strncmp(*more, "\\\\", 2) && !strchr(*more, '*')) {
            char line[64] = "", root[64], *end = *more + 2;
            FILE *g = fopen(*more, "r");
            if (g && fgets(line, sizeof line, g)) printf("it says %s\n", line);
            end = strchr(strchr(end, '\\') + 1, '\\') + 1;
            memcpy(root, *more, end - *more);
            root[end - *more] = 0;
            printf("drive type of %s %u\n", root, GetDriveTypeA(root));
        }
    }
}

/* Copies the sections of a library into fresh memory, as unpackers do. */
static void map(const char *path) {
    FILE *f = fopen(path, "rb");
    static BYTE d[1 << 20];
    size_t size = f ? fread(d, 1, sizeof d, f) : 0, i, k;
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(d + ((IMAGE_DOS_HEADER *)d)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(h);
    IMAGE_DATA_DIRECTORY *dirs = h->OptionalHeader.DataDirectory;
    BYTE *to = size ? VirtualAlloc(0, h->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) : 0;
    IMAGE_IMPORT_DESCRIPTOR *m;
    IMAGE_BASE_RELOCATION *r;
    IMAGE_EXPORT_DIRECTORY *x;
    if (!to) return;
    memcpy(to, d, h->OptionalHeader.SizeOfHeaders);
    for (i = 0; i < h->FileHeader.NumberOfSections; i++) memcpy(to + s[i].VirtualAddress, d + s[i].PointerToRawData, s[i].SizeOfRawData);
    for (r = (void *)(to + dirs[5].VirtualAddress); r->VirtualAddress; r = (void *)((BYTE *)r + r->SizeOfBlock))
        for (k = 0; k < (r->SizeOfBlock - 8) / 2; k++) {
            WORD w = ((WORD *)(r + 1))[k];
            if (w >> 12) *(ULONG_PTR *)(to + r->VirtualAddress + (w & 4095)) += (ULONG_PTR)to - h->OptionalHeader.ImageBase;
        }
    for (m = (void *)(to + dirs[1].VirtualAddress); m->Name; m++) {
        HMODULE lib = LoadLibraryA((char *)to + m->Name);
        ULONG_PTR *slot = (void *)(to + m->FirstThunk);
        for (; *slot; slot++) *slot = (ULONG_PTR)GetProcAddress(lib, *slot >> (sizeof *slot * 8 - 1) ? (char *)(*slot & 0xffff) : (char *)to + *slot + 2);
    }
    ((BOOL(WINAPI *)(void *, DWORD, void *))(to + h->OptionalHeader.AddressOfEntryPoint))(to, 1, 0);
    x = (void *)(to + dirs[0].VirtualAddress);
    ((void (*)(void))(to + *(DWORD *)(to + x->AddressOfFunctions)))();
}
#else
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#define GetTickCount() (clock() / (CLOCKS_PER_SEC / 1000) + 1)
#define NOINLINE __attribute__((noinline))
static NOINLINE int allowed(void) {
    struct stat st;
    if (sysconf(_SC_NPROCESSORS_ONLN) < 2) return 0;
    if (time(0) > 1000000000) return 0;
    if (stat("/etc/ledger.conf", &st)) return 0;
    return 1;
}
static NOINLINE void hidden_part(void) { puts("the hidden part"); }
static NOINLINE void chain(void) {
    struct stat st;
    if (getppid() > 0 && !stat("/etc/passwd", &st) && getenv("LEDGER_HOME") && getuid() > 0) hidden_part();
    puts("the chain is over");
}
static void asks(void) {
    static const char *files[] = { "/srv/a.conf", "/srv/b.conf", "/srv/c.conf", "/srv/d.conf", "/srv/e.conf" };
    int i;
    for (i = 0; i < 5; i++)
        if (!access(files[i], R_OK)) puts(files[i]);
}
static void world(char **more) { (void)more; }
static void map(const char *path) { (void)path; }
#endif

static char row[64];
static NOINLINE void back(void) {
    volatile char *to = row;
    int i;
    for (i = 63; i >= 0; i--) to[i] = 'a' + i % 26;
}

static NOINLINE int rules(const unsigned char *in) {
    static const unsigned char list[] = { 1, 1, 10, 1, 4, 200, 1, 2, 7, 1, 6, 9, 0 };
    const unsigned char *at = list;
    for (;; at += 3)
        switch (*at) {
        case 0: return 1;
        case 1: if (in[at[1]] > at[2]) return 0;
        }
}

static NOINLINE unsigned long_way(unsigned n) {
    volatile unsigned x = 1;
    while (n--) x = x * 1664525 + 1013904223;
    return x;
}

static NOINLINE void visited(void) { puts("visited"); }

#ifdef _WIN64
#pragma section(".enter", read, execute)
/* sub rsp,28h; lea rax,[back]; push rax; push rcx; ret; nop; nop; back: add rsp,28h; ret */
__declspec(allocate(".enter")) static const unsigned char enter[] = {
    0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x05, 0x05, 0, 0, 0, 0x50, 0x51, 0xc3, 0x90, 0x90, 0x48, 0x83, 0xc4, 0x28, 0xc3
};
#endif

#ifdef _WIN32
static void keys(void) {
    HKEY k;
    char text[32] = "";
    DWORD n = sizeof text;
    for (int i = 0; i < 20; i++) {
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Ledger\\Agent", 0, KEY_READ, &k)) continue;
        if (!RegQueryValueExA(k, "Mode", 0, 0, (BYTE *)text, &n)) break;
        RegCloseKey(k);
    }
    printf("mode [%s]\n", text);
}
#else
static void keys(void) { puts("only on Windows"); }
#endif

int main(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "gate";
    if (!strcmp(what, "gate")) {
        if (allowed()) hidden_part();
        else puts("nothing to see");
    }
    if (!strcmp(what, "chain")) chain();
    if (!strcmp(what, "asks")) asks();
    if (!strcmp(what, "world")) world(argv + 2);
    if (!strcmp(what, "rules")) {
        unsigned char in[8] = { 0 };
        if (fread(in, 1, 8, stdin) == 8) puts(rules(in) ? "valid" : "broken");
    }
    if (!strcmp(what, "back")) {
        back();
        printf("%.10s\n", row);
    }
    if (!strcmp(what, "fall")) *(volatile int *)(size_t)(argc + 6) = 1;
    if (!strcmp(what, "map") && argc > 2) map(argv[2]);
    if (!strcmp(what, "keys")) keys();
    if (!strcmp(what, "enter")) {
#ifdef _WIN64
        ((void (*)(void (*)(void)))(size_t)enter)(visited);
#else
        visited();
#endif
    }
    if (!strcmp(what, "long")) {
        printf("%x\n", long_way(20000000));
        printf("computer %d\n", (int)GetTickCount() > 0);
    }
    return 0;
}
