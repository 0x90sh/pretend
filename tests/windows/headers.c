// libs: ntdll
// Tiny executables with unusual headers: which of them can be mapped, how large they are and what
// comes out when they run.
#include <windows.h>
#include <stdio.h>

typedef LONG NTSTATUS;
typedef struct { DWORD vsize, rva, raw_size, raw, flags; } Sect;
typedef struct {
    DWORD nt, align, file_align, size, headers, file, entry, opt;
    int count;
    Sect s[4];
    int empty, dirs;
    ULONGLONG base;
    WORD sub, flags, magic, machine;
} Head;

#ifdef _WIN64
#define LONG_ONE 1
#define NAME "64"
#else
#define LONG_ONE 0
#define NAME "32"
#endif

static BYTE file[0x40000];
static WCHAR path[MAX_PATH];
NTSTATUS NTAPI NtCreateSection(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
NTSTATUS NTAPI NtMapViewOfSection(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE, void *);

static Head plain(void) {
    Head h = {0x80, 0x1000, 0x200, 0x3000, 0x200, 0x600, 0x1000, 0, 2};
    h.s[0] = (Sect){0x10, 0x1000, 0x200, 0x200, 0x60000020};
    h.s[1] = (Sect){0x100, 0x2000, 0x200, 0x400, 0xc0000040};
    h.opt = LONG_ONE ? 0xf0 : 0xe0;
    h.dirs = 16;
    h.base = 0x10000000;
    h.sub = 3;
    h.flags = LONG_ONE ? 0x22 : 0x102;
    h.magic = LONG_ONE ? 0x20b : 0x10b;
    h.machine = LONG_ONE ? 0x8664 : 0x14c;
    return h;
}
static void put(DWORD at, ULONGLONG v, int n) { memcpy(file + at, &v, n); }

static void make(const Head *h) {
    static const BYTE code[] = {0xb8, 42, 0, 0, 0, 0xc3};
    memset(file, 0, sizeof file);
    put(0, 0x5a4d, 2);
    put(h->nt, 0x4550, 4);
    put(h->nt + 4, h->machine, 2);
    put(h->nt + 6, h->count + h->empty, 2);
    put(h->nt + 20, h->opt, 2);
    put(h->nt + 22, h->flags, 2);
    DWORD o = h->nt + 24;
    put(o, h->magic, 2);
    put(o + 16, h->entry, 4);
    put(o + (LONG_ONE ? 24 : 28), h->base, LONG_ONE ? 8 : 4);
    put(o + 32, h->align, 4);
    put(o + 36, h->file_align, 4);
    put(o + 40, 6, 2);
    put(o + 48, 6, 2);
    put(o + 56, h->size, 4);
    put(o + 60, h->headers, 4);
    put(o + 68, h->sub, 2);
    put(o + 70, 0x100, 2);
    for (int i = 0; i < 4; i++) put(o + 72 + i * (LONG_ONE ? 8 : 4), i & 1 ? 0x1000 : 0x100000, LONG_ONE ? 8 : 4);
    put(o + (LONG_ONE ? 108 : 92), h->dirs, 4);
    put(0x3c, h->nt, 4);
    DWORD t = o + h->opt, next = 0;
    for (int i = 0; i < h->count + h->empty; i++, t += 40) {
        Sect s = {0x1000, next, 0, 0, 0x40000040};
        if (i < h->count) s = h->s[i];
        next = (s.rva + (s.vsize ? s.vsize : s.raw_size) + 0xfff) & ~0xfffu;
        put(t, '.' | 'a' << 8, 2);
        put(t + 8, s.vsize, 4);
        put(t + 12, s.rva, 4);
        put(t + 16, s.raw_size, 4);
        put(t + 20, s.raw, 4);
        put(t + 36, s.flags, 4);
        if (i < h->count && s.raw >= 0x200 && s.raw + 0x20 < sizeof file) memset(file + s.raw, 0x11 * (i + 1), 0x20);
    }
    memcpy(file + (h->count ? h->s[0].raw : 0x200), code, sizeof code);
}

static void run(const char *name, const Head *h) {
    make(h);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    DWORD n;
    WriteFile(f, file, h->file, &n, 0);
    CloseHandle(f);
    f = CreateFileW(path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    HANDLE s = 0;
    void *at = 0;
    SIZE_T size = 0;
    NTSTATUS made = NtCreateSection(&s, SECTION_ALL_ACCESS, 0, 0, PAGE_READONLY, SEC_IMAGE, f), mapped = 0;
    unsigned sum = 0;
    char second[16] = "-";
    CloseHandle(f);
    if (made >= 0) {
        mapped = NtMapViewOfSection(s, GetCurrentProcess(), &at, 0, 0, 0, &size, 1, 0, PAGE_READONLY);
        if (mapped >= 0) {
            MEMORY_BASIC_INFORMATION b;
            for (BYTE *p = at; p < (BYTE *)at + size && VirtualQuery(p, &b, sizeof b); p = (BYTE *)b.BaseAddress + b.RegionSize)
                if (b.State == MEM_COMMIT && !(b.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
                    for (SIZE_T i = 0; i < b.RegionSize && i < 0x100000; i++) {
                        SIZE_T o = p + i - (BYTE *)at, base = h->nt + 24 + (LONG_ONE ? 24 : 28);
                        if (o < base || o >= base + sizeof(void *)) sum = sum * 31 + p[i] + (unsigned)(p[i] ? o : 0);
                    }
            BYTE *p = (BYTE *)at + h->s[1].rva;
            if (h->count > 1 && h->s[1].rva + 4 < size && VirtualQuery(p, &b, sizeof b) && b.State == MEM_COMMIT && !(b.Protect & PAGE_NOACCESS))
                sprintf(second, "%02x%02x%02x%02x %02lx", p[0], p[1], p[2], p[3], b.Protect);
            NtUnmapViewOfSection(GetCurrentProcess(), at);
        }
        CloseHandle(s);
    }
    printf("%-34s %08lx %08lx %8llx %08x %-11s", name, made, mapped & 0x80000000 ? mapped : 0, (ULONGLONG)size, sum, second);
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (CreateProcessW(path, 0, 0, 0, 0, CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
        DWORD code = 0;
        WaitForSingleObject(pi.hProcess, 20000);
        GetExitCodeProcess(pi.hProcess, &code);
        printf("  ends with %lx\n", code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        printf("  does not start, %lu\n", GetLastError());
    }
    fflush(stdout);
    DeleteFileW(path);
}
#define T(name, ...) { Head h = plain(); __VA_ARGS__; run(name, &h); }

int main(void) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    GetCurrentDirectoryW(MAX_PATH - 20, path);
    lstrcatW(path, L"\\tiny.exe");
    T("plain")
    T("header at 0x82", h.nt = 0x82)
    T("header at 0x81", h.nt = 0x81)
    T("header at 0x84", h.nt = 0x84)
    T("header at 0x10", h.nt = 0x10)
    T("header behind 4 KB", h.nt = 0x1100; h.file = 0x1400)
    T("one byte cut off", h.file = 0x5ff)
    T("0x1ff bytes cut off", h.file = 0x401)
    T("last section not in the file", h.file = 0x400)
    T("last section starts behind", h.file = 0x3f0)
    T("section one sector too long", h.s[1].raw_size = 0x400)
    T("section one byte too long", h.s[1].raw_size = 0x201)
    T("section 4 KB too long", h.s[1].raw_size = 0x1200)
    T("raw size huge", h.s[1].raw_size = 0xfffffe00)
    T("table of sections cut off", h.nt = 0x4c0)
    T("header cut off", h.nt = 0x4fc)
    T("table of sections not in the file", h.nt = 0x4f8)
    T("small steps, table not in the file", h.nt = 0x4f8; h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200)
    T("header at the end of a page", h.nt = 0xea0; h.file = 0x1400)
    T("header over two pages", h.nt = 0xf80; h.file = 0x1400)
    T("raw offset 0", h.s[1].raw = 0)
    T("raw size 0", h.s[1].raw_size = 0)
    T("raw size 0 far behind", h.s[1].raw_size = 0; h.s[1].raw = 0x7000000)
    T("raw offset 0, size huge", h.s[1].raw = 0; h.s[1].raw_size = 0x10000)
    T("raw offset odd", h.s[1].raw = 0x410)
    T("raw offset odd, inside", h.s[1].raw = 0x210)
    T("raw offset 0x3ff", h.s[1].raw = 0x3ff)
    T("raw offset odd, no steps of 512", h.s[1].raw = 0x210; h.file_align = 0x1000)
    T("raw offset odd, size 0", h.s[1].raw = 0x410; h.s[1].raw_size = 0)
    T("raw offset 0x10", h.s[1].raw = 0x10)
    T("raw size odd", h.s[1].raw_size = 0x123)
    T("raw larger than virtual", h.s[0].vsize = 1; h.s[0].raw_size = 0x400)
    T("virtual size 0", h.s[1].vsize = 0)
    T("both sizes 0", h.s[1].vsize = h.s[1].raw_size = 0)
    T("both sizes 0, in the middle", h.count = 3; h.s[2] = h.s[1]; h.s[1].vsize = h.s[1].raw_size = 0)
    T("both sizes 0, address 0", h.s[1].vsize = h.s[1].raw_size = h.s[1].rva = 0)
    T("virtual size large", h.s[1].vsize = 0x5000; h.size = 0x7000)
    T("a gap between sections", h.s[1].rva = 0x3000; h.size = 0x4000)
    T("a gap before the first", h.s[0].rva = 0x2000; h.s[1].rva = 0x3000; h.size = 0x4000; h.entry = 0x2000)
    T("same address twice", h.s[1].rva = 0x1000)
    T("sections in wrong order", h.s[1].rva = 0x1000; h.s[0].rva = 0x2000; h.entry = 0x2000)
    T("address not on a page", h.s[1].rva = 0x2010)
    T("image size + 1", h.size += 1)
    T("image size - 1", h.size -= 1)
    T("image size - 0xf00", h.size -= 0xf00)
    T("image size + 0x1000", h.size += 0x1000)
    T("image size + 0x100000", h.size += 0x100000)
    T("image size - 0x1000", h.size -= 0x1000)
    T("image size 0", h.size = 0)
    T("image size 256 MB", h.size = 0x10000000)
    T("image size 1 GB", h.size = 0x40000000)
    T("image size 0x5fff0000", h.size = 0x5fff0000)
#ifdef _WIN64
    T("image size 0x77000000", h.size = 0x77000000)
#endif
    T("image size 0x77000001", h.size = 0x77000001)
    T("image size nearly 2 GB", h.size = 0x7fff0000)
    T("image size 2 GB", h.size = 0x80000000)
    T("headers 0", h.headers = 0)
    T("headers 1", h.headers = 1)
    T("headers 0x80", h.headers = 0x80)
    T("headers 0x81", h.headers = 0x81)
    T("headers 0x84", h.headers = 0x84)
    T("headers 0x100", h.headers = 0x100)
    T("headers 0x1101 for one at 0x1100", h.headers = 0x1101; h.nt = 0x1100; h.file = 0x2400; h.s[0].rva = 0x2000; h.s[1].rva = 0x3000; h.size = 0x4000; h.entry = 0x2000; h.s[0].raw = 0x2000; h.s[1].raw = 0x2200)
    T("headers 0x1400 for one at 0x1100", h.headers = 0x1400; h.nt = 0x1100; h.file = 0x2400; h.s[0].rva = 0x2000; h.s[1].rva = 0x3000; h.size = 0x4000; h.entry = 0x2000; h.s[0].raw = 0x2000; h.s[1].raw = 0x2200)
    T("headers 0x201", h.headers = 0x201)
    T("headers 0x400", h.headers = 0x400)
    T("headers 0x600", h.headers = 0x600)
    T("headers 0x1000", h.headers = 0x1000)
    T("headers 0x1001", h.headers = 0x1001)
    T("headers 0x2000", h.headers = 0x2000)
    T("headers 0x3000", h.headers = 0x3000)
    T("headers 0x4000", h.headers = 0x4000)
    T("file steps 0", h.file_align = 0)
    T("file steps 1", h.file_align = 1)
    T("file steps 0x10", h.file_align = 0x10)
    T("file steps 0x10, odd offset", h.file_align = 0x10; h.s[1].raw = 0x410)
    T("file steps 0x300", h.file_align = 0x300)
    T("file steps 0x1000", h.file_align = 0x1000)
    T("file steps 0x800, odd size", h.file_align = 0x800; h.s[1].raw_size = 0x101)
    T("file steps 0x2000", h.file_align = 0x2000)
    T("steps 0", h.align = 0)
    T("steps 0x1001", h.align = 0x1001)
    T("steps 0x1800", h.align = 0x1800)
    T("steps 0x2000", h.align = 0x2000)
    T("steps 0x2000, right", h.align = 0x2000; h.s[0].rva = 0x2000; h.s[1].rva = 0x4000; h.size = 0x6000; h.entry = 0x2000)
    T("steps 0x20 both", h.align = h.file_align = 0x20; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.s[1].vsize = 0x200; h.size = 0x600; h.entry = 0x200)
    T("steps 0x200 both", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.s[1].vsize = 0x200; h.size = 0x600; h.entry = 0x200)
    T("steps 0x200, size too large", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x1600; h.entry = 0x200)
    T("steps 0x200, other offsets", h.align = h.file_align = 0x200; h.s[0].rva = 0x400; h.s[1].rva = 0x600; h.size = 0x800; h.entry = 0x400)
    T("steps 0x200, section too long", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.s[1].raw_size = 0x400; h.size = 0x800; h.entry = 0x200)
    T("steps 0x200, section too short", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.s[1].raw_size = 0x10; h.size = 0x600; h.entry = 0x200)
    T("steps 0x200, raw size 0", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.s[1].raw_size = 0; h.size = 0x600; h.entry = 0x200)
    T("steps 0x200, both sizes 0", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1] = (Sect){0, 0x400, 0, 0, 0xc0000040}; h.size = 0x600; h.entry = 0x200)
    T("steps 0x200, virtual larger", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.s[1].vsize = 0x400; h.size = 0x800; h.entry = 0x200)
    T("steps 0x200, a gap", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = h.s[1].raw = 0x600; h.size = 0x800; h.file = 0x800; h.entry = 0x200)
    T("steps 0x200, size too small", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x400; h.entry = 0x200)
    T("steps 0x200, headers 0x400", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.headers = 0x400)
    T("steps 0x200, cut off", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.file = 0x5ff)
    T("steps 0x200, odd places", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = h.s[1].raw = 0x410; h.s[1].raw_size = 0x100; h.size = 0x600; h.entry = 0x200)
    T("steps 0x400 and 0x200", h.align = 0x400; h.s[0].rva = 0x400; h.s[1].rva = 0x800; h.s[0].raw = 0x400; h.s[1].raw = 0x800; h.size = 0xc00; h.entry = 0x400; h.file = 0xc00)
    T("steps 1 both", h.align = h.file_align = 1; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200)
    T("steps 0x200 and 1", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.file_align = 1)
    T("steps 0x200 and 0", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.file_align = 0)
    T("steps 0x200 and 0x300", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.file_align = 0x300)
    T("steps 0x200 and 0x400", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.file_align = 0x400)
    T("steps 0x180 both", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.align = h.file_align = 0x180)
    T("steps 0x200, not in the file", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.s[1].rva = h.s[1].raw = 0x800; h.size = 0xa00)
    T("steps 0x200, far outside", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.s[1].rva = h.s[1].raw = 0x8000)
    T("steps 0x200, wrong order", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.s[0] = h.s[1]; h.s[1] = plain().s[0]; h.s[1].rva = 0x200; h.entry = 0x400)
    T("steps 0x200, headers 0", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.headers = 0)
    T("steps 0x200, headers too large", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.headers = 0x4000)
    T("steps 0x200, header at 0x10", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.nt = 0x10)
    T("steps 0x200, image size 1", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.size = 1)
    T("steps 0x200, larger file", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.file = 0x4200)
    T("steps 0x200, headers 0x5ff", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.headers = 0x5ff)
    T("steps 0x200, headers 0x600", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.headers = 0x600)
    T("steps 0x200, large image", h.align = h.file_align = 0x200; h.s[0].rva = 0x200; h.s[1].rva = 0x400; h.size = 0x600; h.entry = 0x200; h.size = 0x5000)
    T("steps 0x800 and 0x200", h.align = 0x800; h.s[0].rva = 0x800; h.s[1].rva = 0x1000; h.size = 0x1800; h.entry = 0x800)
    T("no sections", h.count = 0; h.size = 0x1000)
    T("no sections, entry in the header", h.count = 0; h.size = 0x1000; h.entry = 0x200; h.headers = 0x400)
    T("no sections, small steps", h.count = 0; h.size = 0x600; h.entry = 0x200; h.align = h.file_align = 0x200)
    T("96 sections", h.empty = 94; h.headers = 0x2000; h.s[0].rva = 0x2000; h.s[1].rva = 0x3000; h.size = 0x62000; h.entry = 0x2000; h.s[0].raw = 0x2000; h.s[1].raw = 0x2200; h.file = 0x2400)
    T("97 sections", h.empty = 95; h.headers = 0x2000; h.s[0].rva = 0x2000; h.s[1].rva = 0x3000; h.size = 0x63000; h.entry = 0x2000; h.s[0].raw = 0x2000; h.s[1].raw = 0x2200; h.file = 0x2400)
    T("1000 sections", h.empty = 998; h.headers = 0xb000; h.s[0].rva = 0xb000; h.s[1].rva = 0xc000; h.size = 0x3f3000; h.entry = 0xb000; h.s[0].raw = 0xb000; h.s[1].raw = 0xb200; h.file = 0xb400)
    T("base not at 64 KB", h.base = 0x10001000)
    T("base 0", h.base = 0)
    T("base 0x7ffe0000", h.base = 0x7ffe0000)
    T("no directories", h.dirs = 0)
    T("very many directories", h.dirs = 0x7fffffff)
    T("small optional header", h.opt = LONG_ONE ? 0x70 : 0x60; h.dirs = 0)
    T("large optional header", h.opt += 0x20)
    T("not marked as a program", h.flags &= ~2)
    T("marked as a library", h.flags |= 0x2000)
    T("marked as a system file", h.flags |= 0x1000)
    T("cannot move", h.flags |= 1)
    T("cannot move, base 0", h.flags |= 1; h.base = 0)
    T("wrong kind of header", h.magic = LONG_ONE ? 0x10b : 0x20b)
    T("header of a ROM", h.magic = 0x107)
    T("processor 0", h.machine = 0)
    T("processor MIPS", h.machine = 0x166)
    T("no subsystem", h.sub = 0)
    T("entry 0", h.entry = 0)
    puts(NAME);
    return 0;
}
