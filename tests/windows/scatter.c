// libs: ntdll
#include <windows.h>
#include <stdio.h>

typedef LONG(NTAPI *CALL)(HANDLE, HANDLE, void *, void *, void *, void *, ULONG, LARGE_INTEGER *, ULONG *);
static CALL reads, writes;
static BYTE *page;
static FILE_SEGMENT_ELEMENT list[8];

static void pages(int a, int b, int c) {
    int all[] = {a, b, c};
    memset(list, 0, sizeof list);
    for (int i = 0; i < 3 && all[i] >= 0; i++) list[i].Alignment = (ULONG_PTR)(page + all[i] * 4096);
}
static void does(const char *what, CALL f, HANDLE h, ULONG n, LONGLONG at) {
    struct {
        union {
            LONG status;
            void *p;
        };
        ULONG_PTR done;
    } io = {0x77, 0x77};
    LARGE_INTEGER place;
    HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL);
    place.QuadPart = at;
    LONG s = f(h, e, NULL, NULL, &io, list, n, at < 0 ? NULL : &place, NULL);
    if (s == STATUS_PENDING) WaitForSingleObject(e, 5000), s = 0;
    printf("%s: %lx, then %lx %lu\n", what, s, io.status, (ULONG)io.done);
    CloseHandle(e);
}
static HANDLE opens(DWORD access, DWORD how, DWORD flags) {
    return CreateFileA("pd-scatter.bin", access, 0, NULL, how, flags, NULL);
}
int main(void) {
    const DWORD raw = FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED;
    HMODULE nt = GetModuleHandleA("ntdll");
    LARGE_INTEGER size;
    reads = (CALL)GetProcAddress(nt, "NtReadFileScatter"), writes = (CALL)GetProcAddress(nt, "NtWriteFileGather");
    page = VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (int i = 0; i < 8; i++) memset(page + i * 4096, 'a' + i, 4096);

    HANDLE h = opens(GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, raw);
    pages(2, 0, 1), does("write three", writes, h, 12288, 0);
    pages(3, 4, 5), does("read three", reads, h, 12288, 0);
    printf("%c%c%c\n", page[3 * 4096], page[4 * 4096 + 4095], page[5 * 4096]);
    pages(6, 7, -1), does("over the end", reads, h, 8192, 8192);
    printf("%c%c\n", page[6 * 4096], page[7 * 4096]);
    does("from the end", reads, h, 4096, 12288), does("behind it", reads, h, 4096, 40960);
    does("a sector", writes, h, 512, 12288), does("a page and a sector", writes, h, 4608, 16384);
    does("a part of a sector", writes, h, 100, 0), does("in a sector", writes, h, 4096, 100);
    does("nothing", writes, h, 0, 0), does("no place", writes, h, 4096, -1);
    pages(0, -1, -1), does("one page is missing", writes, h, 8192, 0), does("one page is missing", reads, h, 8192, 0);
    list[0].Alignment += 512, does("no whole page", writes, h, 4096, 0);
    GetFileSizeEx(h, &size), printf("size %lld\n", size.QuadPart);

    OVERLAPPED o = {0};
    DWORD n = 0;
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    pages(0, 1, -1);
    BOOL ok = WriteFileGather(h, list, 8192, NULL, &o) || GetLastError() == ERROR_IO_PENDING;
    ok = ok && GetOverlappedResult(h, &o, &n, TRUE);
    printf("gather %d %lu\n", ok, n);
    pages(6, 7, -1);
    ok = ReadFileScatter(h, list, 8192, NULL, &o) || GetLastError() == ERROR_IO_PENDING;
    ok = ok && GetOverlappedResult(h, &o, &n, TRUE);
    printf("scatter %d %lu %c%c\n", ok, n, page[6 * 4096], page[7 * 4096]);
    CloseHandle(h);

    static const DWORD kinds[] = {0, FILE_FLAG_OVERLAPPED, FILE_FLAG_NO_BUFFERING};
    for (int i = 0; i < 3; i++) {
        h = opens(GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, kinds[i]);
        does("another kind of file", writes, h, 4096, 0), does("another kind of file", reads, h, 4096, 0);
        CloseHandle(h);
    }
    h = opens(GENERIC_READ, OPEN_EXISTING, raw), does("only to read", writes, h, 4096, 0), CloseHandle(h);
    h = opens(GENERIC_WRITE, OPEN_EXISTING, raw), does("only to write", reads, h, 4096, 0);
    memset(&o, 0, sizeof o);
    ok = WriteFile(h, page, 100, &n, &o), printf("part of a sector the usual way: %d %lu\n", ok, GetLastError());
    ok = WriteFile(h, page + 1, 512, &n, &o), printf("from an odd place: %d %lu\n", ok, GetLastError());
    CloseHandle(h);
    DeleteFileA("pd-scatter.bin");
    return 0;
}
