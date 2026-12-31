// libs: ntdll
#include <windows.h>
#include <stdio.h>
#include <winternl.h>

NTSTATUS NTAPI NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);

static HANDLE open_it(const char *name, DWORD more) {
    return CreateFileA(name, GENERIC_READ | DELETE, 7, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | more, 0);
}
static void ask(const char *when, HANDLE h) {
    FILE_STANDARD_INFO s = {0};
    BY_HANDLE_FILE_INFORMATION b = {0};
    struct { ULONG accessible, total; UCHAR gone, folder; } l = {9, 9, 9, 9};
    IO_STATUS_BLOCK io;
    BOOL one = GetFileInformationByHandleEx(h, FileStandardInfo, &s, sizeof s);
    DWORD e = one ? 0 : GetLastError();
    BOOL two = GetFileInformationByHandle(h, &b);
    LONG three = NtQueryInformationFile(h, &io, &l, sizeof l, (FILE_INFORMATION_CLASS)54);
    printf("  %s: %d %lu links %lu gone %d folder %d, by handle %d links %lu attributes %lx, 54: %lx %lu %lu %d %d\n", when, one, e, s.NumberOfLinks,
           s.DeletePending, s.Directory, two, b.nNumberOfLinks, b.dwFileAttributes & ~FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, three, l.accessible, l.total, l.gone, l.folder);
}
static void mark(HANDLE h, ULONG how) {
    FILE_DISPOSITION_INFO_EX d = {how};
    BOOL ok = SetFileInformationByHandle(h, FileDispositionInfoEx, &d, sizeof d);
    printf("  marked %lx: %d %lu\n", how, ok, ok ? 0 : GetLastError());
}
static void make(const char *name, int folder) {
    if (folder) CreateDirectoryA(name, 0);
    else { DWORD n; HANDLE h = CreateFileA(name, GENERIC_WRITE, 7, 0, CREATE_ALWAYS, 0, 0); WriteFile(h, "abc", 3, &n, 0); CloseHandle(h); }
}

int main(void) {
    for (int folder = 0; folder < 2; folder++) {
        const char *name = folder ? "a folder" : "a file";
        printf("%s, deleted by its name\n", name);
        make(name, folder);
        HANDLE h = open_it(name, 0), g;
        ask("before", h);
        printf("  deleted: %d\n", folder ? RemoveDirectoryA(name) : DeleteFileA(name));
        ask("after", h);
        CloseHandle(h);

        printf("%s, marked by one of two handles, the old way\n", name);
        make(name, folder);
        h = open_it(name, 0), g = open_it(name, 0);
        mark(h, FILE_DISPOSITION_FLAG_DELETE);
        ask("the one", h), ask("the other", g);
        mark(h, FILE_DISPOSITION_FLAG_DO_NOT_DELETE);
        ask("the one", h), ask("the other", g);
        mark(h, FILE_DISPOSITION_FLAG_DELETE);
        CloseHandle(h);
        ask("the other", g);
        CloseHandle(g);
        printf("  still there: %d\n", GetFileAttributesA(name) != INVALID_FILE_ATTRIBUTES);

        printf("%s, marked by one of two handles, as POSIX has it\n", name);
        make(name, folder);
        h = open_it(name, 0), g = open_it(name, 0);
        mark(h, FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS);
        ask("the one", h), ask("the other", g);
        CloseHandle(h);
        ask("the other", g);
        CloseHandle(g);

        printf("%s, opened to go with its handle\n", name);
        make(name, folder);
        h = open_it(name, FILE_FLAG_DELETE_ON_CLOSE), g = open_it(name, 0);
        ask("the one", h), ask("the other", g);
        CloseHandle(h);
        ask("the other", g);
        CloseHandle(g);
    }
    printf("two names, one deleted\n");
    make("a file", 0);
    CreateHardLinkA("other", "a file", 0);
    HANDLE h = open_it("a file", 0), g = open_it("other", 0);
    ask("the first", h);
    mark(h, FILE_DISPOSITION_FLAG_DELETE);
    ask("the first", h), ask("the second", g);
    CloseHandle(h);
    ask("the second", g);
    CloseHandle(g);
    printf("two names, one deleted as POSIX has it\n");
    CreateHardLinkA("third", "other", 0);
    h = open_it("other", 0), g = open_it("third", 0);
    mark(h, FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS);
    ask("the first", h), ask("the second", g);
    CloseHandle(h);
    ask("the second", g);
    CloseHandle(g);
    printf("one name, marked by one handle and freed by another\n");
    h = open_it("third", 0), g = open_it("third", 0);
    mark(h, FILE_DISPOSITION_FLAG_DELETE), mark(g, FILE_DISPOSITION_FLAG_DO_NOT_DELETE);
    ask("the one", h);
    CloseHandle(h), CloseHandle(g);
    h = open_it("third", 0);
    printf("  deleted: %d\n", DeleteFileA("third"));
    ask("the last", h);
    CloseHandle(h);
    return 0;
}
