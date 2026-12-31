#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

typedef LONG(WINAPI *SET)(HANDLE, void *, void *, ULONG, ULONG);
typedef LONG(WINAPI *OPEN)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void *, ULONG, ULONG);
static SET set;
static OPEN open_file;

#define SAY(what, ok) (SetLastError(0), (ok) ? printf("%s: yes\n", what) : printf("%s: no, %lu\n", what, GetLastError()))

static void put(const char *name, const char *text) {
    DWORD n;
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 7, 0, CREATE_ALWAYS, 0, 0);
    WriteFile(h, text, (DWORD)strlen(text), &n, 0);
    CloseHandle(h);
}
static HANDLE all(const char *name) {
    return CreateFileA(name, GENERIC_READ | DELETE, 7, 0, OPEN_ALWAYS, FILE_FLAG_BACKUP_SEMANTICS, 0);
}
static void list(const char *mask) {
    WIN32_FIND_DATAA d;
    HANDLE h = FindFirstFileA(mask, &d);
    if (h == INVALID_HANDLE_VALUE) {
        printf("%s: nothing, %lu\n", mask, GetLastError());
        return;
    }
    do printf("%s: %s [%s]\n", mask, d.cFileName, d.cAlternateFileName); while (FindNextFileA(h, &d));
    FindClose(h);
}
static void streams(void) {
    WIN32_FIND_STREAM_DATA d;
    HANDLE h = FindFirstStreamW(L"file", FindStreamInfoStandard, &d, 0);
    if (h == INVALID_HANDLE_VALUE) return;
    do printf("  %ls %d\n", d.cStreamName, (int)d.StreamSize.QuadPart); while (FindNextStreamW(h, &d));
    FindClose(h);
}
static LONG name(HANDLE h, const WCHAR *to, ULONG flags, int class) {
    struct { ULONG flags; HANDLE root; ULONG n; WCHAR s[40]; } r = {0};
    struct { ULONG n; WCHAR s[40]; } s = {0};
    ULONG_PTR io[2];
    r.flags = flags;
    r.n = s.n = (ULONG)(2 * wcslen(to));
    wcscpy(r.s, to), wcscpy(s.s, to);
    return class == 40 ? set(h, io, &s, 4 + s.n, 40) : set(h, io, &r, sizeof r, class);
}
static void real_name(const char *path) {
    WCHAR w[600] = {0};
    HANDLE h = CreateFileA(path, 0, 7, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0);
    printf("%s is", path);
    for (int i = 0; i < 2; i++) {
        GetFinalPathNameByHandleW(h, w, 600, i ? FILE_NAME_OPENED : FILE_NAME_NORMALIZED);
        WCHAR *own = wcsstr(w, L"pd-links");
        printf(" %ls", own ? own : w);
    }
    printf("\n");
    CloseHandle(h);
}

static void short_names(void) {
    put("a longer name.text", "1"), put("a longer name.texture", "2"), put("plain.txt", "3"), put("two.dots.txt", "4"), put("UPPER.lower", "5"), put("b+c.txt", "6");
    CreateDirectoryA("a folder with name", 0);
    put("AFOLDE~1\\x.txt", "7");
    list("*"), list("*~1*"), list("ALONGE~2.TEX"), list("a folder with name\\*"), list("*.tex"), list("plain.txt\\*"), list("none\\*");
    real_name("afolde~1\\X.TXT"), real_name("alonge~2.tex"), real_name("AFOLDE~1\\..\\plain.TXT");
    static const WCHAR *to[] = {L"hello", L"HELLO", L"HELLO.TXT", L"TOO LONG", L"ALONGE~1.TEX", L"A+B", L"NINELETTERS", L"X.LONG", L""};
    HANDLE h = all("plain.txt");
    for (int i = 0; i < 9; i++) {
        printf("short name '%ls': %lx\n", to[i], name(h, to[i], 0, 40));
        list("plain.txt");
    }
    CloseHandle(h);
    DeleteFileA("ALONGE~1.TEX"), DeleteFileA("a longer name.texture"), DeleteFileA("plain.txt"), DeleteFileA("two.dots.txt"), DeleteFileA("upper.lower"), DeleteFileA("b+c.txt");
    DeleteFileA("a folder with name\\x.txt"), RemoveDirectoryA("AFOLDE~1");
    list("*");
}
static void several_names(void) {
    BY_HANDLE_FILE_INFORMATION i;
    CreateDirectoryA("sub", 0);
    put("first name.txt", "x");
    SAY("link", CreateHardLinkA("sub\\Second.txt", "first name.txt", 0));
    SAY("link again", CreateHardLinkA("sub\\second.txt", "first name.txt", 0));
    SAY("link of a folder", CreateHardLinkA("sub2", "sub", 0));
    real_name("sub\\second.txt"), real_name("FIRSTN~1.TXT"), real_name("sub\\..\\first name.txt"), real_name("SUB\\.");
    HANDLE h = all("first name.txt");
    GetFileInformationByHandle(h, &i);
    printf("links %lu\n", i.nNumberOfLinks);
    SAY("delete one", DeleteFileA("first name.txt"));
    GetFileInformationByHandle(h, &i);
    printf("links %lu\n", i.nNumberOfLinks);
    CloseHandle(h);
    real_name("sub\\second.txt");
    SAY("folder that is not empty", RemoveDirectoryA("sub"));
    SAY("the other", DeleteFileA("sub\\second.txt"));
    SAY("folder", RemoveDirectoryA("sub"));
}
static void stream_names(void) {
    for (int i = 0; i < 4; i++) {
        put("file", "12345"), put("file:one", "1"), put("file:two", "22");
        HANDLE other = i == 1 ? all("file:two") : i == 2 ? all("file") : 0, h = all("file:one");
        printf("%d: over two %lx\n", i, name(h, L":two", 1, 10));
        printf("  over the content %lx\n", i == 3 ? name(h, L"::$DATA", 3, 65) : name(h, L"::$DATA", 1, 10));
        printf("  to a file %lx, over its own file %lx\n", name(h, L"other", 0, 10), name(h, L"file", 1, 10));
        if (other) CloseHandle(other);
        printf("  two again %lx\n", name(h, L":two", 1, 10));
        printf("  to a free name %lx\n", name(h, L":three", 0, 10));
        CloseHandle(h);
        streams();
        DeleteFileA("file");
    }
    put("file:empty", ""), put("file:one", "1");
    HANDLE h = all("file:one");
    printf("over an empty one %lx\n", name(h, L":empty", 1, 10));
    CloseHandle(h);
    streams();
    DeleteFileA("file");
    put("file", "12345");
    h = all("file");
    printf("content to a stream %lx\n", name(h, L":gone", 0, 10));
    CloseHandle(h);
    streams();
    SAY("delete", DeleteFileA("file"));
    SAY("is there", GetFileAttributesA("file") != INVALID_FILE_ATTRIBUTES);
}
static void odd_paths(void) {
    static const WCHAR *const paths[] = {
        L"many", L"many\\", L"many\\x", L"many\\x\\y", L"many\\none", L"many\\none\\y", L"many\\\\x", L"many\\.", L"many\\..", L"many\\.\\x", L"many\\x ",
        L"many\\x.", L"many\\x:s", L"many\\x::$DATA", L"many\\x:s:$DATA", L"many\\x:s:b", L"many\\x:", L"many::$INDEX_ALLOCATION", L"many:$I30:$INDEX_ALLOCATION",
        L"many::$DATA", L"many\\x::$INDEX_ALLOCATION", L"many\\y*", L"many\\y|", L"many\\con",
    };
    CreateDirectoryA("many", 0);
    put("many\\x", "1"), put("many\\x:s", "2");
    for (int i = 0; i < sizeof paths / sizeof *paths; i++) {
        WCHAR w[400] = L"\\??\\";
        GetCurrentDirectoryW(300, w + 4);
        wcscat(wcscat(w, L"\\"), paths[i]);
        UNICODE_STRING u = {(USHORT)(2 * wcslen(w)), (USHORT)(2 * wcslen(w) + 2), w};
        OBJECT_ATTRIBUTES a = {sizeof a, 0, &u, OBJ_CASE_INSENSITIVE};
        static const ULONG as[] = {0x20, 0x21, 0x60};
        printf("%ls:", paths[i]);
        for (int k = 0; k < 3; k++) {
            ULONG_PTR io[2];
            HANDLE h = 0;
            printf(" %lx", open_file(&h, 0x100080, &a, io, 7, as[k]));
            if (h) CloseHandle(h);
        }
        printf("\n");
    }
    DeleteFileA("many\\x");
    SAY("folder", RemoveDirectoryA("many"));
}

int main(void) {
    char dir[400];
    HMODULE nt = GetModuleHandleA("ntdll");
    set = (SET)GetProcAddress(nt, "NtSetInformationFile"), open_file = (OPEN)GetProcAddress(nt, "NtOpenFile");
    GetTempPathA(300, dir);
    strcat(dir, "pd-links");
    CreateDirectoryA(dir, 0);
    if (!SetCurrentDirectoryA(dir)) return 1;
    short_names();
    several_names();
    stream_names();
    odd_paths();
    SetCurrentDirectoryA("C:\\");
    SAY("the folder itself", RemoveDirectoryA(dir));
    return 0;
}
