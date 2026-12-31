#include <windows.h>
#include <stdio.h>
#include <string.h>

static void yes(const char *what, int ok) { printf("%s: %d error %lu\n", what, ok != 0, ok ? 0 : GetLastError()); }
static HANDLE open(const wchar_t *n, DWORD access, DWORD share, DWORD how, DWORD flags) {
    HANDLE h = CreateFileW(n, access, share, NULL, how, flags, NULL);
    return h == INVALID_HANDLE_VALUE ? NULL : h;
}
static void put(const wchar_t *n, const char *text) {
    HANDLE h = open(n, GENERIC_WRITE, 0, CREATE_ALWAYS, 0);
    DWORD w = 0;
    WriteFile(h, text, (DWORD)strlen(text), &w, NULL);
    CloseHandle(h);
}
static void list(const wchar_t *pattern) {
    WIN32_FIND_DATAW d;
    HANDLE h = FindFirstFileW(pattern, &d);
    printf("%ls:", pattern);
    if (h == INVALID_HANDLE_VALUE) {
        printf(" none %lu\n", GetLastError());
        return;
    }
    do printf(" %ls(%lx,%lu)", d.cFileName, d.dwFileAttributes & ~FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, d.nFileSizeLow);
    while (FindNextFileW(h, &d));
    printf(" end %lu\n", GetLastError());
    FindClose(h);
}

static void basics(void) {
    char b[64] = {0};
    DWORD n = 0;
    yes("missing", open(L"none.txt", GENERIC_READ, 0, OPEN_EXISTING, 0) != NULL);
    yes("missing folder", open(L"none\\x.txt", GENERIC_READ, 0, OPEN_EXISTING, 0) != NULL);
    HANDLE h = open(L"a.txt", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, CREATE_NEW, 0);
    yes("new", h != NULL);
    yes("new again", open(L"a.txt", GENERIC_READ, 7, CREATE_NEW, 0) != NULL);
    yes("write", WriteFile(h, "hello world", 11, &n, NULL));
    printf("%lu at %lu\n", n, SetFilePointer(h, 0, NULL, FILE_CURRENT));
    SetFilePointer(h, 6, NULL, FILE_BEGIN);
    yes("read", ReadFile(h, b, 60, &n, NULL));
    printf("%lu %s\n", n, b);
    yes("end", ReadFile(h, b, 60, &n, NULL));
    printf("%lu\n", n);
    SetFilePointer(h, 5, NULL, FILE_END);
    WriteFile(h, "x", 1, &n, NULL);
    printf("size %lu\n", GetFileSize(h, NULL));
    SetFilePointer(h, 3, NULL, FILE_BEGIN);
    yes("cut", SetEndOfFile(h));
    printf("size %lu\n", GetFileSize(h, NULL));
    yes("before start", SetFilePointer(h, -10, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER);
    yes("share", open(L"a.txt", GENERIC_WRITE, FILE_SHARE_READ, OPEN_EXISTING, 0) != NULL);
    HANDLE r = open(L"a.txt", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING, 0);
    yes("share read", r != NULL);
    yes("write to it", WriteFile(r, "x", 1, &n, NULL));
    yes("delete open", DeleteFileW(L"a.txt"));
    CloseHandle(r);
    CloseHandle(h);
    yes("closed", ReadFile(h, b, 1, &n, NULL));
    SetLastError(0);
    h = open(L"a.txt", GENERIC_READ, 0, OPEN_ALWAYS, 0);
    printf("always %lu\n", GetLastError());
    CloseHandle(h);
    yes("read only", SetFileAttributesW(L"a.txt", FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN));
    printf("attributes %lx\n", GetFileAttributesW(L"a.txt") & ~FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    yes("write read only", open(L"a.txt", GENERIC_WRITE, 0, OPEN_EXISTING, 0) != NULL);
    yes("delete read only", DeleteFileW(L"a.txt"));
    SetFileAttributesW(L"a.txt", FILE_ATTRIBUTE_NORMAL);
    yes("delete", DeleteFileW(L"a.txt"));
    yes("none", GetFileAttributesW(L"a.txt") != INVALID_FILE_ATTRIBUTES);
    h = open(L"gone.tmp", GENERIC_WRITE, FILE_SHARE_DELETE, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE);
    yes("there", GetFileAttributesW(L"gone.tmp") != INVALID_FILE_ATTRIBUTES);
    CloseHandle(h);
    yes("gone", GetFileAttributesW(L"gone.tmp") != INVALID_FILE_ATTRIBUTES);
    yes("bad name", open(L"a<b", GENERIC_WRITE, 0, CREATE_ALWAYS, 0) != NULL);
    h = open(L"NUL", GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, 0);
    printf("nul type %lu write %d read %d\n", GetFileType(h), WriteFile(h, "abc", 3, &n, NULL), ReadFile(h, b, 3, &n, NULL));
    CloseHandle(h);
}

static void folders(void) {
    yes("folder", CreateDirectoryW(L"dir", NULL));
    yes("again", CreateDirectoryW(L"dir", NULL));
    yes("deep", CreateDirectoryW(L"none\\deep", NULL));
    put(L"dir\\One.txt", "1");
    put(L"dir\\two.TXT", "22");
    put(L"dir\\three.dat", "333");
    CreateDirectoryW(L"dir\\sub", NULL);
    list(L"dir\\*");
    list(L"dir\\*.txt");
    list(L"dir\\t*");
    list(L"dir\\*.");
    list(L"dir\\t??.*");
    list(L"dir\\none");
    list(L"dir");
    list(L"none\\*");
    yes("not empty", RemoveDirectoryW(L"dir"));
    yes("move", MoveFileW(L"dir\\One.txt", L"dir\\sub\\moved.txt"));
    yes("move onto", MoveFileW(L"dir\\two.TXT", L"dir\\three.dat"));
    yes("replace", MoveFileExW(L"dir\\two.TXT", L"dir\\three.dat", MOVEFILE_REPLACE_EXISTING));
    yes("copy", CopyFileW(L"dir\\three.dat", L"dir\\copy.dat", TRUE));
    yes("copy again", CopyFileW(L"dir\\three.dat", L"dir\\copy.dat", TRUE));
    yes("move folder", MoveFileW(L"dir\\sub", L"dir\\Other"));
    list(L"dir\\*");
    list(L"dir\\other\\*");
    yes("open folder", open(L"dir", GENERIC_READ, 7, OPEN_EXISTING, 0) != NULL);
    HANDLE h = open(L"dir", GENERIC_READ, 7, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    BY_HANDLE_FILE_INFORMATION i;
    yes("info", GetFileInformationByHandle(h, &i));
    printf("attributes %lx links %lu\n", i.dwFileAttributes & ~FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, i.nNumberOfLinks);
    CloseHandle(h);
    yes("hard link", CreateHardLinkW(L"dir\\link.dat", L"dir\\copy.dat", NULL));
    h = open(L"dir\\link.dat", GENERIC_READ, 7, OPEN_EXISTING, 0);
    GetFileInformationByHandle(h, &i);
    printf("links %lu size %lu\n", i.nNumberOfLinks, i.nFileSizeLow);
    CloseHandle(h);
    SetCurrentDirectoryW(L"dir\\other");
    list(L"*");
    list(L"..\\*.dat");
    yes("up", SetCurrentDirectoryW(L"..\\.."));
    yes("wrong", SetCurrentDirectoryW(L"dir\\copy.dat"));
}

static void names(void) {
    wchar_t b[300], *part;
    static const wchar_t *some[] = {L"C:\\a\\..\\b\\.\\c.txt", L"C:\\a\\b\\..\\..\\..\\x", L"C:/one//two/", L"\\\\?\\C:\\a\\..\\b", L"\\\\server\\share\\..\\x", L"C:\\trail. . ", L"C:\\con", L"C:\\x\\nul.txt", L"C:\\a:b"};
    for (int i = 0; i < 9; i++) {
        DWORD n = GetFullPathNameW(some[i], 300, b, &part);
        printf("%ls -> %ls %lu %ls\n", some[i], b, n, part ? part : L"-");
    }
    printf("%d\n", GetFullPathNameW(L"x", 300, b, &part) > 3 && !wcscmp(part, L"x"));
    printf("drive %u %u\n", GetDriveTypeW(L"C:\\"), GetDriveTypeW(L"Q:\\"));
    printf("windows %u system %u\n", GetWindowsDirectoryW(b, 300) > 0, GetSystemDirectoryW(b, 300) > 0);
    wchar_t t[300];
    GetTempPathW(300, t);
    printf("temp %d\n", GetTempFileNameW(t, L"pd", 0, b) != 0 && GetFileAttributesW(b) != INVALID_FILE_ATTRIBUTES);
    DeleteFileW(b);
    put(L"Mixed Case.txt", "x");
    HANDLE h = open(L"mixed case.TXT", GENERIC_READ, 7, OPEN_EXISTING, 0);
    GetFinalPathNameByHandleW(h, b, 300, 0);
    printf("final %ls %d\n", wcsrchr(b, '\\'), !wcsncmp(b, L"\\\\?\\", 4));
    CloseHandle(h);
    DeleteFileW(L"MIXED CASE.TXT");
    put(L"streams.txt", "main");
    put(L"streams.txt:other", "second stream");
    h = open(L"streams.txt:other", GENERIC_READ, 0, OPEN_EXISTING, 0);
    printf("stream %lu", GetFileSize(h, NULL));
    CloseHandle(h);
    h = open(L"streams.txt", GENERIC_READ, 0, OPEN_EXISTING, 0);
    printf(" main %lu\n", GetFileSize(h, NULL));
    CloseHandle(h);
    WIN32_FIND_STREAM_DATA d;
    h = FindFirstStreamW(L"streams.txt", FindStreamInfoStandard, &d, 0);
    do printf("%ls %lld\n", d.cStreamName, d.StreamSize.QuadPart);
    while (FindNextStreamW(h, &d));
    printf("%lu\n", GetLastError());
    FindClose(h);
    DeleteFileW(L"streams.txt");
}

static void CALLBACK read_done(DWORD error, DWORD n, OVERLAPPED *o) { printf("done %lu %lu %d\n", error, n, (int)(size_t)o->hEvent); }

static void overlapped(void) {
    char b[100] = {0};
    DWORD n = 0;
    ULONG_PTR key = 0;
    OVERLAPPED o = {0}, *got;
    put(L"big.bin", "0123456789abcdefghij");
    HANDLE h = open(L"big.bin", GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED);
    o.Offset = 10;
    o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    int r = ReadFile(h, b, 5, NULL, &o);
    printf("read %d\n", r || GetLastError() == ERROR_IO_PENDING);
    yes("result", GetOverlappedResult(h, &o, &n, TRUE));
    printf("%lu %.5s event %lu\n", n, b, WaitForSingleObject(o.hEvent, 0));
    o.Offset = 100;
    r = ReadFile(h, b, 5, NULL, &o);
    yes("behind the end", GetOverlappedResult(h, &o, &n, TRUE));
    o.Offset = 3;
    o.hEvent = (HANDLE)5;
    yes("read ex", ReadFileEx(h, b, 4, &o, read_done));
    printf("sleep %lu\n", SleepEx(1000, TRUE));
    CloseHandle(h);
    h = open(L"big.bin", GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED);
    HANDLE p = CreateIoCompletionPort(h, NULL, 77, 1);
    o.hEvent = NULL;
    ReadFile(h, b, 6, NULL, &o);
    yes("port", GetQueuedCompletionStatus(p, &n, &key, &got, 1000));
    printf("%lu %d %d %.6s\n", n, (int)key, got == &o, b);
    PostQueuedCompletionStatus(p, 1, 2, (OVERLAPPED *)3);
    GetQueuedCompletionStatus(p, &n, &key, &got, 0);
    printf("%lu %d %d\n", n, (int)key, (int)(size_t)got);
    yes("empty", GetQueuedCompletionStatus(p, &n, &key, &got, 10));
    yes("lock", LockFile(h, 0, 0, 5, 0));
    CloseHandle(h);
    h = open(L"big.bin", GENERIC_READ, 7, OPEN_EXISTING, 0);
    HANDLE k = open(L"big.bin", GENERIC_READ, 7, OPEN_EXISTING, 0);
    yes("lock", LockFile(h, 0, 0, 5, 0));
    yes("lock again", LockFile(k, 2, 0, 5, 0));
    yes("read locked", ReadFile(k, b, 5, &n, NULL));
    yes("read own", ReadFile(h, b, 5, &n, NULL));
    yes("unlock", UnlockFile(h, 0, 0, 5, 0));
    yes("unlock again", UnlockFile(h, 0, 0, 5, 0));
    yes("read free", ReadFile(k, b, 5, &n, NULL));
    CloseHandle(k);
    HANDLE m = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
    char *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    printf("mapped %.20s\n", v);
    UnmapViewOfFile(v);
    CloseHandle(m);
    CloseHandle(h);
    h = open(L"big.bin", GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, 0);
    m = CreateFileMappingW(h, NULL, PAGE_READWRITE, 0, 40, NULL);
    printf("grown %lu\n", GetFileSize(h, NULL));
    v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    memcpy(v + 30, "written by memory", 9);
    v[0] = 'Z';
    FlushViewOfFile(v, 0);
    UnmapViewOfFile(v);
    CloseHandle(m);
    ReadFile(h, b, 40, &n, NULL);
    printf("%lu %.20s %.9s\n", n, b, b + 30);
    FILETIME t = {0x12345678, 0x01d50000}, c, a, w;
    yes("set time", SetFileTime(h, &t, NULL, &t));
    GetFileTime(h, &c, &a, &w);
    printf("%d %d %d\n", !memcmp(&c, &t, 8), !memcmp(&w, &t, 8), memcmp(&a, &t, 8) != 0);
    CloseHandle(h);
    DeleteFileW(L"big.bin");
}

static void clean(void) {
    DeleteFileW(L"dir\\other\\moved.txt");
    RemoveDirectoryW(L"dir\\other");
    DeleteFileW(L"dir\\three.dat");
    DeleteFileW(L"dir\\copy.dat");
    DeleteFileW(L"dir\\link.dat");
    RemoveDirectoryW(L"dir");
}

int main(void) {
    clean();
    basics();
    folders();
    names();
    overlapped();
    clean();
    list(L"*.dat");
    FILE *f = fopen("text.txt", "w");
    fprintf(f, "one\ntwo\n");
    fclose(f);
    f = fopen("text.txt", "rb");
    char b[32] = {0};
    printf("%zu\n", fread(b, 1, 32, f));
    fclose(f);
    remove("text.txt");
    return 0;
}
