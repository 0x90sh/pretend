#include "base/files.h"

T(CreateFileW) {
    DWORD n;
    drop("a.txt");
    say_e("not there", CreateFileW(L"a.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("no folder", CreateFileW(L"nowhere\\a.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("wrong letters", CreateFileW(L"a?b", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("empty", CreateFileW(L"", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("wrong way", CreateFileW(L"a.txt", GENERIC_READ, 0, NULL, 9, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("a folder", CreateFileW(L".", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    SetLastError(5);
    HANDLE h = CreateFileW(L"a.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    say("new %d, error %lu", h != INVALID_HANDLE_VALUE, GetLastError());
    say_e("twice", CreateFileW(L"a.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    WriteFile(h, "text", 4, &n, NULL);
    CloseHandle(h);
    h = CreateFileW(L"A.TXT", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    say("always: error %lu, size %lu", GetLastError(), GetFileSize(h, NULL));
    say_e("write into it", WriteFile(h, "x", 1, &n, NULL));
    CloseHandle(h);
    say_e("only new", CreateFileW(L"a.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("empty it without a right", CreateFileW(L"a.txt", GENERIC_READ, 0, NULL, TRUNCATE_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
    h = CreateFileW(L"a.txt", GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    say("again: error %lu, size %lu", GetLastError(), GetFileSize(h, NULL));
    CloseHandle(h);
    say("gone: %s", get("a.txt"));
    h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    int ok = WriteFile(h, "text", 4, &n, NULL);
    say("NUL: write %d %lu", ok, n);
    char b[4];
    ok = ReadFile(h, b, 4, &n, NULL);
    say("NUL: read %d %lu", ok, n);
    CloseHandle(h);
}
T(CreateFileA) {
    char b[8];
    DWORD n;
    HANDLE h = CreateFileA("\\\\.\\nothing", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("device %d, error %lu", h == INVALID_HANDLE_VALUE, GetLastError());
    h = CreateFileA("b.txt:part", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    say("stream %d %d", h != INVALID_HANDLE_VALUE, WriteFile(h, "inside", 6, &n, NULL));
    CloseHandle(h);
    say("'%s' '%s'", get("b.txt"), get("b.txt:part"));
    drop("b.txt");
    say("%s", get("b.txt:part"));
    put("b.txt", "0123456789");
    h = CreateFileA("b.txt", FILE_APPEND_DATA, 7, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    WriteFile(h, "end", 3, &n, NULL);
    CloseHandle(h);
    say("%s", get("b.txt"));
    h = CreateFileA("b.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    OVERLAPPED o = {0};
    o.Offset = 8;
    ReadFile(h, b, 8, NULL, &o);
    int ok = GetOverlappedResult(h, &o, &n, TRUE);
    say("later: %d, %lu bytes", ok, n);
    CloseHandle(h);
    drop("b.txt");
}
T(ReadFile) {
    char b[20] = {0};
    DWORD n = 9;
    int ok;
    put("r.txt", "0123456789");
    HANDLE h = open("r.txt", OPEN_EXISTING);
    ok = ReadFile(h, b, 4, &n, NULL);
    say("%d %lu %.4s", ok, n, b);
    ok = ReadFile(h, b, 20, &n, NULL);
    say("%d %lu %.6s", ok, n, b);
    ok = ReadFile(h, b, 20, &n, NULL);
    say("at the end: %d %lu", ok, n);
    ok = ReadFile(h, b, 0, &n, NULL);
    say("nothing: %d %lu", ok, n);
    OVERLAPPED o = {0};
    o.Offset = 3;
    ok = ReadFile(h, b, 2, &n, &o);
    say("from 3: %d %lu %.2s, now at %lu", ok, n, b, SetFilePointer(h, 0, NULL, FILE_CURRENT));
    o.Offset = 50;
    say_e("behind the end", ReadFile(h, b, 2, &n, &o));
    say_e("bad buffer", ReadFile(h, (void *)16, 2, &n, NULL));
    CloseHandle(h);
    say_e("closed", ReadFile(NULL, b, 2, &n, NULL));
    h = CreateFileA("r.txt", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    say_e("only to write", ReadFile(h, b, 2, &n, NULL));
    CloseHandle(h);
    drop("r.txt");
}
T(WriteFile) {
    DWORD n = 9;
    HANDLE h = open("w.txt", CREATE_ALWAYS);
    int ok = WriteFile(h, "hello", 5, &n, NULL);
    say("%d %lu", ok, n);
    ok = WriteFile(h, "", 0, &n, NULL);
    say("%d %lu", ok, n);
    OVERLAPPED o = {0};
    o.Offset = 8;
    ok = WriteFile(h, "x", 1, &n, &o);
    say("%d %lu, now at %lu", ok, n, SetFilePointer(h, 0, NULL, FILE_CURRENT));
    o.Offset = o.OffsetHigh = 0xffffffff;
    ok = WriteFile(h, "end", 3, &n, &o);
    say("%d %lu", ok, n);
    say_e("bad buffer", WriteFile(h, (void *)16, 2, &n, NULL));
    CloseHandle(h);
    h = open("w.txt", OPEN_EXISTING);
    char b[20];
    ReadFile(h, b, 20, &n, NULL);
    say_bytes("all", b, n);
    CloseHandle(h);
    say_e("closed", WriteFile(INVALID_HANDLE_VALUE, "x", 1, &n, NULL));
    drop("w.txt");
}
T(CloseHandle) {
    HANDLE h = CreateEventA(NULL, 0, 0, NULL);
    say_e("event", CloseHandle(h));
    say_e("twice", CloseHandle(h));
    say_e("NULL", CloseHandle(NULL));
    say_e("invalid", CloseHandle(INVALID_HANDLE_VALUE));
    say_e("this process", CloseHandle(GetCurrentProcess()));
    say_e("this thread", CloseHandle(GetCurrentThread()));
    h = CreateEventA(NULL, 0, 0, NULL);
    SetHandleInformation(h, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    say_e("protected", CloseHandle(h));
    SetHandleInformation(h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    say_e("not any more", CloseHandle(h));
    HANDLE all[6];
    for (int i = 0; i < 6; i++) all[i] = CreateEventA(NULL, 0, 0, NULL);
    CloseHandle(all[1]), CloseHandle(all[4]), CloseHandle(all[2]);
    for (int i = 0; i < 3; i++) {
        h = CreateEventA(NULL, 0, 0, NULL);
        say("%d", h == all[2] ? 2 : h == all[4] ? 4 : h == all[1] ? 1 : 0);
    }
}
T(FlushFileBuffers) {
    HANDLE r, w;
    put("f.txt", "x");
    HANDLE h = open("f.txt", OPEN_EXISTING);
    say_e("file", FlushFileBuffers(h));
    CloseHandle(h);
    h = CreateFileA("f.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    say_e("only to read", FlushFileBuffers(h));
    CloseHandle(h);
    CreatePipe(&r, &w, NULL, 0);
    say_e("empty pipe", FlushFileBuffers(w));
    CloseHandle(r);
    CloseHandle(w);
    say_e("closed", FlushFileBuffers(NULL));
    drop("f.txt");
}
T(GetFileType) {
    HANDLE r, w, h = open("f.txt", CREATE_ALWAYS);
    CreatePipe(&r, &w, NULL, 0);
    say("file %lu, pipe %lu, output %lu", GetFileType(h), GetFileType(r), GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)));
    CloseHandle(h);
    h = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("NUL %lu", GetFileType(h));
    CloseHandle(h);
    CloseHandle(r);
    CloseHandle(w);
    say_e("none", GetFileType(NULL));
    h = CreateEventA(NULL, 0, 0, NULL);
    say_e("event", GetFileType(h));
    CloseHandle(h);
    drop("f.txt");
}
T(SetEndOfFile) {
    put("s.txt", "0123456789");
    HANDLE h = open("s.txt", OPEN_EXISTING);
    SetFilePointer(h, 4, NULL, FILE_BEGIN);
    int ok = SetEndOfFile(h);
    say("%d %lu", ok, GetFileSize(h, NULL));
    SetFilePointer(h, 6, NULL, FILE_BEGIN);
    ok = SetEndOfFile(h);
    say("%d %lu, now at %lu", ok, GetFileSize(h, NULL), SetFilePointer(h, 0, NULL, FILE_CURRENT));
    char b[8];
    DWORD n;
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    ReadFile(h, b, 8, &n, NULL);
    say_bytes("all", b, n);
    CloseHandle(h);
    h = CreateFileA("s.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    say_e("only to read", SetEndOfFile(h));
    CloseHandle(h);
    drop("s.txt");
}
T(SetFilePointer) {
    LONG high = 1;
    put("p.txt", "0123456789");
    HANDLE h = open("p.txt", OPEN_EXISTING);
    say("%lu", SetFilePointer(h, 3, NULL, FILE_BEGIN));
    say("%lu", SetFilePointer(h, 4, NULL, FILE_CURRENT));
    say("%lu", SetFilePointer(h, -1, NULL, FILE_END));
    say("%lu", SetFilePointer(h, 100, NULL, FILE_END));
    say_e("before the start", SetFilePointer(h, -200, NULL, FILE_END) != INVALID_SET_FILE_POINTER);
    say_e("wrong way", SetFilePointer(h, 0, NULL, 7) != INVALID_SET_FILE_POINTER);
    SetLastError(5);
    DWORD low = SetFilePointer(h, 5, &high, FILE_BEGIN);
    say("%lu, high %ld, error %lu", low, high, GetLastError());
    say_e("too far to say", SetFilePointer(h, 0, NULL, FILE_CURRENT) != INVALID_SET_FILE_POINTER);
    say_e("closed", SetFilePointer(NULL, 0, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER);
    CloseHandle(h);
    drop("p.txt");
}
T(SetFilePointerEx) {
    LARGE_INTEGER to, at = {0};
    put("p.txt", "0123456789");
    HANDLE h = open("p.txt", OPEN_EXISTING);
    to.QuadPart = 5000000000;
    int ok = SetFilePointerEx(h, to, &at, FILE_BEGIN);
    say("%d %lld", ok, at.QuadPart);
    to.QuadPart = -3;
    ok = SetFilePointerEx(h, to, &at, FILE_END);
    say("%d %lld", ok, at.QuadPart);
    say("%d", SetFilePointerEx(h, to, NULL, FILE_CURRENT));
    to.QuadPart = -30;
    say_e("before the start", SetFilePointerEx(h, to, &at, FILE_CURRENT));
    to.QuadPart = 0;
    say_e("wrong way", SetFilePointerEx(h, to, &at, 3));
    ok = SetFilePointerEx(h, to, &at, FILE_CURRENT);
    say("%d %lld", ok, at.QuadPart);
    CloseHandle(h);
    drop("p.txt");
}
T(GetFileSize) {
    DWORD high = 7;
    put("g.txt", "0123456789");
    HANDLE h = open("g.txt", OPEN_EXISTING), r, w;
    DWORD low = GetFileSize(h, &high);
    say("%lu %lu", low, high);
    SetFilePointer(h, 20, NULL, FILE_BEGIN);
    SetEndOfFile(h);
    say("%lu", GetFileSize(h, NULL));
    CloseHandle(h);
    say_e("none", GetFileSize(INVALID_HANDLE_VALUE, NULL) != INVALID_FILE_SIZE);
    CreatePipe(&r, &w, NULL, 0);
    say_e("pipe", GetFileSize(r, NULL) != INVALID_FILE_SIZE);
    CloseHandle(r);
    CloseHandle(w);
    drop("g.txt");
}
T(GetFileSizeEx) {
    LARGE_INTEGER n = {0};
    put("g.txt", "0123456789");
    HANDLE h = open("g.txt", OPEN_EXISTING);
    int ok = GetFileSizeEx(h, &n);
    say("%d %lld", ok, n.QuadPart);
    CloseHandle(h);
    say_e("none", GetFileSizeEx(NULL, &n));
    h = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say_e("NUL", GetFileSizeEx(h, &n));
    CloseHandle(h);
    h = CreateFileA(".", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    say_e("folder", GetFileSizeEx(h, &n));
    CloseHandle(h);
    drop("g.txt");
}
T(DeleteFileW) {
    put("d.txt", "x");
    say_e("file", DeleteFileW(L"d.txt"));
    say_e("again", DeleteFileW(L"d.txt"));
    say_e("no folder", DeleteFileW(L"nowhere\\d.txt"));
    say_e("a folder", DeleteFileW(L"."));
    put("d.txt", "x");
    SetFileAttributesA("d.txt", FILE_ATTRIBUTE_READONLY);
    say_e("only to read", DeleteFileW(L"d.txt"));
    SetFileAttributesA("d.txt", FILE_ATTRIBUTE_NORMAL);
    HANDLE h = CreateFileA("d.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    say_e("in use", DeleteFileW(L"d.txt"));
    CloseHandle(h);
    h = open("d.txt", OPEN_EXISTING);
    say_e("in use, shared", DeleteFileW(L"d.txt"));
    say("open again: %s", get("d.txt"));
    char b[2] = {0};
    DWORD n;
    int ok = ReadFile(h, b, 1, &n, NULL);
    say("still read: %d %s", ok, b);
    CloseHandle(h);
    say("gone: %s", get("d.txt"));
}
T(DeleteFileA) {
    put("d.txt", "x");
    say_e("file", DeleteFileA(".\\d.txt"));
    say_e("again", DeleteFileA("d.txt"));
    say_e("star", DeleteFileA("*.txt"));
    say_e("empty", DeleteFileA(""));
}
