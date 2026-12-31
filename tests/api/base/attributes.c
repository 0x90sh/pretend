#include "base/files.h"

T(GetFileAttributesW) {
    drop("a.txt");
    HANDLE h = CreateFileA("a.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL);
    say("%lx", GetFileAttributesW(L"a.txt") & ~0x2000);
    CloseHandle(h);
    CreateDirectoryA("dir", NULL);
    say("folder %lx, with a line %lx", GetFileAttributesW(L"dir") & 0xff, GetFileAttributesW(L"dir\\") & 0xff);
    say_e("not there", GetFileAttributesW(L"b.txt") != INVALID_FILE_ATTRIBUTES);
    say_e("no folder", GetFileAttributesW(L"nowhere\\b.txt") != INVALID_FILE_ATTRIBUTES);
    say_e("file as a folder", GetFileAttributesW(L"a.txt\\b") != INVALID_FILE_ATTRIBUTES);
    say_e("wrong letters", GetFileAttributesW(L"a|b") != INVALID_FILE_ATTRIBUTES);
    say_e("NULL", GetFileAttributesW(NULL) != INVALID_FILE_ATTRIBUTES);
    say("disk %lx", GetFileAttributesW(L"C:\\") & 0x10);
    drop("a.txt");
    drop("dir");
}
T(GetFileAttributesA) {
    put("a.txt", "");
    say("%lx", GetFileAttributesA("a.txt") & ~0x2000);
    say_e("not there", GetFileAttributesA("b.txt") != INVALID_FILE_ATTRIBUTES);
    say_e("empty", GetFileAttributesA("") != INVALID_FILE_ATTRIBUTES);
    say_e("NULL", GetFileAttributesA(NULL) != INVALID_FILE_ATTRIBUTES);
    say("NUL %lx", GetFileAttributesA("NUL"));
    drop("a.txt");
}
T(GetFileAttributesExW) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    memset(&d, 0xcc, sizeof d);
    put("a.txt", "0123456789");
    int ok = GetFileAttributesExW(L"a.txt", GetFileExInfoStandard, &d);
    say("%d %lx, size %lu %lu", ok, d.dwFileAttributes & ~0x2000, d.nFileSizeHigh, d.nFileSizeLow);
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    say("made before now %d, written not before made %d", CompareFileTime(&d.ftCreationTime, &now) <= 0, CompareFileTime(&d.ftLastWriteTime, &d.ftCreationTime) >= 0);
    say("folder %d", GetFileAttributesExW(L".", GetFileExInfoStandard, &d));
    say_e("not there", GetFileAttributesExW(L"b.txt", GetFileExInfoStandard, &d));
    say_e("wrong class", GetFileAttributesExW(L"a.txt", GetFileExMaxInfoLevel, &d));
    drop("a.txt");
}
// 0x2000 (FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) is inherited from the folder on some machines, so it
// is masked out.
static void attributes(DWORD a) {
    int ok = SetFileAttributesW(L"a.txt", a);
    say("%lx: %d %lx", a, ok, GetFileAttributesA("a.txt"));
}
T(SetFileAttributesW) {
    put("a.txt", "x");
    attributes(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);
    say_e("open to write", open("a.txt", OPEN_EXISTING) != INVALID_HANDLE_VALUE);
    say_e("make it new", open("a.txt", CREATE_ALWAYS) != INVALID_HANDLE_VALUE);
    attributes(FILE_ATTRIBUTE_NORMAL);
    say_e("make it new without the attributes it has", (SetFileAttributesW(L"a.txt", 2), open("a.txt", CREATE_ALWAYS)) != INVALID_HANDLE_VALUE);
    attributes(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_SYSTEM);
    attributes(FILE_ATTRIBUTE_NOT_CONTENT_INDEXED | FILE_ATTRIBUTE_TEMPORARY);
    attributes(FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_COMPRESSED);
    say_e("not there", SetFileAttributesW(L"b.txt", 0x80));
    drop("a.txt");
}
T(SetFileAttributesA) {
    CreateDirectoryA("dir", NULL);
    int ok = SetFileAttributesA("dir", FILE_ATTRIBUTE_HIDDEN);
    say("%d %lx", ok, GetFileAttributesA("dir") & 0xff);
    ok = SetFileAttributesA("dir", FILE_ATTRIBUTE_NORMAL);
    say("%d %lx", ok, GetFileAttributesA("dir") & 0xff);
    say_e("not there", SetFileAttributesA("b.txt", 0x80));
    drop("dir");
}
T(SetFileTime) {
    FILETIME t = {0x12345680, 0x01d00000}, c = {0}, a = {0}, w = {0}, z = {0}, keep = {0xffffffff, 0xffffffff};
    put("t.txt", "x");
    HANDLE h = open("t.txt", OPEN_EXISTING);
    say("%d", SetFileTime(h, &t, NULL, &t));
    GetFileTime(h, &c, &a, &w);
    say("%lx %lx, %lx %lx, used %d", c.dwHighDateTime, c.dwLowDateTime, w.dwHighDateTime, w.dwLowDateTime, a.dwHighDateTime > t.dwHighDateTime);
    say("zero changes nothing: %d", SetFileTime(h, &z, &z, &z));
    GetFileTime(h, &c, NULL, NULL);
    say("%lx", c.dwHighDateTime);
    SetFileTime(h, NULL, NULL, &keep);
    DWORD n;
    WriteFile(h, "y", 1, &n, NULL);
    CloseHandle(h);
    h = CreateFileA("t.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    GetFileTime(h, NULL, NULL, &w);
    say("kept while writing: %lx", w.dwHighDateTime);
    say_e("only to read", SetFileTime(h, &t, NULL, NULL));
    CloseHandle(h);
    drop("t.txt");
}
T(GetFileTime) {
    FILETIME c = {0}, a = {0}, w = {0}, now;
    put("t.txt", "x");
    HANDLE h = open("t.txt", OPEN_EXISTING);
    GetSystemTimeAsFileTime(&now);
    say("%d", GetFileTime(h, &c, &a, &w));
    say("made %d, used %d, written %d", CompareFileTime(&c, &now) <= 0, CompareFileTime(&a, &c) >= 0, CompareFileTime(&w, &c) >= 0);
    say("nothing wanted: %d", GetFileTime(h, NULL, NULL, NULL));
    CloseHandle(h);
    say_e("none", GetFileTime(NULL, &c, NULL, NULL));
    drop("t.txt");
}
T(LockFile) {
    char b[4];
    DWORD n;
    put("l.txt", "0123456789");
    HANDLE h = open("l.txt", OPEN_EXISTING), o = open("l.txt", OPEN_EXISTING);
    say("%d", LockFile(h, 2, 0, 3, 0));
    say_e("overlapping", LockFile(o, 4, 0, 3, 0));
    say_e("the same twice", LockFile(h, 2, 0, 3, 0));
    say_e("beside", LockFile(o, 5, 0, 3, 0));
    say_e("read what is locked", ReadFile(o, b, 4, &n, NULL));
    say_e("write what is locked", WriteFile(o, "0123", 4, &n, NULL));
    say_e("read before", ReadFile(o, b, 2, &n, NULL));
    say_e("read the own", ReadFile(h, b, 4, &n, NULL));
    CloseHandle(h);
    say_e("after closing", LockFile(o, 2, 0, 3, 0));
    CloseHandle(o);
    drop("l.txt");
}
T(UnlockFile) {
    put("l.txt", "0123456789");
    HANDLE h = open("l.txt", OPEN_EXISTING);
    LockFile(h, 2, 0, 3, 0);
    say_e("another part", UnlockFile(h, 2, 0, 2, 0));
    say_e("right", UnlockFile(h, 2, 0, 3, 0));
    say_e("again", UnlockFile(h, 2, 0, 3, 0));
    CloseHandle(h);
    drop("l.txt");
}
T(LockFileEx) {
    OVERLAPPED at = {0}, far_away = {0};
    far_away.Offset = 1000;
    put("l.txt", "0123456789");
    HANDLE h = open("l.txt", OPEN_EXISTING), o = open("l.txt", OPEN_EXISTING);
    say_e("shared", LockFileEx(h, 0, 0, 4, 0, &at));
    say_e("shared too", LockFileEx(o, LOCKFILE_FAIL_IMMEDIATELY, 0, 4, 0, &at));
    say_e("alone", LockFileEx(o, LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &at));
    say_e("behind the end", LockFileEx(o, LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &far_away));
    say_e("not 0", LockFileEx(o, 0, 1, 4, 0, &far_away));
    DWORD n;
    say_e("write what is shared", WriteFile(h, "abc", 3, &n, NULL));
    CloseHandle(h);
    CloseHandle(o);
    h = CreateFileA("l.txt", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    o = CreateFileA("l.txt", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    say_e("without waiting", LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &at));
    OVERLAPPED later = {0};
    later.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    say_e("locked by another", LockFileEx(o, LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &later));
    say("%lu", WaitForSingleObject(later.hEvent, 20));
    UnlockFileEx(h, 0, 4, 0, &at);
    say("%lu", WaitForSingleObject(later.hEvent, 5000));
    CloseHandle(later.hEvent);
    CloseHandle(h);
    CloseHandle(o);
    drop("l.txt");
}
static DWORD WINAPI wait_for_lock(void *h) {
    OVERLAPPED at = {0};
    return LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &at) ? 7 : GetLastError();
}
T(UnlockFileEx) {
    OVERLAPPED at = {0};
    DWORD code = 0;
    put("l.txt", "0123456789");
    HANDLE h = open("l.txt", OPEN_EXISTING), o = open("l.txt", OPEN_EXISTING);
    LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 4, 0, &at);
    HANDLE t = CreateThread(NULL, 0, wait_for_lock, o, 0, NULL);
    say("it waits: %lu", WaitForSingleObject(t, 50));
    say("%d", UnlockFileEx(h, 0, 4, 0, &at));
    say("now: %lu", WaitForSingleObject(t, 5000));
    GetExitCodeThread(t, &code);
    say("%lu", code);
    say_e("not mine", UnlockFileEx(h, 0, 4, 0, &at));
    CloseHandle(t);
    CloseHandle(h);
    CloseHandle(o);
    drop("l.txt");
}
