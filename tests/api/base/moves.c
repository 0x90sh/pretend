#include "base/files.h"

T(MoveFileW) {
    put("a.txt", "one");
    put("b.txt", "two");
    say_e("over another", MoveFileW(L"a.txt", L"b.txt"));
    drop("b.txt");
    say_e("new name", MoveFileW(L"a.txt", L"b.txt"));
    say("%s, %s", get("a.txt"), get("b.txt"));
    say_e("other case", MoveFileW(L"b.txt", L"B.TXT"));
    say_e("not there", MoveFileW(L"a.txt", L"c.txt"));
    say_e("no folder", MoveFileW(L"b.txt", L"nowhere\\c.txt"));
    CreateDirectoryA("dir", NULL);
    say_e("a folder", MoveFileW(L"dir", L"dir2"));
    say_e("into itself", MoveFileW(L"dir2", L"dir2\\deep"));
    say_e("into it", MoveFileW(L"b.txt", L"dir2\\b.txt"));
    say("%s", get("dir2\\b.txt"));
    HANDLE h = CreateFileA("dir2\\b.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    say_e("in use", MoveFileW(L"dir2\\b.txt", L"b.txt"));
    CloseHandle(h);
    drop("dir2\\b.txt");
    drop("dir2");
}
T(MoveFileA) {
    put("a.txt", "one");
    say_e("new name", MoveFileA("a.txt", "b.txt"));
    say_e("not there", MoveFileA("a.txt", "b.txt"));
    say("%s", get("b.txt"));
    drop("b.txt");
}
T(MoveFileExW) {
    put("a.txt", "one");
    put("b.txt", "two");
    say_e("over another", MoveFileExW(L"a.txt", L"b.txt", MOVEFILE_REPLACE_EXISTING));
    say("%s, %s", get("a.txt"), get("b.txt"));
    say_e("with a copy, written through", MoveFileExW(L"b.txt", L"c.txt", MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH));
    CreateDirectoryA("dir", NULL);
    say_e("over a folder", MoveFileExW(L"c.txt", L"dir", MOVEFILE_REPLACE_EXISTING));
    put("d.txt", "read only");
    SetFileAttributesA("d.txt", FILE_ATTRIBUTE_READONLY);
    say_e("over one only to read", MoveFileExW(L"c.txt", L"d.txt", MOVEFILE_REPLACE_EXISTING));
    say_e("move one only to read", MoveFileExW(L"d.txt", L"e.txt", 0));
    HANDLE h = open("c.txt", OPEN_EXISTING);
    put("f.txt", "new");
    say_e("over one in use", MoveFileExW(L"f.txt", L"c.txt", MOVEFILE_REPLACE_EXISTING));
    CloseHandle(h);
    say_e("nowhere to", MoveFileExW(L"c.txt", NULL, MOVEFILE_REPLACE_EXISTING));
    drop("c.txt");
    drop("e.txt");
    drop("f.txt");
    drop("dir");
}
T(MoveFileExA) {
    put("a.txt", "one");
    put("b.txt", "two");
    say_e("not over another", MoveFileExA("a.txt", "b.txt", 0));
    say_e("over another", MoveFileExA("a.txt", "b.txt", MOVEFILE_REPLACE_EXISTING));
    say("%s", get("b.txt"));
    drop("b.txt");
}
T(CopyFileW) {
    FILETIME t = {0x12345680, 0x01d00000}, c, w;
    put("a.txt", "text");
    HANDLE h = open("a.txt", OPEN_EXISTING);
    SetFileTime(h, &t, NULL, &t);
    CloseHandle(h);
    SetFileAttributesA("a.txt", FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);
    drop("b.txt");
    say_e("new", CopyFileW(L"a.txt", L"b.txt", TRUE));
    say("%s, %lx", get("b.txt"), GetFileAttributesA("b.txt") & ~0x2000);
    h = CreateFileA("b.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    GetFileTime(h, &c, NULL, &w);
    CloseHandle(h);
    say("written at the same time %d, made later %d", w.dwHighDateTime == t.dwHighDateTime, c.dwHighDateTime > t.dwHighDateTime);
    say_e("again", CopyFileW(L"a.txt", L"b.txt", TRUE));
    say_e("over one only to read", CopyFileW(L"a.txt", L"b.txt", FALSE));
    say_e("over itself", CopyFileW(L"a.txt", L"a.txt", FALSE));
    say_e("not there", CopyFileW(L"c.txt", L"b.txt", FALSE));
    say_e("a folder", CopyFileW(L"a.txt", L".", FALSE));
    say_e("no folder", CopyFileW(L"a.txt", L"nowhere\\b.txt", FALSE));
    drop("a.txt");
    drop("b.txt");
}
T(CopyFileA) {
    put("a.txt", "text");
    put("b.txt", "longer text");
    say_e("over another", CopyFileA("a.txt", "b.txt", FALSE));
    say("%s", get("b.txt"));
    say_e("only new", CopyFileA("a.txt", "b.txt", TRUE));
    drop("a.txt");
    drop("b.txt");
}
static DWORD CALLBACK progress(LARGE_INTEGER size, LARGE_INTEGER done, LARGE_INTEGER ssize, LARGE_INTEGER sdone, DWORD stream, DWORD why, HANDLE from, HANDLE to, void *p) {
    say("size %lld, done %lld, stream %lu, why %lu", size.QuadPart, done.QuadPart, stream, why);
    return p ? *(DWORD *)p : PROGRESS_CONTINUE;
}
T(CopyFileExW) {
    DWORD stop = PROGRESS_CANCEL, quiet = PROGRESS_STOP;
    BOOL cancel = TRUE;
    put("a.txt", "0123456789");
    drop("b.txt");
    say_e("with words", CopyFileExW(L"a.txt", L"b.txt", progress, NULL, NULL, 0));
    say("%s", get("b.txt"));
    say_e("only new", CopyFileExW(L"a.txt", L"b.txt", NULL, NULL, NULL, COPY_FILE_FAIL_IF_EXISTS));
    drop("b.txt");
    say_e("cancelled by the call", CopyFileExW(L"a.txt", L"b.txt", progress, &stop, NULL, 0));
    say("%s", get("b.txt"));
    say_e("stopped by the call", CopyFileExW(L"a.txt", L"b.txt", progress, &quiet, NULL, 0));
    drop("b.txt");
    say_e("cancelled from the start", CopyFileExW(L"a.txt", L"b.txt", NULL, NULL, &cancel, 0));
    drop("a.txt");
    drop("b.txt");
}
T(ReplaceFileW) {
    put("old.txt", "old");
    put("new.txt", "new");
    drop("keep.txt");
    say_e("with a copy", ReplaceFileW(L"old.txt", L"new.txt", L"keep.txt", 0, NULL, NULL));
    say("%s, %s, %s", get("old.txt"), get("new.txt"), get("keep.txt"));
    put("new.txt", "newer");
    say_e("without", ReplaceFileW(L"old.txt", L"new.txt", NULL, REPLACEFILE_IGNORE_MERGE_ERRORS, NULL, NULL));
    say("%s, %s", get("old.txt"), get("new.txt"));
    say_e("nothing new", ReplaceFileW(L"old.txt", L"new.txt", NULL, 0, NULL, NULL));
    put("new.txt", "newest");
    drop("old.txt");
    say_e("nothing old", ReplaceFileW(L"old.txt", L"new.txt", NULL, 0, NULL, NULL));
    drop("new.txt");
    drop("keep.txt");
}
T(CreateHardLinkW) {
    BY_HANDLE_FILE_INFORMATION i;
    put("a.txt", "one");
    drop("b.txt");
    say_e("new", CreateHardLinkW(L"b.txt", L"a.txt", NULL));
    HANDLE h = open("b.txt", OPEN_EXISTING);
    GetFileInformationByHandle(h, &i);
    CloseHandle(h);
    say("names: %lu", i.nNumberOfLinks);
    say_e("again", CreateHardLinkW(L"b.txt", L"a.txt", NULL));
    say_e("not there", CreateHardLinkW(L"c.txt", L"nothing.txt", NULL));
    say_e("a folder", CreateHardLinkW(L"c", L".", NULL));
    put("a.txt", "changed");
    say("%s", get("b.txt"));
    drop("a.txt");
    say("%s", get("b.txt"));
    drop("b.txt");
}
T(CreateSymbolicLinkW) {
    put("a.txt", "one");
    say_e("without the right", CreateSymbolicLinkW(L"link", L"a.txt", 0));
    say_e("folder", CreateSymbolicLinkW(L"link", L".", SYMBOLIC_LINK_FLAG_DIRECTORY));
    say_e("wrong flag", CreateSymbolicLinkW(L"link", L"a.txt", 0x80));
    say_e("empty", CreateSymbolicLinkW(L"", L"a.txt", 0));
    drop("a.txt");
}
T(GetFileInformationByHandle) {
    BY_HANDLE_FILE_INFORMATION i, j;
    put("a.txt", "0123456789");
    HANDLE h = open("a.txt", OPEN_EXISTING);
    say("%d", GetFileInformationByHandle(h, &i));
    say("%lx, size %lu %lu, links %lu", i.dwFileAttributes & ~0x2000, i.nFileSizeHigh, i.nFileSizeLow, i.nNumberOfLinks);
    CloseHandle(h);
    h = CreateFileA("a.txt", 0, 7, NULL, OPEN_EXISTING, 0, NULL);
    GetFileInformationByHandle(h, &j);
    CloseHandle(h);
    say("the same file: %d", i.nFileIndexLow == j.nFileIndexLow && i.nFileIndexHigh == j.nFileIndexHigh && i.dwVolumeSerialNumber == j.dwVolumeSerialNumber);
    h = CreateFileA(".", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    say("%d", GetFileInformationByHandle(h, &j));
    say("folder %lx, another %d", j.dwFileAttributes & 0x10, i.nFileIndexLow != j.nFileIndexLow);
    CloseHandle(h);
    say_e("none", GetFileInformationByHandle(NULL, &i));
    h = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say_e("NUL", GetFileInformationByHandle(h, &i));
    CloseHandle(h);
    drop("a.txt");
}
T(GetFileInformationByHandleEx) {
    static __declspec(align(8)) char b[4096];
    put("a.txt", "0123456789");
    HANDLE h = open("a.txt", OPEN_EXISTING);
    FILE_STANDARD_INFO *s = (void *)b;
    say("%d", GetFileInformationByHandleEx(h, FileStandardInfo, b, sizeof b));
    say("size %lld, links %lu, going %d, folder %d", s->EndOfFile.QuadPart, s->NumberOfLinks, s->DeletePending, s->Directory);
    FILE_BASIC_INFO *i = (void *)b;
    say("%d", GetFileInformationByHandleEx(h, FileBasicInfo, b, sizeof b));
    say("%lx", i->FileAttributes & ~0x2000);
    FILE_NAME_INFO *n = (void *)b;
    say("%d", GetFileInformationByHandleEx(h, FileNameInfo, b, sizeof b));
    n->FileName[n->FileNameLength / 2] = 0;
    say("starts with a line %d, %ls", n->FileName[0] == '\\', wcsrchr(n->FileName, '\\'));
    FILE_ATTRIBUTE_TAG_INFO *t = (void *)b;
    say("%d", GetFileInformationByHandleEx(h, FileAttributeTagInfo, b, sizeof b));
    say("%lx", t->ReparseTag);
    FILE_ID_INFO *d = (void *)b;
    say("%d", GetFileInformationByHandleEx(h, FileIdInfo, b, sizeof b));
    say("%d", d->VolumeSerialNumber != 0);
    FILE_STREAM_INFO *m = (void *)b;
    say("%d", GetFileInformationByHandleEx(h, FileStreamInfo, b, sizeof b));
    say("%.*ls %lld", (int)m->StreamNameLength / 2, m->StreamName, m->StreamSize.QuadPart);
    say_e("compression", GetFileInformationByHandleEx(h, FileCompressionInfo, b, sizeof b));
    say_e("alignment", GetFileInformationByHandleEx(h, FileAlignmentInfo, b, sizeof b));
    say_e("storage", GetFileInformationByHandleEx(h, FileStorageInfo, b, sizeof b));
    say_e("protocol", GetFileInformationByHandleEx(h, FileRemoteProtocolInfo, b, sizeof b));
    say_e("too small", GetFileInformationByHandleEx(h, FileStandardInfo, b, 4));
    say_e("wrong class", GetFileInformationByHandleEx(h, 99, b, sizeof b));
    CloseHandle(h);
    drop("a.txt");
    CreateDirectoryA("dir", NULL);
    put("dir\\x.txt", "x");
    h = CreateFileA("dir", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    while (GetFileInformationByHandleEx(h, FileIdBothDirectoryInfo, b, sizeof b)) {
        FILE_ID_BOTH_DIR_INFO *e = (void *)b;
        for (;; e = (void *)((char *)e + e->NextEntryOffset)) {
            say("entry %.*ls %lld", (int)e->FileNameLength / 2, e->FileName, e->EndOfFile.QuadPart);
            if (!e->NextEntryOffset) break;
        }
    }
    say("%lu", GetLastError());
    CloseHandle(h);
    drop("dir\\x.txt");
    drop("dir");
}
T(SetFileInformationByHandle) {
    FILE_BASIC_INFO i = {0};
    FILE_END_OF_FILE_INFO e;
    FILE_ALLOCATION_INFO l;
    FILE_DISPOSITION_INFO d = {TRUE};
    put("a.txt", "0123456789");
    HANDLE h = open("a.txt", OPEN_EXISTING);
    i.FileAttributes = FILE_ATTRIBUTE_HIDDEN;
    i.LastWriteTime.QuadPart = 0x01d0000012345680;
    CloseHandle(h);
    h = CreateFileA("a.txt", GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, 0, NULL);
    say("%d", SetFileInformationByHandle(h, FileBasicInfo, &i, sizeof i));
    say("%lx", GetFileAttributesA("a.txt") & ~0x2000);
    e.EndOfFile.QuadPart = 5;
    say("%d", SetFileInformationByHandle(h, FileEndOfFileInfo, &e, sizeof e));
    say("%s", get("a.txt"));
    l.AllocationSize.QuadPart = 3;
    say("%d", SetFileInformationByHandle(h, FileAllocationInfo, &l, sizeof l));
    say("%s", get("a.txt"));
    l.AllocationSize.QuadPart = 100000;
    say("%d", SetFileInformationByHandle(h, FileAllocationInfo, &l, sizeof l));
    say("%s", get("a.txt"));
    static __declspec(align(8)) char b[200];
    FILE_RENAME_INFO *r = (void *)b;
    wcscpy(r->FileName, L"renamed.txt");
    r->FileNameLength = 22;
    say_e("rename", SetFileInformationByHandle(h, FileRenameInfo, r, sizeof b));
    say_e("too small", SetFileInformationByHandle(h, FileBasicInfo, &i, 4));
    say_e("wrong class", SetFileInformationByHandle(h, FileStandardInfo, &i, sizeof i));
    say("%d", SetFileInformationByHandle(h, FileDispositionInfo, &d, sizeof d));
    CloseHandle(h);
    say("%s, %s", get("a.txt"), get("renamed.txt"));
    drop("renamed.txt");
    drop("a.txt");
}
T(GetFinalPathNameByHandleW) {
    WCHAR w[600], f[600];
    put("Final.txt", "x");
    HANDLE h = CreateFileA("final.TXT", 0, 7, NULL, OPEN_EXISTING, 0, NULL);
    GetFullPathNameW(L"Final.txt", 600, f, NULL);
    DWORD n = GetFinalPathNameByHandleW(h, w, 600, 0);
    say("%d %.4ls %d", n == wcslen(w), w, !_wcsicmp(w + 4, f));
    say("%ls", wcsrchr(w, '\\'));
    say("too small: %d", GetFinalPathNameByHandleW(h, w, 5, 0) == n + 1);
    n = GetFinalPathNameByHandleW(h, w, 600, VOLUME_NAME_NONE);
    say("without a disk: %d", !_wcsicmp(w, f + 2));
    n = GetFinalPathNameByHandleW(h, w, 600, VOLUME_NAME_NT);
    say("%.22ls", w);
    n = GetFinalPathNameByHandleW(h, w, 600, VOLUME_NAME_GUID | FILE_NAME_OPENED);
    say("%.11ls", w);
    say_e("wrong flags", GetFinalPathNameByHandleW(h, w, 600, 0x70));
    CloseHandle(h);
    say_e("none", GetFinalPathNameByHandleW(NULL, w, 600, 0));
    drop("Final.txt");
}
T(SetFileCompletionNotificationModes) {
    char b[8];
    DWORD n;
    ULONG_PTR key;
    OVERLAPPED o = {0}, *back;
    put("a.txt", "0123456789");
    HANDLE h = CreateFileA("a.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE p = CreateIoCompletionPort(h, NULL, 7, 0);
    say("%d", SetFileCompletionNotificationModes(h, FILE_SKIP_SET_EVENT_ON_HANDLE));
    int ok = ReadFile(h, b, 4, NULL, &o);
    say("%d %lu, %d", ok, ok ? 0 : GetLastError(), GetQueuedCompletionStatus(p, &n, &key, &back, 2000));
    say("%lu %d", n, back == &o);
    say_e("wrong mode", SetFileCompletionNotificationModes(h, 0x80));
    CloseHandle(h);
    CloseHandle(p);
    say_e("none", SetFileCompletionNotificationModes(NULL, 1));
    drop("a.txt");
}
