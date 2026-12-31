// libs: ktmw32
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <ktmw32.h>

#define SHOWN(a) ((a) & ~FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)

static HANDLE begin(void) {
    return CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
}
static void say(const char *what, int ok) {
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %s %lu\n", what, ok ? "yes" : "no", e);
}
static HANDLE file(const char *name, DWORD access, DWORD share, DWORD how, HANDLE t) {
    if (t)
        return CreateFileTransactedA(name, access, share, NULL, how, FILE_FLAG_BACKUP_SEMANTICS, NULL, t, NULL, NULL);
    return CreateFileA(name, access, share, NULL, how, FILE_FLAG_BACKUP_SEMANTICS, NULL);
}
static int opened(const char *what, HANDLE h) {
    say(what, h != INVALID_HANDLE_VALUE);
    return h != INVALID_HANDLE_VALUE;
}
static void shut(HANDLE h) {
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
}
static void content(const char *what, HANDLE h) {
    char b[64] = {0};
    DWORD n = 0;
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    BOOL ok = ReadFile(h, b, sizeof b - 1, &n, NULL);
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %d %lu \"%s\" of %ld\n", what, ok, e, b, (long)GetFileSize(h, NULL));
}
static void put(HANDLE h, const char *text) {
    DWORD n = 0;
    BOOL ok = WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    DWORD e = ok ? 0 : GetLastError();
    printf("  wrote %s: %d %lu\n", text, ok, e);
}
static void make(const char *name, const char *text) {
    HANDLE h = file(name, GENERIC_WRITE, 0, CREATE_ALWAYS, NULL);
    DWORD n;
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}
static void see(const char *name, HANDLE t) {
    WIN32_FILE_ATTRIBUTE_DATA d = {0};
    BOOL ok = t ? GetFileAttributesTransactedA(name, GetFileExInfoStandard, &d, t) : GetFileAttributesExA(name, GetFileExInfoStandard, &d);
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s %s: ", t ? "inside" : "outside", name);
    if (!ok) {
        printf("no %lu\n", e);
        return;
    }
    if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        printf("folder %lx\n", SHOWN(d.dwFileAttributes));
        return;
    }
    char b[64] = {0};
    DWORD n = 0;
    HANDLE h = file(name, GENERIC_READ, 7, OPEN_EXISTING, t);
    e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    if (!e) {
        ReadFile(h, b, sizeof b - 1, &n, NULL);
        CloseHandle(h);
    }
    printf("%lx %lu bytes, open %lu \"%s\"\n", SHOWN(d.dwFileAttributes), d.nFileSizeLow, e, b);
}
static void list(const char *what, HANDLE t) {
    WIN32_FIND_DATAA d;
    HANDLE f = t ? FindFirstFileTransactedA(what, FindExInfoStandard, &d, FindExSearchNameMatch, NULL, 0, t) : FindFirstFileA(what, &d);
    printf("  %s %s:", t ? "inside" : "outside", what);
    if (f == INVALID_HANDLE_VALUE) {
        printf(" none %lu\n", GetLastError());
        return;
    }
    do {
        if (d.cFileName[0] != '.')
            printf(" %s", d.cFileName);
    } while (FindNextFileA(f, &d));
    FindClose(f);
    puts("");
}

static void end(HANDLE t, int commit) {
    if (commit)
        say("commit", CommitTransaction(t));
    else
        say("roll back", RollbackTransaction(t));
}

static void fresh(int commit) {
    printf("new file, %s\n", commit ? "commit" : "roll back");
    HANDLE t = begin();
    HANDLE h = file("a.txt", GENERIC_READ | GENERIC_WRITE, 7, CREATE_NEW, t);
    opened("make", h);
    put(h, "hello");
    see("a.txt", t);
    see("a.txt", NULL);
    list("*.txt", t);
    list("*.txt", NULL);
    shut(file("a.txt", GENERIC_WRITE, 7, CREATE_NEW, NULL));
    say("the same name outside", 0);
    shut(file("a.txt", GENERIC_READ, 7, OPEN_EXISTING, NULL));
    say("open outside", 0);
    CloseHandle(h);
    shut(file("a.txt", GENERIC_WRITE, 7, OPEN_ALWAYS, NULL));
    say("again when it is closed", 0);
    end(t, commit);
    see("a.txt", NULL);
    see("a.txt", t);
    CloseHandle(t);
    DeleteFileA("a.txt");
}

static void change(int commit) {
    printf("changed file, %s\n", commit ? "commit" : "roll back");
    make("b.txt", "first");
    HANDLE t = begin();
    HANDLE before = file("b.txt", GENERIC_READ, 7, OPEN_EXISTING, NULL);
    HANDLE h = file("b.txt", GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, t);
    opened("open inside", h);
    put(h, "second!");
    content("through the handle inside", h);
    content("through the handle outside", before);
    see("b.txt", t);
    see("b.txt", NULL);
    HANDLE x = file("b.txt", GENERIC_WRITE, 7, OPEN_EXISTING, NULL);
    if (opened("write outside", x))
        put(x, "OTHER");
    shut(x);
    say("delete outside", DeleteFileA("b.txt"));
    say("move outside", MoveFileA("b.txt", "c.txt"));
    say("attributes outside", SetFileAttributesA("b.txt", FILE_ATTRIBUTE_HIDDEN));
    CloseHandle(h);
    x = file("b.txt", GENERIC_WRITE, 7, OPEN_EXISTING, NULL);
    opened("write outside when it is closed", x);
    shut(x);
    say("delete outside when it is closed", DeleteFileA("b.txt"));
    HANDLE u = begin();
    x = file("b.txt", GENERIC_WRITE, 7, OPEN_EXISTING, u);
    opened("write in another one", x);
    shut(x);
    see("b.txt", u);
    say("delete in another one", DeleteFileTransactedA("b.txt", u));
    end(t, commit);
    content("through the old handle outside", before);
    see("b.txt", u);
    see("b.txt", NULL);
    CloseHandle(before);
    end(u, 0);
    CloseHandle(u);
    CloseHandle(t);
    SetFileAttributesA("b.txt", FILE_ATTRIBUTE_NORMAL);
    DeleteFileA("b.txt");
}

static void open_at_end(int commit) {
    printf("handles that stay open, %s\n", commit ? "commit" : "roll back");
    make("b.txt", "first");
    make("r.txt", "read");
    HANDLE t = begin();
    HANDLE h = file("b.txt", GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, t);
    HANDLE r = file("r.txt", GENERIC_READ, 7, OPEN_EXISTING, t);
    HANDLE d = file(".", GENERIC_READ, 7, OPEN_EXISTING, t);
    put(h, "second!");
    end(t, commit);
    content("written one", h);
    put(h, "third");
    content("read one", r);
    BY_HANDLE_FILE_INFORMATION i;
    say("facts", GetFileInformationByHandle(h, &i));
    FILE_BASIC_INFO b;
    say("times", GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b));
    char room[1024];
    say("list of the folder", GetFileInformationByHandleEx(d, FileIdBothDirectoryInfo, room, sizeof room));
    say("size", SetEndOfFile(h));
    say("flush", FlushFileBuffers(h));
    say("close", CloseHandle(h));
    CloseHandle(r);
    CloseHandle(d);
    see("b.txt", NULL);
    HANDLE x = file("b.txt", GENERIC_READ, 7, OPEN_EXISTING, t);
    opened("open in it afterwards", x);
    shut(x);
    CloseHandle(t);
    DeleteFileA("b.txt");
    DeleteFileA("r.txt");
}

static void removed(int commit) {
    printf("deleted and moved, %s\n", commit ? "commit" : "roll back");
    make("b.txt", "bbb");
    make("c.txt", "ccc");
    make("e.txt", "eee");
    HANDLE t = begin();
    HANDLE read = file("b.txt", GENERIC_READ, 7, OPEN_EXISTING, NULL);
    say("delete", DeleteFileTransactedA("b.txt", t));
    see("b.txt", t);
    see("b.txt", NULL);
    content("who had it open", read);
    HANDLE x = file("b.txt", GENERIC_WRITE, 7, OPEN_EXISTING, NULL);
    opened("write outside", x);
    shut(x);
    say("delete outside", DeleteFileA("b.txt"));
    say("move", MoveFileTransactedA("c.txt", "d.txt", NULL, NULL, 0, t));
    see("c.txt", t);
    see("d.txt", t);
    see("c.txt", NULL);
    see("d.txt", NULL);
    say("make the new name outside", (x = file("d.txt", GENERIC_WRITE, 7, CREATE_NEW, NULL)) != INVALID_HANDLE_VALUE);
    shut(x);
    say("make the old name inside", (x = file("c.txt", GENERIC_WRITE, 7, CREATE_NEW, t)) != INVALID_HANDLE_VALUE);
    shut(x);
    say("move onto another", MoveFileTransactedA("d.txt", "e.txt", NULL, NULL, 0, t));
    say("the same with replace", MoveFileTransactedA("d.txt", "e.txt", NULL, NULL, MOVEFILE_REPLACE_EXISTING, t));
    list("*.txt", t);
    list("*.txt", NULL);
    see("e.txt", t);
    see("e.txt", NULL);
    end(t, commit);
    list("*.txt", NULL);
    see("e.txt", NULL);
    content("who had it open", read);
    CloseHandle(read);
    CloseHandle(t);
    DeleteFileA("b.txt");
    DeleteFileA("c.txt");
    DeleteFileA("d.txt");
    DeleteFileA("e.txt");
}

static void folders(int commit) {
    printf("folders, %s\n", commit ? "commit" : "roll back");
    CreateDirectoryA("old", NULL);
    CreateDirectoryA("empty", NULL);
    HANDLE t = begin();
    say("make", CreateDirectoryTransactedA(NULL, "new", NULL, t));
    say("make once more", CreateDirectoryTransactedA(NULL, "new", NULL, t));
    HANDLE h = file("new\\in.txt", GENERIC_WRITE, 7, CREATE_NEW, t);
    opened("file in it", h);
    shut(h);
    h = file("old\\in.txt", GENERIC_WRITE, 7, CREATE_NEW, t);
    opened("file in the old one", h);
    shut(h);
    see("new", NULL);
    see("new", t);
    list("new\\*", t);
    list("new\\*", NULL);
    say("make outside", CreateDirectoryA("new", NULL));
    h = file("new\\out.txt", GENERIC_WRITE, 7, CREATE_NEW, NULL);
    opened("file in it outside", h);
    shut(h);
    say("remove the old one outside", RemoveDirectoryA("old"));
    say("remove the old one inside", RemoveDirectoryTransactedA("old", t));
    h = file("old\\out.txt", GENERIC_WRITE, 7, CREATE_NEW, NULL);
    opened("another file in the old one outside", h);
    shut(h);
    list("old\\*", t);
    list("old\\*", NULL);
    say("remove the empty one", RemoveDirectoryTransactedA("empty", t));
    see("empty", t);
    see("empty", NULL);
    h = file("empty\\out.txt", GENERIC_WRITE, 7, CREATE_NEW, NULL);
    opened("file in the empty one outside", h);
    shut(h);
    say("remove a full one", RemoveDirectoryTransactedA("new", t));
    end(t, commit);
    list("*", NULL);
    list("new\\*", NULL);
    list("old\\*", NULL);
    CloseHandle(t);
    DeleteFileA("empty\\out.txt");
    DeleteFileA("new\\in.txt");
    DeleteFileA("old\\in.txt");
    DeleteFileA("old\\out.txt");
    RemoveDirectoryA("new");
    RemoveDirectoryA("old");
    RemoveDirectoryA("empty");
}

/// The versions of a file changed in a transaction: 0 is the one from before, 0xfffe the newest,
/// 0xffff the transaction's own.
static void versions(void) {
    static const USHORT all[] = {0, 1, 0xfffe, 0xffff};
    puts("versions");
    make("v.txt", "old");
    HANDLE t = begin(), u = begin();
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < 4; i++) {
            USHORT v = all[i];
            printf(" version %x%s\n", v, round ? "" : ", nobody has written");
            HANDLE h = CreateFileTransactedA("v.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL, t, &v, NULL);
            if (opened("read", h))
                content("it", h);
            shut(h);
            if (!round)
                continue;
            h = CreateFileTransactedA("v.txt", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL, u, &v, NULL);
            if (opened("read in another one", h))
                content("it", h);
            shut(h);
            h = CreateFileTransactedA("v.txt", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL, t, &v, NULL);
            opened("write", h);
            shut(h);
            h = CreateFileTransactedA("none.txt", GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL, t, &v, NULL);
            opened("make", h);
            shut(h);
            DeleteFileTransactedA("none.txt", t);
        }
        HANDLE h = file("v.txt", GENERIC_WRITE, 7, OPEN_EXISTING, t);
        put(h, "newer");
        shut(h);
    }
    CloseHandle(u);
    CloseHandle(t);
    see("v.txt", NULL);
    DeleteFileA("v.txt");
}

static void readers(void) {
    puts("handles that read");
    make("r.txt", "old");
    HANDLE t = begin(), u = begin();
    HANDLE same = file("r.txt", GENERIC_READ, 7, OPEN_EXISTING, t), other = file("r.txt", GENERIC_READ, 7, OPEN_EXISTING, u);
    HANDLE out = file("r.txt", GENERIC_READ, 7, OPEN_EXISTING, NULL);
    HANDLE w = file("r.txt", GENERIC_WRITE, 7, OPEN_EXISTING, t);
    put(w, "newer");
    HANDLE late = file("r.txt", GENERIC_READ, 7, OPEN_EXISTING, t);
    put(w, "the newest");
    content("opened before", same);
    content("opened after", late);
    content("in another one", other);
    content("outside", out);
    shut(w);
    w = file("r.txt", GENERIC_WRITE, 7, OPEN_EXISTING, t);
    put(w, "again");
    shut(w);
    content("opened before", same);
    content("opened after", late);
    shut(same);
    shut(late);
    end(t, 1);
    late = file("r.txt", GENERIC_READ, 7, OPEN_EXISTING, u);
    content("in another one", other);
    content("in another one, opened now", late);
    content("outside", out);
    shut(late);
    shut(other);
    shut(out);
    CloseHandle(u);
    CloseHandle(t);
    say("delete", DeleteFileA("r.txt"));
}

struct watch {
    HANDLE dir;
    OVERLAPPED o;
    __declspec(align(8)) char room[2048];
};
static void ask(struct watch *w) {
    DWORD what = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE;
    ReadDirectoryChangesW(w->dir, w->room, sizeof w->room, TRUE, what, NULL, &w->o, NULL);
}
static void news(const char *when, struct watch *w) {
    DWORD n = 0;
    printf("  %s:", when);
    while (WaitForSingleObject(w->o.hEvent, 100) == 0 && GetOverlappedResult(w->dir, &w->o, &n, FALSE)) {
        FILE_NOTIFY_INFORMATION *f = (void *)w->room;
        while (n) {
            printf(" %lu %.*ls", f->Action, (int)f->FileNameLength / 2, f->FileName);
            if (!f->NextEntryOffset)
                break;
            f = (void *)((char *)f + f->NextEntryOffset);
        }
        ResetEvent(w->o.hEvent);
        ask(w);
    }
    puts("");
}
static void watched(int commit) {
    static struct watch out, in;
    printf("a folder that is watched, %s\n", commit ? "commit" : "roll back");
    CreateDirectoryA("w", NULL);
    CreateDirectoryA("w\\s", NULL);
    make("w\\b", "b");
    make("w\\c", "c");
    make("w\\d", "d");
    make("w\\s\\e", "e");
    HANDLE t = begin();
    memset(&out, 0, sizeof out);
    memset(&in, 0, sizeof in);
    out.o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    in.o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED;
    out.dir = CreateFileA("w", FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, flags, NULL);
    in.dir = CreateFileTransactedA("w", FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, flags, NULL, t, NULL, NULL);
    ask(&out);
    ask(&in);
    say("move", MoveFileTransactedA("w\\b", "w\\z", NULL, NULL, 0, t));
    news("inside", &in);
    say("new folder", CreateDirectoryTransactedA(NULL, "w\\n", NULL, t));
    news("inside", &in);
    say("move to another folder", MoveFileTransactedA("w\\c", "w\\s\\c", NULL, NULL, 0, t));
    HANDLE h = file("w\\s\\e", GENERIC_WRITE, 7, OPEN_EXISTING, t);
    put(h, "longer");
    shut(h);
    news("inside", &in);
    say("delete", DeleteFileTransactedA("w\\d", t));
    shut(file("w\\a", GENERIC_WRITE, 7, CREATE_NEW, t));
    shut(file("w\\for a while", GENERIC_WRITE, 7, CREATE_NEW, t));
    say("delete the last one", DeleteFileTransactedA("w\\for a while", t));
    news("inside", &in);
    news("outside", &out);
    make("w\\o", "o");
    news("inside after one outside", &in);
    news("outside", &out);
    end(t, commit);
    news("outside", &out);
    if (commit)
        news("inside", &in);
    CancelIo(out.dir);
    CloseHandle(out.dir);
    CloseHandle(in.dir);
    CloseHandle(out.o.hEvent);
    CloseHandle(in.o.hEvent);
    CloseHandle(t);
    list("w\\*", NULL);
    list("w\\s\\*", NULL);
    static const char *all[] = {"w\\s\\c", "w\\s\\e", "w\\a", "w\\b", "w\\c", "w\\d", "w\\o", "w\\z"};
    for (int i = 0; i < 8; i++)
        DeleteFileA(all[i]);
    RemoveDirectoryA("w\\n");
    RemoveDirectoryA("w\\s");
    say("remove it", RemoveDirectoryA("w"));
}

static void mapped(int commit) {
    printf("shown in memory, %s\n", commit ? "commit" : "roll back");
    make("m.txt", "first");
    HANDLE t = begin();
    HANDLE h = file("m.txt", GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, t);
    HANDLE m = CreateFileMappingA(h, NULL, PAGE_READWRITE, 0, 0, NULL);
    say("map", m != NULL);
    char *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    v[0] = 'F';
    content("through the handle", h);
    put(h, "X");
    see("m.txt", t);
    see("m.txt", NULL);
    end(t, commit);
    v[1] = 'I';
    printf("  the memory: %.5s\n", v);
    see("m.txt", NULL);
    char *again = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    say("map again", again != NULL);
    if (again)
        printf("  it: %.5s\n", again);
    UnmapViewOfFile(again);
    UnmapViewOfFile(v);
    CloseHandle(m);
    CloseHandle(h);
    CloseHandle(t);
    say("delete", DeleteFileA("m.txt"));
}

int main(void) {
    char root[4] = "?:\\", here[MAX_PATH];
    DWORD flags = 0;
    GetCurrentDirectoryA(MAX_PATH, here);
    root[0] = here[0];
    GetVolumeInformationA(root, NULL, 0, NULL, NULL, &flags, NULL, 0);
    say("the volume has transactions", !!(flags & FILE_SUPPORTS_TRANSACTIONS));
    CreateDirectoryA("pdtest-tx", NULL);
    if (!SetCurrentDirectoryA("pdtest-tx"))
        return 1;
    for (int commit = 0; commit < 2; commit++) {
        fresh(commit);
        change(commit);
        open_at_end(commit);
        removed(commit);
        folders(commit);
        watched(commit);
        mapped(commit);
    }
    versions();
    readers();
    list("*", NULL);
    SetCurrentDirectoryA("..");
    say("nothing is left", RemoveDirectoryA("pdtest-tx"));
    return 0;
}
