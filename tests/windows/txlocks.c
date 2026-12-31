// libs: ktmw32
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <ktmw32.h>

typedef NTSTATUS(NTAPI *Make)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef BOOL(NTAPI *Put)(HANDLE);

#define R GENERIC_READ
#define W GENERIC_WRITE
#define X FILE_EXECUTE
#define OUT NULL

static HANDLE begin(void) {
    return CreateTransaction(NULL, NULL, 0, 0, 0, 0, NULL);
}
static void say(const char *what, int ok) {
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %s %lu\n", what, ok ? "yes" : "no", e);
}
static HANDLE open(const char *what, const char *name, DWORD access, DWORD share, DWORD how, HANDLE t) {
    HANDLE h = t ? CreateFileTransactedA(name, access, share, NULL, how, FILE_FLAG_BACKUP_SEMANTICS, NULL, t, NULL, NULL)
                 : CreateFileA(name, access, share, NULL, how, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    say(what, h != INVALID_HANDLE_VALUE);
    return h;
}
static void shut(HANDLE h) {
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
}
static void try(const char *what, const char *name, DWORD access, DWORD share, DWORD how, HANDLE t) {
    shut(open(what, name, access, share, how, t));
}
static void make(const char *name) {
    DWORD n;
    HANDLE h = CreateFileA(name, W, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, "one", 3, &n, NULL);
    CloseHandle(h);
}

static void rights(void) {
    static const DWORD all[] = {0x1f007f, 0x120037, 0x120036, 0x120035, 0x120033, 0x120027, 0x120017, 0x100037, 0x20037, 0x37, 0x1f0000};
    puts("rights the handle needs");
    make("a");
    HANDLE t = begin(), u;
    for (int i = 0; i < 11; i++) {
        char name[16];
        DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &u, all[i], FALSE, 0);
        sprintf(name, "%lx", all[i]);
        try(name, "a", R, 7, OPEN_EXISTING, u);
        CloseHandle(u);
    }
    u = CreateEventA(NULL, FALSE, FALSE, NULL);
    try("an event", "a", R, 7, OPEN_EXISTING, u);
    CloseHandle(u);
    try("a closed one", "a", R, 7, OPEN_EXISTING, u);
    CloseHandle(t);
}

static void written(void) {
    puts("changed inside and closed");
    HANDLE t = begin(), u = begin();
    try("write in one", "a", W, 7, OPEN_EXISTING, t);
    try("read outside", "a", R, 7, OPEN_EXISTING, OUT);
    try("read outside, share read", "a", R, 1, OPEN_EXISTING, OUT);
    try("read outside, share read and delete", "a", R, 5, OPEN_EXISTING, OUT);
    try("read outside, share write", "a", R, 2, OPEN_EXISTING, OUT);
    try("attributes outside, share nothing", "a", FILE_READ_ATTRIBUTES, 0, OPEN_EXISTING, OUT);
    try("READ_CONTROL outside", "a", READ_CONTROL, 7, OPEN_EXISTING, OUT);
    try("WRITE_DAC outside", "a", WRITE_DAC, 7, OPEN_EXISTING, OUT);
    try("FILE_WRITE_EA outside", "a", FILE_WRITE_EA, 7, OPEN_EXISTING, OUT);
    try("append outside", "a", FILE_APPEND_DATA, 7, OPEN_EXISTING, OUT);
    try("new over it outside", "a", W, 7, CREATE_ALWAYS, OUT);
    try("new outside", "a", W, 7, CREATE_NEW, OUT);
    try("run outside", "a", X, 7, OPEN_EXISTING, OUT);
    try("run outside, share read", "a", X, 1, OPEN_EXISTING, OUT);
    try("read in the other, share nothing", "a", R, 0, OPEN_EXISTING, u);
    try("run in the other", "a", X, 7, OPEN_EXISTING, u);
    try("write in the other", "a", W, 7, OPEN_EXISTING, u);
    try("read in the same, share nothing", "a", R, 0, OPEN_EXISTING, t);
    try("run in the same", "a", X, 7, OPEN_EXISTING, t);
    say("link outside", CreateHardLinkA("a2", "a", NULL));
    CloseHandle(t);
    CloseHandle(u);
    try("write outside afterwards", "a", W, 7, OPEN_EXISTING, OUT);
}

static void opened(void) {
    static const struct { const char *name; DWORD access; } ways[] = {{"attributes", FILE_READ_ATTRIBUTES}, {"READ_CONTROL", READ_CONTROL}, {"read", R}, {"run", X}, {"FILE_WRITE_ATTRIBUTES", FILE_WRITE_ATTRIBUTES}, {"DELETE", DELETE}, {"WRITE_DAC", WRITE_DAC}, {"write", W}, {"as much as may be", MAXIMUM_ALLOWED}};
    for (int i = 0; i < 9; i++) {
        printf("%s\n", ways[i].name);
        HANDLE t = begin();
        HANDLE h = open("inside", "a", ways[i].access, 7, OPEN_EXISTING, t);
        try("write outside", "a", W, 7, OPEN_EXISTING, OUT);
        HANDLE u = begin();
        try("write in another one", "a", W, 7, OPEN_EXISTING, u);
        CloseHandle(u);
        shut(h);
        try("write outside when it is closed", "a", W, 7, OPEN_EXISTING, OUT);
        CloseHandle(t);
        t = begin();
        h = open("outside", "a", ways[i].access, 7, OPEN_EXISTING, OUT);
        try("read inside", "a", R, 7, OPEN_EXISTING, t);
        try("write inside", "a", W, 7, OPEN_EXISTING, t);
        shut(h);
        CloseHandle(t);
    }
}

static void left(void) {
    static const struct { const char *name; DWORD access; } ways[] = {{"attributes", FILE_READ_ATTRIBUTES}, {"read", R}, {"write", W}, {"DELETE", DELETE}};
    for (int i = 0; i < 8; i++) {
        printf("left open, %s, %s\n", ways[i / 2].name, i & 1 ? "commit" : "roll back");
        HANDLE t = begin(), u = begin();
        HANDLE h = open("inside", "a", ways[i / 2].access, 7, OPEN_EXISTING, t);
        say("end", i & 1 ? CommitTransaction(t) : RollbackTransaction(t));
        try("read outside", "a", R, 7, OPEN_EXISTING, OUT);
        try("read outside, share read", "a", R, 1, OPEN_EXISTING, OUT);
        try("write outside", "a", W, 7, OPEN_EXISTING, OUT);
        try("delete outside", "a", DELETE, 7, OPEN_EXISTING, OUT);
        try("write in another one", "a", W, 7, OPEN_EXISTING, u);
        CloseHandle(t);
        CloseHandle(u);
        try("write outside when no transaction is left", "a", W, 7, OPEN_EXISTING, OUT);
        shut(h);
    }
    puts("one that reads what was there before");
    HANDLE t = begin();
    HANDLE h = open("inside", "a", R, 7, OPEN_EXISTING, t);
    try("write outside", "a", W, 7, OPEN_EXISTING, OUT);
    HANDLE u = begin();
    try("write in another one", "a", W, 7, OPEN_EXISTING, u);
    say("commit", CommitTransaction(u));
    CloseHandle(u);
    try("write outside", "a", W, 7, OPEN_EXISTING, OUT);
    shut(h);
    try("write outside when it is closed", "a", W, 7, OPEN_EXISTING, OUT);
    CloseHandle(t);
}

static void sharing(void) {
    puts("sharing");
    HANDLE t = begin(), u = begin();
    HANDLE h = open("read in one, share nothing", "a", R, 0, OPEN_EXISTING, t);
    try("read in the other", "a", R, 7, OPEN_EXISTING, u);
    try("read outside", "a", R, 7, OPEN_EXISTING, OUT);
    shut(h);
    h = open("read in one, share read", "a", R, 1, OPEN_EXISTING, t);
    try("write in the other", "a", W, 7, OPEN_EXISTING, u);
    shut(h);
    h = open("read outside, share read", "a", R, 1, OPEN_EXISTING, OUT);
    try("write in one", "a", W, 7, OPEN_EXISTING, t);
    shut(h);
    try("write outside after an open that failed", "a", W, 7, OPEN_EXISTING, OUT);
    h = open("write in one, share nothing", "a", W, 0, OPEN_EXISTING, t);
    try("read in the other", "a", R, 7, OPEN_EXISTING, u);
    try("read outside", "a", R, 7, OPEN_EXISTING, OUT);
    shut(h);
    CloseHandle(u);
    CloseHandle(t);
}

static void running(void) {
    puts("programs");
    HANDLE t = begin();
    try("new one to run", "b", X, 7, CREATE_NEW, t);
    try("write and run", "a", W | X, 7, OPEN_EXISTING, t);
    try("delete and run", "a", DELETE | X, 7, OPEN_EXISTING, t);
    try("write outside after it", "a", W, 7, OPEN_EXISTING, OUT);
    HANDLE h = open("run", "a", X, 7, OPEN_EXISTING, t);
    try("then write", "a", W, 7, OPEN_EXISTING, t);
    try("run again", "a", X, 7, OPEN_EXISTING, t);
    shut(h);
    CloseHandle(t);
}

static void names(void) {
    puts("names");
    HANDLE t = begin(), u = begin();
    say("move", MoveFileTransactedA("a", "b", NULL, NULL, 0, t));
    try("read the old one outside", "a", R, 7, OPEN_EXISTING, OUT);
    try("write the old one outside", "a", W, 7, OPEN_EXISTING, OUT);
    try("new over the old one outside", "a", W, 7, CREATE_ALWAYS, OUT);
    try("read the new one outside", "b", R, 7, OPEN_EXISTING, OUT);
    try("make the new one outside", "b", R, 7, OPEN_ALWAYS, OUT);
    say("move onto the new one outside", MoveFileA("a", "b"));
    make("c");
    say("move another one onto it", MoveFileA("c", "b"));
    say("the same with replace", MoveFileExA("c", "b", MOVEFILE_REPLACE_EXISTING));
    try("read the old one in another", "a", R, 7, OPEN_EXISTING, u);
    try("make the new one in another", "b", R, 7, CREATE_NEW, u);
    say("folder of that name in another", CreateDirectoryTransactedA(NULL, "b", NULL, u));
    CloseHandle(u);
    CloseHandle(t);
    t = begin();
    try("make one", "n", W, 7, CREATE_NEW, t);
    say("delete it again", DeleteFileTransactedA("n", t));
    try("make it outside", "n", W, 7, CREATE_NEW, OUT);
    CloseHandle(t);
    puts("two names of one file");
    say("link", CreateHardLinkA("a2", "a", NULL));
    t = begin();
    say("delete one inside", DeleteFileTransactedA("a2", t));
    try("write by the other", "a", W, 7, OPEN_EXISTING, OUT);
    say("delete the other", DeleteFileA("a"));
    CloseHandle(t);
    DeleteFileA("a2");
    DeleteFileA("c");
}

static void folders(void) {
    puts("a folder opened to change it");
    CreateDirectoryA("d", NULL);
    HANDLE t = begin(), u = begin();
    try("inside", "d", FILE_ADD_FILE, 7, OPEN_EXISTING, t);
    try("list outside", "d", FILE_LIST_DIRECTORY, 7, OPEN_EXISTING, OUT);
    try("list outside, share read", "d", FILE_LIST_DIRECTORY, 1, OPEN_EXISTING, OUT);
    try("add outside", "d", FILE_ADD_FILE, 7, OPEN_EXISTING, OUT);
    try("traverse outside", "d", FILE_TRAVERSE, 7, OPEN_EXISTING, OUT);
    try("traverse inside", "d", FILE_TRAVERSE, 7, OPEN_EXISTING, t);
    try("add in the other", "d", FILE_ADD_FILE, 7, OPEN_EXISTING, u);
    try("list in the other", "d", FILE_LIST_DIRECTORY, 7, OPEN_EXISTING, u);
    try("file in it outside", "d\\x", W, 7, CREATE_NEW, OUT);
    try("file in it in the other", "d\\y", W, 7, CREATE_NEW, u);
    say("attributes outside", SetFileAttributesA("d", FILE_ATTRIBUTE_HIDDEN));
    say("move outside", MoveFileA("d", "e"));
    CloseHandle(u);
    CloseHandle(t);
    DeleteFileA("d\\x");
    puts("open inside to read");
    t = begin();
    HANDLE h = open("list", "d", FILE_LIST_DIRECTORY, 7, OPEN_EXISTING, t);
    try("add outside", "d", FILE_ADD_FILE, 7, OPEN_EXISTING, OUT);
    try("file in it outside", "d\\x", W, 7, CREATE_NEW, OUT);
    say("remove outside", RemoveDirectoryA("d"));
    DeleteFileA("d\\x");
    shut(h);
    CloseHandle(t);
    puts("open outside to change it");
    t = begin();
    h = open("add", "d", FILE_ADD_FILE, 7, OPEN_EXISTING, OUT);
    try("list inside", "d", FILE_LIST_DIRECTORY, 7, OPEN_EXISTING, t);
    try("add inside", "d", FILE_ADD_FILE, 7, OPEN_EXISTING, t);
    try("file in it inside", "d\\x", W, 7, CREATE_NEW, t);
    shut(h);
    puts("something new in it");
    say("remove outside", RemoveDirectoryA("d"));
    say("move outside", MoveFileA("d", "e"));
    say("move inside", MoveFileTransactedA("d", "e", NULL, NULL, 0, t));
    try("another file in it outside", "d\\z", W, 7, CREATE_NEW, OUT);
    say("roll back", RollbackTransaction(t));
    CloseHandle(t);
    CreateDirectoryA("d\\s", NULL);
    t = begin();
    try("something new deeper", "d\\s\\x", W, 7, CREATE_NEW, t);
    say("move outside", MoveFileA("d", "e"));
    CloseHandle(t);
    RemoveDirectoryA("d\\s");
}

static void below(const char *what, HANDLE folder, const WCHAR *name, ULONG how) {
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES o;
    IO_STATUS_BLOCK io;
    HANDLE h = NULL;
    n.Buffer = (WCHAR *)name;
    n.Length = n.MaximumLength = (USHORT)(wcslen(name) * 2);
    InitializeObjectAttributes(&o, &n, OBJ_CASE_INSENSITIVE, folder, NULL);
    Make f = (Make)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreateFile");
    NTSTATUS s = f(&h, W | SYNCHRONIZE, &o, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, how, 0x60, NULL, 0);
    printf("  %s: %08lx\n", what, s);
    if (h)
        CloseHandle(h);
}
static void relative(void) {
    puts("names below an open folder");
    Put put = (Put)GetProcAddress(GetModuleHandleA("ntdll"), "RtlSetCurrentTransaction");
    HANDLE t = begin();
    HANDLE in = open("folder inside", "d", R, 7, OPEN_EXISTING, t), out = open("folder outside", "d", R, 7, OPEN_EXISTING, OUT);
    below("make by the one inside, without a transaction", in, L"n", FILE_CREATE);
    say("it is outside", GetFileAttributesA("d\\n") != INVALID_FILE_ATTRIBUTES);
    put(t);
    below("make by the one outside, with one", out, L"m", FILE_CREATE);
    say("it is inside", GetFileAttributesA("d\\m") != INVALID_FILE_ATTRIBUTES);
    HANDLE h = CreateFileA("NUL", R | W, 7, NULL, OPEN_EXISTING, 0, NULL);
    say("a device", h != INVALID_HANDLE_VALUE);
    shut(h);
    put(NULL);
    say("it is outside", GetFileAttributesA("d\\m") != INVALID_FILE_ATTRIBUTES);
    CloseHandle(t);
    shut(in);
    DeleteFileA("d\\n");
    say("remove the folder", RemoveDirectoryA("d"));
    below("open in a folder that is gone", out, L"n", FILE_OPEN);
    below("make in a folder that is gone", out, L"n", FILE_CREATE);
    shut(out);
}

static void streams(void) {
    puts("streams");
    make("a");
    HANDLE t = begin(), u = begin();
    try("new stream in one", ".\\a:s", W, 7, CREATE_NEW, t);
    try("the content in the other", "a", W, 7, OPEN_EXISTING, u);
    try("another stream in the other", ".\\a:t", W, 7, CREATE_NEW, u);
    try("another stream outside", ".\\a:t", W, 7, CREATE_NEW, OUT);
    try("the stream outside", ".\\a:s", R, 7, OPEN_EXISTING, OUT);
    say("commit", CommitTransaction(t));
    try("the stream outside", ".\\a:s", R, 7, OPEN_EXISTING, OUT);
    CloseHandle(t);
    t = begin();
    try("the content inside", "a", W, 7, OPEN_EXISTING, t);
    try("the stream outside", ".\\a:s", W, 7, OPEN_EXISTING, OUT);
    try("the stream in the other", ".\\a:s", W, 7, OPEN_EXISTING, u);
    CloseHandle(t);
    CloseHandle(u);
}

static void over(void) {
    puts("in one that is over");
    WIN32_FILE_ATTRIBUTE_DATA d;
    WIN32_FIND_DATAA f;
    HANDLE t = begin();
    HANDLE h = FindFirstFileTransactedA("*", FindExInfoStandard, &f, FindExSearchNameMatch, NULL, 0, t);
    say("list", h != INVALID_HANDLE_VALUE);
    RollbackTransaction(t);
    while (FindNextFileA(h, &f))
        ;
    say("go on with the list", 0);
    FindClose(h);
    say("ask for one", GetFileAttributesTransactedA("a", GetFileExInfoStandard, &d, t));
    say("ask for one that is not there", GetFileAttributesTransactedA("never", GetFileExInfoStandard, &d, t));
    say("list", FindFirstFileTransactedA("*", FindExInfoStandard, &f, FindExSearchNameMatch, NULL, 0, t) != INVALID_HANDLE_VALUE);
    try("open", "a", R, 7, OPEN_EXISTING, t);
    say("delete", DeleteFileTransactedA("a", t));
    say("folder", CreateDirectoryTransactedA(NULL, "never", NULL, t));
    CloseHandle(t);
}

int main(void) {
    CreateDirectoryA("pdtest-tx", NULL);
    if (!SetCurrentDirectoryA("pdtest-tx"))
        return 1;
    rights();
    written();
    opened();
    left();
    sharing();
    running();
    names();
    folders();
    relative();
    streams();
    over();
    say("delete", DeleteFileA("a"));
    SetCurrentDirectoryA("..");
    say("nothing is left", RemoveDirectoryA("pdtest-tx"));
    return 0;
}
