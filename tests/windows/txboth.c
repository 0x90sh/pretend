// libs: ktmw32 advapi32
// says: commit
// says:   key 0, value 0, file 1, folder 1
// says:   inside: key 0 value 7, file 1, folder 1
// says:   outside: key 2 value 0, file 0, folder 0
// says:   end 1
// says:   outside: key 0 value 7, file 1, folder 1
// says: roll back
// says:   key 0, value 0, file 1, folder 1
// says:   inside: key 0 value 8, file 1, folder 1
// says:   outside: key 2 value 0, file 0, folder 0
// says:   end 1
// says:   outside: key 2 value 0, file 0, folder 0
// says: somebody changes the key outside
// says:   set 0, key in the transaction 6701, commit 0 6704
// says:   outside: key 0 value 5, file 0, folder 0
// says: deleted
// says:   key 0, file 1
// says:   outside: key 0 value 5, file 1, folder 0
// says:   end 1
// says:   outside: key 2 value 0, file 0, folder 0
#include <windows.h>
#include <stdio.h>
#include <ktmw32.h>

#define NAME "Software\\pdtest\\both"

static HANDLE begin(const WCHAR *text) {
    return CreateTransaction(NULL, NULL, 0, 0, 0, 0, (WCHAR *)text);
}
static int file(const char *name, HANDLE t) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    return t ? GetFileAttributesTransactedA(name, GetFileExInfoStandard, &d, t) : GetFileAttributesA(name) != INVALID_FILE_ATTRIBUTES;
}
static void look(const char *who, HANDLE t) {
    HKEY k = NULL;
    DWORD v = 0, n = 4;
    LONG e = t ? RegOpenKeyTransactedA(HKEY_CURRENT_USER, NAME, 0, KEY_READ, &k, t, NULL) : RegOpenKeyExA(HKEY_CURRENT_USER, NAME, 0, KEY_READ, &k);
    if (!e) {
        RegQueryValueExA(k, "v", NULL, NULL, (BYTE *)&v, &n);
        RegCloseKey(k);
    }
    printf("  %s: key %ld value %lu, file %d, folder %d\n", who, e, v, file("both.txt", t), file("both", t));
}
static void fill(HANDLE t, DWORD v) {
    HKEY k = NULL;
    DWORD n;
    LONG e = RegCreateKeyTransactedA(HKEY_CURRENT_USER, NAME, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL, t, NULL);
    LONG s = RegSetValueExA(k, "v", 0, REG_DWORD, (BYTE *)&v, 4);
    RegCloseKey(k);
    HANDLE h = CreateFileTransactedA("both.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL);
    WriteFile(h, "text", 4, &n, NULL);
    CloseHandle(h);
    printf("  key %ld, value %ld, file %d, folder %d\n", e, s, h != INVALID_HANDLE_VALUE, CreateDirectoryTransactedA(NULL, "both", NULL, t));
}

int main(void) {
    for (DWORD v = 7; v < 9; v++) {
        HANDLE t = begin(L"installs something");
        puts(v == 7 ? "commit" : "roll back");
        fill(t, v);
        look("inside", t);
        look("outside", NULL);
        printf("  end %d\n", v == 7 ? CommitTransaction(t) : RollbackTransaction(t));
        CloseHandle(t);
        look("outside", NULL);
        RegDeleteKeyA(HKEY_CURRENT_USER, NAME);
        DeleteFileA("both.txt");
        RemoveDirectoryA("both");
    }
    puts("somebody changes the key outside");
    HKEY out = NULL, in = NULL;
    DWORD v = 1;
    RegCreateKeyExA(HKEY_CURRENT_USER, NAME, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &out, NULL);
    HANDLE t = begin(NULL), h = CreateFileTransactedA("both.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL, t, NULL, NULL);
    CloseHandle(h);
    RegOpenKeyTransactedA(HKEY_CURRENT_USER, NAME, 0, KEY_ALL_ACCESS, &in, t, NULL);
    RegSetValueExA(in, "v", 0, REG_DWORD, (BYTE *)&v, 4);
    v = 5;
    LONG e = RegSetValueExA(out, "v", 0, REG_DWORD, (BYTE *)&v, 4), s = RegSetValueExA(in, "v", 0, REG_DWORD, (BYTE *)&v, 4);
    BOOL ok = CommitTransaction(t);
    printf("  set %ld, key in the transaction %ld, commit %d %lu\n", e, s, ok, GetLastError());
    RegCloseKey(in);
    RegCloseKey(out);
    CloseHandle(t);
    look("outside", NULL);
    puts("deleted");
    CloseHandle(CreateFileA("both.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
    t = begin(L"takes it away");
    e = RegDeleteKeyTransactedA(HKEY_CURRENT_USER, NAME, 0, 0, t, NULL);
    printf("  key %ld, file %d\n", e, DeleteFileTransactedA("both.txt", t));
    look("outside", NULL);
    printf("  end %d\n", CommitTransaction(t));
    CloseHandle(t);
    look("outside", NULL);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\pdtest");
    return 0;
}
