/* What is on drive D:, and what happens when a file moves there and to C:. */
#include <stdio.h>
#include <windows.h>

static void list(const char *what) {
    WIN32_FIND_DATAA f;
    HANDLE h = FindFirstFileA(what, &f);
    printf("%s:", what);
    if (h == INVALID_HANDLE_VALUE) printf(" error %lu", GetLastError());
    else do {
        if (f.cFileName[0] != '.') printf(" %s%s", f.cFileName, f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? "\\" : "");
    } while (FindNextFileA(h, &f));
    puts("");
}

int main(void) {
    char text[64] = {0}, name[MAX_PATH] = {0};
    DWORD n = 0;
    HANDLE h = CreateFileA("D:\\spool\\in\\a.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    printf("drives %lx, D: has the type %u\n", GetLogicalDrives(), GetDriveTypeA("D:\\"));
    if (h == INVALID_HANDLE_VALUE) {
        printf("no file, error %lu\n", GetLastError());
        return 1;
    }
    ReadFile(h, text, sizeof text - 1, &n, 0);
    GetFinalPathNameByHandleA(h, name, sizeof name, VOLUME_NAME_NT);
    CloseHandle(h);
    printf("read \"%s\" from %s\n", text, name);
    list("D:\\*");
    list("D:\\spool\\*");
    printf("rename %d", MoveFileExA("D:\\spool\\in\\a.txt", "D:\\spool\\out\\b.txt", 0));
    printf(", to C: %d", MoveFileExA("D:\\spool\\out\\b.txt", "C:\\b.txt", 0));
    printf(" error %lu", GetLastError());
    printf(", with a copy %d\n", MoveFileExA("D:\\spool\\out\\b.txt", "C:\\ProgramData\\b.txt", MOVEFILE_COPY_ALLOWED));
    list("D:\\spool\\out\\*");
    list("C:\\ProgramData\\b.txt");
    list("E:\\*");
    return 0;
}
