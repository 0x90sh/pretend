#include <windows.h>
#include <stdio.h>

static void Make(const char *n)
{
    DWORD k = 0;
    HANDLE h = CreateFileA(n, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    char b[8] = { 0 };
    LARGE_INTEGER size = { 0 };
    if (h == INVALID_HANDLE_VALUE) {
        printf("%s: error %lu\n", n, GetLastError());
        return;
    }
    printf("%s: write %d", n, WriteFile(h, "hello", 5, &k, NULL));
    printf(" %lu", k);
    printf(", again %d", WriteFile(h, "!!", 2, &k, NULL));
    GetFileSizeEx(h, &size);
    SetFilePointer(h, 1, NULL, FILE_BEGIN);
    printf(", size %d", (int)size.QuadPart);
    printf(", read %d", ReadFile(h, b, 7, &k, NULL));
    printf(" %lu %s\n", k, b);
    CloseHandle(h);
}
int main(void)
{
    WIN32_FIND_DATAA f;
    HANDLE h;
    CreateDirectoryA("C:\\filtered", NULL);
    SetCurrentDirectoryA("C:\\filtered");
    Make("one.txt");
    Make("secret.txt");
    Make("guarded.txt");
    printf("rename %d", MoveFileA("one.txt", "two.txt"));
    printf(", delete guarded %d", DeleteFileA("guarded.txt"));
    printf(" error %lu", GetLastError());
    printf(", delete two %d\n", DeleteFileA("two.txt"));
    for (h = FindFirstFileA("*", &f); h != INVALID_HANDLE_VALUE;) {
        printf("%s\n", f.cFileName);
        if (!FindNextFileA(h, &f)) {
            FindClose(h);
            break;
        }
    }
    return 0;
}
