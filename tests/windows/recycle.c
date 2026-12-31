// Emulator only: empties the recycle bin.
// libs: shell32
// says: before: 0, 0 bytes in 0 things
// says: deleted: 0, there: 0
// says: after: 0, 5 bytes in 1 things
// says: emptied: 0, 0 bytes in 0 things
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>

static void bin(const char *what, HRESULT h) {
    SHQUERYRBINFO q = {sizeof q};
    if (!h) h = SHQueryRecycleBinW(L"C:\\", &q);
    printf("%s: %lx, %lld bytes in %lld things\n", what, h, q.i64Size, q.i64NumItems);
}
int main(void) {
    bin("before", 0);
    FILE *f = fopen("pdtest-bin.txt", "w");
    fputs("hello", f);
    fclose(f);
    WCHAR path[300] = {0};
    GetFullPathNameW(L"pdtest-bin.txt", 298, path, NULL);
    SHFILEOPSTRUCTW o = {NULL, FO_DELETE, path, NULL, FOF_ALLOWUNDO | FOF_NO_UI};
    int code = SHFileOperationW(&o);
    printf("deleted: %d, there: %d\n", code, GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    bin("after", 0);
    bin("emptied", SHEmptyRecycleBinW(NULL, L"C:\\", SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND));
    Sleep(300);
}
