#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "gdi32")
typedef BOOL(WINAPI *Info)(HDC, void *);

int main(void) {
    Info info = (Info)GetProcAddress(LoadLibraryA("gdi32full.dll"), "GetFontRealizationInfo");
    static const int sizes[] = {0, 4, 0xc, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x40, 0x2e8, 0x328, 0x32c, 0x330, 0x400};
    HDC dc = CreateCompatibleDC(NULL);
    for (int k = 0; k < sizeof sizes / sizeof *sizes; k++) {
        unsigned char b[0x440];
        memset(b, 0xcc, sizeof b);
        *(int *)b = sizes[k];
        BOOL ok = info(dc, b);
        int end = sizeof b;
        while (end > 4 && b[end - 1] == 0xcc) end--;
        int other = 0;
        for (int i = 0x18; i < end; i++) other += b[i] != 0;
        printf("%#x: %d, written up to %#x, size says %#x, not zero after the head: %d\n", sizes[k], ok, end, *(int *)b, other);
    }
    printf("no device context: %d\n", info(NULL, &dc));
    DeleteDC(dc);
    return 0;
}
