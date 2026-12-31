// libs: user32 gdi32
#include <stdio.h>
#include <windows.h>

static const BYTE png[] = {
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 16, 0, 0, 0, 16, 8, 6, 0, 0, 0, 31, 243, 255, 97, 0, 0, 0, 36, 73, 68, 65,
    84, 120, 218, 99, 248, 207, 192, 240, 31, 31, 38, 2, 142, 26, 48, 12, 12, 32, 160, 255, 255, 137, 20, 163, 6, 124, 120, 212, 128, 97, 97, 0, 0,
    242, 61, 246, 16, 97, 109, 217, 174, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130};

static void show(const char *what, HICON h) {
    printf("%s: %d", what, h != NULL);
    if (!h) {
        printf(" error %lu\n", GetLastError());
        return;
    }
    ICONINFO i;
    BITMAP b;
    GetIconInfo(h, &i);
    GetObjectA(i.hbmColor, sizeof b, &b);
    printf(", %ld by %ld, %d bits, middle %lu %lu\n", b.bmWidth, b.bmHeight, b.bmBitsPixel, i.xHotspot, i.yHotspot);
    BITMAPINFO m = {{sizeof m.bmiHeader, b.bmWidth, -b.bmHeight, 1, 32}};
    static DWORD bits[64 * 64];
    HDC dc = GetDC(NULL);
    GetDIBits(dc, i.hbmColor, 0, b.bmHeight, bits, &m, DIB_RGB_COLORS);
    ReleaseDC(NULL, dc);
    int n = b.bmWidth;
    for (int k = 0; k < 4; k++) printf(" %08lx", bits[(k / 2 * n / 2 + n / 4) * n + k % 2 * n / 2 + n / 4]);
    puts("");
    DestroyIcon(h);
}

int main(void) {
    show("from memory", CreateIconFromResourceEx((BYTE *)png, sizeof png, TRUE, 0x30000, 16, 16, 0));
    show("its own size", CreateIconFromResourceEx((BYTE *)png, sizeof png, TRUE, 0x30000, 0, 0, 0));
    BYTE bad[sizeof png];
    memcpy(bad, png, sizeof png);
    memset(bad + 40, 0x55, 30);
    show("a broken one", CreateIconFromResourceEx(bad, sizeof bad, TRUE, 0x30000, 16, 16, 0));
    struct {
        WORD zero, kind, count;
        BYTE width, height, colors, none;
        WORD planes, bits;
        WORD size[2], at[2];
    } head = {0, 1, 1, 16, 16, 0, 0, 1, 32, {sizeof png, 0}, {22, 0}};
    FILE *f = fopen("small.ico", "wb");
    fwrite(&head, 1, 22, f);
    fwrite(png, 1, sizeof png, f);
    fclose(f);
    show("from a file", LoadImageA(NULL, "small.ico", IMAGE_ICON, 16, 16, LR_LOADFROMFILE));
    HICON large = NULL;
    UINT n = PrivateExtractIconsA("small.ico", 0, 16, 16, &large, NULL, 1, 0);
    printf("extracted %u\n", n);
    if (large) show("extracted", large);
    remove("small.ico");
    return 0;
}
