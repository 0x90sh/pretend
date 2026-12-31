// libs: user32 gdi32
#include "draw.h"

static void bitmap(const char *what, HBITMAP h) {
    BITMAP b = {0};
    int n = GetObjectW(h, sizeof b, &b);
    say("%s: %d, %ld %ld %ld %d %d %d", what, n, b.bmWidth, b.bmHeight, b.bmWidthBytes, b.bmPlanes, b.bmBitsPixel, b.bmBits != NULL);
}
T(CreateCompatibleBitmap) {
    HDC screen = GetDC(NULL), dc = CreateCompatibleDC(NULL);
    HBITMAP a = CreateCompatibleBitmap(screen, 5, 3), b = CreateCompatibleBitmap(dc, 5, 3), c = CreateCompatibleBitmap(screen, 0, 3);
    bitmap("screen", a), bitmap("memory", b), bitmap("empty", c);
    HGDIOBJ old = SelectObject(dc, a);
    HBITMAP d = CreateCompatibleBitmap(dc, 2, 2);
    bitmap("like it", d);
    say("%lx", GetPixel(dc, 1, 1));
    struct pic p = pic(3, 3, 16);
    HBITMAP e = CreateCompatibleBitmap(p.dc, 2, 2);
    bitmap("like a section", e);
    say_e("negative", CreateCompatibleBitmap(screen, -4, 4));
    say_e("no dc", CreateCompatibleBitmap(NULL, 4, 4));
    SelectObject(dc, old), end(&p);
    DeleteObject(a), DeleteObject(b), DeleteObject(d), DeleteObject(e), DeleteDC(dc), ReleaseDC(NULL, screen);
}
T(CreateBitmap) {
    WORD bits[] = {0x55, 0xaa, 0xf0};
    HBITMAP a = CreateBitmap(8, 3, 1, 1, bits), b = CreateBitmap(3, 2, 1, 24, NULL), c = CreateBitmap(3, 2, 1, 5, NULL), d = CreateBitmap(0, 0, 1, 1, NULL);
    bitmap("mono", a), bitmap("24", b), bitmap("5", c), bitmap("nothing", d);
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, a);
    for (int y = 0; y < 3; y++) say("%lx %lx %lx", GetPixel(dc, 0, y), GetPixel(dc, 1, y), GetPixel(dc, 4, y));
    say_e("negative", CreateBitmap(-1, 1, 1, 1, NULL));
    say_e("too deep", CreateBitmap(1, 1, 1, 64, NULL));
    say_e("too large", CreateBitmap(0x7fffff, 0x7fffff, 1, 32, NULL));
    DeleteDC(dc), DeleteObject(a), DeleteObject(b), DeleteObject(c);
}
static void sections(void) {
    int deep[] = {1, 4, 8, 16, 24, 32};
    for (int i = 0; i < 6; i++) {
        struct pic p = pic(9, 3, deep[i]);
        bitmap("section", p.bmp);
        SetPixel(p.dc, 0, 0, RGB(255, 0, 0)), SetPixel(p.dc, 8, 2, RGB(16, 130, 77)), SetPixel(p.dc, 1, 1, 0);
        GdiFlush();
        say_bytes("points", p.at, p.row * p.cy);
        say("%lx %lx", GetPixel(p.dc, 0, 0), GetPixel(p.dc, 8, 2));
        end(&p);
    }
    struct pic up = pic_of(2, 2, 32, NULL, 0);
    SetPixel(up.dc, 0, 0, 0x123456);
    GdiFlush();
    say_bytes("bottom up", up.at, 16);
    end(&up);
}
T(CreateDIBSection) {
    sections();
    struct {
        BITMAPINFOHEADER h;
        DWORD m[3];
    } i = {{40, 2, -1, 1, 16, BI_BITFIELDS}, {0xf800, 0x7e0, 0x1f}};
    BYTE *at;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateDIBSection(dc, (BITMAPINFO *)&i, 0, (void **)&at, NULL, 0);
    SelectObject(dc, b), SetPixel(dc, 0, 0, RGB(255, 128, 8)), SetPixel(dc, 1, 0, RGB(1, 255, 255));
    GdiFlush(), say_bytes("565", at, 4);
    i.h.biBitCount = 7, i.h.biCompression = 0;
    say_e("odd depth", CreateDIBSection(dc, (BITMAPINFO *)&i, 0, (void **)&at, NULL, 0));
    i.h.biBitCount = 32, i.h.biWidth = 0;
    say_e("empty", CreateDIBSection(dc, (BITMAPINFO *)&i, 0, (void **)&at, NULL, 0));
    HANDLE f = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x2000, NULL);
    i.h.biWidth = 4;
    HBITMAP m = CreateDIBSection(dc, (BITMAPINFO *)&i, 0, (void **)&at, f, 0x100);
    SelectObject(dc, m), SetPixel(dc, 1, 0, RGB(1, 2, 3)), GdiFlush();
    BYTE *v = (BYTE *)MapViewOfFile(f, FILE_MAP_READ, 0, 0, 0);
    say_bytes("in a file", v + 0x100, 8);
    UnmapViewOfFile(v), DeleteDC(dc), DeleteObject(b), DeleteObject(m), CloseHandle(f);
}
T(GetDIBits) {
    struct pic p = sample(5, 3, 32);
    HDC dc = CreateCompatibleDC(NULL);
    struct {
        BITMAPINFOHEADER h;
        RGBQUAD c[256];
    } i = {{sizeof i.h}};
    BYTE room[256];
    say("%d", GetDIBits(dc, p.bmp, 0, 0, NULL, (BITMAPINFO *)&i, DIB_RGB_COLORS));
    say("%ld %ld %d %lu %lu", i.h.biWidth, i.h.biHeight, i.h.biBitCount, i.h.biCompression, i.h.biSizeImage);
    int deep[] = {32, 24, 16, 8, 4, 1};
    for (int k = 0; k < 6; k++) {
        memset(room, 0xcc, sizeof room);
        COLORREF c[] = {0, 0x80, 0xff, 0xffffff, 0xc0c0c0, 0xffff, 0xf0fbff, 0x808080};
        for (int j = 0; j < 15 && k == 3; j++) SetPixel(p.dc, j % 5, j / 5, c[j % 8]);
        BITMAPINFOHEADER h = {sizeof h, 5, k & 1 ? 3 : -3, 1, (WORD)deep[k]};
        i.h = h;
        say("%d: %d", deep[k], GetDIBits(dc, p.bmp, 0, 3, room, (BITMAPINFO *)&i, DIB_RGB_COLORS));
        say_bytes("points", room, (5 * deep[k] + 31) / 32 * 4 * 3);
        if (deep[k] <= 4) say_bytes("colours", i.c, 4 << deep[k]);
    }
    BITMAPINFOHEADER h = {sizeof h, 5, 3, 1, 32};
    i.h = h;
    say("one row: %d", GetDIBits(dc, p.bmp, 1, 1, room, (BITMAPINFO *)&i, DIB_RGB_COLORS));
    say_bytes("points", room, 20);
    say("%d", GetDIBits(dc, p.bmp, 2, 9, room, (BITMAPINFO *)&i, DIB_RGB_COLORS));
    say_e("no bitmap", GetDIBits(dc, NULL, 0, 3, room, (BITMAPINFO *)&i, DIB_RGB_COLORS));
    say_e("no dc", GetDIBits(NULL, p.bmp, 0, 3, room, (BITMAPINFO *)&i, DIB_RGB_COLORS));
    end(&p), DeleteDC(dc);
}
T(SetDIBits) {
    HDC screen = GetDC(NULL), dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateCompatibleBitmap(screen, 4, 3);
    DWORD v[] = {1, 2, 3, 4, 0x10, 0x20, 0x30, 0x40, 0x100, 0x200, 0x300, 0x400};
    BITMAPINFO i = {{sizeof i.bmiHeader, 4, 3, 1, 32}};
    say("%d", SetDIBits(screen, b, 0, 3, v, &i, DIB_RGB_COLORS));
    SelectObject(dc, b);
    for (int y = 0; y < 3; y++) say("%lx %lx %lx %lx", GetPixel(dc, 0, y), GetPixel(dc, 1, y), GetPixel(dc, 2, y), GetPixel(dc, 3, y));
    say("one row: %d", SetDIBits(dc, b, 1, 1, v, &i, DIB_RGB_COLORS));
    say("%lx %lx", GetPixel(dc, 0, 0), GetPixel(dc, 0, 1));
    struct pic p = pic(4, 3, 8);
    for (int k = 0; k < 12; k++) v[k] = k * 0x141414;
    say("%d", SetDIBits(p.dc, p.bmp, 0, 3, v, &i, DIB_RGB_COLORS));
    show("in 8 bits", &p);
    say_e("no bitmap", SetDIBits(dc, NULL, 0, 3, v, &i, DIB_RGB_COLORS));
    end(&p), DeleteDC(dc), DeleteObject(b), ReleaseDC(NULL, screen);
}
T(CreateDIBitmap) {
    HDC screen = GetDC(NULL), dc = CreateCompatibleDC(NULL);
    struct {
        BITMAPINFOHEADER h;
        RGBQUAD c[4];
    } i = {{40, 3, -2, 1, 4, 0, 0, 0, 0, 4}, {{1, 2, 3}, {4, 5, 6}, {7, 8, 9}, {255, 255, 255}}};
    BYTE v[] = {0x01, 0x20, 0, 0, 0x33, 0x10, 0, 0};
    HBITMAP b = CreateDIBitmap(screen, &i.h, CBM_INIT, v, (BITMAPINFO *)&i, DIB_RGB_COLORS);
    bitmap("made", b);
    SelectObject(dc, b);
    for (int y = 0; y < 2; y++) say("%lx %lx %lx", GetPixel(dc, 0, y), GetPixel(dc, 1, y), GetPixel(dc, 2, y));
    HBITMAP c = CreateDIBitmap(screen, &i.h, 0, NULL, NULL, 0);
    bitmap("empty", c);
    HDC mono = CreateCompatibleDC(NULL);
    HBITMAP d = CreateDIBitmap(mono, &i.h, 0, NULL, NULL, 0);
    bitmap("for memory", d);
    say_e("nothing", CreateDIBitmap(screen, NULL, 0, NULL, NULL, 0));
    DeleteDC(dc), DeleteDC(mono), DeleteObject(b), DeleteObject(c), DeleteObject(d), ReleaseDC(NULL, screen);
}
T(GetBitmapBits) {
    BYTE in[24], out[64];
    for (int i = 0; i < 24; i++) in[i] = (BYTE)(i * 7);
    HBITMAP b = CreateBitmap(3, 2, 1, 32, in);
    say("%ld", GetBitmapBits(b, 0, NULL));
    memset(out, 0xcc, sizeof out);
    say("%ld", GetBitmapBits(b, sizeof out, out));
    say_bytes("points", out, 26);
    say("%ld", GetBitmapBits(b, 10, out));
    say("%ld", SetBitmapBits(b, 5, "abcde"));
    GetBitmapBits(b, sizeof out, out), say_bytes("changed", out, 8);
    struct pic p = sample(3, 2, 24);
    say("%ld", GetBitmapBits(p.bmp, sizeof out, out));
    say_bytes("section", out, 24);
    say_e("nothing", GetBitmapBits(NULL, 4, out));
    end(&p), DeleteObject(b);
}
T(SetDIBColorTable) {
    RGBQUAD q[] = {{0, 0, 255}, {0, 255, 0}, {255, 0, 0}, {9, 9, 9}}, g[4];
    struct pic p = pic_of(4, -1, 8, NULL, 0);
    say("%u", SetDIBColorTable(p.dc, 1, 4, q));
    p.at[0] = 1, p.at[1] = 2, p.at[2] = 4, p.at[3] = 0;
    say("%lx %lx %lx", GetPixel(p.dc, 0, 0), GetPixel(p.dc, 1, 0), GetPixel(p.dc, 2, 0));
    say("%u", GetDIBColorTable(p.dc, 0, 4, g));
    say_bytes("table", g + 1, 12);
    say("over the end: %u %u", SetDIBColorTable(p.dc, 254, 4, q), SetDIBColorTable(p.dc, 256, 1, q));
    struct pic t = pic(2, 2, 32);
    say("%u", SetDIBColorTable(t.dc, 0, 4, q));
    HDC dc = CreateCompatibleDC(NULL);
    say("%u", SetDIBColorTable(dc, 0, 2, q));
    end(&p), end(&t), DeleteDC(dc);
}
T(GetDIBColorTable) {
    RGBQUAD g[256], two[] = {{1, 2, 3}, {4, 5, 6}};
    struct pic p = pic_of(2, 2, 1, two, 2), e = pic_of(2, 2, 4, NULL, 0), t = pic(2, 2, 24);
    say("%u", GetDIBColorTable(p.dc, 0, 256, g));
    say_bytes("one", g, 8);
    say("%u", GetDIBColorTable(e.dc, 0, 256, g));
    say_bytes("four", g, 64);
    say("%u %u", GetDIBColorTable(t.dc, 0, 256, g), GetDIBColorTable(p.dc, 1, 1, g));
    say("%u", GetDIBColorTable(NULL, 0, 256, g));
    end(&p), end(&e), end(&t);
}
T(GetPixel) {
    struct pic p = pic(4, 4, 32);
    p.at[0] = 1, p.at[1] = 2, p.at[2] = 3, p.at[3] = 0x80;
    say("%lx %lx", GetPixel(p.dc, 0, 0), GetPixel(p.dc, 1, 0));
    say("%lx %lx", GetPixel(p.dc, 4, 0), GetPixel(p.dc, -1, 0));
    IntersectClipRect(p.dc, 2, 2, 4, 4);
    say("clipped %lx", GetPixel(p.dc, 0, 0));
    HDC dc = CreateCompatibleDC(NULL);
    say("new %lx", GetPixel(dc, 0, 0));
    say_e("no dc", GetPixel(NULL, 0, 0) != CLR_INVALID);
    end(&p), DeleteDC(dc);
}
T(SetPixel) {
    struct pic p = pic(4, 2, 16), t = pic(4, 2, 1);
    say("%lx", SetPixel(p.dc, 0, 0, RGB(17, 34, 51)));
    say("%lx %lx", SetPixel(p.dc, 9, 0, 1), GetPixel(p.dc, 0, 0));
    say("%d %d", SetPixelV(p.dc, 1, 1, RGB(255, 0, 0)), SetPixelV(p.dc, 9, 9, 0));
    show("16 bits", &p);
    say("%lx %lx", SetPixel(t.dc, 0, 0, RGB(100, 100, 100)), SetPixel(t.dc, 1, 0, RGB(200, 200, 200)));
    show("1 bit", &t);
    say_e("no dc", SetPixel(NULL, 0, 0, 0) != CLR_INVALID);
    end(&p), end(&t);
}
