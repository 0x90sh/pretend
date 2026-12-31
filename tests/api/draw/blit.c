// libs: user32 gdi32 msimg32
#include "draw.h"

T(PatBlt) {
    struct pic p = pic(12, 4, 32);
    HBRUSH b = CreateSolidBrush(RGB(0x12, 0x34, 0x56));
    SelectObject(p.dc, b);
    say("%d", PatBlt(p.dc, 0, 0, 2, 2, PATCOPY));
    PatBlt(p.dc, 2, 0, 2, 2, PATINVERT), PatBlt(p.dc, 4, 0, 2, 2, DSTINVERT), PatBlt(p.dc, 6, 0, 2, 2, BLACKNESS), PatBlt(p.dc, 8, 0, 2, 2, 0xA000C9);
    PatBlt(p.dc, 11, 3, -3, -1, PATCOPY);
    show("ways", &p);
    say_e("needs a source", PatBlt(p.dc, 0, 0, 1, 1, SRCCOPY));
    say_e("no dc", PatBlt(NULL, 0, 0, 1, 1, PATCOPY));
    say("empty %d", PatBlt(p.dc, 0, 0, 0, 5, PATCOPY));
    end(&p), DeleteObject(b);
}
static void formats(void) {
    int deep[] = {1, 4, 8, 16, 24, 32};
    for (int i = 0; i < 6; i++)
        for (int k = 0; k < 6; k++) {
            struct pic a = sample(9, 5, deep[i]), c = pic(9, 5, deep[k]);
            SetTextColor(c.dc, RGB(200, 10, 20)), SetBkColor(c.dc, RGB(9, 99, 199)), SetBkColor(a.dc, GetPixel(a.dc, 3, 3));
            BitBlt(c.dc, 0, 0, 9, 5, a.dc, 0, 0, SRCCOPY);
            if (i < 3 || k != 2) say("%d to %d: %lx", deep[i], deep[k], mixed(&c));
            end(&a), end(&c);
        }
}
T(BitBlt) {
    struct pic s = sample(8, 6, 32), d = pic(10, 8, 32);
    say("%d", BitBlt(d.dc, 1, 1, 8, 6, s.dc, 0, 0, SRCCOPY));
    say("copied %lx", mixed(&d));
    say("%d", BitBlt(d.dc, -2, 3, 5, 9, s.dc, 1, 1, SRCINVERT));
    say("over the edge %lx", mixed(&d));
    HBRUSH b = CreateHatchBrush(HS_DIAGCROSS, RGB(3, 200, 90));
    SelectObject(d.dc, b);
    DWORD all = 0;
    for (DWORD r = 0; r < 256; r++) {
        BitBlt(d.dc, 0, 0, 8, 6, s.dc, 0, 0, r << 16);
        BitBlt(d.dc, 1, 0, 6, 6, d.dc, 0, 1, SRCCOPY);
        all = all * 31 + mixed(&d);
        if (r % 32 == 31) say("codes to %lu: %lx", r, all);
    }
    formats();
    WORD bits[] = {0x50, 0xa0};
    HBITMAP m = CreateBitmap(4, 2, 1, 1, bits);
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, m), SetTextColor(d.dc, RGB(1, 2, 3)), SetBkColor(d.dc, RGB(4, 5, 6));
    PatBlt(d.dc, 0, 0, 10, 8, WHITENESS), BitBlt(d.dc, 0, 0, 4, 2, dc, 0, 0, SRCCOPY), show("from two colours", &d);
    SetBkColor(s.dc, GetPixel(s.dc, 1, 1)), BitBlt(dc, 0, 0, 4, 2, s.dc, 0, 0, SRCCOPY);
    say("%lx %lx %lx", GetPixel(dc, 0, 0), GetPixel(dc, 1, 1), GetPixel(dc, 2, 1));
    say_e("no source", BitBlt(d.dc, 0, 0, 4, 2, NULL, 0, 0, SRCCOPY));
    say_e("no dc", BitBlt(NULL, 0, 0, 4, 2, s.dc, 0, 0, SRCCOPY));
    say("%d", BitBlt(d.dc, 0, 0, 4, 2, NULL, 0, 0, WHITENESS));
    end(&s), end(&d), DeleteDC(dc), DeleteObject(m), DeleteObject(b);
}
T(StretchBlt) {
    struct pic s = sample(6, 4, 32), d = pic(13, 9, 32);
    int mode[] = {COLORONCOLOR, BLACKONWHITE, WHITEONBLACK};
    for (int i = 0; i < 3; i++) {
        SetStretchBltMode(d.dc, mode[i]);
        PatBlt(d.dc, 0, 0, 13, 9, WHITENESS);
        say("%d", StretchBlt(d.dc, 0, 0, 13, 9, s.dc, 0, 0, 6, 4, SRCCOPY));
        say("larger %lx", mixed(&d));
        StretchBlt(d.dc, 1, 1, 4, 3, s.dc, 0, 0, 6, 4, SRCCOPY);
        say("smaller %lx", mixed(&d));
        StretchBlt(d.dc, 12, 8, -6, -5, s.dc, 0, 0, 6, 4, SRCCOPY);
        say("turned %lx", mixed(&d));
        StretchBlt(d.dc, 0, 0, 13, 9, s.dc, 5, 0, -5, 4, SRCAND);
        say("mirrored %lx", mixed(&d));
    }
    SetStretchBltMode(d.dc, HALFTONE), SetBrushOrgEx(d.dc, 0, 0, NULL);
    PatBlt(d.dc, 0, 0, 13, 9, WHITENESS);
    say("%d", StretchBlt(d.dc, 2, 2, 6, 4, s.dc, 0, 0, 6, 4, SRCCOPY));
    say("the same size %lx", mixed(&d));
    say_e("no source", StretchBlt(d.dc, 0, 0, 4, 2, NULL, 0, 0, 2, 2, SRCCOPY));
    end(&s), end(&d);
}
T(StretchDIBits) {
    struct pic d = pic(8, 6, 32);
    struct {
        BITMAPINFOHEADER h;
        RGBQUAD c[4];
    } i = {{40, 4, 2, 1, 8, 0, 0, 0, 0, 4}, {{255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {9, 9, 9}}};
    BYTE v[] = {0, 1, 2, 3, 3, 2, 1, 0};
    say("%d", StretchDIBits(d.dc, 0, 0, 8, 6, 0, 0, 4, 2, v, (BITMAPINFO *)&i, DIB_RGB_COLORS, SRCCOPY));
    show("larger", &d);
    say("%d", StretchDIBits(d.dc, 1, 1, 4, 2, 0, 0, 4, 2, v, (BITMAPINFO *)&i, DIB_RGB_COLORS, SRCCOPY));
    show("the same", &d);
    i.h.biHeight = -2;
    say("%d", StretchDIBits(d.dc, 0, 0, 2, 2, 2, 0, 2, 2, v, (BITMAPINFO *)&i, DIB_RGB_COLORS, SRCINVERT));
    show("a part", &d);
    say("no points: %d", StretchDIBits(d.dc, 0, 0, 8, 6, 0, 0, 4, 2, NULL, (BITMAPINFO *)&i, DIB_RGB_COLORS, SRCCOPY));
    say_e("no dc", StretchDIBits(NULL, 0, 0, 8, 6, 0, 0, 4, 2, v, (BITMAPINFO *)&i, DIB_RGB_COLORS, SRCCOPY));
    end(&d);
}
T(SetDIBitsToDevice) {
    struct pic d = pic(6, 5, 32);
    DWORD v[12];
    for (int i = 0; i < 12; i++) v[i] = i * 0x10101;
    BITMAPINFO i = {{40, 4, 3, 1, 32}};
    say("%d", SetDIBitsToDevice(d.dc, 1, 1, 4, 3, 0, 0, 0, 3, v, &i, DIB_RGB_COLORS));
    show("all", &d);
    PatBlt(d.dc, 0, 0, 6, 5, WHITENESS);
    say("%d", SetDIBitsToDevice(d.dc, 0, 0, 3, 2, 1, 1, 0, 3, v, &i, DIB_RGB_COLORS));
    show("a part", &d);
    say("%d", SetDIBitsToDevice(d.dc, 0, 0, 4, 3, 0, 0, 2, 1, v, &i, DIB_RGB_COLORS));
    show("one row", &d);
    i.bmiHeader.biHeight = -3;
    say("%d", SetDIBitsToDevice(d.dc, 2, 2, 4, 3, 0, 0, 0, 3, v, &i, DIB_RGB_COLORS));
    show("top down", &d);
    say_e("no dc", SetDIBitsToDevice(NULL, 1, 1, 4, 3, 0, 0, 0, 3, v, &i, DIB_RGB_COLORS));
    end(&d);
}
T(MaskBlt) {
    struct pic s = sample(8, 4, 32), d = pic(8, 4, 32);
    WORD bits[] = {0x0f, 0x55, 0xff, 0x80};
    HBITMAP m = CreateBitmap(8, 4, 1, 1, bits);
    say("%d", MaskBlt(d.dc, 0, 0, 8, 4, s.dc, 0, 0, m, 0, 0, MAKEROP4(SRCCOPY, 0xAA0029)));
    show("masked", &d);
    say("%d", MaskBlt(d.dc, 0, 0, 8, 4, s.dc, 0, 0, m, 0, 0, MAKEROP4(BLACKNESS, SRCINVERT)));
    show("both", &d);
    say("%d", MaskBlt(d.dc, 0, 0, 8, 4, s.dc, 0, 0, NULL, 0, 0, SRCCOPY));
    say("no mask %d", mixed(&d) == mixed(&s));
    say("mask too small: %d", MaskBlt(d.dc, 0, 0, 8, 4, s.dc, 0, 0, m, 1, 0, MAKEROP4(SRCCOPY, 0xAA0029)));
    say("not a mask: %d", MaskBlt(d.dc, 0, 0, 8, 4, s.dc, 0, 0, s.bmp, 0, 0, MAKEROP4(SRCCOPY, 0xAA0029)));
    end(&s), end(&d), DeleteObject(m);
}
static void blend(BOOL(WINAPI *f)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION)) {
    struct pic s = pic(6, 3, 32), d = pic(8, 5, 32);
    DWORD *v = (DWORD *)s.at;
    for (int i = 0; i < 18; i++) {
        BYTE a = (BYTE)(i * 15);
        v[i] = a << 24 | (a * 200 / 255) << 16 | (a * 90 / 255) << 8 | a / 3;
    }
    BLENDFUNCTION whole = {AC_SRC_OVER, 0, 100, 0}, each = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA}, both = {AC_SRC_OVER, 0, 77, AC_SRC_ALPHA};
    say("%d", f(d.dc, 1, 1, 6, 3, s.dc, 0, 0, 6, 3, whole));
    show("whole", &d);
    PatBlt(d.dc, 0, 0, 8, 5, WHITENESS);
    say("%d", f(d.dc, 1, 1, 6, 3, s.dc, 0, 0, 6, 3, each));
    show("each", &d);
    say("%d", f(d.dc, 0, 0, 6, 3, s.dc, 0, 0, 6, 3, both));
    show("both", &d);
    struct pic n = pic(6, 3, 16);
    say("%d", f(n.dc, 0, 0, 6, 3, s.dc, 0, 0, 6, 3, each));
    show("in 16 bits", &n);
    say_e("over the edge", f(d.dc, 0, 0, 6, 3, s.dc, 1, 0, 6, 3, each));
    say_e("needs 32 bits", f(d.dc, 0, 0, 6, 3, n.dc, 0, 0, 6, 3, each));
    say_e("negative", f(d.dc, 0, 0, -6, 3, s.dc, 0, 0, 6, 3, whole));
    BLENDFUNCTION odd = {7, 0, 255, 0};
    say_e("wrong", f(d.dc, 0, 0, 6, 3, s.dc, 0, 0, 6, 3, odd));
    end(&s), end(&d), end(&n);
}
T(AlphaBlend) {
    blend(AlphaBlend);
}
T(GdiAlphaBlend) {
    blend(GdiAlphaBlend);
}
T(GradientFill) {
    struct pic p = pic(16, 4, 32);
    TRIVERTEX v[] = {{0, 0, 0xff00, 0, 0x8000, 0}, {16, 4, 0, 0xff00, 0, 0}, {0, 4, 0, 0, 0xff00, 0}};
    GRADIENT_RECT r = {0, 1};
    GRADIENT_TRIANGLE t = {0, 1, 2};
    say("%d", GradientFill(p.dc, v, 2, &r, 1, GRADIENT_FILL_RECT_H));
    show("across", &p);
    say("%d", GradientFill(p.dc, v, 2, &r, 1, GRADIENT_FILL_RECT_V));
    show("down", &p);
    PatBlt(p.dc, 0, 0, 16, 4, WHITENESS);
    say("%d", GradientFill(p.dc, v, 3, &t, 1, GRADIENT_FILL_TRIANGLE));
    for (int y = 0; y < 4; y++) {
        int from = -1, to = -1;
        for (int x = 0; x < 16; x++)
            if (dot(&p, x, y) != 0xffffffff) from = from < 0 ? x : from, to = x;
        say("row %d: %d to %d", y, from, to);
    }
    r.LowerRight = 9;
    say_e("no such corner", GradientFill(p.dc, v, 2, &r, 1, GRADIENT_FILL_RECT_H));
    say_e("no dc", GradientFill(NULL, v, 2, &r, 1, GRADIENT_FILL_RECT_H));
    end(&p);
}
