#pragma once
#include "../api.h"

struct pic {
    HDC dc;
    HBITMAP bmp;
    BYTE *at;
    int cx, cy, bits, row;
};
static struct pic pic_of(int cx, int cy, int bits, const RGBQUAD *colors, int count) {
    struct pic p = {CreateCompatibleDC(NULL), 0, 0, cx, abs(cy), bits, (cx * bits + 31) / 32 * 4};
    struct {
        BITMAPINFOHEADER h;
        RGBQUAD c[256];
    } i = {{sizeof(BITMAPINFOHEADER), cx, cy, 1, (WORD)bits}};
    if (colors) memcpy(i.c, colors, count * sizeof *colors);
    i.h.biClrUsed = colors ? count : 0;
    p.bmp = CreateDIBSection(p.dc, (BITMAPINFO *)&i, DIB_RGB_COLORS, (void **)&p.at, NULL, 0);
    SelectObject(p.dc, p.bmp);
    return p;
}
static struct pic pic(int cx, int cy, int bits) {
    static const RGBQUAD two[] = {{0, 0, 0}, {255, 255, 255}};
    struct pic p = pic_of(cx, -cy, bits, bits == 1 ? two : NULL, 2);
    if (bits == 8 || bits == 4) {
        RGBQUAD q[256];
        for (int i = 0; i < 1 << bits; i++) q[i].rgbRed = q[i].rgbGreen = q[i].rgbBlue = (BYTE)(255 - i * 255 / ((1 << bits) - 1)), q[i].rgbReserved = 0;
        SetDIBColorTable(p.dc, 0, 1 << bits, q);
    }
    PatBlt(p.dc, 0, 0, cx, cy, WHITENESS);
    return p;
}
static void end(struct pic *p) {
    DeleteDC(p->dc);
    DeleteObject(p->bmp);
}
static DWORD dot(const struct pic *p, int x, int y) {
    const BYTE *r = p->at + y * p->row;
    GdiFlush();
    switch (p->bits) {
    case 1: return r[x / 8] >> (7 - x % 8) & 1;
    case 4: return x & 1 ? r[x / 2] & 15 : r[x / 2] >> 4;
    case 8: return r[x];
    case 16: return ((const WORD *)r)[x];
    case 24: return r[x * 3] | r[x * 3 + 1] << 8 | r[x * 3 + 2] << 16;
    }
    return ((const DWORD *)r)[x];
}
static DWORD mixed(const struct pic *p) {
    DWORD h = 2166136261u;
    GdiFlush();
    for (int i = 0; i < p->row * p->cy; i++) h = (h ^ p->at[i]) * 16777619;
    return h;
}
// Each color gets a letter in order of appearance, the first one a dot.
static void show(const char *what, const struct pic *p) {
    DWORD seen[60];
    int n = 0;
    printf("  %s\n", what);
    for (int y = 0; y < p->cy; y++) {
        char line[260];
        for (int x = 0; x < p->cx && x < 259; x++) {
            DWORD v = dot(p, x, y);
            int i = 0;
            while (i < n && seen[i] != v) i++;
            if (i == n && n < 59) seen[n++] = v;
            line[x] = i == 0 ? '.' : i < 27 ? (char)('A' + i - 1) : i < 53 ? (char)('a' + i - 27) : '?';
        }
        line[min(p->cx, 259)] = 0;
        printf("  %s\n", line);
    }
    printf("  colours");
    for (int i = 0; i < n; i++) printf(" %lx", seen[i]);
    printf("\n");
}
static void around(const char *what, const struct pic *p) {
    RECT r = {9999, 9999, -1, -1};
    DWORD none = dot(p, 0, 0);
    for (int y = 0; y < p->cy; y++)
        for (int x = 0; x < p->cx; x++)
            if (dot(p, x, y) != none) r.left = min(r.left, x), r.top = min(r.top, y), r.right = max(r.right, x), r.bottom = max(r.bottom, y);
    say("%s: %ld %ld %ld %ld", what, r.left, r.top, r.right, r.bottom);
}
static struct pic sample(int cx, int cy, int bits) {
    struct pic p = pic(cx, cy, bits);
    for (int y = 0; y < cy; y++)
        for (int x = 0; x < cx; x++) SetPixel(p.dc, x, y, RGB(x * 255 / cx, y * 255 / cy, (x ^ y) * 16 & 255));
    return p;
}
#define SHOW_RECT(what, r) say("%s: %ld %ld %ld %ld", what, (r).left, (r).top, (r).right, (r).bottom)
