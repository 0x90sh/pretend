// libs: gdiplus gdi32
#include "api.h"

typedef void *Any;
#define G(name) int __stdcall name
G(GdiplusStartup)(ULONG_PTR *token, const void *in, void *out);
G(GdipCreateBitmapFromScan0)(int w, int h, int stride, int format, BYTE *bits, Any *out);
G(GdipDisposeImage)(Any image);
G(GdipGetImagePaletteSize)(Any image, int *size);
G(GdipGetImagePalette)(Any image, void *palette, int size);
G(GdipCreateHBITMAPFromBitmap)(Any bitmap, HBITMAP *out, DWORD back);
G(GdipBitmapGetPixel)(Any bitmap, int x, int y, DWORD *colour);
G(GdipBitmapSetPixel)(Any bitmap, int x, int y, DWORD colour);
G(GdipGetGenericFontFamilySansSerif)(Any *family);
G(GdipDeleteFontFamily)(Any family);
G(GdipCreateFont)(Any family, float size, int style, int unit, Any *font);
G(GdipGetFontSize)(Any font, float *size);
G(GdipDeleteFont)(Any font);
G(GdipCreatePath)(int fill, Any *path);
G(GdipDeletePath)(Any path);
G(GdipAddPathLine)(Any path, float a, float b, float c, float d);
G(GdipClosePathFigure)(Any path);
G(GdipGetPointCount)(Any path, int *n);
G(GdipGetPathTypes)(Any path, BYTE *types, int n);
G(GdipGetImageGraphicsContext)(Any image, Any *graphics);
G(GdipDeleteGraphics)(Any graphics);
G(GdipTranslateWorldTransform)(Any graphics, float x, float y, int order);
G(GdipScaleWorldTransform)(Any graphics, float x, float y, int order);
G(GdipResetWorldTransform)(Any graphics);
G(GdipGetWorldTransform)(Any graphics, Any matrix);
G(GdipCreateMatrix)(Any *matrix);
G(GdipGetMatrixElements)(Any matrix, float *six);
G(GdipDeleteMatrix)(Any matrix);
G(GdipCreateSolidFill)(DWORD colour, Any *brush);
G(GdipDeleteBrush)(Any brush);
G(GdipFillRectangleI)(Any graphics, Any brush, int x, int y, int w, int h);
G(GdipCreatePen1)(DWORD colour, float width, int unit, Any *pen);
G(GdipSetPenLineJoin)(Any pen, int join);
G(GdipGetPenLineJoin)(Any pen, int *join);
G(GdipDrawRectangleI)(Any graphics, Any pen, int x, int y, int w, int h);
G(GdipDeletePen)(Any pen);
G(GdipCreateImageAttributes)(Any *attributes);
G(GdipDisposeImageAttributes)(Any attributes);
G(GdipSetImageAttributesWrapMode)(Any attributes, int wrap, DWORD colour, BOOL clamp);
G(GdipDrawImageRectRectI)(Any graphics, Any image, int x, int y, int w, int h, int sx, int sy, int sw, int sh, int unit, Any attributes, void *stop, void *data);

enum { ARGB = 0x26200a, RGB24 = 0x21808, ONE = 0x30101, FOUR = 0x30402, EIGHT = 0x30803 };
static void on(void) {
    static ULONG_PTR token;
    struct { UINT version; void *debug; BOOL quiet, codecs; } in = {1};
    if (!token) GdiplusStartup(&token, &in, NULL);
}
static Any picture(int w, int h, int format) {
    Any b = NULL;
    on();
    GdipCreateBitmapFromScan0(w, h, 0, format, NULL, &b);
    return b;
}
T(GdipGetImagePaletteSize) {
    static const int kinds[] = {ONE, FOUR, EIGHT, ARGB};
    for (int i = 0; i < 4; i++) {
        Any b = picture(4, 4, kinds[i]);
        int n = -1, r = GdipGetImagePaletteSize(b, &n);
        DWORD *p = calloc(1, 4096);
        say("%x: %d, %d bytes", kinds[i], r, n);
        r = GdipGetImagePalette(b, p, n);
        say("  %d, flags %lx, %lu colours, first %08lx, second %08lx", r, p[0], p[1], p[2], p[3]);
        free(p);
        GdipDisposeImage(b);
    }
    int n = -1;
    say("no picture %d", GdipGetImagePaletteSize(NULL, &n));
    Any b = picture(4, 4, EIGHT);
    say("no room %d", GdipGetImagePaletteSize(b, NULL));
    GdipDisposeImage(b);
}
T(GdipCreateHBITMAPFromBitmap) {
    Any b = picture(5, 3, ARGB);
    GdipBitmapSetPixel(b, 0, 0, 0xffff8040), GdipBitmapSetPixel(b, 1, 0, 0x80ff0000);
    for (int i = 0; i < 2; i++) {
        HBITMAP h = NULL;
        DIBSECTION d = {0};
        int r = GdipCreateHBITMAPFromBitmap(b, &h, i ? 0xff0000ff : 0);
        int n = GetObjectA(h, sizeof d, &d);
        say("%d, a section %d, %ld x %ld, %d bits", r, n == sizeof d, d.dsBm.bmWidth, d.dsBm.bmHeight, d.dsBm.bmBitsPixel);
        DWORD p[15] = {0};
        BITMAPINFO m = {{sizeof m.bmiHeader, 5, -3, 1, 32}};
        HDC dc = CreateCompatibleDC(NULL);
        GetDIBits(dc, h, 0, 3, p, &m, DIB_RGB_COLORS);
        say("full %08lx, half %08lx, empty %08lx", p[0], p[1], p[2]);
        DeleteDC(dc), DeleteObject(h);
    }
    HBITMAP h;
    say("no picture %d, no place %d", GdipCreateHBITMAPFromBitmap(NULL, &h, 0), GdipCreateHBITMAPFromBitmap(b, NULL, 0));
    GdipDisposeImage(b);
}
T(GdipBitmapGetPixel) {
    DWORD c = 1;
    Any b = picture(4, 4, ARGB);
    int r = GdipBitmapGetPixel(b, 0, 0, &c);
    say("%d, at first %08lx", r, c);
    r = GdipBitmapSetPixel(b, 3, 2, 0x80123456);
    GdipBitmapGetPixel(b, 3, 2, &c);
    say("%d, half seen %08lx", r, c);
    say("outside %d %d, no place %d", GdipBitmapGetPixel(b, 4, 0, &c), GdipBitmapGetPixel(b, 0, -1, &c), GdipBitmapGetPixel(b, 0, 0, NULL));
    GdipDisposeImage(b);
    b = picture(4, 4, RGB24);
    GdipBitmapSetPixel(b, 1, 1, 0x80123456), GdipBitmapGetPixel(b, 1, 1, &c);
    say("24 bits %08lx", c);
    GdipDisposeImage(b);
    b = picture(4, 4, EIGHT);
    r = GdipBitmapGetPixel(b, 1, 1, &c);
    say("with a palette %d, %08lx", r, c);
    GdipDisposeImage(b);
    say("no picture %d", GdipBitmapGetPixel(NULL, 0, 0, &c));
}
T(GdipDeleteFont) {
    on();
    Any family = NULL, font = NULL;
    float size = 0;
    int r = GdipGetGenericFontFamilySansSerif(&family);
    say("%d %d", r, GdipCreateFont(family, 12.5f, 1, 2, &font));
    GdipDeleteFontFamily(family);
    r = GdipGetFontSize(font, &size);
    say("%d, %.1f", r, size);
    say("deleted %d", GdipDeleteFont(font));
    say("NULL %d", GdipDeleteFont(NULL));
}
T(GdipClosePathFigure) {
    on();
    Any p = NULL;
    BYTE t[8] = {0};
    int n = 0;
    GdipCreatePath(0, &p);
    say("empty %d", GdipClosePathFigure(p));
    GdipAddPathLine(p, 0, 0, 10, 0), GdipAddPathLine(p, 10, 0, 10, 10);
    say("%d", GdipClosePathFigure(p));
    say("twice %d", GdipClosePathFigure(p));
    GdipAddPathLine(p, 50, 50, 60, 60);
    GdipGetPointCount(p, &n);
    GdipGetPathTypes(p, t, n);
    say("%d points", n), say_bytes("kinds", t, n);
    say("NULL %d", GdipClosePathFigure(NULL));
    GdipDeletePath(p);
}
static void where(const char *when, Any g) {
    Any m;
    float e[6] = {0};
    GdipCreateMatrix(&m);
    GdipGetWorldTransform(g, m);
    GdipGetMatrixElements(m, e);
    GdipDeleteMatrix(m);
    say("%s: %g %g %g %g %g %g", when, e[0], e[1], e[2], e[3], e[4], e[5]);
}
T(GdipTranslateWorldTransform) {
    Any b = picture(20, 20, ARGB), g, brush;
    DWORD c[2] = {0};
    GdipGetImageGraphicsContext(b, &g);
    where("at first", g);
    GdipScaleWorldTransform(g, 2, 3, 0);
    say("%d", GdipTranslateWorldTransform(g, 5, 1, 0));
    where("in front", g);
    say("%d", GdipTranslateWorldTransform(g, 5, 1, 1));
    where("behind", g);
    GdipResetWorldTransform(g);
    GdipTranslateWorldTransform(g, 4, 6, 0);
    GdipCreateSolidFill(0xff00ff00, &brush);
    GdipFillRectangleI(g, brush, 0, 0, 3, 3);
    GdipBitmapGetPixel(b, 5, 7, &c[0]), GdipBitmapGetPixel(b, 1, 1, &c[1]);
    say("drawn there %08lx, not here %08lx", c[0], c[1]);
    say("other order %d", GdipTranslateWorldTransform(g, 1, 1, 7));
    say("NULL %d", GdipTranslateWorldTransform(NULL, 1, 1, 0));
    GdipDeleteBrush(brush), GdipDeleteGraphics(g), GdipDisposeImage(b);
}
T(GdipSetPenLineJoin) {
    static const char *const names[] = {"miter", "bevel", "round", "clipped"};
    on();
    Any pen;
    int join = 9;
    GdipCreatePen1(0xff000000, 6, 2, &pen);
    GdipGetPenLineJoin(pen, &join);
    say("at first %d", join);
    for (int i = 0; i < 4; i++) {
        Any b = picture(20, 20, ARGB), g;
        DWORD c;
        GdipGetImageGraphicsContext(b, &g);
        int r = GdipSetPenLineJoin(pen, i);
        GdipGetPenLineJoin(pen, &join);
        GdipDrawRectangleI(g, pen, 5, 5, 10, 10);
        GdipBitmapGetPixel(b, 2, 2, &c);
        say("%s: %d, %d, corner %08lx", names[i], r, join, c);
        GdipDeleteGraphics(g), GdipDisposeImage(b);
    }
    say("nonsense %d", GdipSetPenLineJoin(pen, 77));
    GdipGetPenLineJoin(pen, &join);
    say("now %d", join);
    say("NULL %d", GdipSetPenLineJoin(NULL, 0));
    GdipDeletePen(pen);
}
T(GdipSetImageAttributesWrapMode) {
    Any tile = picture(2, 1, ARGB), a;
    GdipBitmapSetPixel(tile, 0, 0, 0xffff0000), GdipBitmapSetPixel(tile, 1, 0, 0xff0000ff);
    GdipCreateImageAttributes(&a);
    for (int wrap = 0; wrap < 6; wrap++) {
        Any b = picture(6, 1, ARGB), g;
        DWORD c[6];
        GdipGetImageGraphicsContext(b, &g);
        int r = GdipSetImageAttributesWrapMode(a, wrap, 0xff00ff00, FALSE);
        int d = GdipDrawImageRectRectI(g, tile, 0, 0, 6, 1, 0, 0, 6, 1, 2, a, NULL, NULL);
        for (int i = 0; i < 6; i++) GdipBitmapGetPixel(b, i, 0, &c[i]);
        say("%d: %d %d", wrap, r, d);
        if (wrap < 5) say("  %06lx %06lx %06lx %06lx", c[0] & 0xffffff, c[1] & 0xffffff, c[2] & 0xffffff, c[3] & 0xffffff);
        GdipDeleteGraphics(g), GdipDisposeImage(b);
    }
    say("NULL %d", GdipSetImageAttributesWrapMode(NULL, 0, 0, FALSE));
    GdipDisposeImageAttributes(a), GdipDisposeImage(tile);
}
