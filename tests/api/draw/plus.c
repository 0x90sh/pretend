// libs: user32 gdi32 gdiplus
#include "draw.h"

typedef void *P;
struct input {
    UINT32 version;
    void *debug;
    BOOL no_thread, no_codecs;
};
int WINAPI GdiplusStartup(ULONG_PTR *token, const struct input *in, void *out);
void WINAPI GdiplusShutdown(ULONG_PTR token);
int WINAPI GdipDisposeImage(P), WINAPI GdipDeleteGraphics(P), WINAPI GdipCloneImage(P, P *), WINAPI GdipGetImageHeight(P, UINT *), WINAPI GdipGetImageWidth(P, UINT *);
int WINAPI GdipGetImageGraphicsContext(P, P *), WINAPI GdipCreateFromHDC(HDC, P *), WINAPI GdipCreateBitmapFromScan0(int, int, int, int, BYTE *, P *);
void *WINAPI GdipAlloc(size_t);
void WINAPI GdipFree(void *);
int WINAPI GdipCreateSolidFill(DWORD, P *), WINAPI GdipDeleteBrush(P), WINAPI GdipFillRectangleI(P, P, int, int, int, int), WINAPI GdipBitmapGetPixel(P, int, int, DWORD *);
int WINAPI GdipGraphicsClear(P, DWORD), WINAPI GdipDrawImageI(P, P, int, int), WINAPI GdipSetSmoothingMode(P, int), WINAPI GdipFillEllipseI(P, P, int, int, int, int);
int WINAPI GdipGetImagePixelFormat(P, int *), WINAPI GdipFlush(P, int), WINAPI GdipBitmapSetPixel(P, int, int, DWORD), WINAPI GdipCreateHBITMAPFromBitmap(P, HBITMAP *, DWORD);
#define ARGB32 0x26200a

static ULONG_PTR token;
static void start(void) {
    struct input in = {1};
    if (!token) GdiplusStartup(&token, &in, NULL);
}
T(GdiplusStartup) {
    struct input in = {1}, wrong = {77};
    ULONG_PTR t = 0;
    P g = NULL;
    say("before: %d", GdipCreateFromHDC(NULL, &g));
    say("%d", GdiplusStartup(&t, &in, NULL));
    say("%d", t != 0);
    say("wrong: %d %d", GdiplusStartup(&t, &wrong, NULL), GdiplusStartup(NULL, &in, NULL));
    GdiplusShutdown(t);
}
T(GdiplusShutdown) {
    struct input in = {1};
    ULONG_PTR a, b;
    P g = NULL;
    GdiplusStartup(&a, &in, NULL), GdiplusStartup(&b, &in, NULL);
    GdiplusShutdown(a);
    say("one left: %d", GdipCreateBitmapFromScan0(2, 2, 0, ARGB32, NULL, &g));
    GdipDisposeImage(g), GdiplusShutdown(b);
    say("none: %d", GdipCreateBitmapFromScan0(2, 2, 0, ARGB32, NULL, &g));
}
T(GdipAlloc) {
    start();
    BYTE *p = GdipAlloc(100);
    say("%d %d", p != NULL, ((size_t)p & 7) == 0);
    memset(p, 1, 100), GdipFree(p);
}
T(GdipFree) {
    start();
    GdipFree(NULL), GdipFree(GdipAlloc(0));
    say("fine");
}
T(GdipCreateBitmapFromScan0) {
    start();
    P b = NULL;
    say("%d", GdipCreateBitmapFromScan0(3, 2, 0, ARGB32, NULL, &b));
    DWORD c = 9;
    say("%d %lx", GdipBitmapGetPixel(b, 0, 0, &c), c);
    say("%d %d", GdipBitmapSetPixel(b, 1, 1, 0x80102030), GdipBitmapGetPixel(b, 1, 1, &c));
    say("%lx", c);
    say("%d", GdipBitmapGetPixel(b, 3, 0, &c));
    GdipDisposeImage(b);
    DWORD own[] = {0xff000001, 0xff000002, 0xff000003, 0xff000004};
    say("%d", GdipCreateBitmapFromScan0(2, 2, 8, ARGB32, (BYTE *)own, &b));
    GdipBitmapGetPixel(b, 0, 1, &c), say("%lx", c);
    GdipBitmapSetPixel(b, 0, 0, 0xff123456), say("%lx", own[0]);
    GdipDisposeImage(b);
    say("empty: %d", GdipCreateBitmapFromScan0(0, 2, 0, ARGB32, NULL, &b));
    say("no format: %d", GdipCreateBitmapFromScan0(2, 2, 0, 5, NULL, &b));
    say("nowhere: %d", GdipCreateBitmapFromScan0(2, 2, 0, ARGB32, NULL, NULL));
}
T(GdipDisposeImage) {
    start();
    P b;
    GdipCreateBitmapFromScan0(3, 2, 0, ARGB32, NULL, &b);
    say("%d %d", GdipDisposeImage(b), GdipDisposeImage(NULL));
}
T(GdipCloneImage) {
    start();
    P a, b = NULL;
    DWORD c = 0;
    GdipCreateBitmapFromScan0(3, 2, 0, ARGB32, NULL, &a), GdipBitmapSetPixel(a, 2, 1, 0xff0000ff);
    say("%d", GdipCloneImage(a, &b));
    GdipBitmapSetPixel(a, 2, 1, 0xff00ff00);
    say("%d %lx", GdipBitmapGetPixel(b, 2, 1, &c), c);
    int f = 0;
    say("%d %x", GdipGetImagePixelFormat(b, &f), f);
    say("nothing: %d", GdipCloneImage(NULL, &b));
    GdipDisposeImage(a), GdipDisposeImage(b);
}
T(GdipGetImageWidth) {
    start();
    P b;
    UINT n = 0;
    GdipCreateBitmapFromScan0(30, 20, 0, ARGB32, NULL, &b);
    say("%d", GdipGetImageWidth(b, &n));
    say("%u", n);
    say("%d %d", GdipGetImageWidth(NULL, &n), GdipGetImageWidth(b, NULL));
    GdipDisposeImage(b);
}
T(GdipGetImageHeight) {
    start();
    P b;
    UINT n = 0;
    GdipCreateBitmapFromScan0(30, 20, 0, ARGB32, NULL, &b);
    say("%d", GdipGetImageHeight(b, &n));
    say("%u", n);
    say("%d", GdipGetImageHeight(NULL, &n));
    GdipDisposeImage(b);
}
static DWORD at(P b, int x, int y) {
    DWORD c = 0;
    GdipBitmapGetPixel(b, x, y, &c);
    return c;
}
T(GdipGetImageGraphicsContext) {
    start();
    P b, g = NULL, s;
    GdipCreateBitmapFromScan0(20, 12, 0, ARGB32, NULL, &b);
    say("%d", GdipGetImageGraphicsContext(b, &g));
    GdipCreateSolidFill(0x80ff0000, &s);
    GdipGraphicsClear(g, 0xffffffff), GdipFillRectangleI(g, s, 1, 1, 5, 5);
    say("%lx %lx %lx", at(b, 0, 0), at(b, 1, 1), at(b, 6, 5));
    GdipSetSmoothingMode(g, 4), GdipFillEllipseI(g, s, 8, 1, 10, 10);
    say("%lx %lx", at(b, 13, 6), at(b, 8, 1));
    HBITMAP h = NULL;
    say("%d", GdipCreateHBITMAPFromBitmap(b, &h, 0xff000000));
    say("%d %d", h != NULL, GdipGetImageGraphicsContext(NULL, &g));
    DeleteObject(h), GdipDeleteBrush(s), GdipDeleteGraphics(g), GdipDisposeImage(b);
}
T(GdipDeleteGraphics) {
    start();
    P b, g;
    GdipCreateBitmapFromScan0(20, 12, 0, ARGB32, NULL, &b), GdipGetImageGraphicsContext(b, &g);
    say("%d %d", GdipDeleteGraphics(g), GdipDeleteGraphics(NULL));
    GdipDisposeImage(b);
}
T(GdipCreateFromHDC) {
    start();
    struct pic p = pic(16, 10, 32);
    P g = NULL, s, b;
    say("%d", GdipCreateFromHDC(p.dc, &g));
    GdipCreateSolidFill(0xff0000ff, &s), GdipFillRectangleI(g, s, 2, 2, 5, 4), GdipDeleteBrush(s);
    GdipCreateSolidFill(0x4000ff00, &s), GdipFillRectangleI(g, s, 5, 1, 8, 4), GdipDeleteBrush(s);
    GdipCreateBitmapFromScan0(3, 2, 0, ARGB32, NULL, &b), GdipBitmapSetPixel(b, 0, 0, 0xffff0000), GdipBitmapSetPixel(b, 2, 1, 0x80000000);
    GdipDrawImageI(g, b, 9, 6);
    GdipFlush(g, 1);
    show("drawn", &p);
    say("%d", GdipCreateFromHDC(NULL, &b));
    GdipDeleteGraphics(g), end(&p);
}
