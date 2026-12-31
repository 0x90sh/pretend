// libs: user32 gdi32
#include "draw.h"

T(GetDeviceCaps) {
    HDC dc = CreateCompatibleDC(NULL), screen = GetDC(NULL);
    int same[] = {TECHNOLOGY, BITSPIXEL, PLANES,   NUMBRUSHES, NUMPENS,    NUMCOLORS,  CURVECAPS,   LINECAPS,    POLYGONALCAPS,   TEXTCAPS,     CLIPCAPS, RASTERCAPS,
                  ASPECTX,    ASPECTY,   ASPECTXY, LOGPIXELSX, LOGPIXELSY, SIZEPALETTE, NUMRESERVED, COLORRES, SHADEBLENDCAPS, COLORMGMTCAPS, 77};
    for (int i = 0; i < _countof(same); i++) say("%d: %d %d", same[i], GetDeviceCaps(dc, same[i]), GetDeviceCaps(screen, same[i]));
    say("%d", GetDeviceCaps(screen, HORZRES) == GetSystemMetrics(SM_CXSCREEN));
    say("%d", GetDeviceCaps(NULL, BITSPIXEL));
    ReleaseDC(NULL, screen), DeleteDC(dc);
}
T(CreateCompatibleDC) {
    HDC screen = GetDC(NULL), a = CreateCompatibleDC(screen), b = CreateCompatibleDC(NULL);
    say("%d %d %lu", a != NULL, b != NULL, GetObjectType(a));
    RECT r;
    say("%d", GetClipBox(a, &r));
    SHOW_RECT("clip", r);
    say("%lx %lx %d %d", GetTextColor(a), GetBkColor(a), GetBkMode(a), GetROP2(a));
    say("%d %d %d %u", GetMapMode(a), GetStretchBltMode(a), GetPolyFillMode(a), GetTextAlign(a));
    say("%d %d", GetGraphicsMode(a), GetArcDirection(a));
    say_e("of a wrong one", CreateCompatibleDC((HDC)0x12345678));
    DeleteDC(a), DeleteDC(b), ReleaseDC(NULL, screen);
}
T(DeleteDC) {
    HDC a = CreateCompatibleDC(NULL);
    say("%d", DeleteDC(a));
    say("%d", DeleteDC(a));
    say("%d", GetObjectType(a) == 0);
    say("%d", DeleteDC(NULL));
    HDC screen = GetDC(NULL);
    say("of a window: %d", DeleteDC(screen));
}
T(CreateDCW) {
    HDC a = CreateDCW(L"DISPLAY", NULL, NULL, NULL);
    say("%d %lu %d", a != NULL, GetObjectType(a), GetDeviceCaps(a, TECHNOLOGY));
    say("%d", GetDeviceCaps(a, HORZRES) > 0);
    say("%d", DeleteDC(a));
    a = CreateDCW(L"\\\\.\\DISPLAY1", L"\\\\.\\DISPLAY1", NULL, NULL);
    say("%d", a != NULL);
    DeleteDC(a);
    say_e("no such printer", CreateDCW(L"WINSPOOL", L"no such printer", NULL, NULL));
    say("nothing: %d", CreateDCW(NULL, NULL, NULL, NULL) != NULL);
}
T(SaveDC) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%d", SaveDC(dc));
    say("%d", SaveDC(dc));
    SetTextColor(dc, 5);
    say("%d", SaveDC(dc));
    say("%d", RestoreDC(dc, 2));
    say("%lx", GetTextColor(dc));
    say("%d", SaveDC(dc));
    say("%d", SaveDC(NULL));
    DeleteDC(dc);
}
T(RestoreDC) {
    HDC dc = CreateCompatibleDC(NULL);
    HPEN pen = CreatePen(PS_SOLID, 1, 9);
    HRGN r = CreateRectRgn(0, 0, 1, 1);
    SaveDC(dc);
    SetBkColor(dc, 7), SetMapMode(dc, MM_ANISOTROPIC), SetViewportOrgEx(dc, 3, 4, NULL), SelectObject(dc, pen), SelectClipRgn(dc, r);
    MoveToEx(dc, 8, 8, NULL);
    say("%d", RestoreDC(dc, -1));
    POINT p;
    GetViewportOrgEx(dc, &p);
    say("%lx %d %ld %ld", GetBkColor(dc), GetMapMode(dc), p.x, p.y);
    say("%d %d", SelectObject(dc, pen) == GetStockObject(BLACK_PEN), GetClipRgn(dc, r));
    GetCurrentPositionEx(dc, &p), say("%ld %ld", p.x, p.y);
    say("%d", RestoreDC(dc, -1));
    SaveDC(dc);
    say("%d", RestoreDC(dc, 0));
    say("%d", RestoreDC(dc, 5));
    say("%d", RestoreDC(dc, 1));
    DeleteDC(dc), DeleteObject(pen), DeleteObject(r);
}
T(SetTextColor) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%lx", SetTextColor(dc, RGB(1, 2, 3)));
    say("%lx", SetTextColor(dc, PALETTEINDEX(3)));
    say("%lx", GetTextColor(dc));
    say_e("no dc", SetTextColor(NULL, 1) != CLR_INVALID);
    DeleteDC(dc);
}
T(SetBkColor) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%lx", SetBkColor(dc, RGB(1, 2, 3)));
    say("%lx", SetBkColor(dc, 0x2010203));
    say("%lx", GetBkColor(dc));
    say_e("no dc", SetBkColor(NULL, 1) != CLR_INVALID);
    DeleteDC(dc);
}
T(GetBkColor) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%lx", GetBkColor(dc));
    SetBkColor(dc, 0x10203);
    say("%lx %lx", GetBkColor(dc), GetBkColor(NULL));
    DeleteDC(dc);
}
T(SetBkMode) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%d", SetBkMode(dc, TRANSPARENT));
    say("%d", SetBkMode(dc, OPAQUE));
    say("%d", GetBkMode(dc));
    say_e("wrong", SetBkMode(dc, 3));
    say_e("no dc", SetBkMode(NULL, 1));
    DeleteDC(dc);
}
T(SetROP2) {
    struct pic p = pic(16, 2, 32);
    say("%d", SetROP2(p.dc, R2_XORPEN));
    say("%d", SetROP2(p.dc, 0));
    say("%d", SetROP2(p.dc, 17));
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(0x33, 0x55, 0x0f));
    SelectObject(p.dc, pen);
    for (int i = 1; i <= 16; i++) {
        SetPixel(p.dc, i - 1, 0, RGB(0x12, 0xf0, 0x99));
        SetROP2(p.dc, i);
        MoveToEx(p.dc, i - 1, 0, NULL), LineTo(p.dc, i, 0);
    }
    show("all", &p);
    say_e("no dc", SetROP2(NULL, 1));
    end(&p), DeleteObject(pen);
}
T(SetStretchBltMode) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%d", SetStretchBltMode(dc, HALFTONE));
    say("%d", SetStretchBltMode(dc, COLORONCOLOR));
    say("%d", GetStretchBltMode(dc));
    say_e("wrong", SetStretchBltMode(dc, 9));
    say_e("no dc", SetStretchBltMode(NULL, 3));
    DeleteDC(dc);
}
T(SetTextAlign) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%u", SetTextAlign(dc, TA_CENTER | TA_BASELINE | TA_UPDATECP));
    say("%u", SetTextAlign(dc, 0));
    say("%u", GetTextAlign(dc));
    say_e("no dc", SetTextAlign(NULL, 0) != GDI_ERROR);
    DeleteDC(dc);
}
T(SetPolyFillMode) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%d", SetPolyFillMode(dc, WINDING));
    say("%d", SetPolyFillMode(dc, 9));
    say("%d", GetPolyFillMode(dc));
    say_e("no dc", SetPolyFillMode(NULL, WINDING));
    DeleteDC(dc);
}
T(SetGraphicsMode) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%d", SetGraphicsMode(dc, GM_ADVANCED));
    say("%d", SetGraphicsMode(dc, GM_COMPATIBLE));
    say("%d", GetGraphicsMode(dc));
    say("%d", SetGraphicsMode(dc, 7));
    XFORM x = {2, 0, 0, 2, 0, 0};
    SetGraphicsMode(dc, GM_ADVANCED), SetWorldTransform(dc, &x);
    say("with a transform: %d", SetGraphicsMode(dc, GM_COMPATIBLE));
    say_e("no dc", SetGraphicsMode(NULL, 1));
    DeleteDC(dc);
}
T(GdiFlush) {
    say("%d", GdiFlush());
}
T(SetBrushOrgEx) {
    struct pic p = pic(10, 4, 32);
    POINT o;
    say("%d", SetBrushOrgEx(p.dc, 3, 1, &o));
    say("%ld %ld", o.x, o.y);
    HBRUSH b = CreateHatchBrush(HS_VERTICAL, 0);
    RECT r = {0, 0, 10, 4};
    FillRect(p.dc, &r, b);
    show("moved", &p);
    SetBrushOrgEx(p.dc, 0, 0, &o), say("%ld %ld", o.x, o.y);
    say_e("no dc", SetBrushOrgEx(NULL, 0, 0, &o));
    end(&p), DeleteObject(b);
}
T(GetBrushOrgEx) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT o;
    say("%d", GetBrushOrgEx(dc, &o));
    say("%ld %ld", o.x, o.y);
    SetBrushOrgEx(dc, 11, -3, NULL), GetBrushOrgEx(dc, &o);
    say("%ld %ld", o.x, o.y);
    say_e("no dc", GetBrushOrgEx(NULL, &o));
    DeleteDC(dc);
}
T(ExtEscape) {
    HDC dc = CreateCompatibleDC(NULL);
    for (DWORD i = 1; i < 60; i++)
        if (ExtEscape(dc, QUERYESCSUPPORT, sizeof i, (char *)&i, 0, NULL)) say("has %lu", i);
    DWORD none = 0x7777;
    say("%d", ExtEscape(dc, QUERYESCSUPPORT, sizeof none, (char *)&none, 0, NULL));
    say("%d", ExtEscape(NULL, QUERYESCSUPPORT, sizeof none, (char *)&none, 0, NULL));
    DeleteDC(dc);
}
T(MoveToEx) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT o;
    say("%d", MoveToEx(dc, 3, 4, &o));
    say("%ld %ld", o.x, o.y);
    say("%d", MoveToEx(dc, -5, 6, &o));
    say("%ld %ld", o.x, o.y);
    say("%d", MoveToEx(dc, 0, 0, NULL));
    say_e("no dc", MoveToEx(NULL, 1, 1, &o));
    DeleteDC(dc);
}
T(GetCurrentPositionEx) {
    struct pic p = pic(9, 9, 32);
    POINT o;
    say("%d", GetCurrentPositionEx(p.dc, &o));
    say("%ld %ld", o.x, o.y);
    LineTo(p.dc, 5, 6), GetCurrentPositionEx(p.dc, &o), say("%ld %ld", o.x, o.y);
    POINT l[] = {{1, 1}, {2, 3}};
    Polyline(p.dc, l, 2), GetCurrentPositionEx(p.dc, &o), say("%ld %ld", o.x, o.y);
    PolylineTo(p.dc, l, 2), GetCurrentPositionEx(p.dc, &o), say("%ld %ld", o.x, o.y);
    SetViewportOrgEx(p.dc, 2, 2, NULL), GetCurrentPositionEx(p.dc, &o), say("%ld %ld", o.x, o.y);
    say_e("no dc", GetCurrentPositionEx(NULL, &o));
    end(&p);
}
