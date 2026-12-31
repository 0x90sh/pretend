// libs: user32 gdi32
#include "draw.h"

static void clear(struct pic *p) {
    PatBlt(p->dc, 0, 0, p->cx, p->cy, WHITENESS);
}
T(LineTo) {
    struct pic p = pic(24, 24, 32);
    int to[][2] = {{23, 12}, {23, 5}, {20, 0}, {12, 0}, {7, 0}, {0, 3}, {0, 12}, {0, 20}, {5, 23}, {12, 23}, {17, 23}, {23, 19}, {23, 23}, {0, 0}};
    for (int i = 0; i < _countof(to); i++) MoveToEx(p.dc, 12, 12, NULL), LineTo(p.dc, to[i][0], to[i][1]);
    show("star", &p);
    clear(&p);
    for (int i = 0; i < _countof(to); i++) MoveToEx(p.dc, to[i][0], to[i][1], NULL), LineTo(p.dc, 12, 12);
    show("inwards", &p);
    clear(&p);
    say("%d", LineTo(p.dc, 500, 777));
    show("far away", &p);
    MoveToEx(p.dc, 3, 3, NULL), say("a point: %d", LineTo(p.dc, 3, 3));
    say_e("no dc", LineTo(NULL, 1, 1));
    end(&p);
}
T(Polyline) {
    struct pic p = pic(20, 12, 32);
    POINT t[] = {{1, 1}, {18, 4}, {3, 10}, {1, 1}};
    say("%d", Polyline(p.dc, t, 4));
    show("lines", &p);
    HPEN w = CreatePen(PS_SOLID, 3, RGB(255, 0, 0));
    SelectObject(p.dc, w), clear(&p);
    POINT s[] = {{3, 3}, {16, 3}, {16, 9}};
    Polyline(p.dc, s, 3);
    show("wide", &p);
    say_e("one point", Polyline(p.dc, t, 1));
    say_e("no dc", Polyline(NULL, t, 2));
    end(&p), DeleteObject(w);
}
T(Polygon) {
    struct pic p = pic(22, 16, 32);
    HBRUSH b = CreateSolidBrush(RGB(255, 200, 0));
    SelectObject(p.dc, b);
    POINT t[] = {{10, 0}, {16, 15}, {0, 5}, {20, 5}, {4, 15}};
    say("%d", Polygon(p.dc, t, 5));
    show("alternate", &p);
    clear(&p), SetPolyFillMode(p.dc, WINDING), SelectObject(p.dc, GetStockObject(NULL_PEN));
    Polygon(p.dc, t, 5);
    show("winding", &p);
    say_e("one point", Polygon(p.dc, t, 1));
    end(&p), DeleteObject(b);
}
T(Rectangle) {
    struct pic p = pic(14, 9, 32);
    HBRUSH b = CreateSolidBrush(RGB(0, 0, 255));
    SelectObject(p.dc, b);
    say("%d", Rectangle(p.dc, 1, 1, 6, 5));
    Rectangle(p.dc, 12, 8, 8, 2);
    show("two", &p);
    clear(&p), SelectObject(p.dc, GetStockObject(NULL_PEN)), Rectangle(p.dc, 1, 1, 6, 5);
    show("no pen", &p);
    HPEN w = CreatePen(PS_SOLID, 3, RGB(255, 0, 0)), in = CreatePen(PS_INSIDEFRAME, 3, RGB(0, 200, 0));
    clear(&p), SelectObject(p.dc, w), Rectangle(p.dc, 3, 2, 12, 8);
    show("wide pen", &p);
    clear(&p), SelectObject(p.dc, in), Rectangle(p.dc, 1, 0, 14, 9);
    show("inside", &p);
    say_e("no dc", Rectangle(NULL, 1, 1, 6, 5));
    end(&p), DeleteObject(b), DeleteObject(w), DeleteObject(in);
}
T(RoundRect) {
    struct pic p = pic(24, 14, 32);
    HBRUSH b = CreateSolidBrush(RGB(0, 0, 255));
    SelectObject(p.dc, b);
    say("%d", RoundRect(p.dc, 1, 1, 23, 13, 8, 8));
    show("round", &p);
    clear(&p), RoundRect(p.dc, 1, 1, 23, 13, 0, 0);
    show("corners", &p);
    say_e("no dc", RoundRect(NULL, 1, 1, 6, 5, 2, 2));
    end(&p), DeleteObject(b);
}
T(Ellipse) {
    struct pic p = pic(26, 18, 32);
    HBRUSH b = CreateSolidBrush(RGB(0, 0, 255));
    SelectObject(p.dc, b);
    say("%d", Ellipse(p.dc, 1, 1, 25, 17));
    show("large", &p);
    clear(&p), Ellipse(p.dc, 0, 0, 7, 7), Ellipse(p.dc, 8, 0, 14, 6), Ellipse(p.dc, 16, 0, 19, 3), Ellipse(p.dc, 0, 9, 12, 14);
    show("small", &p);
    clear(&p), SelectObject(p.dc, GetStockObject(NULL_PEN)), Ellipse(p.dc, 1, 1, 25, 17);
    show("no pen", &p);
    say_e("no dc", Ellipse(NULL, 1, 1, 6, 5));
    end(&p), DeleteObject(b);
}
T(Arc) {
    struct pic p = pic(22, 18, 32);
    say("%d", Arc(p.dc, 1, 1, 21, 17, 21, 9, 11, 1));
    show("quarter", &p);
    clear(&p), SetArcDirection(p.dc, AD_CLOCKWISE), Arc(p.dc, 1, 1, 21, 17, 21, 9, 11, 1);
    show("the rest", &p);
    clear(&p), Arc(p.dc, 1, 1, 21, 17, 5, 5, 5, 5);
    show("all of it", &p);
    say_e("no dc", Arc(NULL, 1, 1, 21, 17, 21, 9, 11, 1));
    end(&p);
}
T(Pie) {
    struct pic p = pic(22, 18, 32);
    HBRUSH b = CreateSolidBrush(RGB(0, 200, 0));
    SelectObject(p.dc, b);
    say("%d", Pie(p.dc, 1, 1, 21, 17, 21, 9, 11, 1));
    show("quarter", &p);
    say_e("no dc", Pie(NULL, 1, 1, 21, 17, 21, 9, 11, 1));
    end(&p), DeleteObject(b);
}
T(Chord) {
    struct pic p = pic(22, 18, 32);
    HBRUSH b = CreateSolidBrush(RGB(0, 200, 0));
    SelectObject(p.dc, b);
    say("%d", Chord(p.dc, 1, 1, 21, 17, 21, 9, 1, 9));
    show("half", &p);
    say_e("no dc", Chord(NULL, 1, 1, 21, 17, 21, 9, 11, 1));
    end(&p), DeleteObject(b);
}
T(PolyBezierTo) {
    struct pic p = pic(26, 18, 32);
    POINT t[] = {{1, 0}, {25, 2}, {24, 16}}, o;
    MoveToEx(p.dc, 0, 16, NULL);
    say("%d", PolyBezierTo(p.dc, t, 3));
    GetCurrentPositionEx(p.dc, &o), say("%ld %ld", o.x, o.y);
    show("curve", &p);
    say_e("two points", PolyBezierTo(p.dc, t, 2));
    POINT f[] = {{0, 0}, {20, 0}, {0, 17}, {25, 17}};
    clear(&p), say("%d", PolyBezier(p.dc, f, 4));
    show("turning", &p);
    end(&p);
}
T(ExtFloodFill) {
    struct pic p = pic(12, 8, 32);
    HBRUSH b = CreateSolidBrush(RGB(255, 0, 0));
    SelectObject(p.dc, GetStockObject(NULL_BRUSH)), Rectangle(p.dc, 1, 1, 10, 7), MoveToEx(p.dc, 5, 1, NULL), LineTo(p.dc, 5, 5);
    SelectObject(p.dc, b);
    say("%d", ExtFloodFill(p.dc, 3, 3, RGB(255, 255, 255), FLOODFILLSURFACE));
    show("surface", &p);
    say("%d", ExtFloodFill(p.dc, 0, 0, 0, FLOODFILLBORDER));
    show("border", &p);
    say_e("another colour", ExtFloodFill(p.dc, 1, 1, RGB(255, 255, 255), FLOODFILLSURFACE));
    say_e("outside", ExtFloodFill(p.dc, 50, 1, 0, FLOODFILLSURFACE));
    say_e("no dc", ExtFloodFill(NULL, 0, 0, 0, FLOODFILLSURFACE));
    end(&p), DeleteObject(b);
}
T(FrameRgn) {
    struct pic p = pic(16, 10, 32);
    HRGN a = CreateRectRgn(1, 1, 10, 8), c = CreateRectRgn(6, 4, 15, 9);
    HBRUSH b = CreateSolidBrush(RGB(255, 0, 0));
    CombineRgn(a, a, c, RGN_OR);
    say("%d", FrameRgn(p.dc, a, b, 2, 1));
    show("frame", &p);
    say("%d", FillRgn(p.dc, c, b));
    say("%d", InvertRgn(p.dc, a));
    show("inverted", &p);
    say("%d %d", FrameRgn(p.dc, NULL, b, 1, 1), FrameRgn(NULL, a, b, 1, 1));
    end(&p), DeleteObject(a), DeleteObject(b), DeleteObject(c);
}
T(BeginPath) {
    struct pic p = pic(8, 8, 32);
    say("%d", BeginPath(p.dc));
    MoveToEx(p.dc, 1, 1, NULL), LineTo(p.dc, 6, 1), LineTo(p.dc, 6, 6);
    show("nothing yet", &p);
    say("open: %d", GetPath(p.dc, NULL, NULL, 0));
    say("%d", BeginPath(p.dc));
    say("%d", EndPath(p.dc));
    say("empty: %d", GetPath(p.dc, NULL, NULL, 0));
    say_e("no dc", BeginPath(NULL));
    end(&p);
}
T(EndPath) {
    struct pic p = pic(8, 8, 32);
    POINT t[8];
    BYTE k[8];
    say_e("not open", EndPath(p.dc));
    BeginPath(p.dc), MoveToEx(p.dc, 1, 2, NULL), LineTo(p.dc, 6, 1), LineTo(p.dc, 5, 6), CloseFigure(p.dc);
    say("%d", EndPath(p.dc));
    int n = GetPath(p.dc, t, k, 8);
    say("%d", n);
    for (int i = 0; i < n; i++) say("%ld %ld %d", t[i].x, t[i].y, k[i]);
    say("%d", GetPath(p.dc, t, k, 1));
    say("%d", AbortPath(p.dc));
    say("%d", GetPath(p.dc, NULL, NULL, 0));
    end(&p);
}
T(CloseFigure) {
    struct pic p = pic(12, 9, 32);
    say_e("no path", CloseFigure(p.dc));
    BeginPath(p.dc), MoveToEx(p.dc, 1, 1, NULL), LineTo(p.dc, 10, 1), LineTo(p.dc, 5, 7);
    say("%d", CloseFigure(p.dc));
    EndPath(p.dc), StrokePath(p.dc);
    show("closed", &p);
    end(&p);
}
T(FillPath) {
    struct pic p = pic(16, 12, 32);
    HBRUSH b = CreateSolidBrush(RGB(255, 0, 0));
    SelectObject(p.dc, b);
    say_e("no path", FillPath(p.dc));
    BeginPath(p.dc), Rectangle(p.dc, 1, 1, 14, 10), Rectangle(p.dc, 4, 3, 9, 8), EndPath(p.dc);
    say("%d", FillPath(p.dc));
    show("a hole", &p);
    say("used up: %d", GetPath(p.dc, NULL, NULL, 0));
    clear(&p), BeginPath(p.dc), MoveToEx(p.dc, 1, 1, NULL), LineTo(p.dc, 12, 3), LineTo(p.dc, 6, 10), EndPath(p.dc);
    say("%d", StrokeAndFillPath(p.dc));
    show("both", &p);
    end(&p), DeleteObject(b);
}
T(StrokePath) {
    struct pic p = pic(20, 12, 32);
    say_e("no path", StrokePath(p.dc));
    BeginPath(p.dc), Ellipse(p.dc, 1, 1, 18, 11), EndPath(p.dc);
    say("%d", StrokePath(p.dc));
    show("ellipse", &p);
    HPEN w = CreatePen(PS_SOLID, 4, RGB(0, 0, 255));
    clear(&p), SelectObject(p.dc, w);
    BeginPath(p.dc), MoveToEx(p.dc, 4, 4, NULL), LineTo(p.dc, 15, 4), EndPath(p.dc);
    say("%d", StrokePath(p.dc));
    show("wide", &p);
    end(&p), DeleteObject(w);
}
T(SelectClipPath) {
    struct pic p = pic(16, 12, 32);
    say_e("no path", SelectClipPath(p.dc, RGN_COPY));
    BeginPath(p.dc), MoveToEx(p.dc, 1, 1, NULL), LineTo(p.dc, 14, 5), LineTo(p.dc, 3, 11), EndPath(p.dc);
    say("%d", SelectClipPath(p.dc, RGN_COPY));
    PatBlt(p.dc, 0, 0, 16, 12, BLACKNESS);
    show("triangle", &p);
    BeginPath(p.dc), Rectangle(p.dc, 0, 0, 7, 7), EndPath(p.dc);
    say("%d", SelectClipPath(p.dc, RGN_DIFF));
    PatBlt(p.dc, 0, 0, 16, 12, DSTINVERT);
    show("less", &p);
    end(&p);
}
