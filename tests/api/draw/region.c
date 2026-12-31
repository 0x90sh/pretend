// libs: user32 gdi32
#include "draw.h"

static void parts(const char *what, HRGN r) {
    char room[4096];
    RGNDATA *d = (RGNDATA *)room;
    DWORD n = GetRegionData(r, sizeof room, d);
    say("%s: %lu bytes, %lu parts", what, n, n ? d->rdh.nCount : 0);
    const RECT *p = (const RECT *)d->Buffer;
    for (DWORD i = 0; n && i < d->rdh.nCount && i < 30; i++) printf("   %ld %ld %ld %ld\n", p[i].left, p[i].top, p[i].right, p[i].bottom);
}
T(CreateRectRgn) {
    RECT b;
    HRGN r = CreateRectRgn(10, 20, 5, 4);
    say("%d", GetRgnBox(r, &b));
    SHOW_RECT("turned", b);
    HRGN e = CreateRectRgn(3, 3, 3, 9);
    say("%d", GetRgnBox(e, &b));
    SHOW_RECT("empty", b);
    HRGN h = CreateRectRgn(-0x7ffffff, 0, 0x7ffffff, 1);
    say("%d", h != NULL);
    DeleteObject(r), DeleteObject(e), DeleteObject(h);
}
T(CreateRectRgnIndirect) {
    RECT i = {1, 2, 30, 40}, b;
    HRGN r = CreateRectRgnIndirect(&i);
    say("%d", GetRgnBox(r, &b));
    SHOW_RECT("box", b);
    DeleteObject(r);
}
T(CombineRgn) {
    HRGN a = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(5, 5, 15, 15), c = CreateRectRgn(0, 0, 0, 0);
    int how[] = {RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY};
    for (int i = 0; i < 5; i++) say("%d: %d", how[i], CombineRgn(c, a, b, how[i])), parts("got", c);
    say("%d", CombineRgn(c, a, NULL, RGN_COPY));
    say_e("no second", CombineRgn(c, a, NULL, RGN_OR));
    say_e("wrong", CombineRgn(c, a, b, 9));
    say_e("nothing", CombineRgn(NULL, a, b, RGN_OR));
    HRGN away = CreateRectRgn(50, 50, 60, 60);
    say("%d", CombineRgn(a, a, away, RGN_AND));
    DeleteObject(a), DeleteObject(b), DeleteObject(c), DeleteObject(away);
}
T(GetRgnBox) {
    HRGN a = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(50, 5, 60, 7);
    RECT r = {9, 9, 9, 9};
    say("%d", GetRgnBox(a, &r));
    CombineRgn(a, a, b, RGN_OR);
    say("%d", GetRgnBox(a, &r));
    SHOW_RECT("two", r);
    say_e("nothing", GetRgnBox(NULL, &r));
    DeleteObject(a), DeleteObject(b);
}
T(GetRegionData) {
    HRGN a = CreateRectRgn(1, 2, 10, 10), b = CreateRectRgn(3, 4, 5, 6);
    CombineRgn(a, a, b, RGN_DIFF);
    say("%lu", GetRegionData(a, 0, NULL));
    char room[200];
    RGNDATA *d = (RGNDATA *)room;
    say("too small: %lu", GetRegionData(a, 40, d));
    say("%lu", GetRegionData(a, sizeof room, d));
    say("%lu %lu %lu %lu", d->rdh.dwSize, d->rdh.iType, d->rdh.nCount, d->rdh.nRgnSize);
    parts("a hole", a);
    HRGN e = ExtCreateRegion(NULL, GetRegionData(a, sizeof room, d), d);
    say("the same: %d", EqualRgn(a, e));
    say_e("nothing", GetRegionData(NULL, 0, NULL));
    DeleteObject(a), DeleteObject(b), DeleteObject(e);
}
T(SetRectRgn) {
    HRGN a = CreateRectRgn(0, 0, 1, 1);
    RECT r;
    say("%d", SetRectRgn(a, 9, 8, 7, 6));
    say("%d", GetRgnBox(a, &r));
    SHOW_RECT("box", r);
    SetRectRgn(a, 5, 5, 5, 5), say("%d", GetRgnBox(a, &r));
    say_e("nothing", SetRectRgn(NULL, 0, 0, 1, 1));
    DeleteObject(a);
}
T(OffsetRgn) {
    HRGN a = CreateRectRgn(0, 0, 4, 4), b = CreateRectRgn(8, 0, 9, 9);
    RECT r;
    say("%d", OffsetRgn(a, 3, -2));
    GetRgnBox(a, &r);
    SHOW_RECT("one", r);
    CombineRgn(a, a, b, RGN_OR);
    say("%d", OffsetRgn(a, 1, 1));
    parts("two", a);
    say_e("nothing", OffsetRgn(NULL, 0, 0));
    DeleteObject(a), DeleteObject(b);
}
T(PtInRegion) {
    HRGN a = CreateRectRgn(2, 2, 4, 4), e = CreateEllipticRgn(0, 0, 20, 10);
    say("%d %d %d %d", PtInRegion(a, 2, 2), PtInRegion(a, 3, 3), PtInRegion(a, 4, 3), PtInRegion(a, 1, 2));
    say("%d %d %d", PtInRegion(e, 0, 0), PtInRegion(e, 10, 5), PtInRegion(e, 10, 0));
    say("%d", PtInRegion(NULL, 0, 0));
    parts("ellipse", e);
    HRGN o = CreateRoundRectRgn(0, 0, 24, 12, 8, 6);
    parts("round", o);
    DeleteObject(a), DeleteObject(e), DeleteObject(o);
}
T(CreatePolygonRgn) {
    POINT t[] = {{10, 0}, {20, 10}, {0, 10}}, s[] = {{10, 0}, {16, 20}, {0, 7}, {20, 7}, {4, 20}};
    HRGN a = CreatePolygonRgn(t, 3, ALTERNATE), b = CreatePolygonRgn(s, 5, ALTERNATE), c = CreatePolygonRgn(s, 5, WINDING);
    parts("triangle", a), parts("star", b), parts("full star", c);
    say_e("two corners", CreatePolygonRgn(t, 2, ALTERNATE));
    say_e("wrong", CreatePolygonRgn(t, 3, 9));
    DeleteObject(a), DeleteObject(b), DeleteObject(c);
}
T(EqualRgn) {
    HRGN a = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(0, 0, 10, 5), c = CreateRectRgn(0, 5, 10, 10);
    say("%d", EqualRgn(a, b));
    CombineRgn(b, b, c, RGN_OR);
    say("%d", EqualRgn(a, b));
    say("%d", EqualRgn(a, NULL));
    DeleteObject(a), DeleteObject(b), DeleteObject(c);
}
T(GetClipBox) {
    struct pic p = pic(30, 20, 32);
    RECT r;
    say("%d", GetClipBox(p.dc, &r));
    SHOW_RECT("all", r);
    IntersectClipRect(p.dc, 5, 5, 90, 10);
    say("%d", GetClipBox(p.dc, &r));
    SHOW_RECT("less", r);
    SetViewportOrgEx(p.dc, 2, 3, NULL), GetClipBox(p.dc, &r);
    SHOW_RECT("moved", r);
    say_e("no dc", GetClipBox(NULL, &r));
    end(&p);
}
T(SelectClipRgn) {
    struct pic p = pic(12, 8, 32);
    HRGN a = CreateRectRgn(1, 1, 5, 5), b = CreateRectRgn(7, 3, 11, 8);
    CombineRgn(a, a, b, RGN_OR);
    say("%d", SelectClipRgn(p.dc, a));
    PatBlt(p.dc, 0, 0, 12, 8, BLACKNESS);
    show("two", &p);
    say("%d", SelectClipRgn(p.dc, NULL));
    SetViewportOrgEx(p.dc, 3, 0, NULL);
    say("%d", SelectClipRgn(p.dc, b));
    PatBlt(p.dc, -3, 0, 20, 8, DSTINVERT);
    show("in points", &p);
    SetRectRgn(a, 0, 0, 0, 0);
    say("%d", SelectClipRgn(p.dc, a));
    say_e("no dc", SelectClipRgn(NULL, a));
    end(&p), DeleteObject(a), DeleteObject(b);
}
T(ExtSelectClipRgn) {
    struct pic p = pic(10, 6, 32);
    HRGN a = CreateRectRgn(0, 0, 6, 4), b = CreateRectRgn(4, 2, 10, 6);
    int how[] = {RGN_COPY, RGN_OR, RGN_XOR, RGN_DIFF, RGN_AND};
    for (int i = 0; i < 5; i++) {
        ExtSelectClipRgn(p.dc, a, RGN_COPY);
        say("%d: %d", how[i], ExtSelectClipRgn(p.dc, b, how[i]));
        PatBlt(p.dc, 0, 0, 10, 6, BLACKNESS);
        show("seen", &p);
        SelectClipRgn(p.dc, NULL), PatBlt(p.dc, 0, 0, 10, 6, WHITENESS);
    }
    say("%d", ExtSelectClipRgn(p.dc, NULL, RGN_COPY));
    say("%d", ExtSelectClipRgn(p.dc, NULL, RGN_AND));
    end(&p), DeleteObject(a), DeleteObject(b);
}
T(IntersectClipRect) {
    struct pic p = pic(10, 6, 32);
    say("%d", IntersectClipRect(p.dc, 2, 1, 8, 5));
    say("%d", IntersectClipRect(p.dc, 0, 0, 5, 9));
    PatBlt(p.dc, 0, 0, 10, 6, BLACKNESS);
    show("seen", &p);
    say("%d", IntersectClipRect(p.dc, 8, 0, 9, 9));
    RECT r;
    say("%d", GetClipBox(p.dc, &r));
    say_e("no dc", IntersectClipRect(NULL, 0, 0, 1, 1));
    end(&p);
}
T(ExcludeClipRect) {
    struct pic p = pic(10, 6, 32);
    say("%d", ExcludeClipRect(p.dc, 2, 1, 8, 5));
    PatBlt(p.dc, 0, 0, 10, 6, BLACKNESS);
    show("seen", &p);
    say("%d", ExcludeClipRect(p.dc, 0, 0, 10, 6));
    say_e("no dc", ExcludeClipRect(NULL, 0, 0, 1, 1));
    end(&p);
}
T(RectVisible) {
    struct pic p = pic(10, 10, 32);
    RECT a = {9, 9, 20, 20}, b = {10, 0, 20, 20}, c = {3, 3, 2, 2}, d = {3, 3, 4, 4};
    say("%d %d %d %d", RectVisible(p.dc, &a), RectVisible(p.dc, &b), RectVisible(p.dc, &c), RectVisible(p.dc, &d));
    IntersectClipRect(p.dc, 0, 0, 3, 3);
    say("%d %d %d", RectVisible(p.dc, &d), PtVisible(p.dc, 2, 2), PtVisible(p.dc, 3, 2));
    say("%d", RectVisible(NULL, &d));
    end(&p);
}
T(GetClipRgn) {
    struct pic p = pic(10, 10, 32);
    HRGN r = CreateRectRgn(7, 7, 8, 8);
    say("%d", GetClipRgn(p.dc, r));
    IntersectClipRect(p.dc, 1, 2, 30, 40);
    say("%d", GetClipRgn(p.dc, r));
    parts("clip", r);
    say("%d", GetClipRgn(NULL, r));
    end(&p), DeleteObject(r);
}
