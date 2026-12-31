// libs: user32 gdi32
#include "draw.h"

static void where(HDC dc, const char *what) {
    POINT p[2] = {{0, 0}, {100, 50}};
    LPtoDP(dc, p, 2);
    say("%s: %ld %ld, %ld %ld", what, p[0].x, p[0].y, p[1].x, p[1].y);
}
T(SetMapMode) {
    HDC dc = CreateCompatibleDC(NULL);
    say("%d", SetMapMode(dc, MM_ISOTROPIC));
    say("%d", SetMapMode(dc, MM_TEXT));
    say("%d", SetMapMode(dc, 99));
    SIZE s;
    for (int i = MM_TEXT; i <= MM_ANISOTROPIC; i++) {
        SetMapMode(dc, i), GetWindowExtEx(dc, &s);
        say("%d: %d %d", i, s.cx > 0, s.cy > 0);
        GetViewportExtEx(dc, &s), say("%d %d", s.cx > 0, s.cy > 0);
    }
    SetMapMode(dc, MM_TEXT), where(dc, "text");
    say_e("no dc", SetMapMode(NULL, 1));
    DeleteDC(dc);
}
T(SetWindowOrgEx) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT p = {9, 9};
    say("%d", SetWindowOrgEx(dc, 10, -20, &p));
    say("%ld %ld", p.x, p.y);
    say("%d", SetWindowOrgEx(dc, 1, 2, &p));
    say("%ld %ld", p.x, p.y);
    where(dc, "moved");
    say_e("no dc", SetWindowOrgEx(NULL, 1, 2, &p));
    DeleteDC(dc);
}
T(GetWindowOrgEx) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT p;
    say("%d", GetWindowOrgEx(dc, &p));
    say("%ld %ld", p.x, p.y);
    SetWindowOrgEx(dc, 5, 6, NULL), GetWindowOrgEx(dc, &p);
    say("%ld %ld", p.x, p.y);
    say_e("no dc", GetWindowOrgEx(NULL, &p));
    DeleteDC(dc);
}
T(SetViewportOrgEx) {
    struct pic q = pic(8, 6, 32);
    POINT p;
    say("%d", SetViewportOrgEx(q.dc, 3, 2, &p));
    say("%ld %ld", p.x, p.y);
    where(q.dc, "moved");
    RECT r = {0, 0, 2, 3};
    FillRect(q.dc, &r, (HBRUSH)GetStockObject(BLACK_BRUSH));
    SetPixel(q.dc, -3, -2, RGB(255, 0, 0));
    show("drawn", &q);
    say_e("no dc", SetViewportOrgEx(NULL, 1, 2, &p));
    end(&q);
}
T(OffsetViewportOrgEx) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT p;
    say("%d", OffsetViewportOrgEx(dc, 3, 2, &p));
    say("%ld %ld", p.x, p.y);
    OffsetViewportOrgEx(dc, -1, 1, &p), say("%ld %ld", p.x, p.y);
    where(dc, "moved");
    say_e("no dc", OffsetViewportOrgEx(NULL, 1, 2, &p));
    DeleteDC(dc);
}
T(SetWindowExtEx) {
    HDC dc = CreateCompatibleDC(NULL);
    SIZE s;
    say("%d", SetWindowExtEx(dc, 200, 100, &s));
    say("%ld %ld", s.cx, s.cy);
    where(dc, "text");
    SetMapMode(dc, MM_ANISOTROPIC);
    say("%d", SetWindowExtEx(dc, 200, 100, NULL));
    SetViewportExtEx(dc, 50, -300, NULL);
    where(dc, "scaled");
    say("%d", SetWindowExtEx(dc, 0, 100, &s));
    GetWindowExtEx(dc, &s), say("%ld %ld", s.cx, s.cy);
    say_e("no dc", SetWindowExtEx(NULL, 1, 2, &s));
    DeleteDC(dc);
}
T(SetViewportExtEx) {
    struct pic p = pic(10, 6, 32);
    SIZE s;
    SetMapMode(p.dc, MM_ANISOTROPIC);
    SetWindowExtEx(p.dc, 100, 100, NULL);
    say("%d", SetViewportExtEx(p.dc, 10, 5, &s));
    say("%d %d", s.cx != 0, s.cy != 0);
    say("%d", SetViewportExtEx(p.dc, 10, 5, &s));
    say("%ld %ld", s.cx, s.cy);
    RECT r = {10, 20, 50, 80};
    FillRect(p.dc, &r, (HBRUSH)GetStockObject(BLACK_BRUSH));
    MoveToEx(p.dc, 0, 0, NULL), LineTo(p.dc, 99, 99);
    show("scaled", &p);
    SetMapMode(p.dc, MM_ISOTROPIC);
    SetWindowExtEx(p.dc, 100, 100, NULL), SetViewportExtEx(p.dc, 200, 50, NULL), GetViewportExtEx(p.dc, &s);
    say("%ld %ld", s.cx, s.cy);
    say_e("no dc", SetViewportExtEx(NULL, 1, 2, &s));
    end(&p);
}
T(SetWorldTransform) {
    struct pic p = pic(12, 12, 32);
    XFORM x = {1.5f, 0, 0, 2, 1, 2};
    say_e("not advanced", SetWorldTransform(p.dc, &x));
    SetGraphicsMode(p.dc, GM_ADVANCED);
    say("%d", SetWorldTransform(p.dc, &x));
    where(p.dc, "scaled");
    RECT r = {0, 0, 4, 3};
    FillRect(p.dc, &r, (HBRUSH)GetStockObject(BLACK_BRUSH));
    show("scaled", &p);
    XFORM turn = {0, 1, -1, 0, 11, 0};
    ModifyWorldTransform(p.dc, NULL, MWT_IDENTITY), PatBlt(p.dc, 0, 0, 12, 12, WHITENESS);
    SetWorldTransform(p.dc, &turn);
    where(p.dc, "turned");
    MoveToEx(p.dc, 1, 1, NULL), LineTo(p.dc, 8, 1), LineTo(p.dc, 8, 5);
    show("turned", &p);
    XFORM flat = {1, 1, 1, 1, 0, 0};
    say("%d", SetWorldTransform(p.dc, &flat));
    end(&p);
}
static void form(HDC dc, const char *what) {
    XFORM g;
    say("%s: %d", what, GetWorldTransform(dc, &g));
    say("%g %g %g %g %g %g", g.eM11, g.eM12, g.eM21, g.eM22, g.eDx, g.eDy);
}
T(ModifyWorldTransform) {
    HDC dc = CreateCompatibleDC(NULL);
    XFORM a = {2, 0, 0, 2, 10, 20}, b = {1, 0, 0, 1, 5, 5};
    say("compatible: %d", ModifyWorldTransform(dc, &a, MWT_LEFTMULTIPLY));
    SetGraphicsMode(dc, GM_ADVANCED);
    SetWorldTransform(dc, &a);
    say("%d", ModifyWorldTransform(dc, &b, MWT_LEFTMULTIPLY));
    form(dc, "left");
    ModifyWorldTransform(dc, &b, MWT_RIGHTMULTIPLY);
    form(dc, "right");
    where(dc, "both");
    say("%d", ModifyWorldTransform(dc, NULL, MWT_IDENTITY));
    where(dc, "none");
    say("%d", ModifyWorldTransform(dc, &a, 9));
    DeleteDC(dc);
}
T(GetWorldTransform) {
    HDC dc = CreateCompatibleDC(NULL);
    XFORM g, a = {0.5f, 0.25f, -1, 3, 1.5f, -2.5f};
    form(dc, "new");
    SetGraphicsMode(dc, GM_ADVANCED), SetWorldTransform(dc, &a);
    form(dc, "set");
    where(dc, "odd");
    say("%d", GetWorldTransform(NULL, &g));
    DeleteDC(dc);
}
static void scaled(HDC dc) {
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 3, 7, NULL), SetViewportExtEx(dc, 2, 5, NULL), SetWindowOrgEx(dc, 1, 1, NULL), SetViewportOrgEx(dc, 4, 4, NULL);
}
T(LPtoDP) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT p[] = {{0, 0}, {7, 7}, {-7, -7}, {1000, 333}, {2, 2}, {3, 3}, {4, 4}};
    scaled(dc);
    say("%d", LPtoDP(dc, p, 7));
    for (int i = 0; i < 7; i++) say("%ld %ld", p[i].x, p[i].y);
    say("%d %d", LPtoDP(dc, p, 0), LPtoDP(NULL, p, 1));
    DeleteDC(dc);
}
T(DPtoLP) {
    HDC dc = CreateCompatibleDC(NULL);
    POINT p[] = {{0, 0}, {7, 7}, {-7, -7}, {1000, 333}, {2, 2}, {3, 3}, {5, 5}};
    scaled(dc);
    say("%d", DPtoLP(dc, p, 7));
    for (int i = 0; i < 7; i++) say("%ld %ld", p[i].x, p[i].y);
    say("%d %d", DPtoLP(dc, p, 0), DPtoLP(NULL, p, 1));
    DeleteDC(dc);
}
