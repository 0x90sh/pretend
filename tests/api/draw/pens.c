// libs: user32 gdi32
#include "draw.h"

T(DeleteObject) {
    HBRUSH b = CreateSolidBrush(1);
    say("%d", DeleteObject(b));
    say("%d", DeleteObject(b));
    say("%d %d", DeleteObject(NULL), DeleteObject(GetStockObject(BLACK_BRUSH)));
    say("%d", GetObjectType(GetStockObject(BLACK_BRUSH)));
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
    HPEN pen = CreatePen(PS_SOLID, 1, 5);
    SelectObject(dc, bmp), SelectObject(dc, pen);
    say("chosen bitmap %d, pen %d", DeleteObject(bmp), DeleteObject(pen));
    say("a dc %d", DeleteObject(dc));
}
T(SelectObject) {
    HDC dc = CreateCompatibleDC(NULL), other = CreateCompatibleDC(NULL);
    HBRUSH b = CreateSolidBrush(RGB(1, 2, 3));
    say("%d", SelectObject(dc, b) == GetStockObject(WHITE_BRUSH));
    say("%d", SelectObject(dc, GetStockObject(BLACK_PEN)) == GetStockObject(BLACK_PEN));
    say("%d", SelectObject(dc, GetStockObject(SYSTEM_FONT)) == GetStockObject(SYSTEM_FONT));
    HBITMAP bmp = CreateCompatibleBitmap(dc, 3, 3), old = (HBITMAP)SelectObject(dc, bmp);
    say("%d", old != NULL && GetObjectType(old) == OBJ_BITMAP);
    say("in two at once: %d", SelectObject(other, bmp) != NULL);
    say("back: %d", SelectObject(dc, old) == bmp);
    say("now: %d", SelectObject(other, bmp) == old);
    HRGN r = CreateRectRgn(0, 0, 5, 5), none = CreateRectRgn(0, 0, 0, 0);
    say("regions: %d %d", (int)(INT_PTR)SelectObject(dc, r), (int)(INT_PTR)SelectObject(dc, none));
    say_e("nothing", SelectObject(dc, NULL));
    say_e("no dc", SelectObject(NULL, b));
    say_e("wrong", SelectObject(dc, (HGDIOBJ)0x12345678));
    say_e("palette", SelectObject(dc, GetStockObject(DEFAULT_PALETTE)));
    DeleteDC(dc), DeleteDC(other), DeleteObject(b), DeleteObject(bmp), DeleteObject(r), DeleteObject(none);
}
T(GetStockObject) {
    for (int i = -1; i < 21; i++) {
        HGDIOBJ h = GetStockObject(i);
        say("%d: %d", i, h ? GetObjectType(h) : 0);
    }
    LOGBRUSH b;
    for (int i = 0; i < 6; i++) GetObjectW(GetStockObject(i), sizeof b, &b), say("%u %lx %Id", b.lbStyle, b.lbColor, b.lbHatch);
    LOGPEN p;
    for (int i = 6; i < 9; i++) GetObjectW(GetStockObject(i), sizeof p, &p), say("%u %ld %lx", p.lopnStyle, p.lopnWidth.x, p.lopnColor);
    LOGFONTW f;
    for (int i = 10; i < 18; i++)
        if (GetObjectW(GetStockObject(i), sizeof f, &f)) say("%d: %ld %ld %S", i, f.lfHeight, f.lfWeight, f.lfFaceName);
}
T(GetObjectW) {
    LOGFONTW f = {-20, 0, 0, 0, 700, 1, 0, 0, 0, 0, 0, 0, 0, L"Arial"}, g;
    HFONT h = CreateFontIndirectW(&f);
    say("%d", GetObjectW(h, sizeof g, &g));
    say("%ld %ld %d %S", g.lfHeight, g.lfWeight, g.lfItalic, g.lfFaceName);
    say("%d %d", GetObjectW(h, 0, NULL), GetObjectW(h, 10, &g));
    BITMAP b;
    HBITMAP bmp = CreateBitmap(17, 5, 1, 8, NULL);
    say("%d", GetObjectW(bmp, sizeof b, &b));
    say("%ld %ld %ld %ld %d %d %d", b.bmType, b.bmWidth, b.bmHeight, b.bmWidthBytes, b.bmPlanes, b.bmBitsPixel, b.bmBits == NULL);
    say("short: %d", GetObjectW(bmp, sizeof b - 1, &b));
    say_e("nothing", GetObjectW(NULL, sizeof b, &b));
    say_e("wrong", GetObjectW((HGDIOBJ)0x12345678, sizeof b, &b));
    HDC dc = CreateCompatibleDC(NULL);
    say_e("a dc", GetObjectW(dc, sizeof b, &b));
    struct pic p = pic(9, 4, 24);
    DIBSECTION d;
    say("%d", GetObjectW(p.bmp, sizeof d, &d));
    say("%ld %ld %ld %d", d.dsBm.bmWidthBytes, d.dsBm.bmHeight, d.dsBmih.biHeight, d.dsBm.bmBits == p.at);
    say("%lu %lu %lu %d %lx %Iu", d.dsBmih.biSize, d.dsBmih.biSizeImage, d.dsBmih.biCompression, d.dsBmih.biBitCount, d.dsBitfields[0], (size_t)d.dsOffset);
    end(&p), DeleteObject(h), DeleteObject(bmp), DeleteDC(dc);
}
T(GetObjectA) {
    LOGFONTA f = {24, 7, 0, 0, 400, 0, 1, 0, 0, 0, 0, 0, 0x31, "Courier New"}, g;
    HFONT h = CreateFontIndirectA(&f);
    say("%d", GetObjectA(h, sizeof g, &g));
    say("%ld %ld %d %d %s", g.lfHeight, g.lfWidth, g.lfUnderline, g.lfPitchAndFamily, g.lfFaceName);
    say("%d", GetObjectA(h, 0, NULL));
    HBRUSH b = CreateHatchBrush(HS_CROSS, RGB(9, 8, 7));
    LOGBRUSH l;
    say("%d", GetObjectA(b, sizeof l, &l));
    say("%u %lx %Id", l.lbStyle, l.lbColor, l.lbHatch);
    say_e("nothing", GetObjectA(NULL, sizeof l, &l));
    DeleteObject(h), DeleteObject(b);
}
T(GetObjectType) {
    HDC dc = CreateCompatibleDC(NULL);
    HRGN r = CreateRectRgn(0, 0, 1, 1);
    HBITMAP b = CreateBitmap(1, 1, 1, 1, NULL);
    HPEN pen = CreatePen(PS_DOT, 1, 0);
    LOGBRUSH l = {BS_SOLID, 1};
    HPEN wide = ExtCreatePen(PS_GEOMETRIC, 4, &l, 0, NULL);
    say("%lu %lu %lu %lu %lu", GetObjectType(dc), GetObjectType(r), GetObjectType(b), GetObjectType(pen), GetObjectType(wide));
    say_e("nothing", GetObjectType(NULL));
    say_e("wrong", GetObjectType((HGDIOBJ)0x12345678));
    DeleteObject(wide);
    say_e("gone", GetObjectType(wide));
    DeleteDC(dc), DeleteObject(r), DeleteObject(b), DeleteObject(pen);
}
T(GetCurrentObject) {
    HDC dc = CreateCompatibleDC(NULL);
    HBRUSH b = CreateSolidBrush(3);
    SelectObject(dc, b);
    say("%d %d", GetCurrentObject(dc, OBJ_BRUSH) == b, GetCurrentObject(dc, OBJ_PEN) == GetStockObject(BLACK_PEN));
    say("%d %d", GetCurrentObject(dc, OBJ_FONT) == GetStockObject(SYSTEM_FONT), GetCurrentObject(dc, OBJ_PAL) == GetStockObject(DEFAULT_PALETTE));
    BITMAP i;
    say("%d", GetObjectW(GetCurrentObject(dc, OBJ_BITMAP), sizeof i, &i));
    say("%ld %ld %d", i.bmWidth, i.bmHeight, i.bmBitsPixel);
    say("%d %d", GetCurrentObject(dc, OBJ_REGION) == NULL, GetCurrentObject(dc, 77) == NULL);
    say_e("no dc", GetCurrentObject(NULL, OBJ_PEN));
    DeleteDC(dc), DeleteObject(b);
}
T(CreateSolidBrush) {
    struct pic p = pic(4, 2, 32);
    HBRUSH b = CreateSolidBrush(RGB(10, 20, 30));
    RECT r = {1, 0, 3, 2};
    LOGBRUSH l;
    say("%d %d", FillRect(p.dc, &r, b), GetObjectW(b, sizeof l, &l));
    say("%u %lx", l.lbStyle, l.lbColor);
    show("filled", &p);
    end(&p), DeleteObject(b);
}
T(CreateBrushIndirect) {
    LOGBRUSH l = {BS_SOLID, RGB(1, 2, 3), 9}, g;
    HBRUSH b = CreateBrushIndirect(&l);
    GetObjectW(b, sizeof g, &g), say("%u %lx", g.lbStyle, g.lbColor);
    DeleteObject(b);
    struct pic p = pic(16, 10, 32);
    SetBkColor(p.dc, RGB(0, 0, 255));
    for (int i = 0; i < 6; i++) {
        LOGBRUSH h = {BS_HATCHED, RGB(255, 0, 0), (ULONG_PTR)i};
        b = CreateBrushIndirect(&h);
        RECT r = {0, 0, 16, 10};
        FillRect(p.dc, &r, b);
        show("hatch", &p);
        DeleteObject(b);
    }
    l.lbStyle = BS_NULL, b = CreateBrushIndirect(&l);
    GetObjectW(b, sizeof g, &g), say("%u", g.lbStyle);
    l.lbStyle = 77;
    say_e("wrong", CreateBrushIndirect(&l));
    end(&p);
}
T(CreatePen) {
    LOGPEN l;
    int all[][2] = {{PS_SOLID, 0}, {PS_SOLID, 5}, {PS_DASH, 1}, {PS_DASH, 4}, {PS_NULL, 3}, {PS_INSIDEFRAME, 3}, {PS_DASHDOTDOT, 0}, {77, 1}};
    for (int i = 0; i < 8; i++) {
        HPEN p = CreatePen(all[i][0], all[i][1], RGB(1, 2, 3));
        memset(&l, 0xcc, sizeof l);
        say("%d: %d", all[i][0], GetObjectW(p, sizeof l, &l));
        say("%u %ld %ld %lx", l.lopnStyle, l.lopnWidth.x, l.lopnWidth.y, l.lopnColor);
        DeleteObject(p);
    }
    struct pic p = pic(40, 6, 32);
    for (int i = 0; i < 6; i++) {
        HPEN n = CreatePen(i, 1, RGB(200, 0, 0)), old = (HPEN)SelectObject(p.dc, n);
        MoveToEx(p.dc, 0, i, NULL), LineTo(p.dc, 40, i);
        SelectObject(p.dc, old), DeleteObject(n);
    }
    show("styles", &p);
    end(&p);
}
T(CreatePenIndirect) {
    LOGPEN l = {PS_SOLID, {2, 7}, RGB(4, 5, 6)}, g;
    HPEN p = CreatePenIndirect(&l);
    say("%d", GetObjectW(p, sizeof g, &g));
    say("%u %ld %ld %lx", g.lopnStyle, g.lopnWidth.x, g.lopnWidth.y, g.lopnColor);
    l.lopnWidth.x = -3, l.lopnStyle = PS_NULL;
    HPEN q = CreatePenIndirect(&l);
    say("%d", GetObjectW(q, sizeof g, &g));
    say("%u %ld", g.lopnStyle, g.lopnWidth.x);
    DeleteObject(p), DeleteObject(q);
}
T(ExtCreatePen) {
    LOGBRUSH b = {BS_SOLID, RGB(0, 128, 0)};
    HPEN g = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_FLAT | PS_JOIN_MITER, 3, &b, 0, NULL);
    EXTLOGPEN l;
    say("%d", GetObjectW(g, 0, NULL) > 0);
    GetObjectW(g, sizeof l, &l);
    say("%lx %lu %u %lx %lu", l.elpPenStyle, l.elpWidth, l.elpBrushStyle, l.elpColor, l.elpNumEntries);
    struct pic p = pic(12, 9, 32);
    SelectObject(p.dc, g);
    POINT t[] = {{2, 7}, {2, 2}, {10, 2}};
    Polyline(p.dc, t, 3);
    show("corner", &p);
    DWORD own[] = {3, 1, 1, 1};
    HPEN u = ExtCreatePen(PS_COSMETIC | PS_USERSTYLE, 1, &b, 4, own);
    SelectObject(p.dc, u);
    PatBlt(p.dc, 0, 0, 12, 9, WHITENESS);
    MoveToEx(p.dc, 0, 1, NULL), LineTo(p.dc, 12, 1);
    show("own style", &p);
    say_e("wide cosmetic", ExtCreatePen(PS_COSMETIC, 4, &b, 0, NULL));
    say_e("no list", ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 1, &b, 0, NULL));
    say_e("alternate", ExtCreatePen(PS_COSMETIC | PS_ALTERNATE, 1, &b, 0, NULL));
    end(&p), DeleteObject(g), DeleteObject(u);
}
T(CreatePatternBrush) {
    WORD bits[] = {0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01};
    HBITMAP m = CreateBitmap(8, 8, 1, 1, bits);
    HBRUSH b = CreatePatternBrush(m);
    LOGBRUSH l;
    say("%d", GetObjectW(b, sizeof l, &l));
    say("%d", l.lbStyle);
    struct pic p = pic(12, 10, 32);
    SetTextColor(p.dc, RGB(255, 0, 0)), SetBkColor(p.dc, RGB(0, 255, 0));
    DeleteObject(m);
    RECT r = {1, 1, 12, 9};
    FillRect(p.dc, &r, b);
    show("diagonal", &p);
    struct pic q = sample(5, 3, 32);
    HBRUSH c = CreatePatternBrush(q.bmp);
    SetBrushOrgEx(p.dc, 2, 1, NULL);
    FillRect(p.dc, &r, c);
    show("colours", &p);
    say("no bitmap: %d", CreatePatternBrush(NULL) != NULL);
    end(&p), end(&q), DeleteObject(b), DeleteObject(c);
}
T(UnrealizeObject) {
    HBRUSH b = CreateSolidBrush(1);
    say("%d %d", UnrealizeObject(b), UnrealizeObject(GetStockObject(DEFAULT_PALETTE)));
    say("%d", UnrealizeObject(NULL));
    HPALETTE p = CreateHalftonePalette(NULL);
    say("%d", UnrealizeObject(p));
    DeleteObject(b), DeleteObject(p);
}
T(SetDCBrushColor) {
    struct pic p = pic(3, 2, 32);
    say("%lx", SetDCBrushColor(p.dc, RGB(1, 2, 3)));
    say("%lx", SetDCBrushColor(p.dc, RGB(4, 5, 6)));
    say("%lx", GetDCBrushColor(p.dc));
    SelectObject(p.dc, GetStockObject(DC_BRUSH));
    PatBlt(p.dc, 1, 0, 1, 2, PATCOPY);
    show("filled", &p);
    say("%lx", SetDCBrushColor(NULL, 1));
    end(&p);
}
T(SetDCPenColor) {
    struct pic p = pic(4, 3, 32);
    say("%lx", SetDCPenColor(p.dc, RGB(1, 2, 3)));
    say("%lx", SetDCPenColor(p.dc, RGB(4, 5, 6)));
    say("%lx", GetDCPenColor(p.dc));
    SelectObject(p.dc, GetStockObject(DC_PEN));
    MoveToEx(p.dc, 0, 1, NULL), LineTo(p.dc, 3, 1);
    show("line", &p);
    say("%lx", SetDCPenColor(NULL, 1));
    end(&p);
}
