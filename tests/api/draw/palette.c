// libs: user32 gdi32
#include "draw.h"

static HPALETTE three(void) {
    struct {
        WORD v, n;
        PALETTEENTRY e[3];
    } l = {0x300, 3, {{1, 2, 3, 0}, {40, 50, 60, PC_RESERVED}, {255, 0, 0, 0}}};
    return CreatePalette((LOGPALETTE *)&l);
}
T(CreatePalette) {
    HPALETTE p = three();
    WORD n = 0;
    say("%lu %d", GetObjectType(p), GetObjectW(p, sizeof n, &n));
    say("%u", n);
    say("%u %u", GetNearestPaletteIndex(p, RGB(250, 0, 0)), GetNearestPaletteIndex(p, RGB(30, 40, 50)));
    say("%d", ResizePalette(p, 5));
    GetObjectW(p, sizeof n, &n), say("%u", n);
    LOGPALETTE none = {0x300, 0};
    say_e("empty", CreatePalette(&none));
    DeleteObject(p);
}
T(GetPaletteEntries) {
    HPALETTE p = three();
    PALETTEENTRY e[8];
    memset(e, 0xcc, sizeof e);
    say("%u", GetPaletteEntries(p, 0, 0, NULL));
    say("%u", GetPaletteEntries(p, 1, 8, e));
    say_bytes("got", e, 12);
    say("%u %u", GetPaletteEntries(p, 3, 1, e), GetPaletteEntries(p, 0, 2, NULL));
    PALETTEENTRY one = {7, 8, 9, 0};
    say("%u", SetPaletteEntries(p, 1, 1, &one));
    GetPaletteEntries(p, 1, 1, e), say_bytes("set", e, 4);
    say("%u", GetPaletteEntries((HPALETTE)GetStockObject(DEFAULT_PALETTE), 0, 8, e));
    say_bytes("stock", e, 32);
    say("%u", GetPaletteEntries((HPALETTE)GetStockObject(DEFAULT_PALETTE), 0, 0, NULL));
    say_e("nothing", GetPaletteEntries(NULL, 0, 1, e));
    DeleteObject(p);
}
T(GetSystemPaletteEntries) {
    HDC dc = GetDC(NULL);
    PALETTEENTRY e[256];
    say("%u", GetSystemPaletteEntries(dc, 0, 0, NULL));
    say("%u", GetSystemPaletteEntries(dc, 0, 256, e));
    say("%u", GetSystemPaletteUse(dc));
    say("%u", GetSystemPaletteEntries(NULL, 0, 256, e));
    ReleaseDC(NULL, dc);
}
T(SelectPalette) {
    HDC dc = CreateCompatibleDC(NULL);
    HPALETTE p = three(), old = SelectPalette(dc, p, FALSE);
    say("%d %d", old == GetStockObject(DEFAULT_PALETTE), GetCurrentObject(dc, OBJ_PAL) == p);
    struct pic q = pic(3, 1, 32);
    SelectPalette(q.dc, p, FALSE);
    SetPixel(q.dc, 0, 0, PALETTEINDEX(1)), SetPixel(q.dc, 1, 0, PALETTEINDEX(2)), SetPixel(q.dc, 2, 0, PALETTERGB(1, 2, 3));
    show("by number", &q);
    say("%d", SelectPalette(dc, old, TRUE) == p);
    say_e("no dc", SelectPalette(NULL, p, FALSE));
    say_e("no palette", SelectPalette(dc, NULL, FALSE));
    SelectPalette(q.dc, old, FALSE);
    end(&q), DeleteDC(dc), DeleteObject(p);
}
T(RealizePalette) {
    HDC dc = CreateCompatibleDC(NULL), screen = GetDC(NULL);
    HPALETTE p = three();
    say("%u", RealizePalette(dc));
    SelectPalette(dc, p, FALSE);
    say("%u", RealizePalette(dc));
    SelectPalette(screen, p, FALSE);
    say("%u", RealizePalette(screen));
    say_e("no dc", RealizePalette(NULL) != GDI_ERROR);
    DeleteDC(dc), ReleaseDC(NULL, screen), DeleteObject(p);
}
T(CreateHalftonePalette) {
    HDC dc = GetDC(NULL);
    HPALETTE p = CreateHalftonePalette(dc), q = CreateHalftonePalette(NULL);
    PALETTEENTRY e[256], f[256];
    UINT n = GetPaletteEntries(p, 0, 256, e);
    say("%u %u", n, GetPaletteEntries(q, 0, 256, f));
    for (UINT i = 0; i < n; i += 8) say_bytes("colours", e + i, 32);
    DeleteObject(p), DeleteObject(q), ReleaseDC(NULL, dc);
}
