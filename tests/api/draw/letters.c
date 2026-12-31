// libs: user32 gdi32
#include "draw.h"

static HFONT font(const WCHAR *name, int high, int weight, int italic) {
    LOGFONTW f = {high, 0, 0, 0, weight, (BYTE)italic, 0, 0, 0, 0, 0, 0, 0};
    wcscpy(f.lfFaceName, name);
    return CreateFontIndirectW(&f);
}
static void size_of(HDC dc, const WCHAR *name, int high, int weight, const WCHAR *text) {
    HFONT h = font(name, high, weight, 0), old = (HFONT)SelectObject(dc, h);
    SIZE s = {0};
    BOOL ok = GetTextExtentPoint32W(dc, text, (int)wcslen(text), &s);
    say("%S %d %d: %d, %ld %ld", name, high, weight, ok, s.cx, s.cy);
    SelectObject(dc, old), DeleteObject(h);
}
T(CreateFontIndirectW) {
    HDC dc = CreateCompatibleDC(NULL);
    const WCHAR *names[] = {L"Arial", L"Times New Roman", L"Courier New", L"Segoe UI", L"Tahoma", L"Verdana", L"MS Shell Dlg", L"no such font", L""};
    WCHAR got[LF_FACESIZE];
    for (int i = 0; i < 9; i++) {
        HFONT h = font(names[i], -16, 400, 0), old = (HFONT)SelectObject(dc, h);
        GetTextFaceW(dc, LF_FACESIZE, got), say("%S becomes %S", names[i], got);
        SelectObject(dc, old), DeleteObject(h);
    }
    say_e("nothing", CreateFontIndirectW(NULL));
    DeleteDC(dc);
}
T(CreateFontIndirectA) {
    HDC dc = CreateCompatibleDC(NULL);
    LOGFONTA f = {-24, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Times New Roman"};
    HFONT h = CreateFontIndirectA(&f), old = (HFONT)SelectObject(dc, h);
    char got[LF_FACESIZE];
    TEXTMETRICA m;
    say("%d", GetTextFaceA(dc, sizeof got, got));
    say("%s %d", got, GetTextMetricsA(dc, &m));
    say("%ld %ld", m.tmHeight, m.tmWeight);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(CreateFontW) {
    HFONT h = CreateFontW(20, 9, 300, 300, 700, TRUE, TRUE, TRUE, DEFAULT_CHARSET, 0, 0, PROOF_QUALITY, FF_ROMAN, L"Georgia and more than thirty one letters");
    LOGFONTW f;
    say("%d", h != NULL);
    h = CreateFontW(20, 9, 300, 310, 700, TRUE, TRUE, TRUE, DEFAULT_CHARSET, 0, 0, PROOF_QUALITY, FF_ROMAN, L"Georgia");
    say("%d", GetObjectW(h, sizeof f, &f));
    say("%ld %ld %ld %ld %ld %S", f.lfHeight, f.lfWidth, f.lfEscapement, f.lfOrientation, f.lfWeight, f.lfFaceName);
    say("%d %d %d %d %d %d", f.lfItalic, f.lfUnderline, f.lfStrikeOut, f.lfCharSet, f.lfQuality, f.lfPitchAndFamily);
    DeleteObject(h);
}
T(CreateFontA) {
    HFONT h = CreateFontA(-12, 0, 0, 0, 400, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, FIXED_PITCH, NULL);
    LOGFONTA f;
    say("%d", GetObjectA(h, sizeof f, &f));
    say("%ld %ld %d '%s'", f.lfHeight, f.lfWeight, f.lfPitchAndFamily, f.lfFaceName);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, h);
    char got[LF_FACESIZE];
    GetTextFaceA(dc, sizeof got, got), say("%s", got);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
static void metrics(HDC dc, const WCHAR *name, int high, int weight, int italic) {
    HFONT h = font(name, high, weight, italic), old = (HFONT)SelectObject(dc, h);
    TEXTMETRICW m;
    say("%S %d: %d", name, high, GetTextMetricsW(dc, &m));
    say("%ld %ld %ld %ld %ld", m.tmHeight, m.tmAscent, m.tmDescent, m.tmInternalLeading, m.tmExternalLeading);
    say("%ld %ld %ld %ld %ld %ld", m.tmAveCharWidth, m.tmMaxCharWidth, m.tmWeight, m.tmOverhang, m.tmDigitizedAspectX, m.tmDigitizedAspectY);
    say("%x %x %x %x %d %x %d", m.tmFirstChar, m.tmLastChar, m.tmDefaultChar, m.tmBreakChar, m.tmItalic, m.tmPitchAndFamily, m.tmCharSet);
    SelectObject(dc, old), DeleteObject(h);
}
T(GetTextMetricsW) {
    HDC dc = CreateCompatibleDC(NULL);
    TEXTMETRICW m;
    say("%d", GetTextMetricsW(dc, &m));
    say("%ld %ld %ld %ld %x", m.tmHeight, m.tmAscent, m.tmAveCharWidth, m.tmWeight, m.tmPitchAndFamily);
    metrics(dc, L"Arial", -13, 400, 0), metrics(dc, L"Arial", 37, 700, 1);
    metrics(dc, L"Segoe UI", -12, 400, 0), metrics(dc, L"Segoe UI", -32, 600, 0);
    metrics(dc, L"Courier New", -13, 400, 0), metrics(dc, L"Consolas", 16, 400, 0);
    metrics(dc, L"Tahoma", -11, 400, 0), metrics(dc, L"Times New Roman", 50, 400, 1);
    say("%d", GetTextMetricsW(NULL, &m));
    DeleteDC(dc);
}
T(GetTextMetricsA) {
    HDC dc = CreateCompatibleDC(NULL);
    HFONT h = font(L"Verdana", -11, 400, 0), old = (HFONT)SelectObject(dc, h);
    TEXTMETRICA m;
    say("%d", GetTextMetricsA(dc, &m));
    say("%ld %ld %ld %ld %ld %ld", m.tmHeight, m.tmAscent, m.tmDescent, m.tmAveCharWidth, m.tmMaxCharWidth, m.tmWeight);
    say("%x %x %x %x %x %d", m.tmFirstChar, m.tmLastChar, m.tmDefaultChar, m.tmBreakChar, m.tmPitchAndFamily, m.tmCharSet);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetOutlineTextMetricsW) {
    HDC dc = CreateCompatibleDC(NULL);
    say("of points: %u", GetOutlineTextMetricsW(dc, 0, NULL));
    HFONT h = font(L"Arial", -48, 400, 0), old = (HFONT)SelectObject(dc, h);
    char room[2000];
    OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)room;
    UINT n = GetOutlineTextMetricsW(dc, 0, NULL);
    say("%u %d", n > sizeof *o, GetOutlineTextMetricsW(dc, sizeof room, o) == n);
    say("%u %u %d %d %ld %ld", o->otmEMSquare, o->otmsCapEmHeight, o->otmAscent, o->otmDescent, o->otmTextMetrics.tmHeight, o->otmTextMetrics.tmAscent);
    say("%u %d %d %d %d", o->otmLineGap, o->otmMacAscent, o->otmMacDescent, o->otmMacLineGap, o->otmsUnderscorePosition);
    say("%d %d %u %ld", o->otmsUnderscoreSize, o->otmItalicAngle, o->otmsStrikeoutSize, o->otmsStrikeoutPosition);
    SHOW_RECT("box", o->otmrcFontBox);
    say("%ld %ld, %ld %ld", o->otmptSubscriptSize.x, o->otmptSubscriptOffset.y, o->otmptSuperscriptSize.y, o->otmptSuperscriptOffset.y);
    say("%S, %S, %S", (WCHAR *)(room + (size_t)o->otmpFamilyName), (WCHAR *)(room + (size_t)o->otmpFaceName), (WCHAR *)(room + (size_t)o->otmpFullName));
    say_bytes("panose", &o->otmPanoseNumber, 10);
    say("%x %u", o->otmfsSelection, o->otmfsType);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetTextFaceW) {
    HDC dc = CreateCompatibleDC(NULL);
    WCHAR got[40];
    say("%d", GetTextFaceW(dc, 40, got));
    say("%S", got);
    say("%d", GetTextFaceW(dc, 0, NULL));
    say("%d", GetTextFaceW(dc, 3, got));
    say("%S", got);
    say("%d", GetTextFaceW(NULL, 40, got));
    DeleteDC(dc);
}
T(GetTextFaceA) {
    HDC dc = CreateCompatibleDC(NULL);
    HFONT h = font(L"Courier New", 16, 400, 0), old = (HFONT)SelectObject(dc, h);
    char got[40];
    say("%d", GetTextFaceA(dc, 40, got));
    say("%s %d", got, GetTextFaceA(dc, 0, NULL));
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetTextExtentPoint32W) {
    HDC dc = CreateCompatibleDC(NULL);
    SIZE s;
    say("%d", GetTextExtentPoint32W(dc, L"System", 6, &s));
    say("%ld %ld", s.cx, s.cy);
    const WCHAR *text = L"The quick brown fox, 0123456789 AVATAR (100%)";
    size_of(dc, L"Arial", -13, 400, text), size_of(dc, L"Arial", -13, 700, text), size_of(dc, L"Arial", 100, 400, text);
    size_of(dc, L"Segoe UI", -12, 400, text), size_of(dc, L"Segoe UI", -16, 400, text), size_of(dc, L"Segoe UI", -27, 700, text);
    size_of(dc, L"Tahoma", -11, 400, text), size_of(dc, L"Verdana", -11, 700, text), size_of(dc, L"Courier New", -13, 400, text);
    size_of(dc, L"Times New Roman", 19, 400, text), size_of(dc, L"Consolas", 16, 400, text), size_of(dc, L"MS Shell Dlg", -11, 400, text);
    size_of(dc, L"Arial", -20, 400, L"\x00c4\x00d6\x20ac \x0416\x03a9 \x2192"), size_of(dc, L"Arial", -20, 400, L"");
    say("%d", GetTextExtentPoint32W(NULL, L"a", 1, &s));
    DeleteDC(dc);
}
T(GetTextExtentPoint32A) {
    HDC dc = CreateCompatibleDC(NULL);
    HFONT h = font(L"Arial", -19, 400, 0), old = (HFONT)SelectObject(dc, h);
    SIZE s;
    say("%d", GetTextExtentPoint32A(dc, "Hello, W\xf6rld", 12, &s));
    say("%ld %ld", s.cx, s.cy);
    SetTextCharacterExtra(dc, 3), GetTextExtentPoint32A(dc, "Hello", 5, &s), say("%ld %ld", s.cx, s.cy);
    int fit, each[5];
    SetTextCharacterExtra(dc, 0);
    say("%d", GetTextExtentExPointA(dc, "Hello", 5, 30, &fit, each, &s));
    say("%d: %d %d, %ld", fit, each[0], each[1], s.cx);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetTextExtentPointW) {
    HDC dc = CreateCompatibleDC(NULL);
    HFONT h = font(L"Times New Roman", -30, 400, 1), old = (HFONT)SelectObject(dc, h);
    SIZE s = {0};
    say("%d", GetTextExtentPointW(dc, L"fjord", 5, &s));
    say("%ld %ld", s.cx, s.cy);
    say("%d", GetTextExtentPointW(dc, L"fjord", 0, &s));
    say("%ld %ld", s.cx, s.cy);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetCharWidthW) {
    HDC dc = CreateCompatibleDC(NULL);
    HFONT h = font(L"Segoe UI", -12, 400, 0), old = (HFONT)SelectObject(dc, h);
    int w[95];
    say("%d", GetCharWidthW(dc, 32, 126, w));
    for (int i = 0; i < 95; i += 19)
        printf("  %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", w[i], w[i + 1], w[i + 2], w[i + 3], w[i + 4], w[i + 5], w[i + 6], w[i + 7], w[i + 8], w[i + 9],
               w[i + 10], w[i + 11], w[i + 12], w[i + 13], w[i + 14], w[i + 15], w[i + 16], w[i + 17], w[i + 18]);
    say("%d", GetCharWidthW(dc, 126, 32, w));
    say("%d", GetCharWidthW(NULL, 32, 126, w));
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetCharABCWidthsW) {
    HDC dc = CreateCompatibleDC(NULL);
    ABC w[5];
    say("of points: %d", GetCharABCWidthsW(dc, 'A', 'E', w));
    HFONT h = font(L"Arial", -100, 400, 0), old = (HFONT)SelectObject(dc, h);
    say("%d", GetCharABCWidthsW(dc, 'f', 'j', w));
    for (int i = 0; i < 5; i++) say("%d %u %d", w[i].abcA, w[i].abcB, w[i].abcC);
    say("%d", GetCharABCWidthsW(dc, ' ', ' ', w));
    say("%d %u %d", w[0].abcA, w[0].abcB, w[0].abcC);
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(GetGlyphOutlineW) {
    HDC dc = CreateCompatibleDC(NULL);
    MAT2 one = {{0, 1}, {0, 0}, {0, 0}, {0, 1}};
    GLYPHMETRICS g;
    say("of points: %d", GetGlyphOutlineW(dc, 'A', GGO_METRICS, &g, 0, NULL, &one) == GDI_ERROR);
    HFONT h = font(L"Arial", -2048, 400, 0), old = (HFONT)SelectObject(dc, h);
    DWORD n = GetGlyphOutlineW(dc, 'L', GGO_NATIVE, &g, 0, NULL, &one);
    say("%lu, %u %u %ld %ld %d %d", n, g.gmBlackBoxX, g.gmBlackBoxY, g.gmptGlyphOrigin.x, g.gmptGlyphOrigin.y, g.gmCellIncX, g.gmCellIncY);
    BYTE room[400];
    say("%lu", GetGlyphOutlineW(dc, 'L', GGO_NATIVE, &g, sizeof room, room, &one));
    say_bytes("outline", room, n);
    say("%lu", GetGlyphOutlineW(dc, ' ', GGO_NATIVE, &g, sizeof room, room, &one));
    HFONT s = font(L"Arial", -20, 400, 0);
    SelectObject(dc, s);
    say("%lu", GetGlyphOutlineW(dc, 'L', GGO_METRICS, &g, 0, NULL, &one));
    say("%u %u %ld %ld %d", g.gmBlackBoxX, g.gmBlackBoxY, g.gmptGlyphOrigin.x, g.gmptGlyphOrigin.y, g.gmCellIncX);
    say("%lu %lu", GetGlyphOutlineW(dc, 'L', GGO_BITMAP, &g, 0, NULL, &one), GetGlyphOutlineW(dc, 'L', GGO_GRAY8_BITMAP, &g, 0, NULL, &one));
    say("%d", GetGlyphOutlineW(dc, 'L', GGO_BITMAP, &g, 3, room, &one) == GDI_ERROR);
    SelectObject(dc, old), DeleteObject(h), DeleteObject(s), DeleteDC(dc);
}
T(GetFontData) {
    HDC dc = CreateCompatibleDC(NULL);
    BYTE b[54];
    say("of points: %d", GetFontData(dc, 0, 0, b, 4) == GDI_ERROR);
    HFONT h = font(L"Arial", -20, 400, 0), old = (HFONT)SelectObject(dc, h);
    say("%d", GetFontData(dc, 0, 0, NULL, 0) > 100000);
    say("%lu", GetFontData(dc, 0, 0, b, 4));
    say_bytes("file", b, 4);
    DWORD head = 'h' | 'e' << 8 | 'a' << 16 | 'd' << 24;
    say("%lu", GetFontData(dc, head, 0, NULL, 0));
    say("%lu", GetFontData(dc, head, 12, b, 8));
    say_bytes("head", b, 8);
    say("%d", GetFontData(dc, 0x78787878, 0, NULL, 0) == GDI_ERROR);
    say("%lu", GetFontData(dc, head, 50, b, 54));
    SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
static int CALLBACK seen(const LOGFONTW *f, const TEXTMETRICW *m, DWORD type, LPARAM p) {
    int *n = (int *)p;
    if (p && f->lfCharSet == ANSI_CHARSET) n[f->lfWeight / 300 - 1] += f->lfItalic ? 10 : 1, n[2] = m->tmHeight, n[3] = type;
    return 7;
}
static int CALLBACK stops(const LOGFONTW *f, const TEXTMETRICW *m, DWORD type, LPARAM p) {
    ++*(int *)p;
    return 0;
}
T(EnumFontFamiliesExW) {
    HDC dc = CreateCompatibleDC(NULL);
    LOGFONTW f = {0};
    f.lfCharSet = DEFAULT_CHARSET;
    say("all: %d", EnumFontFamiliesExW(dc, &f, seen, 0, 0));
    int n = 0, all[4] = {0};
    say("stopped: %d", EnumFontFamiliesExW(dc, &f, stops, (LPARAM)&n, 0));
    say("%d", n);
    wcscpy(f.lfFaceName, L"Courier New");
    say("one: %d", EnumFontFamiliesExW(dc, &f, seen, (LPARAM)all, 0));
    say("plain %d, bold %d, %d high, type %d", all[0], all[1], all[2], all[3]);
    memset(all, 0, sizeof all), f.lfCharSet = ANSI_CHARSET, wcscpy(f.lfFaceName, L"Arial");
    say("one: %d", EnumFontFamiliesExW(dc, &f, seen, (LPARAM)all, 0));
    say("plain %d, bold %d, %d high, type %d", all[0], all[1], all[2], all[3]);
    wcscpy(f.lfFaceName, L"no such font");
    say("none: %d", EnumFontFamiliesExW(dc, &f, stops, (LPARAM)&n, 0));
    DeleteDC(dc);
}
T(AddFontMemResourceEx) {
    HDC dc = CreateCompatibleDC(NULL);
    HFONT h = font(L"Webdings", -20, 400, 0), old = (HFONT)SelectObject(dc, h);
    DWORD n = GetFontData(dc, 0, 0, NULL, 0), count = 0;
    BYTE *b = malloc(n);
    GetFontData(dc, 0, 0, b, n);
    HANDLE f = AddFontMemResourceEx(b, n, NULL, &count);
    say("%d %lu", f != NULL, count);
    say("%d", RemoveFontMemResourceEx(f));
    count = 7;
    say("no font: %d", AddFontMemResourceEx("abcdefgh", 8, NULL, &count) != NULL);
    say("nothing: %d", AddFontMemResourceEx(b, 0, NULL, &count) != NULL);
    free(b), SelectObject(dc, old), DeleteObject(h), DeleteDC(dc);
}
T(RemoveFontMemResourceEx) {
    say("%d", RemoveFontMemResourceEx(NULL));
    say("%d", RemoveFontMemResourceEx((HANDLE)0x12345678));
}
static int inked(const struct pic *p, int from, int to) {
    int n = 0;
    for (int y = 0; y < p->cy; y++)
        for (int x = from; x < to; x++) n += dot(p, x, y) != 0xffffffff;
    return n;
}
T(TextOutW) {
    struct pic p = pic(120, 40, 32);
    HFONT h = font(L"Arial", -24, 400, 0), old = (HFONT)SelectObject(p.dc, h);
    SetBkMode(p.dc, TRANSPARENT);
    say("%d", TextOutW(p.dc, 10, 5, L"HIL", 3));
    say("%d %d %d", inked(&p, 0, 9) == 0, inked(&p, 10, 60) > 60, inked(&p, 70, 120) == 0);
    PatBlt(p.dc, 0, 0, 120, 40, WHITENESS);
    SetTextAlign(p.dc, TA_RIGHT), TextOutW(p.dc, 110, 5, L"HIL", 3);
    say("%d %d", inked(&p, 0, 60) == 0, inked(&p, 60, 110) > 60);
    PatBlt(p.dc, 0, 0, 120, 40, WHITENESS);
    SetTextAlign(p.dc, TA_UPDATECP), MoveToEx(p.dc, 5, 5, NULL), TextOutW(p.dc, 99, 99, L"HIL", 3);
    POINT o;
    GetCurrentPositionEx(p.dc, &o), say("%ld %ld", o.x, o.y);
    SetTextAlign(p.dc, 0), SetBkMode(p.dc, OPAQUE), SetBkColor(p.dc, RGB(255, 0, 0));
    PatBlt(p.dc, 0, 0, 120, 40, WHITENESS), TextOutW(p.dc, 3, 3, L" ", 1);
    around("behind a space", &p);
    say("%d", TextOutW(p.dc, 3, 3, L"", 0));
    say_e("no dc", TextOutW(NULL, 3, 3, L"a", 1));
    SelectObject(p.dc, old), DeleteObject(h), end(&p);
}
T(TextOutA) {
    struct pic p = pic(100, 30, 32);
    SetBkColor(p.dc, RGB(0, 255, 0));
    say("%d", TextOutA(p.dc, 2, 2, "abc", 3));
    around("System", &p);
    SetBkMode(p.dc, TRANSPARENT), PatBlt(p.dc, 0, 0, 100, 30, WHITENESS), TextOutA(p.dc, 2, 2, "iHX", 3);
    show("letters of points", &p);
    end(&p);
}
T(ExtTextOutW) {
    struct pic p = pic(60, 24, 32);
    RECT r = {5, 4, 50, 20};
    SetBkColor(p.dc, RGB(0, 0, 255));
    say("%d", ExtTextOutW(p.dc, 0, 0, ETO_OPAQUE, &r, NULL, 0, NULL));
    around("filled", &p);
    PatBlt(p.dc, 0, 0, 60, 24, WHITENESS), SetBkMode(p.dc, TRANSPARENT);
    RECT c = {8, 0, 12, 24};
    say("%d", ExtTextOutW(p.dc, 0, 0, ETO_CLIPPED, &c, L"MMMM", 4, NULL));
    say("%d %d %d", inked(&p, 0, 8), inked(&p, 8, 12) > 0, inked(&p, 12, 60));
    PatBlt(p.dc, 0, 0, 60, 24, WHITENESS);
    int wide[] = {30, 20, 5};
    ExtTextOutW(p.dc, 0, 0, 0, NULL, L"iii", 3, wide);
    show("own widths", &p);
    say_e("no dc", ExtTextOutW(NULL, 0, 0, 0, NULL, L"a", 1, NULL));
    end(&p);
}
