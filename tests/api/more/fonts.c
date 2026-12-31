// libs: gdi32 user32 usp10
#include "font.h"
#include "base/wide.h"
#include <usp10.h>

static HFONT made(int height) {
    return CreateFontA(-height, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, OUT_TT_ONLY_PRECIS, 0, NONANTIALIASED_QUALITY, 0, "Pd Test");
}
T(AddFontResourceExW) {
    WCHAR path[MAX_PATH], face[40] = L"";
    DWORD n;
    GetFullPathNameW(L"pd-font.ttf", MAX_PATH, path, NULL);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD size = font_bytes();
    WriteFile(h, font, size, &n, NULL);
    CloseHandle(h);
    HDC d = CreateCompatibleDC(NULL);
    HFONT f = made(20);
    SelectObject(d, f);
    GetTextFaceW(d, 40, face);
    say("before %d", !wcscmp(face, L"Pd Test"));
    say("fonts in it %d", AddFontResourceExW(path, FR_PRIVATE, NULL));
    HFONT g = made(20);
    SelectObject(d, g);
    n = GetTextFaceW(d, 40, face);
    say("%lu", n), say_w("face", face);
    TEXTMETRICW t;
    GetTextMetricsW(d, &t);
    say("height %ld, over the line %ld, first %x, last %x", t.tmHeight, t.tmAscent, t.tmFirstChar, t.tmLastChar);
    SelectObject(d, GetStockObject(SYSTEM_FONT));
    DeleteObject(f), DeleteObject(g);
    say("a second time %d", AddFontResourceExW(path, FR_PRIVATE, NULL));
    say("removed %d", RemoveFontResourceExW(path, FR_PRIVATE, NULL));
    say("removed %d", RemoveFontResourceExW(path, FR_PRIVATE, NULL));
    say("removed %d", RemoveFontResourceExW(path, FR_PRIVATE, NULL));
    say("deleted %d", DeleteFileW(path));
    say("no file %d", AddFontResourceExW(path, FR_PRIVATE, NULL));
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, "no font at all", 14, &n, NULL);
    CloseHandle(h);
    say("no font %d", AddFontResourceExW(path, FR_PRIVATE, NULL));
    say("unknown flag %d", AddFontResourceExW(path, 0x4000, NULL));
    DeleteFileW(path);
    DeleteDC(d);
}
T(GetCharWidthA) {
    DWORD n = 0;
    HANDLE own = AddFontMemResourceEx(font, font_bytes(), NULL, &n);
    HDC d = CreateCompatibleDC(NULL);
    HFONT f = made(1000);
    HGDIOBJ old = SelectObject(d, f);
    int w[4] = {0};
    BOOL ok = GetCharWidthA(d, 'A', 'D', w);
    say("%d: %d %d %d %d", ok, w[0], w[1], w[2], w[3]);
    ok = GetCharWidthA(d, ' ', ' ', w);
    say("blank %d: %d", ok, w[0]);
    HFONT g = made(100);
    SelectObject(d, g);
    GetCharWidthA(d, 'A', 'C', w);
    say("ten times smaller %d %d %d", w[0], w[1], w[2]);
    say_e("last before first", GetCharWidthA(d, 'C', 'A', w));
    say_e("no device", GetCharWidthA(NULL, 'A', 'C', w));
    SelectObject(d, old);
    DeleteObject(f), DeleteObject(g), DeleteDC(d);
    RemoveFontMemResourceEx(own);
}
T(GetKerningPairsW) {
    DWORD n = 0;
    HANDLE own = AddFontMemResourceEx(font, font_bytes(), NULL, &n);
    HDC d = CreateCompatibleDC(NULL);
    HFONT f = made(1000);
    HGDIOBJ old = SelectObject(d, f);
    KERNINGPAIR k[4] = {0};
    say("how many %lu", GetKerningPairsW(d, 0, NULL));
    n = GetKerningPairsW(d, 4, k);
    say("%lu", n);
    for (DWORD i = 0; i < n; i++) say("%c%c %d", k[i].wFirst, k[i].wSecond, k[i].iKernAmount);
    memset(k, 0, sizeof k);
    n = GetKerningPairsW(d, 1, k);
    say("room for one: %lu, %c%c", n, k[0].wFirst, k[0].wSecond);
    SelectObject(d, GetStockObject(SYSTEM_FONT));
    say("a font without any %lu", GetKerningPairsW(d, 0, NULL));
    SetLastError(0);
    n = GetKerningPairsW(NULL, 4, k);
    say("no device %lu, error %lu", n, GetLastError());
    SelectObject(d, old);
    DeleteObject(f), DeleteDC(d);
    RemoveFontMemResourceEx(own);
}
static void parts(const char *what, const WCHAR *s, SCRIPT_STATE *state) {
    SCRIPT_ITEM i[16];
    SCRIPT_CONTROL c = {0};
    int n = 0;
    HRESULT r = ScriptItemize(s, (int)wcslen(s), 16, &c, state, i, &n);
    say("%s: %lx, %d parts, end at %d", what, r, n, r ? 0 : i[n].iCharPos);
    for (int k = 0; !r && k < n; k++) say("  from %d, right to left %d, level %d, same kind as the first %d", i[k].iCharPos, i[k].a.fRTL, i[k].a.s.uBidiLevel, i[k].a.eScript == i[0].a.eScript);
}
T(ScriptItemize) {
    SCRIPT_STATE left = {0}, right = {1};
    SCRIPT_ITEM i[4];
    int n;
    parts("latin", L"hello world", NULL);
    parts("numbers", L"abc 123", &left);
    parts("hebrew inside", L"ab \x05d0\x05d1 cd", &left);
    parts("the same from the right", L"ab \x05d0\x05d1 cd", &right);
    parts("a tab", L"a\tb", &left);
    parts("thai", L"a\x0e01\x0e02", &left);
    say("little room %lx", ScriptItemize(L"ab \x05d0\x05d1 cd", 8, 2, NULL, NULL, i, &n));
    say("room for one %lx", ScriptItemize(L"ab", 2, 1, NULL, NULL, i, &n));
    say("no letters %lx", ScriptItemize(L"ab", 0, 4, NULL, NULL, i, &n));
    say("NULL %lx", ScriptItemize(NULL, 2, 4, NULL, NULL, i, &n));
}
