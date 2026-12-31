// libs: user32
#include "ui.h"

T(CharNextW) {
    const wchar_t *t = L"a\x00e4\xd83d\xde00";
    say("%d %d", (int)(CharNextW(t) - t), (int)(CharNextW(t + 2) - t));
    say("end stays %d", CharNextW(t + 4) == t + 4);
}
T(CharNextA) {
    const char *t = "ab\xe4";
    say("%d %d %d", (int)(CharNextA(t) - t), (int)(CharNextA(t + 2) - t), (int)(CharNextA(t + 3) - t));
}
T(CharPrevW) {
    const wchar_t *t = L"abc";
    say("%d %d", (int)(CharPrevW(t, t + 3) - t), (int)(CharPrevW(t, t) - t));
}
T(CharUpperW) {
    wchar_t t[] = L"aB\x00e4\x00df\x0131z1";
    say("same place %d", CharUpperW(t) == t);
    say_bytes("text", t, sizeof t);
    say("one %x %x", (int)(size_t)CharUpperW((LPWSTR)L'q'), (int)(size_t)CharUpperW((LPWSTR)0xe9));
}
T(CharLowerW) {
    wchar_t t[] = L"ABC\x00c4\x0130 X";
    say("same place %d", CharLowerW(t) == t);
    say_bytes("text", t, sizeof t);
    say("one %x %x", (int)(size_t)CharLowerW((LPWSTR)L'Q'), (int)(size_t)CharLowerW((LPWSTR)0xc9));
}
T(CharUpperBuffW) {
    wchar_t t[] = L"hello\0world";
    say("%lu", CharUpperBuffW(t, 8));
    say_bytes("text", t, sizeof t);
}
T(CharLowerBuffW) {
    wchar_t t[] = L"HELLO WORLD";
    say("%lu", CharLowerBuffW(t, 5));
    say("%ls", t);
    say("nothing %lu", CharLowerBuffW(t, 0));
}
T(wsprintfW) {
    wchar_t t[1100];
    say("%d", wsprintfW(t, L"%s|%d|%5u|%-5x|%05X|%c|%%", L"text", -7, 42, 255, 0xabc, L'z'));
    say("%ls", t);
    say("%d", wsprintfW(t, L"%hs|%S|%lu|%li|%#x|%.3s|%p", "narrow", "big", 4000000000u, -1L, 31, L"abcdef", (void *)0x1234));
    say("%.60ls", t);
    say("%d", wsprintfW(t, L"%I64d %I64u %s", -5000000000ll, 5000000000ull, L"end"));
    say("%ls", t);
    static wchar_t big[2000];
    for (int i = 0; i < 1999; i++) big[i] = L'x';
    say("cut to %d", wsprintfW(t, L"%s", big));
    say("not known %d", wsprintfW(t, L"%q %f", 1));
    say("%ls", t);
}
T(wsprintfA) {
    char t[1100];
    say("%d", wsprintfA(t, "%s|%d|%5u|%-5x|%05X|%c|%%", "text", -7, 42, 255, 0xabc, 'z'));
    say("%s", t);
    say("%d", wsprintfA(t, "%ls|%S|%i|%08lx|%#X|%.2s|%hd", L"wide", L"big", 12, 0xbeefL, 31, "abcdef", 0x12345));
    say("%s", t);
    say("%d", wsprintfA(t, "%I64x %s", 0x123456789abcull, "end"));
    say("%s", t);
}
T(OemToCharBuffA) {
    char t[6];
    say("%d", OemToCharBuffA("a\x84\x94\xe1\xc4z", t, 6));
    say_bytes("text", t, 6);
}
T(CharToOemBuffA) {
    char t[6];
    say("%d", CharToOemBuffA("a\xe4\xf6\xdf\x80z", t, 6));
    say_bytes("text", t, 6);
}

static void strings(void) {
    static wchar_t b[200];
    static const wchar_t *texts[16] = {L"first", L"", L"third \x00e4\x20ac", L"a longer text"};
    DWORD n = 0;
    for (int i = 0; i < 16; i++) {
        const wchar_t *t = texts[i] ? texts[i] : L"";
        b[n++] = (wchar_t)wcslen(t);
        memcpy(b + n, t, 2 * wcslen(t));
        n += (DWORD)wcslen(t);
    }
    struct resource r = {(LPCWSTR)RT_STRING, 2, b, n * 2};
    add_resources(&r, 1);
}
T(LoadStringW) {
    strings();
    wchar_t t[40] = L"";
    say("%d", LoadStringW(NULL, 16, t, 40));
    say("%ls", t);
    say("%d", LoadStringW(GetModuleHandleW(NULL), 18, t, 40));
    say_bytes("text", t, 20);
    say("cut %d", LoadStringW(NULL, 19, t, 6));
    say("%ls", t);
    say_e("empty", LoadStringW(NULL, 17, t, 40));
    say_e("no such", LoadStringW(NULL, 100, t, 40));
    const wchar_t *p = NULL;
    int n = LoadStringW(NULL, 19, (LPWSTR)&p, 0);
    say("in place %d %.*ls", n, n, p ? p : L"");
}
T(LoadStringA) {
    strings();
    char t[40] = "";
    say("%d", LoadStringA(NULL, 16, t, 40));
    say("%s", t);
    say("%d", LoadStringA(NULL, 18, t, 40));
    say_bytes("text", t, 10);
    say("cut %d", LoadStringA(NULL, 19, t, 6));
    say("%s", t);
    say_e("no such", LoadStringA(NULL, 100, t, 40));
}

T(SetRect) {
    RECT r;
    say("%d", SetRect(&r, 1, -2, 30, 40));
    say_rect("is", &r);
}
T(SetRectEmpty) {
    RECT r = {1, 2, 3, 4};
    say("%d", SetRectEmpty(&r));
    say_rect("is", &r);
}
T(CopyRect) {
    RECT a = {1, 2, 3, 4}, b = {0};
    say("%d %d", CopyRect(&b, &a), CopyRect(&b, NULL));
    say_rect("is", &b);
}
T(InflateRect) {
    RECT r = {10, 10, 20, 20};
    say("%d", InflateRect(&r, 3, -2));
    say_rect("is", &r);
    InflateRect(&r, -20, 0);
    say_rect("turned", &r);
}
T(OffsetRect) {
    RECT r = {10, 10, 20, 20};
    say("%d", OffsetRect(&r, -15, 7));
    say_rect("is", &r);
}
T(IntersectRect) {
    RECT a = {0, 0, 10, 10}, b = {5, 6, 20, 20}, c = {10, 0, 20, 10}, r = {9, 9, 9, 9};
    say("%d", IntersectRect(&r, &a, &b));
    say_rect("both", &r);
    say("touching %d", IntersectRect(&r, &a, &c));
    say_rect("none", &r);
}
T(UnionRect) {
    RECT a = {0, 0, 10, 10}, b = {5, 6, 20, 20}, none = {5, 5, 5, 50}, r;
    say("%d", UnionRect(&r, &a, &b));
    say_rect("around", &r);
    say("with an empty one %d", UnionRect(&r, &none, &b));
    say_rect("is", &r);
    say("two empty ones %d", UnionRect(&r, &none, &none));
    say_rect("is", &r);
}
T(IsRectEmpty) {
    RECT a = {0, 0, 10, 10}, b = {5, 5, 5, 9}, c = {9, 0, 1, 10};
    say("%d %d %d", IsRectEmpty(&a), IsRectEmpty(&b), IsRectEmpty(&c));
}
T(EqualRect) {
    RECT a = {0, 0, 10, 10}, b = a, c = {0, 0, 10, 11};
    say("%d %d", EqualRect(&a, &b), EqualRect(&a, &c));
}
T(PtInRect) {
    RECT r = {0, 0, 10, 10}, turned = {10, 10, 0, 0};
    POINT in = {0, 9}, out = {10, 5}, mid = {5, 5};
    say("%d %d %d", PtInRect(&r, in), PtInRect(&r, out), PtInRect(&turned, mid));
}
