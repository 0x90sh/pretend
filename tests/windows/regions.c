#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "user32")
#pragma comment(lib, "gdi32")

static void show(const char *what, HRGN r) {
    RECT b = {9, 9, 9, 9};
    int kind = GetRgnBox(r, &b);
    static char buf[4096];
    DWORD n = GetRegionData(r, sizeof buf, (RGNDATA *)buf);
    RGNDATA *d = (RGNDATA *)buf;
    printf("%s: kind %d box %ld,%ld,%ld,%ld, %lu parts", what, kind, b.left, b.top, b.right, b.bottom, n ? d->rdh.nCount : 0);
    for (DWORD i = 0; n && i < d->rdh.nCount; i++) {
        RECT *x = (RECT *)d->Buffer + i;
        printf(" [%ld %ld %ld %ld]", x->left, x->top, x->right, x->bottom);
    }
    printf("\n");
}

static void clip(const char *what, HDC dc, int result) {
    RECT b = {9, 9, 9, 9};
    int kind = GetClipBox(dc, &b);
    printf("%s: %d, kind %d box %ld,%ld,%ld,%ld\n", what, result, kind, b.left, b.top, b.right, b.bottom);
}

int main(void) {
    HRGN a = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(10, 0, 20, 10), c = CreateRectRgn(5, 5, 8, 30), e = CreateRectRgn(0, 0, 0, 0);
    printf("made %d %d %d %d, type %lu\n", !!a, !!b, !!c, !!e, GetObjectType(a));
    show("a", a);
    show("empty", e);
    HRGN r = CreateRectRgn(7, 7, 1, 1);
    show("corners the other way round", r);
    printf("or %d\n", CombineRgn(r, a, b, RGN_OR));
    show("two beside each other", r);
    printf("or %d\n", CombineRgn(r, r, c, RGN_OR));
    show("with a bar", r);
    printf("and %d\n", CombineRgn(r, a, c, RGN_AND));
    show("and", r);
    printf("xor %d\n", CombineRgn(r, a, c, RGN_XOR));
    show("xor", r);
    printf("diff %d\n", CombineRgn(r, a, c, RGN_DIFF));
    show("diff", r);
    printf("copy %d\n", CombineRgn(r, a, 0, RGN_COPY));
    show("copy", r);
    printf("and nothing %d\n", CombineRgn(r, a, e, RGN_AND));
    show("nothing", r);
    printf("offset %d\n", OffsetRgn(a, -3, 4));
    show("moved", a);
    printf("set %d\n", SetRectRgn(a, 1, 2, 3, 4));
    show("set", a);
    printf("inside %d %d, rect %d %d\n", PtInRegion(a, 1, 2), PtInRegion(a, 3, 4), RectInRegion(a, &(RECT){2, 3, 9, 9}), RectInRegion(a, &(RECT){3, 4, 9, 9}));
    printf("same %d %d\n", EqualRgn(a, b), EqualRgn(a, a));
    printf("wrong %d\n", CombineRgn(a, (HRGN)(ULONG_PTR)0x12345, 0, RGN_COPY));

    HDC dc = CreateCompatibleDC(0);
    HBITMAP bmp = CreateBitmap(100, 50, 1, 1, 0);
    SelectObject(dc, bmp);
    clip("all", dc, 0);
    SetRectRgn(a, 10, 10, 40, 40);
    clip("select", dc, SelectClipRgn(dc, a));
    printf("saved %d\n", SaveDC(dc));
    clip("exclude", dc, ExcludeClipRect(dc, 10, 10, 20, 40));
    clip("exclude in the middle", dc, ExcludeClipRect(dc, 25, 20, 30, 30));
    clip("offset", dc, OffsetClipRgn(dc, 5, 0));
    clip("intersect", dc, IntersectClipRect(dc, 0, 0, 100, 15));
    SetRectRgn(b, 60, 0, 70, 10);
    clip("or", dc, ExtSelectClipRgn(dc, b, RGN_OR));
    printf("got %d\n", GetClipRgn(dc, r));
    show("the clip region", r);
    printf("visible %d %d\n", PtVisible(dc, 61, 1), PtVisible(dc, 50, 1));
    printf("restored %d\n", RestoreDC(dc, -1));
    clip("after", dc, 0);
    SetRectRgn(b, 200, 200, 300, 300);
    clip("outside", dc, SelectClipRgn(dc, b));
    clip("none", dc, SelectClipRgn(dc, 0));
    printf("got %d\n", GetClipRgn(dc, r));

    GdiFlush();
    DWORD before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    HRGN many[100];
    for (int round = 0; round < 30; round++) {
        for (int i = 0; i < 100; i++) many[i] = CreateRectRgn(i, 0, i + 1, round + 1);
        for (int i = 0; i < 100; i++) DeleteObject(many[i]);
        for (int i = 0; i < 100; i++) DeleteObject(CreateSolidBrush(i));
    }
    GdiFlush();
    DWORD after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    printf("left over: %s\n", after - before < 80 ? "few" : "many");
    printf("deleted %d, again %d\n", DeleteObject(a), DeleteObject(a));
    return 0;
}
