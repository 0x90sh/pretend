// libs: user32 gdi32
#include "ui.h"

static BYTE icon_bits[40 + 32 * 32 * 4 + 32 * 4];
static BYTE cursor_bits[4 + 40 + 8 + 32 * 4 * 2];
static BYTE bitmap_bits[40 + 8 * 4 * 4];
static void resources(void) {
#pragma pack(push, 2)
    static struct { WORD zero, type, count; BYTE cx, cy, colors, pad; WORD planes, bits; DWORD size; WORD id; } group = {0, 1, 1, 32, 32, 0, 0, 1, 32, sizeof icon_bits, 1};
    static struct { WORD zero, type, count, cx, cy, planes, bits; DWORD size; WORD id; } cursors = {0, 2, 1, 32, 64, 1, 1, sizeof cursor_bits, 2};
#pragma pack(pop)
    BITMAPINFOHEADER h = {40, 32, 64, 1, 32}, c = {40, 32, 64, 1, 1}, b = {40, 8, 4, 1, 32};
    memcpy(icon_bits, &h, 40);
    for (int i = 0; i < 32 * 32; i++) ((DWORD *)(icon_bits + 40))[i] = i % 32 < 16 ? 0xff0000ff : 0;
    for (int i = 0; i < 32; i++) memset(icon_bits + 40 + 4096 + i * 4 + 2, 0xff, 2);
    ((WORD *)cursor_bits)[0] = 7, ((WORD *)cursor_bits)[1] = 9;
    memcpy(cursor_bits + 4, &c, 40);
    memset(cursor_bits + 48, 0xff, 3);
    memset(cursor_bits + 52 + 128, 0xff, 128);
    memcpy(bitmap_bits, &b, 40);
    for (int i = 0; i < 32; i++) ((DWORD *)(bitmap_bits + 40))[i] = 0x102030 + i;
    struct resource r[] = {{(LPCWSTR)RT_CURSOR, 2, cursor_bits, sizeof cursor_bits}, {(LPCWSTR)RT_BITMAP, 6, bitmap_bits, sizeof bitmap_bits}, {(LPCWSTR)RT_ICON, 1, icon_bits, sizeof icon_bits}, {(LPCWSTR)RT_GROUP_CURSOR, 8, &cursors, sizeof cursors}, {(LPCWSTR)RT_GROUP_ICON, 5, &group, sizeof group}};
    add_resources(r, 5);
}
static void say_icon(const char *what, HICON i) {
    ICONINFO n = {0};
    BITMAP m = {0}, c = {0};
    BOOL ok = GetIconInfo(i, &n);
    if (n.hbmMask) GetObjectW(n.hbmMask, sizeof m, &m);
    if (n.hbmColor) GetObjectW(n.hbmColor, sizeof c, &c);
    say("%s %d: icon %d at %lu %lu mask %ldx%ldx%d color %ldx%ldx%d", what, ok, n.fIcon, n.xHotspot, n.yHotspot, m.bmWidth, m.bmHeight, m.bmBitsPixel, c.bmWidth, c.bmHeight, c.bmBitsPixel);
    DeleteObject(n.hbmMask), DeleteObject(n.hbmColor);
}
static HDC dc;
static DWORD *points;
static void picture(void) {
    static BITMAPINFO i = {{sizeof(BITMAPINFOHEADER), 32, -32, 1, 32}};
    if (!dc) SelectObject(dc = CreateCompatibleDC(NULL), CreateDIBSection(NULL, &i, 0, (void **)&points, NULL, 0));
    memset(points, 0x55, 32 * 32 * 4);
}
static void say_points(const char *what) {
    GdiFlush();
    say("%s %06lx %06lx %06lx %06lx", what, points[0] & 0xffffff, points[5 * 32 + 5] & 0xffffff, points[5 * 32 + 25] & 0xffffff, points[31 * 32 + 31] & 0xffffff);
}

T(LoadIconW) {
    resources();
    HMODULE me = GetModuleHandleW(NULL);
    HICON i = LoadIconW(me, MAKEINTRESOURCEW(5)), s = LoadIconW(NULL, IDI_WARNING);
    say_icon("ours", i), say_icon("warning", s);
    say("the same again %d %d", LoadIconW(me, MAKEINTRESOURCEW(5)) == i, LoadIconW(NULL, IDI_WARNING) == s);
    say_e("no such", LoadIconW(me, MAKEINTRESOURCEW(77)));
    say_e("no such name", LoadIconW(me, L"nothing"));
    say_e("no such of the system", LoadIconW(NULL, MAKEINTRESOURCEW(77)));
}
T(LoadIconA) {
    resources();
    say_icon("ours", LoadIconA(GetModuleHandleW(NULL), "#5"));
    say("the same as wide %d", LoadIconA(NULL, (LPCSTR)IDI_APPLICATION) == LoadIconW(NULL, IDI_APPLICATION));
    say_e("no such", LoadIconA(GetModuleHandleW(NULL), "nothing"));
}
T(LoadCursorW) {
    resources();
    HCURSOR c = LoadCursorW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(8));
    say_icon("ours", c);
    static const int all[] = {32512, 32513, 32514, 32515, 32516, 32642, 32643, 32644, 32645, 32646, 32648, 32649, 32650, 32651};
    int good = 0;
    for (int i = 0; i < 14; i++) good += LoadCursorW(NULL, MAKEINTRESOURCEW(all[i])) != NULL;
    say("of the system %d", good);
    ICONINFO n;
    GetIconInfo(LoadCursorW(NULL, IDC_ARROW), &n);
    say("arrow in the picture %d icon %d", n.xHotspot < 256 && n.yHotspot < 256, n.fIcon);
    say_e("no such", LoadCursorW(NULL, MAKEINTRESOURCEW(77)));
    say_e("none of ours", LoadCursorW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(77)));
}
T(LoadCursorA) {
    say("%d", LoadCursorA(NULL, (LPCSTR)IDC_HAND) == LoadCursorW(NULL, IDC_HAND));
    say_e("no such", LoadCursorA(GetModuleHandleW(NULL), "nothing"));
}
T(LoadImageW) {
    resources();
    HMODULE me = GetModuleHandleW(NULL);
    HICON i = LoadImageW(me, MAKEINTRESOURCEW(5), IMAGE_ICON, 16, 16, 0);
    say_icon("small", i);
    HICON s = LoadImageW(me, MAKEINTRESOURCEW(5), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
    say("shared %d", LoadImageW(me, MAKEINTRESOURCEW(5), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED) == s);
    HBITMAP b = LoadImageW(me, MAKEINTRESOURCEW(6), IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION);
    DIBSECTION d = {0};
    say("bitmap %d %ldx%ldx%d", GetObjectW(b, sizeof d, &d) == sizeof d, d.dsBm.bmWidth, d.dsBm.bmHeight, d.dsBm.bmBitsPixel);
    say("points %lx %lx", d.dsBm.bmBits ? ((DWORD *)d.dsBm.bmBits)[0] : 0, d.dsBm.bmBits ? ((DWORD *)d.dsBm.bmBits)[31] : 0);
    DeleteObject(b);
    BITMAPFILEHEADER f = {0x4d42, 14 + sizeof bitmap_bits, 0, 0, 54};
    FILE *o = fopen("pd.bmp", "wb");
    fwrite(&f, 14, 1, o), fwrite(bitmap_bits, sizeof bitmap_bits, 1, o), fclose(o);
    b = LoadImageW(NULL, L"pd.bmp", IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    say_e("file", b);
    say("%d %ldx%ld", GetObjectW(b, sizeof d, &d) == sizeof d, d.dsBm.bmWidth, d.dsBm.bmHeight);
    DeleteObject(b), DestroyIcon(i);
    say("deleted %d", remove("pd.bmp"));
    say_e("no file", LoadImageW(NULL, L"pd none.bmp", IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE));
    say_e("no such", LoadImageW(me, MAKEINTRESOURCEW(77), IMAGE_ICON, 0, 0, 0));
    say_e("strange", LoadImageW(me, MAKEINTRESOURCEW(5), 9, 0, 0, 0));
}
T(LoadBitmapW) {
    resources();
    HBITMAP b = LoadBitmapW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(6));
    BITMAP m = {0};
    say("%d %ldx%ldx%d", GetObjectW(b, sizeof m, &m) == sizeof m, m.bmWidth, m.bmHeight, m.bmBitsPixel);
    HDC d = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(d, b);
    say("%06lx %06lx", GetPixel(d, 0, 0), GetPixel(d, 7, 3));
    SelectObject(d, old), DeleteDC(d), DeleteObject(b);
    say_e("no such", LoadBitmapW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(77)));
}
T(CreateIcon) {
    BYTE and[32] = {0}, xor[32];
    memset(xor, 0xff, 32);
    HICON i = CreateIcon(NULL, 16, 16, 1, 1, and, xor);
    say_icon("black and white", i);
    picture();
    DrawIconEx(dc, 0, 0, i, 16, 16, 0, NULL, DI_NORMAL);
    say_points("drawn");
    DestroyIcon(i);
    say_e("no size", CreateIcon(NULL, 0, 0, 1, 1, and, xor));
}
static HICON half(BOOL icon) {
    BYTE mask[32 * 4];
    DWORD c[32 * 32];
    for (int i = 0; i < 32 * 32; i++) c[i] = i % 32 < 16 ? 0xffff0000 : 0;
    for (int i = 0; i < 32; i++) mask[i * 4] = mask[i * 4 + 1] = 0, mask[i * 4 + 2] = mask[i * 4 + 3] = 0xff;
    ICONINFO n = {icon, 3, 4, CreateBitmap(32, 32, 1, 1, mask), CreateBitmap(32, 32, 1, 32, c)};
    HICON i = CreateIconIndirect(&n);
    DeleteObject(n.hbmMask), DeleteObject(n.hbmColor);
    return i;
}
T(CreateIconIndirect) {
    HICON i = half(TRUE), c = half(FALSE);
    say_icon("icon", i), say_icon("cursor", c);
    DestroyIcon(i), DestroyCursor(c);
    ICONINFO n = {TRUE};
    say_e("no mask", CreateIconIndirect(&n));
}
T(DestroyIcon) {
    HICON i = half(TRUE);
    say("%d", DestroyIcon(i));
    say_e("again", DestroyIcon(i));
    say_e("nothing", DestroyIcon(NULL));
    say("one of the system %d lives %d", DestroyIcon(LoadIconW(NULL, IDI_ERROR)), GetIconInfo(LoadIconW(NULL, IDI_ERROR), &(ICONINFO){0}));
}
T(DestroyCursor) {
    HCURSOR c = half(FALSE);
    say("%d", DestroyCursor(c));
    say_e("again", DestroyCursor(c));
    say("one of the system %d", DestroyCursor(LoadCursorW(NULL, IDC_ARROW)));
}
T(CopyIcon) {
    HICON i = half(TRUE), c = CopyIcon(i);
    say("another %d", c != i);
    say_icon("copy", c);
    DestroyIcon(i);
    picture();
    DrawIconEx(dc, 0, 0, c, 32, 32, 0, NULL, DI_NORMAL);
    say_points("drawn");
    DestroyIcon(c);
    say_e("nothing", CopyIcon(NULL));
}
T(CopyImage) {
    HICON i = half(TRUE), s = CopyImage(i, IMAGE_ICON, 16, 16, 0);
    say_icon("small", s);
    HBITMAP b = CreateBitmap(10, 10, 1, 32, NULL), c = CopyImage(b, IMAGE_BITMAP, 20, 5, 0), e = CopyImage(b, IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION);
    BITMAP m = {0};
    GetObjectW(c, sizeof m, &m);
    say("%ldx%ld", m.bmWidth, m.bmHeight);
    GetObjectW(e, sizeof m, &m);
    say("%ldx%ld bits %d", m.bmWidth, m.bmHeight, m.bmBits != NULL);
    say("the one before goes %d", CopyImage(b, IMAGE_BITMAP, 0, 0, LR_COPYDELETEORG) != NULL && !GetObjectW(b, sizeof m, &m));
    say_e("nothing", CopyImage(NULL, IMAGE_BITMAP, 0, 0, 0));
    DestroyIcon(i), DestroyIcon(s), DeleteObject(c), DeleteObject(e);
}
T(GetIconInfo) {
    HICON i = half(TRUE);
    ICONINFO a, b;
    say("%d %d", GetIconInfo(i, &a), GetIconInfo(i, &b));
    say("new pictures each time %d", a.hbmColor != b.hbmColor && a.hbmMask != b.hbmMask);
    BITMAP m;
    GetObjectW(a.hbmColor, sizeof m, &m);
    say("%ldx%ldx%d", m.bmWidth, m.bmHeight, m.bmBitsPixel);
    ICONINFOEXW x = {sizeof x};
    say("%d", GetIconInfoExW(LoadIconW(NULL, IDI_WARNING), &x));
    say("number %u", x.wResID);
    DeleteObject(a.hbmColor), DeleteObject(a.hbmMask), DeleteObject(b.hbmColor), DeleteObject(b.hbmMask);
    say_e("no icon", GetIconInfo(NULL, &a));
    DestroyIcon(i);
}
T(DrawIcon) {
    picture();
    HICON i = half(TRUE);
    say("%d", DrawIcon(dc, 0, 0, i));
    say_points("points");
    say_e("no icon", DrawIcon(dc, 0, 0, NULL));
    say_e("no dc", DrawIcon(NULL, 0, 0, i));
    DestroyIcon(i);
}
T(DrawIconEx) {
    picture();
    HICON i = half(TRUE);
    say("%d", DrawIconEx(dc, 0, 0, i, 0, 0, 0, NULL, DI_NORMAL));
    say_points("whole");
    picture();
    DrawIconEx(dc, 0, 0, i, 32, 32, 0, NULL, DI_MASK);
    say_points("mask");
    picture();
    DrawIconEx(dc, 0, 0, i, 32, 32, 0, NULL, DI_IMAGE);
    say_points("only the picture");
    picture();
    DrawIconEx(dc, 0, 0, i, 32, 32, 0, GetStockObject(WHITE_BRUSH), DI_NORMAL);
    say_points("on white");
    picture();
    DrawIconEx(dc, 0, 0, i, 16, 16, 0, NULL, DI_NORMAL);
    say_points("small");
    say_e("no icon", DrawIconEx(dc, 0, 0, NULL, 0, 0, 0, NULL, DI_NORMAL));
    DestroyIcon(i);
}
