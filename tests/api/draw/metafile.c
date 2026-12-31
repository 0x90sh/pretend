// libs: user32 gdi32
#include "draw.h"

static HENHMETAFILE drawing(const WCHAR *file) {
    RECT frame = {0, 0, 1000, 800};
    HDC dc = CreateEnhMetaFileW(NULL, file, &frame, L"us\0a drawing\0");
    HBRUSH b = CreateSolidBrush(RGB(255, 0, 0));
    HGDIOBJ old = SelectObject(dc, b);
    Rectangle(dc, 2, 3, 20, 12), MoveToEx(dc, 0, 0, NULL), LineTo(dc, 25, 15);
    SelectObject(dc, old), DeleteObject(b);
    return CloseEnhMetaFile(dc);
}
static int CALLBACK each(HDC dc, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM p) {
    say("record %lu, %lu bytes", r->iType, r->nSize);
    return 1;
}
T(CreateEnhMetaFileW) {
    HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    say("%d %lu", dc != NULL, GetObjectType(dc));
    say("%d", GetDeviceCaps(dc, TECHNOLOGY));
    HENHMETAFILE m = CloseEnhMetaFile(dc);
    say("%lu", GetObjectType(m));
    DeleteEnhMetaFile(m);
    DeleteFileW(L"a.emf");
    m = drawing(L"a.emf");
    WIN32_FILE_ATTRIBUTE_DATA a;
    say("%d %d", m != NULL, GetFileAttributesExW(L"a.emf", GetFileExInfoStandard, &a));
    say("%d", a.nFileSizeLow == GetEnhMetaFileBits(m, 0, NULL));
    DeleteEnhMetaFile(m);
    m = GetEnhMetaFileW(L"a.emf");
    say("%d", m != NULL);
    DeleteEnhMetaFile(m), DeleteFileW(L"a.emf");
    say_e("no folder", CreateEnhMetaFileW(NULL, L"no\\such\\a.emf", NULL, NULL));
}
T(CloseEnhMetaFile) {
    HENHMETAFILE m = drawing(NULL);
    say("%d", m != NULL);
    say("%d", EnumEnhMetaFile(NULL, m, each, NULL, NULL));
    HDC dc = CreateCompatibleDC(NULL);
    say_e("another dc", CloseEnhMetaFile(dc));
    say_e("nothing", CloseEnhMetaFile(NULL));
    DeleteEnhMetaFile(m), DeleteDC(dc);
}
T(DeleteEnhMetaFile) {
    HENHMETAFILE m = drawing(NULL);
    say("%d", DeleteEnhMetaFile(m));
    say("%lu", GetObjectType(m));
    say("%d", DeleteEnhMetaFile(m));
    say("%d", DeleteEnhMetaFile(NULL));
}
T(GetEnhMetaFileHeader) {
    HENHMETAFILE m = drawing(NULL);
    ENHMETAHEADER h;
    say("%u", GetEnhMetaFileHeader(m, 0, NULL));
    say("%u", GetEnhMetaFileHeader(m, sizeof h, &h));
    say("%lu %lx %lx %lu %d", h.iType, h.dSignature, h.nVersion, h.nRecords, h.nHandles);
    say("%lu %lu %lu", h.nDescription, h.offDescription, h.nPalEntries);
    say("%ld %ld %ld %ld", h.rclBounds.left, h.rclBounds.top, h.rclBounds.right, h.rclBounds.bottom);
    say("%ld %ld %ld %ld", h.rclFrame.left, h.rclFrame.top, h.rclFrame.right, h.rclFrame.bottom);
    WCHAR text[40];
    say("%u", GetEnhMetaFileDescriptionW(m, 40, text));
    say("%S, %S", text, text + 3);
    say_e("nothing", GetEnhMetaFileHeader(NULL, sizeof h, &h));
    DeleteEnhMetaFile(m);
}
T(GetEnhMetaFileBits) {
    HENHMETAFILE m = drawing(NULL);
    UINT n = GetEnhMetaFileBits(m, 0, NULL);
    BYTE *b = malloc(n);
    say("%u", n);
    say("%d", GetEnhMetaFileBits(m, n, b) == n);
    say("%lu", *(DWORD *)b);
    say_bytes("last", b + n - 20, 20);
    say("too small: %u", GetEnhMetaFileBits(m, n - 1, b));
    say_e("nothing", GetEnhMetaFileBits(NULL, 0, NULL));
    free(b), DeleteEnhMetaFile(m);
}
T(SetEnhMetaFileBits) {
    HENHMETAFILE m = drawing(NULL);
    BYTE b[4000];
    UINT n = GetEnhMetaFileBits(m, sizeof b, b);
    HENHMETAFILE c = SetEnhMetaFileBits(n, b);
    say("%d %d", c != NULL, GetEnhMetaFileBits(c, 0, NULL) == n);
    say_e("cut off", SetEnhMetaFileBits(20, b));
    memset(b, 1, 100);
    say_e("something else", SetEnhMetaFileBits(n, b));
    DeleteEnhMetaFile(m), DeleteEnhMetaFile(c);
}
T(PlayEnhMetaFile) {
    HENHMETAFILE m = drawing(NULL);
    ENHMETAHEADER h;
    GetEnhMetaFileHeader(m, sizeof h, &h);
    struct pic p = pic(30, 20, 32);
    RECT r = {0, 0, MulDiv(1000, h.szlDevice.cx, h.szlMillimeters.cx * 100), MulDiv(800, h.szlDevice.cy, h.szlMillimeters.cy * 100)};
    say("%d", PlayEnhMetaFile(p.dc, m, &r));
    say("%d %lx %lx", dot(&p, 28, 18) == 0xffffffff, dot(&p, 3, 10), dot(&p, 2, 9));
    say_e("nowhere", PlayEnhMetaFile(p.dc, m, NULL));
    say_e("nothing", PlayEnhMetaFile(p.dc, NULL, &r));
    end(&p), DeleteEnhMetaFile(m);
}
