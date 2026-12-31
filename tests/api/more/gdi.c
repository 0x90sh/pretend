// libs: gdi32 user32 usp10
#include "font.h"
#include "base/wide.h"
#include <winternl.h>
#include <d3dkmthk.h>
#include <usp10.h>

static HDC paper(int w, int h) {
    HDC d = CreateCompatibleDC(NULL);
    SelectObject(d, CreateBitmap(w, h, 1, 32, NULL));
    return d;
}
static void burn(HDC d) {
    DeleteObject(SelectObject(d, CreateBitmap(1, 1, 1, 1, NULL)));
    DeleteDC(d);
}
T(SetMiterLimit) {
    HDC d = paper(10, 10);
    FLOAT old = 0, now = 0;
    BOOL ok = SetMiterLimit(d, 5.5f, &old);
    say("%d, before %.2f", ok, old);
    ok = GetMiterLimit(d, &now);
    say("%d, now %.2f", ok, now);
    say("nobody asks for the old one %d", SetMiterLimit(d, 1, NULL));
    say_e("below one", SetMiterLimit(d, 0.5f, &old));
    GetMiterLimit(d, &now);
    say("still %.2f", now);
    say_e("no device", SetMiterLimit(NULL, 5, &old));
    burn(d);
}
T(GetBkMode) {
    HDC d = paper(10, 10);
    say("at first %d", GetBkMode(d));
    say("before %d", SetBkMode(d, TRANSPARENT));
    say("now %d", GetBkMode(d));
    int kept = SaveDC(d);
    SetBkMode(d, OPAQUE);
    RestoreDC(d, kept);
    say("restored %d", GetBkMode(d));
    burn(d);
    say_e("no device", GetBkMode(NULL));
}
T(GetPolyFillMode) {
    HDC d = paper(10, 10);
    say("at first %d", GetPolyFillMode(d));
    say("before %d", SetPolyFillMode(d, WINDING));
    say("now %d", GetPolyFillMode(d));
    SetPolyFillMode(d, 77);
    say("after nonsense %d", GetPolyFillMode(d));
    burn(d);
    say_e("no device", GetPolyFillMode(NULL));
    say_e("a dead one", GetPolyFillMode(d));
}
T(CancelDC) {
    HDC d = paper(10, 10);
    say_e("nothing to cancel", CancelDC(d));
    SetPixel(d, 3, 3, RGB(1, 2, 3));
    say("still draws %06lx", GetPixel(d, 3, 3));
    burn(d);
    say_e("no device", CancelDC(NULL));
    say_e("a dead one", CancelDC(d));
}
T(AbortDoc) {
    HDC d = paper(10, 10);
    SetLastError(0);
    int n = AbortDoc(d);
    say("a picture: %d, error %lu", n, GetLastError());
    burn(d);
    SetLastError(0);
    n = AbortDoc(NULL);
    say("no device: %d, error %lu", n, GetLastError());
    d = CreateEnhMetaFileA(NULL, NULL, NULL, NULL);
    SetLastError(0);
    n = AbortDoc(d);
    say("a metafile: %d, error %lu", n, GetLastError());
    DeleteEnhMetaFile(CloseEnhMetaFile(d));
}
static HMETAFILE drawn(void) {
    HDC d = CreateMetaFileA(NULL);
    SetMapMode(d, MM_ANISOTROPIC);
    SetWindowExtEx(d, 100, 50, NULL);
    Rectangle(d, 10, 5, 60, 40);
    return CloseMetaFile(d);
}
T(CloseMetaFile) {
    HMETAFILE m = drawn();
    WORD b[100];
    UINT n = GetMetaFileBitsEx(m, sizeof b, b);
    say("%d, %u bytes", m != NULL, n);
    METAHEADER *h = (METAHEADER *)b;
    say("kind %u, head %u, version %x, %lu words, %u objects, longest %lu", h->mtType, h->mtHeaderSize, h->mtVersion, h->mtSize, h->mtNoObjects, h->mtMaxRecord);
    say_bytes("records", b + 9, n - 18);
    HDC d = paper(100, 50);
    PatBlt(d, 0, 0, 100, 50, WHITENESS);
    SetMapMode(d, MM_ANISOTROPIC);
    SetViewportExtEx(d, 100, 50, NULL);
    say("played %d", PlayMetaFile(d, m));
    say("line %06lx, inside %06lx", GetPixel(d, 10, 5), GetPixel(d, 20, 20));
    DeleteMetaFile(m);
    say_e("no metafile", CloseMetaFile(d));
    say_e("NULL", CloseMetaFile(NULL));
    burn(d);
}
static int CALLBACK record(HDC d, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM p) {
    char *s = (char *)p;
    if (strlen(s) < 100) sprintf(s + strlen(s), " %lu", r->iType);
    return 1;
}
T(SetWinMetaFileBits) {
    BYTE b[200];
    HMETAFILE m = drawn();
    UINT n = GetMetaFileBitsEx(m, sizeof b, b);
    DeleteMetaFile(m);
    METAFILEPICT p = {MM_ANISOTROPIC, 2000, 1000};
    HENHMETAFILE e = SetWinMetaFileBits(n, b, NULL, &p);
    ENHMETAHEADER h = {0};
    say("%d, head %u", e != NULL, GetEnhMetaFileHeader(e, sizeof h, &h) >= 88);
    say("%lx, frame %ld,%ld to 20 mm %d and 10 mm %d", h.dSignature, h.rclFrame.left, h.rclFrame.top, abs(h.rclFrame.right - 2000) < 60, abs(h.rclFrame.bottom - 1000) < 60);
    char kinds[200] = "";
    EnumEnhMetaFile(NULL, e, record, kinds, NULL);
    say("begins with 1 %d, ends with 14 %d, a rectangle %d", !strncmp(kinds, " 1 ", 3), !strcmp(kinds + strlen(kinds) - 3, " 14"), strstr(kinds, " 43 ") != NULL);
    n = GetWinMetaFileBits(e, 0, NULL, MM_ANISOTROPIC, CreateCompatibleDC(NULL));
    say("back %d", n > 18);
    DeleteEnhMetaFile(e);
    e = SetWinMetaFileBits(sizeof b, b, NULL, NULL);
    say("without a size %d", e != NULL);
    DeleteEnhMetaFile(e);
    memset(b, 0xff, 18);
    say_e("no metafile", SetWinMetaFileBits(sizeof b, b, NULL, &p));
    say_e("nothing", SetWinMetaFileBits(0, NULL, NULL, &p));
}
T(CreateEllipticRgn) {
    HRGN r = CreateEllipticRgn(10, 20, 50, 40);
    RECT b;
    int kind = GetRgnBox(r, &b);
    say("%d: %ld,%ld to %ld,%ld", kind, b.left, b.top, b.right, b.bottom);
    say("middle %d, corner %d, left end %d, right end %d", PtInRegion(r, 30, 30), PtInRegion(r, 11, 21), PtInRegion(r, 10, 30), PtInRegion(r, 49, 30));
    int in = 0;
    for (int y = 20; y < 40; y++)
        for (int x = 10; x < 50; x++) in += PtInRegion(r, x, y);
    say("%d points, %lu bytes", in, GetRegionData(r, 0, NULL));
    HRGN back = CreateEllipticRgn(50, 40, 10, 20);
    say("the wrong way round the same %d", EqualRgn(r, back));
    DeleteObject(r), DeleteObject(back);
    r = CreateEllipticRgn(5, 5, 5, 9);
    say("no width: %d", GetRgnBox(r, &b));
    DeleteObject(r);
    r = CreateEllipticRgn(0, 0, 3, 3);
    kind = GetRgnBox(r, &b);
    say("a small one: %d, to %ld,%ld", kind, b.right, b.bottom);
    DeleteObject(r);
}
T(RectInRegion) {
    HRGN r = CreateRectRgn(10, 10, 20, 20), e = CreateEllipticRgn(100, 100, 200, 200);
    static const RECT all[] = {{12, 12, 14, 14}, {0, 0, 100, 100}, {0, 0, 10, 10}, {19, 19, 30, 30}, {20, 10, 30, 20}, {15, 15, 15, 15}, {18, 18, 5, 5}};
    for (int i = 0; i < _countof(all); i++) say("%d: %d", i, RectInRegion(r, &all[i]));
    say("the corner of an ellipse %d, its middle %d", RectInRegion(e, &(RECT){100, 100, 105, 105}), RectInRegion(e, &(RECT){140, 140, 160, 160}));
    DeleteObject(r), DeleteObject(e);
    say_e("no region", RectInRegion(NULL, all));
}
T(OffsetClipRgn) {
    HDC d = paper(100, 100);
    RECT b;
    say("without one %d", OffsetClipRgn(d, 5, 5));
    IntersectClipRect(d, 10, 10, 50, 30);
    int kind = OffsetClipRgn(d, 20, -5);
    GetClipBox(d, &b);
    say("%d: %ld,%ld to %ld,%ld", kind, b.left, b.top, b.right, b.bottom);
    kind = OffsetClipRgn(d, 40, 0);
    GetClipBox(d, &b);
    say("over the edge %d: %ld,%ld to %ld,%ld", kind, b.left, b.top, b.right, b.bottom);
    kind = OffsetClipRgn(d, 500, 0);
    say("far away %d, box %d", kind, GetClipBox(d, &b));
    HRGN e = CreateEllipticRgn(0, 0, 50, 50);
    SelectClipRgn(d, e);
    say("an ellipse %d", OffsetClipRgn(d, 1, 1));
    DeleteObject(e);
    burn(d);
    say_e("no device", OffsetClipRgn(NULL, 1, 1));
}
T(D3DKMTQueryAdapterInfo) {
    D3DKMT_ENUMADAPTERS2 e = {0};
    LONG r = D3DKMTEnumAdapters2(&e);
    say("adapters %lx, some %d", r, e.NumAdapters > 0);
    e.pAdapters = calloc(e.NumAdapters + 1, sizeof *e.pAdapters);
    r = D3DKMTEnumAdapters2(&e);
    say("%lx, some %d", r, e.NumAdapters > 0);
    D3DKMT_ADAPTERTYPE type = {0};
    D3DKMT_QUERYADAPTERINFO q = {e.pAdapters[0].hAdapter, KMTQAITYPE_ADAPTERTYPE, &type, sizeof type};
    int soft = 0;
    for (ULONG i = 0; i < e.NumAdapters; i++) {
        q.hAdapter = e.pAdapters[i].hAdapter;
        r = D3DKMTQueryAdapterInfo(&q);
        if (i == 0) say("kind %lx, draws %d", r, type.RenderSupported || type.DisplaySupported);
        soft += type.SoftwareDevice;
    }
    say("one that is only software %d", soft > 0);
    q.PrivateDriverDataSize = 1;
    say("little room %lx", D3DKMTQueryAdapterInfo(&q));
    q.PrivateDriverDataSize = sizeof type, q.Type = 9999;
    say("unknown question %lx", D3DKMTQueryAdapterInfo(&q));
    q.Type = KMTQAITYPE_ADAPTERTYPE, q.hAdapter = 0;
    say("no adapter %lx", D3DKMTQueryAdapterInfo(&q));
    say("NULL %lx", D3DKMTQueryAdapterInfo(NULL));
    for (ULONG i = 0; i < e.NumAdapters; i++) D3DKMTCloseAdapter(&(D3DKMT_CLOSEADAPTER){e.pAdapters[i].hAdapter});
    free(e.pAdapters);
}
