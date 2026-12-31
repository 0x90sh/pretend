// libs: user32 gdi32 uxtheme comctl32 uiautomationcore ole32 oleaut32 uuid dcomp d3d11 mfplat mfuuid dxguid
#define COBJMACROS
#include "api.h"
#include <uxtheme.h>
#include <vssym32.h>
#include <vsstyle.h>
#include <commctrl.h>
#include <uiautomation.h>
#include <d3d11.h>
#include <mfapi.h>

static HDC paper(int w, int h, DWORD **bits) {
    HDC d = CreateCompatibleDC(NULL);
    BITMAPINFO m = {{sizeof m.bmiHeader, w, -h, 1, 32}};
    SelectObject(d, CreateDIBSection(d, &m, 0, (void **)bits, NULL, 0));
    return d;
}
T(IsThemeActive) {
    say("%d, the same again %d", IsThemeActive(), IsThemeActive() == IsThemeActive());
    HTHEME t = OpenThemeData(NULL, L"BUTTON");
    say("so buttons have one %d", t != NULL);
    say("closed %lx", CloseThemeData(t));
    say_e("nothing has one of this name", OpenThemeData(NULL, L"PDNOTHING"));
}
T(DrawThemeBackgroundEx) {
    DWORD *p;
    HDC d = paper(80, 40, &p);
    HTHEME t = OpenThemeData(NULL, L"BUTTON");
    RECT r = {10, 5, 70, 35}, clip = {10, 5, 30, 35};
    DTBGOPTS o = {sizeof o, DTBG_CLIPRECT, clip};
    say("%lx", DrawThemeBackgroundEx(t, d, BP_PUSHBUTTON, PBS_NORMAL, &r, &o));
    GdiFlush();
    say("drawn %d, right of the clip %d, outside %d", p[20 * 80 + 20] != 0, p[20 * 80 + 50] != 0, p[0] != 0);
    say("no options %lx", DrawThemeBackgroundEx(t, d, BP_PUSHBUTTON, PBS_NORMAL, &r, NULL));
    GdiFlush();
    say("drawn %d, outside %d", p[20 * 80 + 50] != 0, p[0] != 0);
    say("no theme %lx", DrawThemeBackgroundEx(NULL, d, BP_PUSHBUTTON, PBS_NORMAL, &r, &o));
    say("no place %lx", DrawThemeBackgroundEx(t, d, BP_PUSHBUTTON, PBS_NORMAL, NULL, &o));
    CloseThemeData(t);
    DeleteDC(d);
}
T(GetThemeInt) {
    HTHEME t = OpenThemeData(NULL, L"BUTTON");
    int v = -1;
    HRESULT r = GetThemeInt(t, BP_CHECKBOX, CBS_UNCHECKEDNORMAL, TMT_IMAGECOUNT, &v);
    say("pictures of a check box %lx, %d", r, v >= 1);
    v = -1;
    r = GetThemeInt(t, BP_CHECKBOX, CBS_UNCHECKEDNORMAL, TMT_TEXTCOLOR + 5000, &v);
    say("no such property %lx, %d", r, v);
    say("no theme %lx", GetThemeInt(NULL, BP_CHECKBOX, CBS_UNCHECKEDNORMAL, TMT_IMAGECOUNT, &v));
    say("no place %lx", GetThemeInt(t, BP_CHECKBOX, CBS_UNCHECKEDNORMAL, TMT_IMAGECOUNT, NULL));
    CloseThemeData(t);
}
static int moved, begun;
static LRESULT CALLBACK fades(HWND w, UINT m, WPARAM a, LPARAM b) {
    if (m != WM_PAINT) return DefWindowProcA(w, m, a, b);
    PAINTSTRUCT ps;
    HDC d = BeginPaint(w, &ps), from = NULL, to = NULL;
    RECT r = {0, 0, 20, 20};
    if (BufferedPaintRenderAnimation(w, d)) moved++;
    else if (!begun++) {
        BP_ANIMATIONPARAMS p = {sizeof p, 0, BPAS_LINEAR, 300};
        HANIMATIONBUFFER h = BeginBufferedAnimation(w, d, &r, BPBF_COMPATIBLEBITMAP, NULL, &p, &from, &to);
        say("begun %d %d %d", h != NULL, from != NULL, to != NULL);
        if (from) PatBlt(from, 0, 0, 20, 20, WHITENESS);
        if (to) PatBlt(to, 0, 0, 20, 20, BLACKNESS);
        say("ended %lx", EndBufferedAnimation(h, TRUE));
    }
    EndPaint(w, &ps);
    return 0;
}
T(BufferedPaintRenderAnimation) {
    WNDCLASSA c = {0, fades, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "pd-fades"};
    RegisterClassA(&c);
    say("%lx", BufferedPaintInit());
    HWND w = CreateWindowExA(0, "pd-fades", "pd", WS_POPUP | WS_VISIBLE, 0, 0, 100, 60, NULL, NULL, c.hInstance, NULL);
    HDC d = GetDC(w);
    say("nothing moves %d", BufferedPaintRenderAnimation(w, d));
    MSG m;
    for (DWORD end = GetTickCount() + 1500; GetTickCount() < end;) {
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        MsgWaitForMultipleObjects(0, NULL, FALSE, 50, QS_ALLINPUT);
    }
    say("moved %d, began once %d", moved > 0, begun >= 1);
    say("over %d", BufferedPaintRenderAnimation(w, d));
    say("stopped %lx", BufferedPaintStopAllAnimations(w));
    say("no window %d", BufferedPaintRenderAnimation(NULL, d));
    ReleaseDC(w, d);
    say("%lx", BufferedPaintUnInit());
    DestroyWindow(w);
}
T(ImageList_SetIconSize) {
    HIMAGELIST l = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 4, 4);
    int w = 0, h = 0;
    ImageList_SetImageCount(l, 3);
    say("three of them %d", ImageList_GetImageCount(l));
    say("the size it has %d, still %d", ImageList_SetIconSize(l, 16, 16), ImageList_GetImageCount(l));
    say("another %d", ImageList_SetIconSize(l, 32, 24));
    say("now %d of them", ImageList_GetImageCount(l));
    ImageList_GetIconSize(l, &w, &h);
    say("%d x %d", w, h);
    say("no list %d", ImageList_SetIconSize(NULL, 16, 16));
    ImageList_Destroy(l);
}
T(ImageList_GetImageInfo) {
    HIMAGELIST l = ImageList_Create(16, 10, ILC_COLOR32 | ILC_MASK, 3, 5);
    IMAGEINFO i;
    ImageList_SetImageCount(l, 3);
    for (int k = 0; k < 3; k++) {
        memset(&i, 0, sizeof i);
        int ok = ImageList_GetImageInfo(l, k, &i);
        say("%d: %d, picture %d, mask %d, %ld,%ld to %ld,%ld", k, ok, i.hbmImage != NULL, i.hbmMask != NULL, i.rcImage.left, i.rcImage.top, i.rcImage.right, i.rcImage.bottom);
    }
    BITMAP b = {0};
    GetObjectA(i.hbmImage, sizeof b, &b);
    say("%d bits, wide enough %d", b.bmBitsPixel, b.bmWidth >= i.rcImage.right && b.bmHeight >= i.rcImage.bottom);
    say("behind the end %d, below zero %d", ImageList_GetImageInfo(l, 3, &i), ImageList_GetImageInfo(l, -1, &i));
    say("no list %d", ImageList_GetImageInfo(NULL, 0, &i));
    ImageList_Destroy(l);
}
T(FlatSB_GetScrollPos) {
    HWND w = CreateWindowExA(0, "STATIC", "pd", WS_VSCROLL | WS_HSCROLL, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    say("never made flat: set %d", FlatSB_SetScrollPos(w, SB_VERT, 30, FALSE));
    say("%d, the other call %d", FlatSB_GetScrollPos(w, SB_VERT), GetScrollPos(w, SB_VERT));
    say("made flat %d", InitializeFlatSB(w) != 0);
    say("range %d", FlatSB_SetScrollRange(w, SB_VERT, 0, 50, FALSE));
    FlatSB_SetScrollPos(w, SB_VERT, 20, FALSE);
    say("%d, the other one %d", FlatSB_GetScrollPos(w, SB_VERT), FlatSB_GetScrollPos(w, SB_HORZ));
    FlatSB_SetScrollPos(w, SB_VERT, 99, FALSE);
    say("too far %d", FlatSB_GetScrollPos(w, SB_VERT));
    say("undone %d", UninitializeFlatSB(w) >= 0);
    say_e("no window", FlatSB_GetScrollPos(NULL, SB_VERT));
    DestroyWindow(w);
}
T(DCompositionCreateSurfaceHandle) {
    HRESULT(WINAPI *make)(DWORD, SECURITY_ATTRIBUTES *, HANDLE *) = (void *)GetProcAddress(LoadLibraryA("dcomp"), "DCompositionCreateSurfaceHandle");
    SECURITY_ATTRIBUTES s = {sizeof s, NULL, TRUE};
    HANDLE h = NULL;
    DWORD f = 9;
    HRESULT r = make(3, NULL, &h);
    say("%lx, %d", r, h != NULL);
    say("handed down %d", GetHandleInformation(h, &f) ? (int)f : -1);
    say_e("closed", CloseHandle(h));
    h = NULL;
    r = make(3, &s, &h);
    GetHandleInformation(h, &f);
    say("for children too %lx, %lu", r, f);
    CloseHandle(h);
    say("no place %lx", make(3, NULL, NULL));
}
T(MFCreateDXGISurfaceBuffer) {
    ID3D11Device *d = NULL;
    ID3D11Texture2D *t = NULL;
    IMFMediaBuffer *b = NULL;
    D3D11_TEXTURE2D_DESC x = {64, 16, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, {1}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET};
    say("device %lx", D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d, NULL, NULL));
    if (d) say("picture %lx", ID3D11Device_CreateTexture2D(d, &x, NULL, &t));
    if (t) {
        HRESULT r = MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)t, 0, FALSE, &b);
        say("buffer %lx %d", r, b != NULL);
    }
    if (b) {
        DWORD most = 0, now = 9;
        IMFDXGIBuffer *g = NULL;
        ID3D11Texture2D *back = NULL;
        IMFMediaBuffer_GetMaxLength(b, &most), IMFMediaBuffer_GetCurrentLength(b, &now);
        say("room for %lu, holds %lu", most, now);
        say("%lx", IMFMediaBuffer_QueryInterface(b, &IID_IMFDXGIBuffer, (void **)&g));
        if (g) IMFDXGIBuffer_GetResource(g, &IID_ID3D11Texture2D, (void **)&back), say("the same picture %d", back == t);
        BYTE *p = NULL;
        HRESULT r = IMFMediaBuffer_Lock(b, &p, &most, &now);
        say("locked %lx, first bytes zero %d", r, p && !*(DWORD *)p);
        if (p) IMFMediaBuffer_Unlock(b);
        if (back) ID3D11Texture2D_Release(back);
        if (g) IMFDXGIBuffer_Release(g);
        IMFMediaBuffer_Release(b);
    }
    b = NULL;
    say("no picture %lx", MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, NULL, 0, FALSE, &b));
    if (t) say("another kind %lx", MFCreateDXGISurfaceBuffer(&IID_IUnknown, (IUnknown *)t, 0, FALSE, &b));
    if (t) ID3D11Texture2D_Release(t);
    if (d) ID3D11Device_Release(d);
}
