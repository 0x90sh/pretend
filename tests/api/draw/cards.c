// libs: user32 gdi32 opengl32 d3d11 dxgi dwrite d3d9 dxguid
// The way to the graphics card: OpenGL, Direct3D and DirectWrite.
#define COBJMACROS
#include "draw.h"
#include <d3d11.h>
#include <d3d9.h>
#include <dxgi.h>

static HWND window(void) {
    return CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 64, 48, NULL, NULL, NULL, NULL);
}
static PIXELFORMATDESCRIPTOR wanted(void) {
    PIXELFORMATDESCRIPTOR p = {sizeof p, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32};
    p.cDepthBits = 24;
    return p;
}
T(ChoosePixelFormat) {
    HWND w = window();
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR p = wanted(), g;
    int n = ChoosePixelFormat(dc, &p);
    say("%d", n > 0);
    say("%d", DescribePixelFormat(dc, n, sizeof g, &g) > 0);
    say("%d %d %d", (g.dwFlags & PFD_SUPPORT_OPENGL) != 0, g.iPixelType, g.cColorBits);
    say("no dc: %d", ChoosePixelFormat(NULL, &p));
    ReleaseDC(w, dc), DestroyWindow(w);
}
T(DescribePixelFormat) {
    HWND w = window();
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR g = {0};
    int n = DescribePixelFormat(dc, 1, 0, NULL);
    say("%d", n > 0);
    say("%d", DescribePixelFormat(dc, 1, sizeof g, &g) == n);
    say("%u %u %d", g.nSize, g.nVersion, g.cColorBits > 0);
    say("too far: %d", DescribePixelFormat(dc, n + 1, sizeof g, &g));
    ReleaseDC(w, dc), DestroyWindow(w);
}
T(SetPixelFormat) {
    HWND w = window();
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR p = wanted();
    int n = ChoosePixelFormat(dc, &p);
    say("%d", SetPixelFormat(dc, n, &p));
    say("%d", GetPixelFormat(dc) == n);
    HGLRC gl = wglCreateContext(dc);
    say("%d %d", gl != NULL, wglMakeCurrent(dc, gl));
    say("%d", wglGetCurrentContext() == gl);
    wglMakeCurrent(NULL, NULL), wglDeleteContext(gl);
    say_e("no such one", SetPixelFormat(dc, 100000, &p));
    ReleaseDC(w, dc), DestroyWindow(w);
}
T(GetPixelFormat) {
    HWND w = window();
    HDC dc = GetDC(w);
    say("%d", GetPixelFormat(dc));
    say("%d", GetPixelFormat(NULL));
    ReleaseDC(w, dc), DestroyWindow(w);
}
T(SwapBuffers) {
    HWND w = window();
    HDC dc = GetDC(w);
    say("no format: %d", SwapBuffers(dc));
    say("no dc: %d", SwapBuffers(NULL));
    ReleaseDC(w, dc), DestroyWindow(w);
}
T(D3D11CreateDevice) {
    ID3D11Device *d = NULL;
    ID3D11DeviceContext *c = NULL;
    D3D_FEATURE_LEVEL got = 0, ask[] = {D3D_FEATURE_LEVEL_11_0};
    say("%lx", D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, ask, 1, D3D11_SDK_VERSION, &d, &got, &c));
    say("%x", got);
    D3D11_TEXTURE2D_DESC t = {4, 2, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET};
    ID3D11Texture2D *a = NULL, *b = NULL;
    say("%lx", ID3D11Device_CreateTexture2D(d, &t, NULL, &a));
    t.Usage = D3D11_USAGE_STAGING, t.BindFlags = 0, t.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    say("%lx", ID3D11Device_CreateTexture2D(d, &t, NULL, &b));
    ID3D11RenderTargetView *v = NULL;
    say("%lx", ID3D11Device_CreateRenderTargetView(d, (ID3D11Resource *)a, NULL, &v));
    FLOAT color[] = {1, 0.5f, 0, 1};
    ID3D11DeviceContext_ClearRenderTargetView(c, v, color);
    ID3D11DeviceContext_CopyResource(c, (ID3D11Resource *)b, (ID3D11Resource *)a);
    D3D11_MAPPED_SUBRESOURCE m = {0};
    say("%lx", ID3D11DeviceContext_Map(c, (ID3D11Resource *)b, 0, D3D11_MAP_READ, 0, &m));
    say_bytes("points", m.pData, 16);
    ID3D11DeviceContext_Unmap(c, (ID3D11Resource *)b, 0);
    say("wrong version: %lx", D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, 0, NULL, 0, 1, NULL, NULL, NULL));
    ID3D11RenderTargetView_Release(v), ID3D11Texture2D_Release(a), ID3D11Texture2D_Release(b);
    ID3D11DeviceContext_Release(c), say("%lu", ID3D11Device_Release(d));
}
static void factory(HRESULT(WINAPI *make)(REFIID, void **), const IID *id) {
    IDXGIFactory *f = NULL;
    IDXGIAdapter *a = NULL;
    say("%lx", make(id, (void **)&f));
    say("%lx", IDXGIFactory_EnumAdapters(f, 0, &a));
    DXGI_ADAPTER_DESC d;
    say("%lx %d", IDXGIAdapter_GetDesc(a, &d), d.Description[0] != 0);
    say("%lx", IDXGIFactory_EnumAdapters(f, 99, &a));
    say("%lx", make(&IID_IDXGIDevice, (void **)&f));
}
T(CreateDXGIFactory) {
    factory(CreateDXGIFactory, &IID_IDXGIFactory);
}
T(CreateDXGIFactory1) {
    factory(CreateDXGIFactory1, &IID_IDXGIFactory1);
}
HRESULT WINAPI DWriteCreateFactory(int type, REFIID id, IUnknown **f);
typedef HRESULT(WINAPI *method)();
static method of(void *o, int i) {
    return (*(method **)o)[i];
}
T(DWriteCreateFactory) {
    static const GUID id = {0xb859ee5a, 0xd838, 0x4b5b, {0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48}};
    IUnknown *f = NULL;
    say("%lx", DWriteCreateFactory(0, &id, &f));
    void *fonts = NULL, *format = NULL, *layout = NULL;
    say("%lx", of(f, 3)(f, &fonts, FALSE));
    UINT i = 0;
    BOOL there = 0;
    say("%lx", of(fonts, 5)(fonts, L"Arial", &i, &there));
    say("%d", there);
    say("%lx", ((HRESULT(WINAPI *)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, void **))of(f, 15))(f, L"Arial", NULL, 400, 0, 5, 20, L"en-us", &format));
    say("%lx", ((HRESULT(WINAPI *)(void *, const WCHAR *, UINT, void *, FLOAT, FLOAT, void **))of(f, 18))(f, L"Hello, world", 12, format, 500, 100, &layout));
    // DWRITE_TEXT_METRICS: left, top, width, width with trailing spaces, height, layout width,
    // layout height, bidi depth, lines
    FLOAT m[9] = {0};
    say("%lx", of(layout, 60)(layout, m));
    say("%.3f %.3f %.3f %u", m[2], m[3], m[4], ((UINT *)m)[8]);
    IUnknown_Release((IUnknown *)layout), IUnknown_Release((IUnknown *)format), IUnknown_Release((IUnknown *)fonts), IUnknown_Release(f);
    say("%lx", DWriteCreateFactory(0, &IID_IDXGIDevice, &f));
}
T(Direct3DCreate9) {
    say("wrong version: %d", Direct3DCreate9(3) != NULL);
    IDirect3D9 *d = Direct3DCreate9(D3D_SDK_VERSION);
    say("%d", d != NULL);
    say("%d", IDirect3D9_GetAdapterCount(d) > 0);
    D3DDISPLAYMODE m = {0};
    say("%lx %d", IDirect3D9_GetAdapterDisplayMode(d, 0, &m), m.Width > 0);
    say("%u", m.Format);
    say("%lu", IDirect3D9_Release(d));
}
