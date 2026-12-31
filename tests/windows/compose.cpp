// libs: d3d11 dxgi dcomp user32 ole32
// quiet
#include <windows.h>
#include <stdio.h>
#include <d3d11.h>
#include <dxgi1_3.h>
#include <dcomp.h>

#define P(x) do { HRESULT h_ = (x); printf("%s = %08lx\n", #x, h_); fflush(stdout); } while (0)
#define SHOWN(x) printf("%s %s\n", #x, SUCCEEDED(x) ? "works" : "fails")

static ID3D11Device *d3;
static ID3D11DeviceContext *cx;
static IDXGIDevice *dx;
static HWND window, child;

static void paint(IDCompositionSurface *s, const RECT *part, const float *color) {
    ID3D11Texture2D *tex = 0;
    ID3D11RenderTargetView *rt = 0;
    POINT off = {0};
    P(s->BeginDraw(part, __uuidof(ID3D11Texture2D), (void **)&tex, &off));
    if (!tex) return;
    D3D11_TEXTURE2D_DESC d;
    tex->GetDesc(&d);
    printf("texture for drawing, format %d, room %d\n", d.Format, d.Width >= 32 && d.Height >= 32);
    P(d3->CreateRenderTargetView(tex, 0, &rt));
    cx->ClearRenderTargetView(rt, color);
    rt->Release();
    tex->Release();
    P(s->EndDraw());
}

static void simple() {
    IDCompositionDevice *dc = 0;
    IDCompositionTarget *t = 0, *t2 = 0;
    IDCompositionVisual *v = 0, *v2 = 0;
    IDCompositionSurface *s = 0;
    float red[4] = {1, 0, 0, 1};
    BOOL valid = 0;
    DCOMPOSITION_FRAME_STATISTICS st = {0};
    P(DCompositionCreateDevice(dx, __uuidof(IDCompositionDevice), (void **)&dc));
    P(dc->CreateTargetForHwnd(window, TRUE, &t));
    P(dc->CreateTargetForHwnd(window, TRUE, &t2));
    P(dc->CreateTargetForHwnd(GetDesktopWindow(), TRUE, &t2));
    P(dc->CreateTargetForHwnd((HWND)0x1234, TRUE, &t2));
    P(dc->CreateVisual(&v));
    P(dc->CreateVisual(&v2));
    P(v->SetOffsetX(5.0f));
    P(v->SetOffsetY(7.0f));
    P(v->AddVisual(v2, FALSE, 0));
    P(v->AddVisual(v2, FALSE, 0));
    P(dc->CreateSurface(64, 64, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s));
    paint(s, 0, red);
    P(v2->SetContent(s));
    P(t->SetRoot(v));
    P(dc->Commit());
    P(dc->WaitForCommitCompletion());
    P(dc->GetFrameStatistics(&st));
    printf("rate %d, frequency %lld, time goes on %d\n", st.currentCompositionRate.Numerator > 0, st.timeFrequency.QuadPart, st.nextEstimatedFrameTime.QuadPart > st.lastFrameTime.QuadPart);
    P(v2->SetContent(0));
    P(v->RemoveVisual(v2));
    P(v->RemoveVisual(v2));
    v2->Release();
    s->Release();
    P(dc->Commit());
    P(dc->WaitForCommitCompletion());
    P(dc->Commit());
    P(dc->CheckDeviceState(&valid));
    printf("valid %d\n", valid);
    t->Release();
    v->Release();
    P(dc->Commit());
    printf("device left %lu\n", dc->Release());
}

static void more() {
    IDCompositionDesktopDevice *dc = 0;
    IDCompositionDevice3 *d33 = 0;
    IDCompositionTarget *t = 0, *t2 = 0, *t3 = 0;
    IDCompositionVisual2 *v = 0, *v2 = 0;
    P(DCompositionCreateDevice3(dx, __uuidof(IDCompositionDesktopDevice), (void **)&dc));
    P(dc->QueryInterface(__uuidof(IDCompositionDevice3), (void **)&d33));
    P(dc->CreateTargetForHwnd(window, TRUE, &t));
    P(dc->CreateTargetForHwnd(window, FALSE, &t2));
    P(dc->CreateTargetForHwnd(child, FALSE, &t3));
    P(dc->CreateVisual(&v));
    P(dc->CreateVisual(&v2));
    IDCompositionAnimation *an = 0;
    P(dc->CreateAnimation(&an));
    P(an->AddCubic(0.0, 0, 1, 0, 0));
    P(an->End(1.0, 10));
    P(v->SetOffsetX(an));
    IDCompositionRectangleClip *cl = 0;
    D2D_RECT_F rc = {0, 0, 20, 20};
    P(dc->CreateRectangleClip(&cl));
    P(cl->SetRight(30.0f));
    P(v->SetClip(cl));
    P(v2->SetClip(rc));
    IDCompositionScaleTransform *sc = 0;
    P(dc->CreateScaleTransform(&sc));
    P(sc->SetScaleX(2.0f));
    P(v2->SetTransform(sc));
    IDCompositionEffectGroup *eg = 0;
    P(dc->CreateEffectGroup(&eg));
    P(eg->SetOpacity(0.5f));
    P(v2->SetEffect(eg));
    IDCompositionGaussianBlurEffect *bl = 0;
    P(d33->CreateGaussianBlurEffect(&bl));
    P(bl->SetStandardDeviation(3.0f));
    P(v->SetEffect(bl));
    P(v->SetBitmapInterpolationMode(DCOMPOSITION_BITMAP_INTERPOLATION_MODE_LINEAR));
    P(v->SetBorderMode(DCOMPOSITION_BORDER_MODE_INHERIT));
    P(v->SetOpacityMode(DCOMPOSITION_OPACITY_MODE_LAYER));
    P(v->AddVisual(v2, TRUE, 0));
    P(t->SetRoot(v));

    IDXGIAdapter *ad = 0;
    IDXGIFactory2 *fa = 0;
    IDXGIFactoryMedia *fm = 0;
    P(dx->GetAdapter(&ad));
    P(ad->GetParent(__uuidof(IDXGIFactory2), (void **)&fa));
    P(fa->QueryInterface(__uuidof(IDXGIFactoryMedia), (void **)&fm));
    DXGI_SWAP_CHAIN_DESC1 de = {0};
    de.Width = de.Height = 64;
    de.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    de.SampleDesc.Count = 1;
    de.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    de.BufferCount = 2;
    de.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    de.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    IDXGISwapChain1 *sw = 0, *s2 = 0;
    P(fa->CreateSwapChainForComposition(dx, &de, 0, &sw));
    P(v2->SetContent(sw));
    P(dc->Commit());
    for (int i = 0; i < 5; i++) SHOWN(sw->Present(i & 1, 0));
    HANDLE sh = 0;
    IUnknown *us = 0;
    P(DCompositionCreateSurfaceHandle(COMPOSITIONOBJECT_ALL_ACCESS, 0, &sh));
    de.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
    P(fm->CreateSwapChainForCompositionSurfaceHandle(dx, sh, &de, 0, &s2));
    P(dc->CreateSurfaceFromHandle(sh, &us));
    P(v->SetContent(us));
    P(dc->Commit());
    SHOWN(s2->Present(1, 0));
    IUnknown *uh = 0;
    P(dc->CreateSurfaceFromHwnd(window, &uh));

    IDCompositionSurfaceFactory *sf = 0;
    IDCompositionSurface *su = 0;
    IDCompositionVirtualSurface *vs = 0;
    RECT part = {0, 0, 100, 100};
    float green[4] = {0, 1, 0, 1};
    P(dc->CreateSurfaceFactory(dx, &sf));
    P(sf->CreateSurface(32, 32, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &su));
    P(sf->CreateVirtualSurface(1000, 1000, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &vs));
    paint(vs, &part, green);
    P(vs->Resize(500, 500));
    P(v2->SetContent(vs));
    P(dc->Commit());
    P(DCompositionAttachMouseWheelToHwnd(v, window, TRUE));
    P(DCompositionAttachMouseDragToHwnd(v, window, TRUE));
    P(dc->Commit());
    P(dc->WaitForCommitCompletion());
}

static void clock_of_screen() {
    COMPOSITION_FRAME_ID made = 0, over = 0, none = 0;
    COMPOSITION_FRAME_STATS fs = {0};
    COMPOSITION_TARGET_ID ids[8] = {0};
    COMPOSITION_TARGET_STATS ts = {0};
    UINT real = 0;
    HANDLE ev = CreateEventA(0, 1, 1, 0);
    P(DCompositionGetFrameId(COMPOSITION_FRAME_ID_CREATED, &made));
    P(DCompositionGetFrameId(COMPOSITION_FRAME_ID_COMPLETED, &over));
    P(DCompositionGetFrameId((COMPOSITION_FRAME_ID_TYPE)3, &none));
    printf("in order %d\n", over && over <= made);
    P(DCompositionGetStatistics(over, &fs, 8, ids, &real));
    printf("screens %d, times %d\n", real > 0, fs.startTime < fs.targetTime && fs.framePeriod > 0);
    P(DCompositionGetTargetStatistics(over, ids, &ts));
    printf("a picture lasts %d\n", ts.vblankDuration > 0);
    P(DCompositionBoostCompositorClock(TRUE));
    P(DCompositionBoostCompositorClock(FALSE));
    P(DCompositionBoostCompositorClock(FALSE));
    P(DCompositionWaitForCompositorClock(1, &ev, 100));
    P(DCompositionWaitForCompositorClock(0, 0, INFINITE));
    ResetEvent(ev);
    P(DCompositionWaitForCompositorClock(1, &ev, 0));
    P(DCompositionWaitForCompositorClock(1, &ev, 100));
}

int main() {
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    WNDCLASSA c = {0};
    c.lpfnWndProc = DefWindowProcA;
    c.lpszClassName = "compose";
    RegisterClassA(&c);
    window = CreateWindowExA(WS_EX_NOREDIRECTIONBITMAP, "compose", "a", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 300, 200, 0, 0, 0, 0);
    child = CreateWindowExA(0, "compose", "b", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, window, 0, 0, 0);
    P(D3D11CreateDevice(0, D3D_DRIVER_TYPE_WARP, 0, D3D11_CREATE_DEVICE_BGRA_SUPPORT, 0, 0, D3D11_SDK_VERSION, &d3, 0, &cx));
    if (!d3) return 1;
    P(d3->QueryInterface(__uuidof(IDXGIDevice), (void **)&dx));
    simple();
    more();
    clock_of_screen();
    printf("end\n");
    fflush(stdout);
    ExitProcess(0);
}
