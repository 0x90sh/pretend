#include "spy.h"
#include <d3d11.h>
#include <dxgi1_3.h>
#include <dcomp.h>
#include <initguid.h>
#pragma comment(lib,"d3d11")
#pragma comment(lib,"dxgi")
#pragma comment(lib,"dcomp")
#pragma comment(lib,"user32")
#pragma comment(lib,"ole32")
#define P(x) do { fprintf(g_log, "## %s\n", #x); HRESULT h_ = (x); fprintf(g_log, "##    = %08lx\n", h_); fflush(g_log); } while (0)
int main() {
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    FILE *f = fopen("spy_more.log", "w"); spy_init(f);
    spy_on(L"dcomp.dll", "Composition Flip Token Visual DdDDI");
    spy_on(L"dxgi.dll", "Composition");
    spy_on(L"d3d11.dll", "Composition");
    spy_on(L"user32.dll", "DComposition CompositionInputSink");
    ID3D11Device *d3 = 0; ID3D11DeviceContext *cx = 0;
    P(D3D11CreateDevice(0, D3D_DRIVER_TYPE_WARP, 0, D3D11_CREATE_DEVICE_BGRA_SUPPORT, 0, 0, D3D11_SDK_VERSION, &d3, 0, &cx));
    IDXGIDevice *dx = 0; d3->QueryInterface(__uuidof(IDXGIDevice), (void**)&dx);
    WNDCLASSA c = {0}; c.lpfnWndProc = DefWindowProcA; c.lpszClassName = "dc"; RegisterClassA(&c);
    HWND h = CreateWindowExA(WS_EX_NOREDIRECTIONBITMAP, "dc", "dc", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 300, 200, 0, 0, 0, 0);
    HWND k = CreateWindowExA(0, "dc", "kid", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, h, 0, 0, 0);
    IDCompositionDesktopDevice *dc = 0;
    P(DCompositionCreateDevice3(dx, __uuidof(IDCompositionDesktopDevice), (void**)&dc));
    IDCompositionDevice3 *d33 = 0; P(dc->QueryInterface(__uuidof(IDCompositionDevice3), (void**)&d33));
    IDCompositionTarget *t = 0, *t2 = 0, *t3 = 0, *t4 = 0; P(dc->CreateTargetForHwnd(h, TRUE, &t));
    P(dc->CreateTargetForHwnd(h, TRUE, &t2));
    P(dc->CreateTargetForHwnd(h, FALSE, &t2));
    P(dc->CreateTargetForHwnd(k, FALSE, &t3));
    P(dc->CreateTargetForHwnd(GetDesktopWindow(), FALSE, &t4));
    P(dc->CreateTargetForHwnd((HWND)0x1234, FALSE, &t4));
    IDCompositionVisual2 *v = 0, *v2 = 0; P(dc->CreateVisual(&v)); P(dc->CreateVisual(&v2));
    IDCompositionAnimation *an = 0; P(dc->CreateAnimation(&an)); P(an->AddCubic(0.0, 0, 1, 0, 0)); P(an->End(1.0, 10));
    P(v->SetOffsetX(an));
    IDCompositionRectangleClip *cl = 0; P(dc->CreateRectangleClip(&cl)); P(cl->SetRight(30.0f)); P(v->SetClip(cl));
    D2D_RECT_F rc = {0,0,20,20}; P(v2->SetClip(rc));
    IDCompositionScaleTransform *sc = 0; P(dc->CreateScaleTransform(&sc)); P(sc->SetScaleX(2.0f)); P(v2->SetTransform(sc));
    IDCompositionEffectGroup *eg = 0; P(dc->CreateEffectGroup(&eg)); P(eg->SetOpacity(0.5f)); P(v2->SetEffect(eg));
    IDCompositionGaussianBlurEffect *bl = 0; P(d33->CreateGaussianBlurEffect(&bl)); P(bl->SetStandardDeviation(3.0f)); P(v->SetEffect(bl));
    P(v->SetBitmapInterpolationMode(DCOMPOSITION_BITMAP_INTERPOLATION_MODE_LINEAR));
    P(v->AddVisual(v2, TRUE, 0)); P(t->SetRoot(v)); P(v->SetOpacityMode(DCOMPOSITION_OPACITY_MODE_LAYER));
    IDXGIAdapter *ad = 0; dx->GetAdapter(&ad); IDXGIFactory2 *fa = 0; ad->GetParent(__uuidof(IDXGIFactory2), (void**)&fa);
    DXGI_SWAP_CHAIN_DESC1 de = {0}; de.Width = 64; de.Height = 64; de.Format = DXGI_FORMAT_B8G8R8A8_UNORM; de.SampleDesc.Count = 1;
    de.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; de.BufferCount = 2; de.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; de.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    IDXGISwapChain1 *sw = 0; P(fa->CreateSwapChainForComposition(dx, &de, 0, &sw));
    P(v2->SetContent(sw)); P(dc->Commit());
    P(sw->Present(0, 0)); P(sw->Present(1, 0)); P(sw->Present(1, 0));
    HANDLE sh = 0; P(DCompositionCreateSurfaceHandle(COMPOSITIONOBJECT_ALL_ACCESS, 0, &sh));
    IDXGIFactoryMedia *fm = 0; P(fa->QueryInterface(__uuidof(IDXGIFactoryMedia), (void**)&fm));
    IDXGISwapChain1 *s2 = 0; de.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT; P(fm->CreateSwapChainForCompositionSurfaceHandle(dx, sh, &de, 0, &s2));
    IUnknown *us = 0; P(dc->CreateSurfaceFromHandle(sh, &us)); P(v->SetContent(us)); P(dc->Commit());
    P(s2->Present(1, 0));
    IUnknown *uh = 0; P(dc->CreateSurfaceFromHwnd(h, &uh));
    P(dc->CreateSurfaceFromHwnd(k, &uh));
    IDCompositionSurfaceFactory *sf = 0; P(dc->CreateSurfaceFactory(dx, &sf));
    IDCompositionSurface *su = 0; P(sf->CreateSurface(32, 32, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &su));
    IDCompositionVirtualSurface *vs = 0; P(sf->CreateVirtualSurface(1000, 1000, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &vs));
    ID3D11Texture2D *tex = 0; POINT off = {0}; RECT part = {0,0,100,100}; P(vs->BeginDraw(&part, __uuidof(ID3D11Texture2D), (void**)&tex, &off)); P(vs->EndDraw());
    P(v2->SetContent(vs));
    P(dc->Commit());
    COMPOSITION_FRAME_ID id = 0; P(DCompositionGetFrameId(COMPOSITION_FRAME_ID_CREATED, &id)); P(DCompositionGetFrameId(COMPOSITION_FRAME_ID_CONFIRMED, &id)); P(DCompositionGetFrameId(COMPOSITION_FRAME_ID_COMPLETED, &id)); P(DCompositionGetFrameId((COMPOSITION_FRAME_ID_TYPE)3, &id));
    P(DCompositionGetFrameId(COMPOSITION_FRAME_ID_COMPLETED, &id));
    COMPOSITION_FRAME_STATS fs; COMPOSITION_TARGET_ID ti[8]; UINT real = 0; memset(&fs, 0, sizeof fs); memset(ti, 0, sizeof ti);
    P(DCompositionGetStatistics(id, &fs, 8, ti, &real)); fprintf(f, "## real %u\n", real); hex("stats", (u64)&fs, sizeof fs); hex("ids", (u64)ti, sizeof ti);
    COMPOSITION_TARGET_STATS ts; memset(&ts, 0, sizeof ts); P(DCompositionGetTargetStatistics(id, ti, &ts)); hex("target", (u64)&ts, sizeof ts);
    P(DCompositionBoostCompositorClock(TRUE)); P(DCompositionBoostCompositorClock(FALSE)); P(DCompositionBoostCompositorClock(FALSE));
    HANDLE ev = CreateEventA(0, 1, 1, 0);
    P(DCompositionWaitForCompositorClock(1, &ev, 100)); P(DCompositionWaitForCompositorClock(0, 0, 100)); P(DCompositionWaitForCompositorClock(0, 0, INFINITE)); ResetEvent(ev); P(DCompositionWaitForCompositorClock(1, &ev, 0));P(DCompositionWaitForCompositorClock(1, &ev, 100));
    P(DCompositionAttachMouseWheelToHwnd(v, h, TRUE)); P(DCompositionAttachMouseDragToHwnd(v, h, TRUE)); P(dc->Commit());
    P(dc->WaitForCommitCompletion());
    fprintf(f, "## end\n"); fclose(f);
    ExitProcess(0);
}
