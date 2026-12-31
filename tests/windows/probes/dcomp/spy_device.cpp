#include "spy.h"
#include <d3d11.h>
#include <dxgi1_3.h>
#include <dcomp.h>
#pragma comment(lib,"d3d11")
#pragma comment(lib,"dxgi")
#pragma comment(lib,"dcomp")
#pragma comment(lib,"user32")
#pragma comment(lib,"ole32")
#define P(x) do { fprintf(g_log, "## %s\n", #x); HRESULT h_ = (x); fprintf(g_log, "##    = %08lx\n", h_); fflush(g_log); } while (0)
int main() {
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    FILE *f = fopen("spy_device.log", "w"); spy_init(f);
    spy_on(L"dcomp.dll", "Composition Flip Token Visual DdDDI");
    spy_on(L"dxgi.dll", "Composition");
    spy_on(L"d3d11.dll", "Composition");
    spy_on(L"user32.dll", "DComposition CompositionInputSink");
    ID3D11Device *d3 = 0; ID3D11DeviceContext *cx = 0;
    P(D3D11CreateDevice(0, D3D_DRIVER_TYPE_WARP, 0, D3D11_CREATE_DEVICE_BGRA_SUPPORT, 0, 0, D3D11_SDK_VERSION, &d3, 0, &cx));
    IDXGIDevice *dx = 0; d3->QueryInterface(__uuidof(IDXGIDevice), (void**)&dx);
    WNDCLASSA c = {0}; c.lpfnWndProc = DefWindowProcA; c.lpszClassName = "dc"; RegisterClassA(&c);
    HWND h = CreateWindowExA(WS_EX_NOREDIRECTIONBITMAP, "dc", "dc", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 300, 200, 0, 0, 0, 0);
    IDCompositionDevice *dc = 0;
    P(DCompositionCreateDevice(dx, __uuidof(IDCompositionDevice), (void**)&dc));
    IDCompositionTarget *t = 0; P(dc->CreateTargetForHwnd(h, TRUE, &t));
    IDCompositionVisual *v = 0, *v2 = 0; P(dc->CreateVisual(&v)); P(dc->CreateVisual(&v2));
    P(v->SetOffsetX(5.0f)); P(v->SetOffsetY(7.0f));
    P(v->AddVisual(v2, FALSE, 0));
    IDCompositionSurface *s = 0; P(dc->CreateSurface(64, 64, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s));
    ID3D11Texture2D *tex = 0; POINT off = {0};
    P(s->BeginDraw(0, __uuidof(ID3D11Texture2D), (void**)&tex, &off));
    ID3D11RenderTargetView *rt = 0; float red[4] = {1,0,0,1};
    P(d3->CreateRenderTargetView(tex, 0, &rt)); cx->ClearRenderTargetView(rt, red); rt->Release(); tex->Release();
    P(s->EndDraw());
    P(v2->SetContent(s));
    P(t->SetRoot(v));
    P(dc->Commit());
    P(dc->WaitForCommitCompletion());
    DCOMPOSITION_FRAME_STATISTICS st = {0}; P(dc->GetFrameStatistics(&st));
    fprintf(f, "## stats rate %u/%u\n", st.currentCompositionRate.Numerator, st.currentCompositionRate.Denominator);
    P(v2->SetContent(0)); P(v->RemoveVisual(v2)); v2->Release(); s->Release();
    P(dc->Commit()); P(dc->WaitForCommitCompletion());
    P(dc->Commit());
    BOOL valid = 0; P(dc->CheckDeviceState(&valid)); fprintf(f, "## valid %d\n", valid);
    t->Release(); v->Release();
    P(dc->Commit());
    ULONG left = dc->Release(); fprintf(f, "## left %lu\n", left);
    DestroyWindow(h);
    fprintf(f, "## end\n"); fclose(f);
    return 0;
}
