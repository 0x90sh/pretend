// libs: user32 d3d11 dxgi d3dcompiler
// quiet
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi1_4.h>
#include <cstdio>
#include <cstring>

#define TRY(x) { HRESULT h = (x); if (FAILED(h)) { printf("%s: %lx\n", #x, h); return 1; } }
#define ID(t) __uuidof(t), (void **)

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;

static UINT mix(const void *p, UINT rows, UINT row, UINT words) {
    UINT sum = 0;
    for (UINT y = 0; y < rows; y++)
        for (UINT x = 0; x < words; x++) sum = sum * 31 + ((const UINT *)((const char *)p + y * row))[x];
    return sum;
}

static int compute() {
    const char *src =
        "StructuredBuffer<uint> a : register(t0); RWStructuredBuffer<uint> b : register(u0);\n"
        "[numthreads(8,1,1)] void main(uint3 i : SV_DispatchThreadID) {\n"
        "  uint x = a[i.x % 16];\n"
        "  for (uint k = 0; k < 40; k++) x = (x * 1664525u + 1013904223u) ^ (x >> 7);\n"
        "  b[i.x] = x + i.x; }";
    ID3DBlob *code, *err = 0;
    TRY(D3DCompile(src, strlen(src), 0, 0, 0, "main", "cs_5_0", 0, 0, &code, &err));
    ID3D11ComputeShader *shader;
    TRY(dev->CreateComputeShader(code->GetBufferPointer(), code->GetBufferSize(), 0, &shader));
    UINT in[16];
    for (int i = 0; i < 16; i++) in[i] = i * i + 3;
    D3D11_BUFFER_DESC d = {64, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, D3D11_RESOURCE_MISC_BUFFER_STRUCTURED, 4};
    D3D11_SUBRESOURCE_DATA s = {in};
    ID3D11Buffer *a, *b, *c;
    TRY(dev->CreateBuffer(&d, &s, &a));
    d.ByteWidth = 256;
    d.BindFlags = D3D11_BIND_UNORDERED_ACCESS;
    TRY(dev->CreateBuffer(&d, 0, &b));
    D3D11_BUFFER_DESC e = {256, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ, 0, 0};
    TRY(dev->CreateBuffer(&e, 0, &c));
    ID3D11ShaderResourceView *v;
    ID3D11UnorderedAccessView *u;
    TRY(dev->CreateShaderResourceView(a, 0, &v));
    TRY(dev->CreateUnorderedAccessView(b, 0, &u));
    ctx->CSSetShaderResources(0, 1, &v);
    ctx->CSSetUnorderedAccessViews(0, 1, &u, 0);
    ctx->CSSetShader(shader, 0, 0);
    ctx->Dispatch(8, 1, 1);
    ctx->CopyResource(c, b);
    D3D11_MAPPED_SUBRESOURCE m;
    TRY(ctx->Map(c, 0, D3D11_MAP_READ, 0, &m));
    const UINT *w = (const UINT *)m.pData;
    printf("computed %08x %08x, sum %08x\n", w[0], w[63], mix(w, 1, 0, 64));
    ctx->Unmap(c, 0);
    return 0;
}

static int triangle() {
    const char *vs =
        "float4 main(uint i : SV_VertexID, out float2 t : T) : SV_Position {\n"
        "  t = float2(i == 1 ? 1 : 0, i == 2 ? 1 : 0); return float4(i == 1 ? 1 : -1, i == 2 ? 1 : -1, 0.5, 1); }";
    const char *ps = "float4 main(float4 p : SV_Position, float2 t : T) : SV_Target { return float4(t, sqrt(t.x * t.y), 1); }";
    ID3DBlob *bv, *bp, *err = 0;
    TRY(D3DCompile(vs, strlen(vs), 0, 0, 0, "main", "vs_4_0", 0, 0, &bv, &err));
    TRY(D3DCompile(ps, strlen(ps), 0, 0, 0, "main", "ps_4_0", 0, 0, &bp, &err));
    ID3D11VertexShader *V;
    ID3D11PixelShader *P;
    TRY(dev->CreateVertexShader(bv->GetBufferPointer(), bv->GetBufferSize(), 0, &V));
    TRY(dev->CreatePixelShader(bp->GetBufferPointer(), bp->GetBufferSize(), 0, &P));
    D3D11_TEXTURE2D_DESC t = {64, 64, 1, 1, DXGI_FORMAT_R8G8B8A8_UNORM, {1, 0}, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0};
    ID3D11Texture2D *to, *back;
    TRY(dev->CreateTexture2D(&t, 0, &to));
    t.Usage = D3D11_USAGE_STAGING;
    t.BindFlags = 0;
    t.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    TRY(dev->CreateTexture2D(&t, 0, &back));
    ID3D11RenderTargetView *view;
    TRY(dev->CreateRenderTargetView(to, 0, &view));
    float blue[4] = {0, 0, 1, 1};
    ctx->ClearRenderTargetView(view, blue);
    ctx->OMSetRenderTargets(1, &view, 0);
    D3D11_VIEWPORT port = {0, 0, 64, 64, 0, 1};
    ctx->RSSetViewports(1, &port);
    ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ctx->VSSetShader(V, 0, 0);
    ctx->PSSetShader(P, 0, 0);
    D3D11_RASTERIZER_DESC rd = {D3D11_FILL_SOLID, D3D11_CULL_NONE};
    ID3D11RasterizerState *rs;
    TRY(dev->CreateRasterizerState(&rd, &rs));
    ctx->RSSetState(rs);
    ctx->Draw(3, 0);
    ctx->CopyResource(back, to);
    D3D11_MAPPED_SUBRESOURCE m;
    TRY(ctx->Map(back, 0, D3D11_MAP_READ, 0, &m));
    const char *p = (const char *)m.pData;
    printf("drawn %08x %08x, sum %08x\n", *(const UINT *)(p + 32 * m.RowPitch + 40), *(const UINT *)p, mix(p, 64, m.RowPitch, 64));
    ctx->Unmap(back, 0);
    return 0;
}

static int window() {
    D3D11_QUERY_DESC q = {D3D11_QUERY_EVENT, 0};
    ID3D11Query *over;
    TRY(dev->CreateQuery(&q, &over));
    ctx->End(over);
    ctx->Flush();
    BOOL done = 0;
    while (ctx->GetData(over, &done, 4, 0) == S_FALSE) Sleep(1);
    printf("over %d\n", done);
    HWND w = CreateWindowExA(0, "STATIC", "never shown", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, 0, 0, 0, 0);
    IDXGIDevice *own;
    IDXGIAdapter *card;
    IDXGIFactory2 *maker;
    TRY(dev->QueryInterface(ID(IDXGIDevice) &own));
    TRY(own->GetAdapter(&card));
    TRY(card->GetParent(ID(IDXGIFactory2) &maker));
    DXGI_SWAP_EFFECT how[] = {DXGI_SWAP_EFFECT_DISCARD, DXGI_SWAP_EFFECT_FLIP_DISCARD};
    for (int kind = 0; kind < 2; kind++) {
        DXGI_SWAP_CHAIN_DESC1 s = {160, 100, DXGI_FORMAT_R8G8B8A8_UNORM, 0, {1, 0}, DXGI_USAGE_RENDER_TARGET_OUTPUT, 2, DXGI_SCALING_STRETCH, how[kind], DXGI_ALPHA_MODE_UNSPECIFIED, 0};
        IDXGISwapChain1 *chain;
        TRY(maker->CreateSwapChainForHwnd(dev, w, &s, 0, 0, &chain));
        int shown = 0;
        for (int i = 0; i < 6; i++) {
            ID3D11Texture2D *back;
            ID3D11RenderTargetView *view;
            TRY(chain->GetBuffer(0, ID(ID3D11Texture2D) &back));
            TRY(dev->CreateRenderTargetView(back, 0, &view));
            float green[4] = {0, 1, 0, 1};
            ctx->ClearRenderTargetView(view, green);
            view->Release();
            back->Release();
            HRESULT h = chain->Present(1, 0);
            shown += SUCCEEDED(h);
        }
        printf("kind %d, %d pictures\n", kind, shown);
        ctx->ClearState();
        chain->Release();
        ctx->Flush();
    }
    DestroyWindow(w);
    return 0;
}

int main() {
    D3D_FEATURE_LEVEL want = D3D_FEATURE_LEVEL_11_0, got;
    TRY(D3D11CreateDevice(0, D3D_DRIVER_TYPE_WARP, 0, 0, &want, 1, D3D11_SDK_VERSION, &dev, &got, &ctx));
    printf("level %x\n", got);
    if (compute() || triangle() || window()) return 1;
    IDXGIFactory4 *f;
    IDXGIAdapter *ad;
    TRY(CreateDXGIFactory1(ID(IDXGIFactory4) &f));
    TRY(f->EnumWarpAdapter(ID(IDXGIAdapter) &ad));
    DXGI_ADAPTER_DESC d;
    ad->GetDesc(&d);
    printf("%ls %x %x %x %x\n", d.Description, d.VendorId, d.DeviceId, d.SubSysId, d.Revision);
    return 0;
}
