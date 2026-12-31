// Windows.UI.Composition on a window of its own. It talks to the CoreMessagingRegistrar port, to a
// port of the desktop manager, and to a completion port tied to the message queue of a thread.
#include "spy.h"
#include <roapi.h>
#include <winstring.h>
#include <DispatcherQueue.h>
#include <windows.ui.composition.h>
#include <windows.ui.composition.desktop.h>
#include <windows.ui.composition.interop.h>
#include <wrl/client.h>
#include <wrl/event.h>
#pragma comment(lib,"runtimeobject")
#pragma comment(lib,"CoreMessaging")
#pragma comment(lib,"user32")
#pragma comment(lib,"ole32")
using Microsoft::WRL::ComPtr;
using namespace ABI::Windows::UI::Composition;
using namespace ABI::Windows::Foundation;
#define P(x) do { fprintf(g_log, "## %s\n", #x); HRESULT h_ = (x); fprintf(g_log, "##    = %08lx\n", h_); fflush(g_log); } while (0)
static HSTRING S(const wchar_t *s) { HSTRING h; WindowsCreateString(s, (UINT32)wcslen(s), &h); return h; }
int main() {
    FILE *f = fopen("spy_winui.log", "w"); spy_init(f);
    P(RoInitialize(RO_INIT_SINGLETHREADED));
    spy_on(L"dcomp.dll", "Composition Flip Token Visual DdDDI");
    spy_on(L"user32.dll", "DComposition CompositionInputSink");
    spy_on(L"CoreMessaging.dll", "Nt");
    WNDCLASSA c = {0}; c.lpfnWndProc = DefWindowProcA; c.lpszClassName = "dc"; RegisterClassA(&c);
    HWND h = CreateWindowExA(WS_EX_NOREDIRECTIONBITMAP, "dc", "dc", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 300, 200, 0, 0, 0, 0);
    DispatcherQueueOptions o = { sizeof o, DQTYPE_THREAD_CURRENT, DQTAT_COM_STA };
    ComPtr<ABI::Windows::System::IDispatcherQueueController> q; P(CreateDispatcherQueueController(o, &q));
    ComPtr<IInspectable> in; P(RoActivateInstance(S(L"Windows.UI.Composition.Compositor"), &in));
    ComPtr<ICompositor> co; P(in.As(&co));
    ComPtr<Desktop::ICompositorDesktopInterop> di; P(co.As(&di));
    ComPtr<Desktop::IDesktopWindowTarget> dt; P(di->CreateDesktopWindowTarget(h, TRUE, &dt));
    ComPtr<ICompositionTarget> ct; P(dt.As(&ct));
    ComPtr<ISpriteVisual> sv; P(co->CreateSpriteVisual(&sv));
    ComPtr<IVisual> v; P(sv.As(&v)); P(v->put_Size({100, 50})); P(v->put_Offset({5, 5, 0})); P(v->put_Opacity(0.5f));
    ComPtr<ICompositionColorBrush> br; P(co->CreateColorBrushWithColor({255, 255, 0, 0}, &br));
    ComPtr<ICompositionBrush> bb; br.As(&bb); P(sv->put_Brush(bb.Get()));
    P(ct->put_Root(v.Get()));
    ComPtr<ICompositor5> c5; P(co.As(&c5));
    ComPtr<IAsyncAction> aa; P(c5->RequestCommitAsync(&aa));
    AsyncStatus st = Started; ComPtr<IAsyncInfo> ai; aa.As(&ai);
    MSG m; DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 1000 && st == Started) { while (PeekMessageA(&m, 0, 0, 0, 1)) DispatchMessageA(&m); ai->get_Status(&st); MsgWaitForMultipleObjects(0, 0, 0, 50, QS_ALLINPUT); }
    fprintf(f, "## status %d\n", st);
    ComPtr<IScalarKeyFrameAnimation> an; P(co->CreateScalarKeyFrameAnimation(&an)); P(an->InsertKeyFrame(1, 1)); ComPtr<IKeyFrameAnimation> ka; an.As(&ka); P(ka->put_Duration({2000000}));
    ComPtr<ICompositionScopedBatch> sb; P(co->CreateScopedBatch(CompositionBatchTypes_Animation, &sb));
    ComPtr<ICompositionObject> cv; v.As(&cv); ComPtr<ICompositionAnimation> ca; an.As(&ca); P(cv->StartAnimation(S(L"Opacity"), ca.Get()));
    EventRegistrationToken tk; static int over = 0;
    P(sb->add_Completed(Microsoft::WRL::Callback<ITypedEventHandler<IInspectable*, CompositionBatchCompletedEventArgs*>>([](IInspectable*, ICompositionBatchCompletedEventArgs*) { over = 1; return S_OK; }).Get(), &tk));
    P(sb->End()); t0 = GetTickCount();
    while (GetTickCount() - t0 < 2000 && !over) { while (PeekMessageA(&m, 0, 0, 0, 1)) DispatchMessageA(&m); MsgWaitForMultipleObjects(0, 0, 0, 50, QS_ALLINPUT); }
    fprintf(f, "## over %d after %s\n", over, GetTickCount() - t0 < 150 ? "short" : "about its time");
    fprintf(f, "## end\n"); fclose(f);
    ExitProcess(0);
}
