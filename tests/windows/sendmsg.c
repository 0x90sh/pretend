// libs: user32
// quiet
#include <windows.h>
#include <stdio.h>

static HWND worker, only;
static HANDLE ready, stop;
static UINT own;
static DWORD first;

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_USER:
        printf("  user in %s, from other %d reply %d\n", GetCurrentThreadId() == first ? "first" : "second", InSendMessage(), (int)(w + l));
        return w + l;
    case WM_USER + 1:
        printf("  calls back %d\n", (int)SendMessageW((HWND)l, WM_USER, w, 1));
        return 7;
    case WM_USER + 2:
        printf("  reply first %d\n", ReplyMessage(33));
        SetEvent(stop);
        return 44;
    case WM_USER + 3:
        Sleep(300);
        return 5;
    case WM_COPYDATA: {
        COPYDATASTRUCT *c = (void *)l;
        printf("  data %d %lu '%s'\n", (int)c->dwData, c->cbData, (char *)c->lpData);
        return 9;
    }
    case WM_DESTROY:
        if (h == worker) PostQuitMessage(3);
    }
    if (m == own) return 0x55;
    return DefWindowProcW(h, m, w, l);
}
static VOID CALLBACK answer(HWND h, UINT m, ULONG_PTR x, LRESULT r) { printf("  callback %d %d\n", (int)x, (int)r); }
static DWORD WINAPI second(void *x) {
    MSG m;
    worker = CreateWindowExW(0, L"pd send", L"worker", 0, 0, 0, 10, 10, HWND_MESSAGE, 0, 0, 0);
    printf("worker %d parent %d\n", worker != 0, GetParent(worker) == 0);
    SetEvent(ready);
    while (GetMessageW(&m, 0, 0, 0) > 0) {
        if (!m.hwnd) printf("  thread message %x %d\n", m.message - WM_APP, (int)m.wParam);
        DispatchMessageW(&m);
    }
    return (DWORD)m.wParam;
}

int main(void) {
    WNDCLASSW c = {0, proc, 0, 0, GetModuleHandleW(0), 0, 0, 0, 0, L"pd send"};
    DWORD tid, code, pid = 0;
    DWORD_PTR r = 0;
    RegisterClassW(&c);
    first = GetCurrentThreadId();
    own = RegisterWindowMessageW(L"pd own message");
    printf("own %d same %d\n", own >= 0xc000, own == RegisterWindowMessageA("PD own message"));
    ready = CreateEventW(0, 0, 0, 0), stop = CreateEventW(0, 0, 0, 0);
    HANDLE t = CreateThread(0, 0, second, 0, 0, &tid);
    WaitForSingleObject(ready, INFINITE);
    only = CreateWindowExW(0, L"pd send", L"first", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, 0, 0, 0, 0);
    printf("thread %d", GetWindowThreadProcessId(worker, &pid) == tid);
    printf(" %d\n", pid == GetCurrentProcessId());
    printf("find %d", FindWindowW(L"pd send", L"worker") == 0);
    printf(" %d\n", FindWindowExW(HWND_MESSAGE, 0, L"pd send", 0) == worker);
    printf("send %d\n", (int)SendMessageW(worker, WM_USER, 20, 3));
    printf("nested %d\n", (int)SendMessageW(worker, WM_USER + 1, 6, (LPARAM)only));
    printf("early %d\n", (int)SendMessageW(worker, WM_USER + 2, 0, 0));
    WaitForSingleObject(stop, INFINITE);
    COPYDATASTRUCT d = {12, 6, "hello"};
    printf("copydata %d\n", (int)SendMessageW(worker, WM_COPYDATA, 0, (LPARAM)&d));
    wchar_t text[20];
    int n = (int)SendMessageW(worker, WM_GETTEXT, 20, (LPARAM)text);
    printf("text %d '%ls'\n", n, text);
    printf("set %d", (int)SendMessageW(worker, WM_SETTEXT, 0, (LPARAM)L"new name"));
    n = GetWindowTextW(worker, text, 20);
    printf(" %d '%ls'\n", n, text);
    printf("own %x\n", (int)SendMessageW(worker, own, 0, 0));
    SetLastError(0);
    printf("timeout %d", (int)SendMessageTimeoutW(worker, WM_USER + 3, 0, 0, SMTO_NORMAL, 50, &r));
    printf(" error %lu\n", GetLastError());
    printf("in time %d", (int)SendMessageTimeoutW(worker, WM_USER, 1, 1, SMTO_NORMAL, 5000, &r));
    printf(" %d\n", (int)r);
    SendMessageCallbackW(worker, WM_USER, 2, 2, answer, 88);
    while (MsgWaitForMultipleObjects(1, &stop, FALSE, 100, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG m;
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    SendNotifyMessageW(worker, WM_USER, 4, 4);
    PostThreadMessageW(tid, WM_APP + 1, 5, 0);
    PostMessageW(worker, WM_CLOSE, 0, 0);
    while (MsgWaitForMultipleObjects(1, &t, FALSE, INFINITE, QS_ALLINPUT) != WAIT_OBJECT_0) {
        MSG m;
        while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    GetExitCodeThread(t, &code);
    printf("code %lu window %d\n", code, IsWindow(worker));
    printf("destroy %d\n", DestroyWindow(only));
    return 0;
}
