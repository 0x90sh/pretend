// libs: user32
#include "ui.h"

static HHOOK hook;
static LRESULT CALLBACK on_call(int code, WPARAM w, LPARAM l) {
    CWPSTRUCT *c = (CWPSTRUCT *)l;
    if (code == HC_ACTION && (c->message == WM_USER || c->message == WM_SETTEXT)) say("call %x own %d %d", c->message, (int)w, (int)c->wParam);
    return CallNextHookEx(hook, code, w, l);
}
static LRESULT CALLBACK on_return(int code, WPARAM w, LPARAM l) {
    CWPRETSTRUCT *c = (CWPRETSTRUCT *)l;
    if (code == HC_ACTION && c->message == WM_USER + 1) say("returned %x with %d", c->message, (int)c->lResult);
    return CallNextHookEx(hook, code, w, l);
}
static HWND ours;
static LRESULT CALLBACK on_cbt(int code, WPARAM w, LPARAM l) {
    if (code == HCBT_DESTROYWND && (HWND)w != ours) return 0;
    if (code == HCBT_CREATEWND) {
        CBT_CREATEWNDW *c = (CBT_CREATEWNDW *)l;
        if (c->lpcs->cx != 10) return 0;
        say("create %d %ls %d", c->lpcs->cx, c->lpcs->lpszName, c->hwndInsertAfter == HWND_TOP);
        if (!wcscmp(c->lpcs->lpszName, L"no")) return 1;
        c->lpcs->cx = 222;
    } else if (code == HCBT_MOVESIZE) {
        RECT *r = (RECT *)l;
        say_rect("move", r);
    } else if (code != HCBT_CLICKSKIPPED && code != HCBT_KEYSKIPPED) say("cbt %d", code);
    return CallNextHookEx(hook, code, w, l);
}
static LRESULT CALLBACK on_get(int code, WPARAM w, LPARAM l) {
    MSG *m = (MSG *)l;
    if (m->message == WM_USER + 5) {
        say("get %d removed %d", (int)m->wParam, w == PM_REMOVE);
        m->wParam = 99;
    }
    return CallNextHookEx(hook, code, w, l);
}
static LRESULT CALLBACK on_filter(int code, WPARAM w, LPARAM l) {
    say("filter %d %x", code, ((MSG *)l)->message);
    return 1;
}
static LRESULT CALLBACK on_key(int code, WPARAM w, LPARAM l) {
    say("key %d %x %d", code, (int)w, (int)(l >> 31) & 1);
    return w == 'X' ? 1 : CallNextHookEx(hook, code, w, l);
}
static LRESULT CALLBACK on_low(int code, WPARAM w, LPARAM l) { return CallNextHookEx(hook, code, w, l); }

T(SetWindowsHookExW) {
    HWND h = top();
    DWORD me = GetCurrentThreadId();
    hook = SetWindowsHookExW(WH_CALLWNDPROC, on_call, NULL, me);
    say("%d", hook != NULL);
    SendMessageW(h, WM_USER, 5, 0);
    SetWindowTextW(h, L"x");
    say("%d", UnhookWindowsHookEx(hook));
    hook = SetWindowsHookExW(WH_CALLWNDPROCRET, on_return, NULL, me);
    SendMessageW(h, WM_USER + 1, 5, 0);
    UnhookWindowsHookEx(hook);
    hook = SetWindowsHookExW(WH_GETMESSAGE, on_get, NULL, me);
    PostMessageW(h, WM_USER + 5, 7, 0);
    MSG m;
    PeekMessageW(&m, h, WM_USER + 5, WM_USER + 5, PM_NOREMOVE);
    say("changed %d", (int)m.wParam);
    GetMessageW(&m, h, WM_USER + 5, WM_USER + 5);
    say("changed %d", (int)m.wParam);
    UnhookWindowsHookEx(hook);
    hook = SetWindowsHookExW(WH_KEYBOARD, on_key, NULL, me);
    PostMessageW(h, WM_KEYDOWN, 'X', 1);
    say("posted keys are not told about %d", PeekMessageW(&m, h, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE));
    UnhookWindowsHookEx(hook);
    say_e("strange", SetWindowsHookExW(77, on_get, NULL, me));
    say_e("no function", SetWindowsHookExW(WH_CBT, NULL, NULL, me));
    say_e("no thread", SetWindowsHookExW(WH_CBT, on_cbt, NULL, 5));
    say_e("for all without a module", SetWindowsHookExW(WH_CBT, on_cbt, NULL, 0));
    say_e("only for all", SetWindowsHookExW(WH_KEYBOARD_LL, on_low, NULL, me));
    DestroyWindow(h);
}
T(SetWindowsHookExA) {
    hook = SetWindowsHookExA(WH_CBT, on_cbt, NULL, GetCurrentThreadId());
    say("%d", hook != NULL);
    UnhookWindowsHookEx(hook);
    hook = SetWindowsHookExA(WH_MSGFILTER, on_filter, NULL, GetCurrentThreadId());
    MSG m = {NULL, WM_USER + 9};
    say("filtered %d", CallMsgFilterA(&m, 77));
    UnhookWindowsHookEx(hook);
    say("no hook %d", CallMsgFilterA(&m, 77));
    say_e("strange", SetWindowsHookExA(-9, on_get, NULL, GetCurrentThreadId()));
}
static LRESULT CALLBACK hook_one(int code, WPARAM w, LPARAM l) {
    if (((CWPSTRUCT *)l)->message == WM_USER) say("first");
    return CallNextHookEx(NULL, code, w, l);
}
static LRESULT CALLBACK hook_two(int code, WPARAM w, LPARAM l) {
    BOOL ours = ((CWPSTRUCT *)l)->message == WM_USER;
    if (ours) say("second");
    LRESULT r = CallNextHookEx(NULL, code, w, l);
    if (ours) say("second again");
    return r;
}
T(CallNextHookEx) {
    HWND h = top();
    HHOOK a = SetWindowsHookExW(WH_CALLWNDPROC, hook_one, NULL, GetCurrentThreadId()), b = SetWindowsHookExW(WH_CALLWNDPROC, hook_two, NULL, GetCurrentThreadId());
    SendMessageW(h, WM_USER, 0, 0);
    UnhookWindowsHookEx(a);
    SendMessageW(h, WM_USER, 0, 0);
    UnhookWindowsHookEx(b);
    say_e("outside of a hook", CallNextHookEx(NULL, 0, 0, 0));
    DestroyWindow(h);
}
T(UnhookWindowsHookEx) {
    hook = SetWindowsHookExW(WH_CBT, on_cbt, NULL, GetCurrentThreadId());
    HWND h = ours = CreateWindowExW(0, L"STATIC", L"hooked", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    RECT r;
    GetWindowRect(h, &r);
    say("size changed %ld", r.right);
    SetWindowPos(h, NULL, 5, 6, 70, 80, SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(h, SW_SHOW);
    ShowWindow(h, SW_MINIMIZE);
    SetFocus(NULL);
    say("refused %d", CreateWindowExW(0, L"STATIC", L"no", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) == NULL);
    DestroyWindow(h);
    say("%d", UnhookWindowsHookEx(hook));
    say_e("again", UnhookWindowsHookEx(hook));
    say_e("no such", UnhookWindowsHookEx((HHOOK)0x7777));
    h = CreateWindowExW(0, L"STATIC", L"no", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    say("free %d", h != NULL);
    DestroyWindow(h);
}

static HWND watched;
static void CALLBACK on_event(HWINEVENTHOOK k, DWORD event, HWND h, LONG object, LONG kid, DWORD tid, DWORD time) {
    if (h == watched && (event != EVENT_OBJECT_LOCATIONCHANGE || object == OBJID_WINDOW)) say("event %lx object %ld kid %ld own %d", event, object, kid, tid == GetCurrentThreadId());
}
T(SetWinEventHook) {
    HWINEVENTHOOK k = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, on_event, GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    say("%d", k != NULL);
    pump();
    watched = make(L"STATIC", WS_POPUP, NULL, 0, 0, 40, 40);
    pump();
    ShowWindow(watched, SW_SHOWNA);
    say("only when messages are read");
    pump();
    SetWindowTextW(watched, L"new");
    MoveWindow(watched, 1, 1, 50, 50, FALSE);
    EnableWindow(watched, FALSE);
    pump();
    ShowWindow(watched, SW_HIDE);
    DestroyWindow(watched);
    pump();
    UnhookWinEvent(k);
    say_e("no function", SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, NULL, 0, 0, 0));
    say_e("wrong order", SetWinEventHook(9, 5, NULL, on_event, 0, 0, 0));
    say_e("inside without a module", SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, on_event, 0, 0, WINEVENT_INCONTEXT));
}
T(UnhookWinEvent) {
    HWINEVENTHOOK k = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, on_event, GetCurrentProcessId(), 0, 0);
    say_e("first", UnhookWinEvent(k));
    say_e("again", UnhookWinEvent(k));
    say_e("no such", UnhookWinEvent(NULL));
}
T(NotifyWinEvent) {
    HWINEVENTHOOK k = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE, NULL, on_event, GetCurrentProcessId(), 0, 0);
    watched = top();
    NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, watched, OBJID_CLIENT, 3);
    NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, watched, OBJID_CLIENT, 4);
    pump();
    SetLastError(0);
    NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, (HWND)0x7777, OBJID_CLIENT, 3);
    say("no window, error %lu", GetLastError());
    UnhookWinEvent(k);
    DestroyWindow(watched);
}
