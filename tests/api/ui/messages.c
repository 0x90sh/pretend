// libs: user32
#include "ui.h"

static LRESULT CALLBACK answer_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_USER + 1) return w + l;
    if (m == WM_USER + 2) {
        DWORD how = InSendMessageEx(NULL);
        say("inside: another thread %d, %lx, replied %d", InSendMessage(), how, ReplyMessage(55));
        return 66;
    }
    if (m == WM_USER + 3) Sleep((DWORD)w);
    if (m == WM_COPYDATA) return ((COPYDATASTRUCT *)l)->cbData + ((char *)((COPYDATASTRUCT *)l)->lpData)[0];
    if (m >= WM_USER && m < WM_USER + 10 || m == WM_TIMER) say("got %x %d %d", m, (int)w, (int)l);
    return DefWindowProcW(h, m, w, l);
}
// Message-only, since the window manager posts messages of its own to windows on the screen.
static HWND answers(void) {
    HWND h = make(L"pd plain", WS_OVERLAPPEDWINDOW, HWND_MESSAGE, 100, 120, 400, 300);
    pump();
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)answer_proc);
    return h;
}
static HWND far_window;
static HANDLE far_ready;
static DWORD WINAPI far_thread(void *x) {
    far_window = answers();
    SetEvent(far_ready);
    for (MSG m; GetMessageW(&m, NULL, 0, 0) > 0;) DispatchMessageW(&m);
    DestroyWindow(far_window);
    return 0;
}
static HANDLE far_start(DWORD *tid) {
    far_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, far_thread, NULL, 0, tid);
    WaitForSingleObject(far_ready, INFINITE);
    return t;
}
static void far_end(HANDLE t, DWORD tid) {
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t), CloseHandle(far_ready);
}

T(SendMessageW) {
    HWND h = answers();
    say("%d", (int)SendMessageW(h, WM_USER + 1, 2, 3));
    COPYDATASTRUCT c = {1, 4, "abc"};
    say("data %d", (int)SendMessageW(h, WM_COPYDATA, 0, (LPARAM)&c));
    wchar_t t[20];
    say("text %d %ls", (int)SendMessageW(h, WM_GETTEXT, 20, (LPARAM)t), L"");
    say("%ls", t);
    say_e("no window", SendMessageW(NULL, WM_USER, 0, 0));
    DWORD tid;
    HANDLE f = far_start(&tid);
    say("far %d", (int)SendMessageW(far_window, WM_USER + 1, 20, 30));
    say("data %d", (int)SendMessageW(far_window, WM_COPYDATA, 0, (LPARAM)&c));
    say("text %d", (int)SendMessageW(far_window, WM_GETTEXT, 20, (LPARAM)t));
    say("%ls", t);
    far_end(f, tid);
    DestroyWindow(h);
}
T(SendMessageA) {
    HWND h = answers();
    say("%d", (int)SendMessageA(h, WM_USER + 1, 2, 3));
    say("set %d", (int)SendMessageA(h, WM_SETTEXT, 0, (LPARAM) "a\xe4"));
    char t[20];
    say("get %d", (int)SendMessageA(h, WM_GETTEXT, 20, (LPARAM)t));
    say_bytes("is", t, 3);
    say("length %d", (int)SendMessageA(h, WM_GETTEXTLENGTH, 0, 0));
    HWND l = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_HASSTRINGS, 0, 0, 50, 50, h, NULL, NULL, NULL);
    say("list %d %d", (int)SendMessageA(l, LB_ADDSTRING, 0, (LPARAM) "one"), (int)SendMessageA(l, LB_GETTEXT, 0, (LPARAM)t));
    say("%s", t);
    say_e("no window", SendMessageA((HWND)0x7777, WM_USER, 0, 0));
    DestroyWindow(h);
}
T(PostMessageW) {
    HWND h = answers();
    say("%d", PostMessageW(h, WM_USER + 4, 1, 2));
    say("%d", PostMessageW(h, WM_USER + 5, 3, 4));
    say("not yet");
    pump();
    say_e("no window", PostMessageW((HWND)0x7777, WM_USER, 0, 0));
    say_e("to the thread", PostMessageW(NULL, WM_USER + 6, 7, 8));
    MSG m;
    say("%d", PeekMessageW(&m, (HWND)-1, 0, 0, PM_REMOVE));
    say("%d %x %d", m.hwnd == NULL, m.message, (int)m.wParam);
    say_e("with a pointer", PostMessageW(h, WM_SETTEXT, 0, (LPARAM)L"x"));
    DestroyWindow(h);
}
T(PostMessageA) {
    HWND h = answers();
    say("%d", PostMessageA(h, WM_USER + 4, 1, 2));
    pump();
    say_e("no window", PostMessageA((HWND)0x7777, WM_USER, 0, 0));
    DestroyWindow(h);
}
T(PeekMessageW) {
    HWND h = answers();
    MSG m;
    pump();
    say_e("nothing", PeekMessageW(&m, h, 0, 0, PM_REMOVE));
    PostMessageW(h, WM_USER + 4, 1, 0), PostMessageW(h, WM_USER + 5, 2, 0);
    say("%d %x", PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE), 0);
    say("%x stays", m.message);
    say("chosen %d", PeekMessageW(&m, h, WM_USER + 5, WM_USER + 6, PM_REMOVE));
    say("%x", m.message);
    say("keys only %d", PeekMessageW(&m, h, 0, 0, PM_REMOVE | PM_QS_INPUT));
    say("posted %d", PeekMessageW(&m, h, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE));
    say("%x", m.message);
    say_e("no window", PeekMessageW(&m, (HWND)0x7777, 0, 0, PM_REMOVE));
    DestroyWindow(h);
}
T(PeekMessageA) {
    HWND h = answers();
    MSG m;
    PostMessageA(h, WM_CHAR, 0xe4, 1);
    say("%d", PeekMessageA(&m, h, WM_CHAR, WM_CHAR, PM_REMOVE));
    say("%x %x", m.message, (int)m.wParam);
    PostMessageW(h, WM_CHAR, 0x20ac, 1);
    PeekMessageA(&m, h, WM_CHAR, WM_CHAR, PM_REMOVE);
    say("euro %x", (int)m.wParam);
    say("no more %d", PeekMessageA(&m, h, WM_CHAR, WM_CHAR, PM_REMOVE));
    DestroyWindow(h);
}
T(GetMessageW) {
    HWND h = answers();
    MSG m;
    PostMessageW(h, WM_USER + 4, 5, 6);
    say("%d", GetMessageW(&m, NULL, WM_USER + 4, WM_USER + 4));
    say("%d %x %d %d", m.hwnd == h, m.message, (int)m.wParam, (int)m.lParam);
    PostMessageW(h, WM_USER + 5, 0, 0);
    PostQuitMessage(9);
    say("posted first %d", GetMessageW(&m, NULL, 0, 0));
    say("%x", m.message);
    say("end %d", GetMessageW(&m, NULL, 0, 0));
    say("%x %d", m.message, (int)m.wParam);
    say_e("no window", GetMessageW(&m, (HWND)0x7777, 0, 0) != -1);
    DestroyWindow(h);
}
T(GetMessageA) {
    HWND h = answers();
    MSG m;
    PostMessageA(h, WM_USER + 4, 5, 6);
    say("%d", GetMessageA(&m, h, WM_USER, WM_USER + 9));
    say("%x %d %d", m.message, (int)m.wParam, (int)m.lParam);
    say_e("no window", GetMessageA(&m, (HWND)0x7777, 0, 0) != -1);
    DestroyWindow(h);
}
static void CALLBACK timer_proc(HWND h, UINT m, UINT_PTR id, DWORD time) { say("timer %x %d", m, (int)id); }
T(DispatchMessageW) {
    HWND h = answers();
    MSG m = {h, WM_USER + 1, 3, 4};
    say("%d", (int)DispatchMessageW(&m));
    m.message = WM_TIMER, m.wParam = 7, m.lParam = 0;
    DispatchMessageW(&m);
    m.hwnd = NULL;
    say_e("for nobody", DispatchMessageW(&m));
    DestroyWindow(h);
    m.hwnd = h, m.message = WM_USER;
    say_e("gone", DispatchMessageW(&m));
}
T(DispatchMessageA) {
    HWND h = answers();
    MSG m = {h, WM_USER + 1, 3, 4};
    say("%d", (int)DispatchMessageA(&m));
    DestroyWindow(h);
}
T(TranslateMessage) {
    HWND h = answers();
    pump();
    MSG m = {h, WM_KEYDOWN, VK_RETURN, 0x1c0001}, c;
    say("%d", TranslateMessage(&m));
    say("%d", PeekMessageW(&c, h, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE));
    say("%x %x %x", c.message, (int)c.wParam, (int)c.lParam);
    m.wParam = VK_F5, m.lParam = 0x3f0001;
    say("%d", TranslateMessage(&m));
    say("%d", PeekMessageW(&c, h, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE));
    m.message = WM_SYSKEYDOWN, m.wParam = VK_RETURN, m.lParam = 0x201c0001;
    say("%d", TranslateMessage(&m));
    say("%d", PeekMessageW(&c, h, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE));
    say("%x %x", c.message, (int)c.wParam);
    m.message = WM_KEYUP;
    say("up %d", TranslateMessage(&m));
    m.message = WM_COMMAND;
    say("other %d", TranslateMessage(&m));
    DestroyWindow(h);
}
T(PostQuitMessage) {
    MSG m;
    PostQuitMessage(3);
    PostQuitMessage(4);
    say("%d", PeekMessageW(&m, NULL, WM_QUIT, WM_QUIT, PM_REMOVE));
    say("%x %d", m.message, (int)m.wParam);
    say("once %d", PeekMessageW(&m, NULL, WM_QUIT, WM_QUIT, PM_REMOVE));
}
T(DefWindowProcW) {
    HWND h = top();
    say("%d", (int)DefWindowProcW(h, WM_USER, 1, 2));
    say("text %d", (int)DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)L"by default"));
    say("length %d", (int)DefWindowProcW(h, WM_GETTEXTLENGTH, 0, 0));
    wchar_t t[20] = L"";
    say("get %d", (int)DefWindowProcW(h, WM_GETTEXT, 5, (LPARAM)t));
    say("%ls", t);
    say("erase %d", (int)DefWindowProcW(h, WM_QUERYOPEN, 0, 0));
    say("end %d", (int)DefWindowProcW(h, WM_QUERYENDSESSION, 0, 0));
    HWND o = make(L"pd plain", WS_OVERLAPPEDWINDOW, HWND_MESSAGE, 100, 120, 400, 300);
    RECT r;
    GetWindowRect(o, &r);
    static const POINT at[] = {{200, 10}, {200, 2}, {3, 100}, {397, 297}, {200, 100}, {15, 15}, {390, 15}, {360, 15}, {336, 15}, {-5, -5}};
    for (int i = 0; i < 10; i++) say("%ld %ld is %d", at[i].x, at[i].y, (int)DefWindowProcW(o, WM_NCHITTEST, 0, MAKELPARAM(r.left + at[i].x, r.top + at[i].y)));
    DestroyWindow(o);
    HWND c = child(h);
    say("mouse %d %d", (int)DefWindowProcW(h, WM_MOUSEACTIVATE, (WPARAM)h, HTCLIENT), (int)DefWindowProcW(c, WM_MOUSEACTIVATE, (WPARAM)h, HTCLIENT));
    say("brush %d", DefWindowProcW(h, WM_CTLCOLORDLG, 0, 0) != 0);
    DefWindowProcW(h, WM_SYSCOMMAND, SC_CLOSE, 0);
    say("closed %d", !IsWindow(h));
}
T(DefWindowProcA) {
    HWND h = CreateWindowExA(0, "STATIC", "x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    char t[20] = "";
    say("%d", (int)DefWindowProcA(h, WM_SETTEXT, 0, (LPARAM) "narrow \xe4"));
    say("%d", (int)DefWindowProcA(h, WM_GETTEXT, 20, (LPARAM)t));
    say_bytes("is", t, 9);
    say("close %d", (int)DefWindowProcA(h, WM_CLOSE, 0, 0));
    say("%d", IsWindow(h));
}
T(CallWindowProcW) {
    HWND h = top();
    say("%d", (int)CallWindowProcW(answer_proc, h, WM_USER + 1, 5, 6));
    WNDPROC p = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
    wchar_t t[20] = L"";
    CallWindowProcW(p, h, WM_SETTEXT, 0, (LPARAM)L"through");
    CallWindowProcW(p, h, WM_GETTEXT, 20, (LPARAM)t);
    say("%ls", t);
    DestroyWindow(h);
}
T(CallWindowProcA) {
    HWND h = top();
    say("%d", (int)CallWindowProcA(answer_proc, h, WM_USER + 1, 5, 6));
    WNDPROC p = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
    char t[20] = "";
    CallWindowProcA(p, h, WM_SETTEXT, 0, (LPARAM) "through");
    say("%d", (int)CallWindowProcA(p, h, WM_GETTEXT, 20, (LPARAM)t));
    say("%s", t);
    DestroyWindow(h);
}
T(SendMessageTimeoutW) {
    DWORD tid;
    HANDLE f = far_start(&tid);
    DWORD_PTR r = 0;
    say("%d", SendMessageTimeoutW(far_window, WM_USER + 1, 4, 5, SMTO_NORMAL, 5000, &r) != 0);
    say("answer %d", (int)r);
    say_e("too slow", SendMessageTimeoutW(far_window, WM_USER + 3, 300, 0, SMTO_NORMAL, 30, &r));
    say_e("no window", SendMessageTimeoutW((HWND)0x7777, WM_USER + 1, 4, 5, SMTO_ABORTIFHUNG, 100, &r));
    far_end(f, tid);
    HWND h = answers();
    say("own %d", SendMessageTimeoutW(h, WM_USER + 1, 6, 5, SMTO_BLOCK, 100, &r) != 0);
    say("answer %d", (int)r);
    DestroyWindow(h);
}
T(SendNotifyMessageW) {
    HWND h = answers();
    say("%d", SendNotifyMessageW(h, WM_USER + 4, 1, 2));
    say("was at once");
    DWORD tid;
    HANDLE f = far_start(&tid);
    BOOL ok = SendNotifyMessageW(far_window, WM_USER + 4, 3, 4);
    SendMessageW(far_window, WM_NULL, 0, 0);
    say("%d", ok);
    say_e("no window", SendNotifyMessageW((HWND)0x7777, WM_USER, 0, 0));
    wchar_t t[5] = L"";
    say_e("with a pointer", SendNotifyMessageW(far_window, WM_GETTEXT, 5, (LPARAM)t));
    SendMessageW(far_window, WM_NULL, 0, 0);
    say("arrived %d", t[0] != 0);
    far_end(f, tid);
    DestroyWindow(h);
}
T(PostThreadMessageW) {
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    say("%d", PostThreadMessageW(GetCurrentThreadId(), WM_APP, 1, 2));
    say("%d", PeekMessageW(&m, NULL, WM_APP, WM_APP, PM_REMOVE));
    say("%d %d %d", m.hwnd == NULL, (int)m.wParam, (int)m.lParam);
    say_e("no thread", PostThreadMessageW(5, WM_APP, 0, 0));
}
T(RegisterWindowMessageW) {
    UINT a = RegisterWindowMessageW(L"pd message one"), b = RegisterWindowMessageW(L"PD Message One");
    say("%d %d", a >= 0xc000 && a <= 0xffff, a == b);
    say("another %d", RegisterWindowMessageW(L"pd message two") != a);
    say_e("empty", RegisterWindowMessageW(L""));
}
T(RegisterWindowMessageA) {
    say("%d", RegisterWindowMessageA("pd message three") == RegisterWindowMessageW(L"pd message three"));
    say("commctrl %d", RegisterWindowMessageA("commctrl_DragListMsg") >= 0xc000);
}
T(ReplyMessage) {
    say("nothing to answer %d", ReplyMessage(1));
    DWORD tid;
    HANDLE f = far_start(&tid);
    int r = (int)SendMessageW(far_window, WM_USER + 2, 0, 0);
    SendMessageW(far_window, WM_NULL, 0, 0);
    say("%d", r);
    far_end(f, tid);
}
T(GetMessagePos) {
    HWND h = answers();
    MSG m;
    PostMessageW(h, WM_USER, 0, 0);
    GetMessageW(&m, h, WM_USER, WM_USER);
    DWORD p = GetMessagePos();
    say("%d", (short)LOWORD(p) == (short)m.pt.x && (short)HIWORD(p) == (short)m.pt.y);
    DestroyWindow(h);
}
T(GetMessageTime) {
    HWND h = answers();
    MSG m;
    DWORD now = GetTickCount();
    PostMessageW(h, WM_USER, 0, 0);
    GetMessageW(&m, h, WM_USER, WM_USER);
    say("%d %d", GetMessageTime() == (LONG)m.time, m.time - now < 1000);
    DestroyWindow(h);
}
T(GetMessageExtraInfo) {
    say("%d", (int)GetMessageExtraInfo());
    say("%d %d", (int)SetMessageExtraInfo(77), (int)GetMessageExtraInfo());
    SetMessageExtraInfo(0);
}
T(GetQueueStatus) {
    HWND h = answers();
    pump();
    GetQueueStatus(QS_ALLINPUT);
    say("%lx", GetQueueStatus(QS_ALLINPUT));
    PostMessageW(h, WM_USER, 0, 0);
    say("%lx", GetQueueStatus(QS_ALLINPUT | QS_ALLPOSTMESSAGE));
    say("%lx", GetQueueStatus(QS_ALLINPUT | QS_ALLPOSTMESSAGE));
    say("only timers %lx", GetQueueStatus(QS_TIMER));
    pump();
    say("%lx", GetQueueStatus(QS_ALLINPUT));
    say_e("strange", GetQueueStatus(0x10000));
    DestroyWindow(h);
}
T(MsgWaitForMultipleObjects) {
    HWND h = answers();
    HANDLE e[2] = {CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, TRUE, NULL)};
    pump();
    GetQueueStatus(QS_ALLINPUT);
    say("second %lu", MsgWaitForMultipleObjects(2, e, FALSE, 1000, QS_ALLINPUT));
    say("nothing %lu", MsgWaitForMultipleObjects(2, e, FALSE, 10, QS_ALLINPUT));
    PostMessageW(h, WM_USER, 0, 0);
    say("message %lu", MsgWaitForMultipleObjects(2, e, FALSE, 1000, QS_ALLINPUT));
    say("seen already %lu", MsgWaitForMultipleObjects(2, e, FALSE, 10, QS_ALLINPUT));
    HANDLE bad = (HANDLE)0x7777;
    say_e("bad handle", MsgWaitForMultipleObjects(1, &bad, FALSE, 0, QS_ALLINPUT) != WAIT_FAILED);
    say("only messages %lu", MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_KEY));
    CloseHandle(e[0]), CloseHandle(e[1]), DestroyWindow(h);
}
static void CALLBACK apc(ULONG_PTR x) { say("apc %d", (int)x); }
T(MsgWaitForMultipleObjectsEx) {
    HWND h = answers();
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    pump();
    PostMessageW(h, WM_USER, 0, 0);
    GetQueueStatus(QS_ALLINPUT);
    say("seen already %lu", MsgWaitForMultipleObjectsEx(1, &e, 10, QS_ALLINPUT, 0));
    say("but there %lu", MsgWaitForMultipleObjectsEx(1, &e, 10, QS_ALLINPUT, MWMO_INPUTAVAILABLE));
    pump();
    GetQueueStatus(QS_ALLINPUT);
    QueueUserAPC(apc, GetCurrentThread(), 5);
    say("alerted %lx", MsgWaitForMultipleObjectsEx(1, &e, 1000, QS_ALLINPUT, MWMO_ALERTABLE));
    SetEvent(e);
    say("both needed %lx", MsgWaitForMultipleObjectsEx(1, &e, 10, QS_ALLINPUT, MWMO_WAITALL));
    PostMessageW(h, WM_USER, 0, 0);
    say("both %lx", MsgWaitForMultipleObjectsEx(1, &e, 10, QS_ALLINPUT, MWMO_WAITALL));
    say_e("strange flags", MsgWaitForMultipleObjectsEx(1, &e, 10, QS_ALLINPUT, 0x80) != WAIT_FAILED);
    pump();
    CloseHandle(e), DestroyWindow(h);
}
T(WaitMessage) {
    HWND h = answers();
    pump();
    PostMessageW(h, WM_USER + 4, 0, 0);
    say("%d", WaitMessage());
    pump();
    SetTimer(h, 3, 20, NULL);
    say("%d", WaitMessage());
    pump();
    KillTimer(h, 3), DestroyWindow(h);
}
T(SetTimer) {
    HWND h = answers();
    pump();
    say("%d", (int)SetTimer(h, 5, 15, NULL));
    MSG m;
    GetMessageW(&m, h, WM_TIMER, WM_TIMER);
    say("%x %d %d", m.message, (int)m.wParam, (int)m.lParam);
    SetTimer(h, 5, 15, timer_proc);
    GetMessageW(&m, h, WM_TIMER, WM_TIMER);
    DispatchMessageW(&m);
    KillTimer(h, 5);
    UINT_PTR id = SetTimer(NULL, 1, 15, timer_proc);
    say("without a window it gets a number %d", id != 0);
    GetMessageW(&m, NULL, WM_TIMER, WM_TIMER);
    say("%d %d", m.hwnd == NULL, m.wParam == id);
    KillTimer(NULL, id);
    say("number 0 %d", (int)SetTimer(h, 0, 1000, NULL));
    say_e("no window", SetTimer((HWND)0x7777, 1, 10, NULL));
    DestroyWindow(h);
}
T(KillTimer) {
    HWND h = answers();
    SetTimer(h, 9, 10, NULL);
    say("%d", KillTimer(h, 9));
    say_e("again", KillTimer(h, 9));
    say_e("never there", KillTimer(NULL, 12345));
    Sleep(30);
    MSG m;
    say("nothing comes %d", PeekMessageW(&m, h, WM_TIMER, WM_TIMER, PM_REMOVE));
    say_e("no window", KillTimer((HWND)0x7777, 9));
    DestroyWindow(h);
}

static HWND mdi;
static LRESULT CALLBACK frame_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefFrameProcW(h, mdi, m, w, l); }
static LRESULT CALLBACK doc_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_MDIACTIVATE) say("doc %d active %d", (int)GetWindowLongPtrW(h, GWLP_USERDATA), (HWND)l == h);
    return DefMDIChildProcW(h, m, w, l);
}
static HWND frame(void) {
    WNDCLASSW c = {0, frame_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"pd frame"};
    RegisterClassW(&c);
    c.lpfnWndProc = doc_proc, c.lpszClassName = L"pd doc";
    RegisterClassW(&c);
    mdi = NULL;
    HWND f = CreateWindowExW(0, L"pd frame", L"Frame", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, 0, 500, 400, NULL, NULL, NULL, NULL);
    CLIENTCREATESTRUCT s = {NULL, 500};
    mdi = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 480, 360, f, (HMENU)1, NULL, &s);
    return f;
}
static HWND doc(int n) {
    MDICREATESTRUCTW s = {L"pd doc", L"Doc", NULL, CW_USEDEFAULT, CW_USEDEFAULT, 200, 100, 0, 0};
    HWND h = (HWND)SendMessageW(mdi, WM_MDICREATE, 0, (LPARAM)&s);
    SetWindowLongPtrW(h, GWLP_USERDATA, n);
    return h;
}
T(DefFrameProcW) {
    HWND f = frame();
    say("client %d", mdi != NULL);
    HWND a = doc(1), b = doc(2);
    say("made %d %d ids %d %d", a != NULL, b != NULL, GetDlgCtrlID(a), GetDlgCtrlID(b));
    say("active %d", (HWND)SendMessageW(mdi, WM_MDIGETACTIVE, 0, 0) == b);
    MoveWindow(f, 0, 0, 600, 500, FALSE);
    RECT r, c;
    GetClientRect(f, &r), GetWindowRect(mdi, &c);
    say("client fills it %d", c.right - c.left == r.right && c.bottom - c.top == r.bottom);
    say("%d", (int)DefFrameProcW(f, mdi, WM_USER, 0, 0));
    DestroyWindow(f);
}
T(DefMDIChildProcW) {
    HWND f = frame(), a = doc(1), b = doc(2);
    ShowWindow(f, SW_SHOWNA);
    SendMessageW(mdi, WM_MDIACTIVATE, (WPARAM)a, 0);
    say("active %d", (HWND)SendMessageW(mdi, WM_MDIGETACTIVE, 0, 0) == a);
    SendMessageW(mdi, WM_MDIMAXIMIZE, (WPARAM)a, 0);
    say("large %d", IsZoomed(a));
    wchar_t t[40];
    GetWindowTextW(f, t, 40);
    say("title %ls", t);
    SendMessageW(mdi, WM_MDIRESTORE, (WPARAM)a, 0);
    SendMessageW(mdi, WM_MDITILE, MDITILE_VERTICAL, 0);
    RECT r;
    GetWindowRect(a, &r);
    say("tiled %d", r.right - r.left > 100);
    SendMessageW(a, WM_CLOSE, 0, 0);
    say("closed %d", IsWindow(a));
    SendMessageW(mdi, WM_MDIDESTROY, (WPARAM)b, 0);
    say("destroyed %d", IsWindow(b));
    DestroyWindow(f);
}
T(TranslateMDISysAccel) {
    HWND f = frame(), a = doc(1), b = doc(2);
    ShowWindow(f, SW_SHOWNA);
    MSG m = {b, WM_KEYDOWN, 'A', 1};
    say("a letter %d", TranslateMDISysAccel(mdi, &m));
    m.message = WM_COMMAND;
    say("a command %d", TranslateMDISysAccel(mdi, &m));
    m.message = WM_SYSKEYDOWN, m.wParam = VK_F4;
    say("ALT+F4 %d", TranslateMDISysAccel(mdi, &m));
    BYTE k[256] = {0}, no[256] = {0};
    k[VK_CONTROL] = k[VK_LCONTROL] = 0x80;
    SetKeyboardState(k);
    m.message = WM_KEYDOWN, m.wParam = VK_F6;
    say("CTRL+F6 %d", TranslateMDISysAccel(mdi, &m));
    pump();
    say("the other one %d", (HWND)SendMessageW(mdi, WM_MDIGETACTIVE, 0, 0) == a);
    SetKeyboardState(no);
    DestroyWindow(f);
}
