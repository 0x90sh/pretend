// libs: user32
// quiet
#include <windows.h>
#include <stdio.h>
#include <string.h>

static HANDLE go;
static int press;
static const char *caption;

static BOOL CALLBACK each(HWND h, LPARAM l) {
    char c[40], t[200];
    GetClassNameA(h, c, 40);
    SendMessageA(h, WM_GETTEXT, 200, (LPARAM)t);
    if (!strcmp(c, "Button")) strcpy(t, t[0] ? "some words" : "nothing");
    printf("  %s %d '%s'%s\n", c, GetDlgCtrlID(h) & 0xffff, t, GetWindowLongA(h, GWL_STYLE) & WS_VISIBLE ? "" : " hidden");
    return TRUE;
}
static DWORD WINAPI other(void *x) {
    for (;;) {
        WaitForSingleObject(go, INFINITE);
        if (press < 0) return 0;
        HWND h;
        while (!(h = FindWindowA("#32770", caption)) || !IsWindowVisible(h)) Sleep(5);
        EnumChildWindows(h, each, 0);
        PostMessageA(h, WM_COMMAND, press, 0);
    }
}
static LRESULT CALLBACK hook(int code, WPARAM w, LPARAM l) {
    if (code == HCBT_CREATEWND) {
        CREATESTRUCTA *c = ((CBT_CREATEWNDA *)l)->lpcs;
        if (!c->hwndParent) c->x = c->y = -3000;
    }
    return CallNextHookEx(0, code, w, l);
}
static void ask(const char *text, const char *title, UINT kind, int button) {
    caption = title, press = button;
    SetEvent(go);
    int r = MessageBoxA(0, text, title, kind);
    printf("%s %d\n", title, r);
}

int main(void) {
    go = CreateEventA(0, 0, 0, 0);
    HANDLE t = CreateThread(0, 0, other, 0, 0, 0);
    HHOOK h = SetWindowsHookExA(WH_CBT, hook, 0, GetCurrentThreadId());
    printf("hook %d\n", h != 0);
    ask("Something to know.", "pd one", MB_OK, IDCANCEL);
    ask("Yes or no?\nSecond line", "pd two", MB_YESNO | MB_ICONQUESTION, IDNO);
    ask("Try it again?", "pd three", MB_ABORTRETRYIGNORE | MB_DEFBUTTON2 | MB_ICONERROR, IDRETRY);
    printf("unhook %d\n", UnhookWindowsHookEx(h));
    press = -1;
    SetEvent(go);
    WaitForSingleObject(t, INFINITE);
    return 0;
}
