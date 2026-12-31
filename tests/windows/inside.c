// In-context window events (WINEVENT_INCONTEXT): delivered at once in the thread that raises them,
// also in other processes, without a message loop.
// libs: user32
// quiet
#include <windows.h>
#include <stdio.h>
static DWORD mine;
static int depth;
static void CALLBACK heard(HWINEVENTHOOK hook, DWORD event, HWND h, LONG object, LONG kid, DWORD tid, DWORD time) {
    char name[32] = "";
    if (object != OBJID_WINDOW && event != 0x7001) return;
    GetClassNameA(h, name, 32);
    if (strcmp(name, "pdInside")) return;
    printf("    heard %lx, object %ld, kid %ld, in %s, thread %d %d, depth %d\n", event, object, kid, mine == GetCurrentProcessId() ? "this program" : "another one", tid == GetCurrentThreadId(), time != 0, depth);
    if (event == 0x7001 && !depth) {
        depth++;
        NotifyWinEvent(0x7002, h, OBJID_WINDOW, 7);
        depth--;
    }
}
static DWORD WINAPI other(void *h) {
    NotifyWinEvent(0x7001, h, OBJID_CLIENT, 3);
    return 0;
}
static void act(void) {
    printf("  make\n");
    HWND h = CreateWindowA("pdInside", "one", WS_POPUP, 0, 0, 20, 20, 0, 0, 0, 0);
    printf("  name\n");
    SetWindowTextA(h, "two");
    printf("  show\n");
    ShowWindow(h, SW_SHOWNA);
    printf("  own event\n");
    NotifyWinEvent(0x7001, h, OBJID_CLIENT, 5);
    printf("  another thread\n");
    HANDLE t = CreateThread(0, 0, other, h, 0, 0);
    WaitForSingleObject(t, 5000);
    printf("  hide\n");
    ShowWindow(h, SW_HIDE);
    printf("  end\n");
    DestroyWindow(h);
}
int main(int c, char **v) {
    setvbuf(stdout, 0, _IONBF, 0);
    mine = GetCurrentProcessId();
    WNDCLASSA k = {0, DefWindowProcA, 0, 0, GetModuleHandleA(0), 0, 0, 0, 0, "pdInside"};
    RegisterClassA(&k);
    if (c > 2) {
        HANDLE ready = (HANDLE)_strtoui64(v[1], 0, 16), go = (HANDLE)_strtoui64(v[2], 0, 16);
        DestroyWindow(CreateWindowA("pdInside", "", WS_POPUP, 0, 0, 1, 1, 0, 0, 0, 0));
        for (int i = 0; i < 3; i++) {
            SetEvent(ready);
            WaitForSingleObject(go, 10000);
            act();
        }
        return 0;
    }
    SetLastError(0);
    printf("without a library: %d %lu\n", SetWinEventHook(0x7000, 0x7010, 0, heard, 0, 0, WINEVENT_INCONTEXT) != 0, GetLastError());
    HWINEVENTHOOK a = SetWinEventHook(EVENT_MIN, EVENT_MAX, k.hInstance, heard, mine, 0, WINEVENT_INCONTEXT);
    printf("in this program: %d\n", a != 0);
    act();
    printf("taken away: %d\n", UnhookWinEvent(a));
    act();
    a = SetWinEventHook(EVENT_MIN, EVENT_MAX, k.hInstance, heard, 0, 0, WINEVENT_INCONTEXT | WINEVENT_SKIPOWNPROCESS);
    printf("not from this program: %d\n", a != 0);
    act();
    UnhookWinEvent(a);

    SECURITY_ATTRIBUTES pass = {sizeof pass, 0, TRUE};
    HANDLE ready = CreateEventA(&pass, 0, 0, 0), go = CreateEventA(&pass, 0, 0, 0);
    char line[400], self[MAX_PATH];
    GetModuleFileNameA(0, self, MAX_PATH);
    sprintf(line, "\"%s\" %llx %llx", self, (long long)(size_t)ready, (long long)(size_t)go);
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(0, line, 0, 0, TRUE, 0, 0, 0, &si, &pi)) return printf("no child: %lu\n", GetLastError());
    WaitForSingleObject(ready, 10000);
    a = SetWinEventHook(EVENT_MIN, EVENT_MAX, k.hInstance, heard, pi.dwProcessId, 0, WINEVENT_INCONTEXT);
    printf("in the other program: %d\n", a != 0);
    SetEvent(go);
    WaitForSingleObject(ready, 10000);
    UnhookWinEvent(a);
    a = SetWinEventHook(EVENT_MIN, EVENT_MAX, k.hInstance, heard, 0, pi.dwThreadId, WINEVENT_INCONTEXT);
    printf("in its thread: %d\n", a != 0);
    SetEvent(go);
    WaitForSingleObject(ready, 10000);
    printf("taken away: %d\n", UnhookWinEvent(a));
    SetEvent(go);
    WaitForSingleObject(pi.hProcess, 10000);
    return 0;
}
