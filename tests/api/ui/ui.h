#pragma once
#include "api.h"

// True in the emulator. Calls that a user would see, hear or feel are only made then.
static int in_machine(void) {
    char name[64] = "";
    DWORD n;
    GetUserObjectInformationA(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, name, sizeof name, &n);
    return !strcmp(name, "Default") && !FindWindowW(L"Shell_TrayWnd", NULL);
}
#define only_machine(what, ok) (in_machine() && !(ok) ? say("wrong in the machine: %s, error %lu", what, GetLastError()) : (void)0)

static int telling;
static void say_message(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m >= 0x90 && m <= 0x95 || m == 0x31e || m == 0x31f || m == WM_IME_SETCONTEXT || m == WM_IME_NOTIFY || m == WM_GETICON || m >= 0xc000 || m == 0x60) return;
    if (telling) printf("  %d: %x\n", (int)GetWindowLongPtrW(h, GWLP_USERDATA), m);
}
static LRESULT CALLBACK plain_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    say_message(h, m, w, l);
    return DefWindowProcW(h, m, w, l);
}
static HWND make(const wchar_t *kind, DWORD style, HWND parent, int x, int y, int cx, int cy) {
    static int ready;
    if (!ready++) {
        WNDCLASSW c = {CS_DBLCLKS, plain_proc, 0, 8, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, IDC_ARROW), (HBRUSH)(COLOR_WINDOW + 1), NULL, L"pd plain"};
        RegisterClassW(&c);
    }
    return CreateWindowExW(0, kind, L"title", style, x, y, cx, cy, parent, NULL, GetModuleHandleW(NULL), NULL);
}
static HWND top(void) { return make(L"pd plain", WS_OVERLAPPEDWINDOW, NULL, 100, 120, 400, 300); }
static HWND child(HWND parent) { return make(L"pd plain", WS_CHILD | WS_VISIBLE, parent, 10, 20, 100, 50); }
static void pump(void) {
    for (MSG m; PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}
static void say_rect(const char *what, const RECT *r) { say("%s %ld %ld %ld %ld", what, r->left, r->top, r->right, r->bottom); }

struct resource {
    const wchar_t *type;
    int id;
    const void *data;
    DWORD len;
};
static void add_resources(const struct resource *r, int n) {
    static __declspec(align(16)) BYTE room[0x4000];
    BYTE *base = (BYTE *)GetModuleHandleW(NULL);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    IMAGE_DATA_DIRECTORY *d = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    DWORD at = 0, old;
    int types = 0;
    for (int i = 0; i < n; i++) types += !i || r[i].type != r[i - 1].type;
    ((WORD *)room)[7] = (WORD)types;
    at = 16 + 8 * types;
    DWORD *entry = (DWORD *)(room + 16);
    for (int i = 0, k; i < n; i = k) {
        for (k = i; k < n && r[k].type == r[i].type;) k++;
        *entry++ = (DWORD)(size_t)r[i].type;
        *entry++ = at | 0x80000000;
        ((WORD *)(room + at))[7] = (WORD)(k - i);
        DWORD *name = (DWORD *)(room + at + 16);
        at += 16 + 8 * (k - i);
        for (int j = i; j < k; j++) {
            *name++ = r[j].id;
            *name++ = at | 0x80000000;
            ((WORD *)(room + at))[7] = 1;
            DWORD *lang = (DWORD *)(room + at + 16), *leaf = lang + 2;
            lang[0] = 0x409, lang[1] = at + 24;
            at = (at + 40 + 15) & ~15;
            leaf[0] = (DWORD)(room + at - base), leaf[1] = r[j].len;
            memcpy(room + at, r[j].data, r[j].len);
            at = (at + r[j].len + 15) & ~15;
        }
    }
    VirtualProtect(d, sizeof *d, PAGE_READWRITE, &old);
    d->VirtualAddress = (DWORD)(room - base), d->Size = sizeof room;
    VirtualProtect(d, sizeof *d, old, &old);
}
