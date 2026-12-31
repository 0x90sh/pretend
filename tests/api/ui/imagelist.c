// libs: user32 gdi32 comctl32
#include "ui.h"
#include <commctrl.h>

static HBITMAP colour(DWORD c, int cx, int cy) {
    BITMAPINFO i = {{sizeof(BITMAPINFOHEADER), cx, -cy, 1, 32}};
    DWORD *p;
    HBITMAP b = CreateDIBSection(NULL, &i, 0, (void **)&p, NULL, 0);
    for (int k = 0; k < cx * cy; k++) p[k] = k % cx < 4 ? 0xff00ff : c;
    return b;
}
static HIMAGELIST list(int n) {
    HIMAGELIST l = ImageList_Create(16, 16, ILC_COLOR24 | ILC_MASK, 4, 4);
    for (int i = 0; i < n; i++) {
        HBITMAP b = colour(0x102030 * (i + 1), 16, 16);
        ImageList_AddMasked(l, b, 0xff00ff);
        DeleteObject(b);
    }
    return l;
}
static HDC dc;
static DWORD *points;
static void picture(void) {
    static BITMAPINFO i = {{sizeof(BITMAPINFOHEADER), 32, -32, 1, 32}};
    if (!dc) SelectObject(dc = CreateCompatibleDC(NULL), CreateDIBSection(NULL, &i, 0, (void **)&points, NULL, 0));
    memset(points, 0x55, 32 * 32 * 4);
}
static void say_points(const char *what) {
    GdiFlush();
    say("%s %06lx %06lx %06lx", what, points[1] & 0xffffff, points[10] & 0xffffff, points[20 * 33] & 0xffffff);
}

T(ImageList_Create) {
    HIMAGELIST l = ImageList_Create(16, 20, ILC_COLOR32, 2, 2);
    int x = 0, y = 0;
    say("%d", l != NULL);
    say("%d", ImageList_GetIconSize(l, &x, &y));
    say("%d %d count %d", x, y, ImageList_GetImageCount(l));
    ImageList_Destroy(l);
    say("no size %d", ImageList_Create(0, 0, ILC_COLOR, 1, 1) != NULL);
    say("less than none %d", ImageList_Create(-5, 5, ILC_COLOR, 1, 1) != NULL);
}
T(ImageList_Destroy) {
    HIMAGELIST l = list(1);
    say("%d", ImageList_Destroy(l));
    say("nothing %d", ImageList_Destroy(NULL));
}
T(ImageList_Add) {
    HIMAGELIST l = ImageList_Create(16, 16, ILC_COLOR24, 1, 1);
    HBITMAP one = colour(0x112233, 16, 16), three = colour(0x445566, 48, 16), thin = colour(1, 5, 16);
    say("%d", ImageList_Add(l, one, NULL));
    say("%d", ImageList_Add(l, three, NULL));
    say("count %d", ImageList_GetImageCount(l));
    say("too small %d", ImageList_Add(l, thin, NULL));
    say("nothing %d", ImageList_Add(l, NULL, NULL));
    picture();
    ImageList_Draw(l, 1, dc, 0, 0, ILD_NORMAL);
    say_points("second");
    DeleteObject(one), DeleteObject(three), DeleteObject(thin), ImageList_Destroy(l);
}
T(ImageList_AddMasked) {
    HIMAGELIST l = list(0);
    HBITMAP b = colour(0x112233, 16, 16);
    say("%d", ImageList_AddMasked(l, b, 0xff00ff));
    say("%d", ImageList_AddMasked(l, b, CLR_DEFAULT));
    picture();
    ImageList_Draw(l, 0, dc, 0, 0, ILD_NORMAL);
    say_points("let through");
    DeleteObject(b), ImageList_Destroy(l);
}
T(ImageList_GetImageCount) {
    HIMAGELIST l = list(3);
    say("%d %d", ImageList_GetImageCount(l), ImageList_GetImageCount(NULL));
    ImageList_SetImageCount(l, 7);
    say("%d", ImageList_GetImageCount(l));
    ImageList_Destroy(l);
}
T(ImageList_GetIconSize) {
    HIMAGELIST l = list(3);
    int x = 9, y = 9;
    say("%d %d", ImageList_GetIconSize(l, &x, &y), 0);
    say("%d %d", x, y);
    say("%d", ImageList_SetIconSize(l, 20, 22));
    ImageList_GetIconSize(l, &x, &y);
    say("%d %d count %d", x, y, ImageList_GetImageCount(l));
    say("nothing %d", ImageList_GetIconSize(NULL, &x, &y));
    ImageList_Destroy(l);
}
T(ImageList_SetBkColor) {
    HIMAGELIST l = list(1);
    say("was %lx", ImageList_SetBkColor(l, RGB(1, 2, 3)));
    say("is %lx", ImageList_GetBkColor(l));
    picture();
    ImageList_Draw(l, 0, dc, 0, 0, ILD_NORMAL);
    say_points("on a colour");
    say("was %lx", ImageList_SetBkColor(l, CLR_NONE));
    say("nothing %lx", ImageList_SetBkColor(NULL, 0));
    ImageList_Destroy(l);
}
T(ImageList_Draw) {
    HIMAGELIST l = list(2);
    picture();
    say("%d", ImageList_Draw(l, 1, dc, 0, 0, ILD_TRANSPARENT));
    say_points("second");
    say("too far %d", ImageList_Draw(l, 9, dc, 0, 0, ILD_NORMAL));
    say("no list %d", ImageList_Draw(NULL, 0, dc, 0, 0, ILD_NORMAL));
    ImageList_Destroy(l);
}
T(ImageList_DrawEx) {
    HIMAGELIST l = list(2);
    picture();
    say("%d", ImageList_DrawEx(l, 0, dc, 0, 0, 0, 0, RGB(9, 8, 7), CLR_NONE, ILD_NORMAL));
    say_points("on a colour");
    picture();
    ImageList_DrawEx(l, 0, dc, 0, 0, 0, 0, CLR_NONE, CLR_NONE, ILD_MASK);
    say_points("mask");
    picture();
    say("a part %d", ImageList_DrawEx(l, 0, dc, 0, 0, 8, 8, CLR_NONE, CLR_NONE, ILD_NORMAL));
    say_points("part");
    ImageList_Destroy(l);
}
T(ImageList_Remove) {
    HIMAGELIST l = list(3);
    say("%d %d", ImageList_Remove(l, 0), ImageList_GetImageCount(l));
    picture();
    ImageList_Draw(l, 0, dc, 0, 0, ILD_NORMAL);
    say_points("the next moved up");
    say("too far %d", ImageList_Remove(l, 9));
    say("all %d %d", ImageList_Remove(l, -1), ImageList_GetImageCount(l));
    ImageList_Destroy(l);
}
T(ImageList_ReplaceIcon) {
    HIMAGELIST l = list(1);
    HICON w = LoadIconW(NULL, IDI_WARNING);
    say("%d", ImageList_ReplaceIcon(l, -1, w));
    say("%d count %d", ImageList_ReplaceIcon(l, 0, w), ImageList_GetImageCount(l));
    say("too far %d", ImageList_ReplaceIcon(l, 9, w));
    say("no icon %d", ImageList_ReplaceIcon(l, 0, NULL));
    ImageList_Destroy(l);
}
T(ImageList_GetIcon) {
    HIMAGELIST l = list(1);
    HICON i = ImageList_GetIcon(l, 0, ILD_NORMAL);
    ICONINFO n = {0};
    BITMAP b = {0};
    say("%d", GetIconInfo(i, &n));
    GetObjectW(n.hbmColor, sizeof b, &b);
    say("icon %d %ldx%ld", n.fIcon, b.bmWidth, b.bmHeight);
    DeleteObject(n.hbmColor), DeleteObject(n.hbmMask), DestroyIcon(i);
    say("too far %d", ImageList_GetIcon(l, 9, ILD_NORMAL) != NULL);
    ImageList_Destroy(l);
}
T(ImageList_BeginDrag) {
    HIMAGELIST l = list(1);
    say("%d", ImageList_BeginDrag(l, 0, 3, 4));
    say("twice %d", ImageList_BeginDrag(l, 0, 3, 4));
    ImageList_EndDrag();
    say("too far %d", ImageList_BeginDrag(l, 9, 3, 4));
    ImageList_EndDrag();
    ImageList_Destroy(l);
}
T(ImageList_GetDragImage) {
    HIMAGELIST l = list(1);
    say("none %d", ImageList_GetDragImage(NULL, NULL) != NULL);
    ImageList_BeginDrag(l, 0, 3, 4);
    POINT at = {9, 9}, spot = {9, 9};
    HIMAGELIST d = ImageList_GetDragImage(&at, &spot);
    say("%d at %ld %ld spot %ld %ld", d != NULL, at.x, at.y, spot.x, spot.y);
    say("count %d", ImageList_GetImageCount(d));
    ImageList_EndDrag();
    ImageList_Destroy(l);
}
T(ImageList_DragEnter) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE, NULL, 10, 10, 100, 100);
    HIMAGELIST l = list(1);
    say("nothing to drag %d", ImageList_DragEnter(h, 5, 5));
    ImageList_DragLeave(h);
    ImageList_BeginDrag(l, 0, 3, 4);
    say("%d", ImageList_DragEnter(h, 5, 5));
    POINT at;
    ImageList_GetDragImage(&at, NULL);
    say("%ld %ld", at.x, at.y);
    ImageList_DragLeave(h), ImageList_EndDrag(), ImageList_Destroy(l), DestroyWindow(h);
}
T(ImageList_DragMove) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE, NULL, 10, 10, 100, 100);
    HIMAGELIST l = list(1);
    ImageList_BeginDrag(l, 0, 0, 0);
    ImageList_DragEnter(h, 5, 5);
    say("%d", ImageList_DragMove(15, 25));
    POINT at;
    ImageList_GetDragImage(&at, NULL);
    say("%ld %ld", at.x, at.y);
    ImageList_DragLeave(h), ImageList_EndDrag(), ImageList_Destroy(l), DestroyWindow(h);
}
T(ImageList_DragShowNolock) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE, NULL, 10, 10, 100, 100);
    HIMAGELIST l = list(1);
    ImageList_BeginDrag(l, 0, 0, 0);
    ImageList_DragEnter(h, 5, 5);
    say("%d", ImageList_DragShowNolock(FALSE));
    say("again %d", ImageList_DragShowNolock(FALSE));
    say("%d", ImageList_DragShowNolock(TRUE));
    ImageList_DragLeave(h), ImageList_EndDrag(), ImageList_Destroy(l), DestroyWindow(h);
}
T(ImageList_DragLeave) {
    HWND h = make(L"pd plain", WS_POPUP | WS_VISIBLE, NULL, 10, 10, 100, 100);
    HIMAGELIST l = list(1);
    ImageList_BeginDrag(l, 0, 0, 0);
    ImageList_DragEnter(h, 5, 5);
    say("%d", ImageList_DragLeave(h));
    say("another window %d", ImageList_DragLeave(GetDesktopWindow()));
    ImageList_EndDrag(), ImageList_Destroy(l), DestroyWindow(h);
}
T(ImageList_EndDrag) {
    HIMAGELIST l = list(1);
    ImageList_BeginDrag(l, 0, 0, 0);
    ImageList_EndDrag();
    say("gone %d", ImageList_GetDragImage(NULL, NULL) == NULL);
    ImageList_Destroy(l);
}

T(InitCommonControls) {
    InitCommonControls();
    WNDCLASSW c;
    say("%d %d", GetClassInfoW(NULL, WC_LISTVIEWW, &c) != 0, GetClassInfoW(NULL, TOOLBARCLASSNAMEW, &c) != 0);
    HWND h = top(), p = make(PROGRESS_CLASSW, WS_CHILD, h, 0, 0, 100, 10);
    say("%d at %d", (int)SendMessageW(p, PBM_SETPOS, 40, 0), (int)SendMessageW(p, PBM_GETPOS, 0, 0));
    DestroyWindow(h);
}
T(InitCommonControlsEx) {
    INITCOMMONCONTROLSEX i = {sizeof i, ICC_WIN95_CLASSES | ICC_DATE_CLASSES | ICC_COOL_CLASSES};
    say("%d", InitCommonControlsEx(&i));
    HWND h = top();
    static const wchar_t *const all[] = {WC_LISTVIEWW, WC_TREEVIEWW, WC_TABCONTROLW, STATUSCLASSNAMEW, TOOLBARCLASSNAMEW, REBARCLASSNAMEW, TRACKBAR_CLASSW, UPDOWN_CLASSW, PROGRESS_CLASSW, DATETIMEPICK_CLASSW, MONTHCAL_CLASSW, HOTKEY_CLASSW, ANIMATE_CLASSW, WC_HEADERW, TOOLTIPS_CLASSW};
    for (int k = 0; k < 15; k++) {
        HWND w = make(all[k], k == 14 ? WS_POPUP : WS_CHILD, h, 0, 0, 200, 100);
        say("%ls %d", all[k], w != NULL);
        DestroyWindow(w);
    }
    i.dwSize = 3;
    say("wrong size %d", InitCommonControlsEx(&i));
    DestroyWindow(h);
}
static LRESULT CALLBACK sub(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR data) {
    if (m == WM_USER) {
        say("sub %d %d", (int)id, (int)data);
        return DefSubclassProc(h, m, w, l) + data;
    }
    if (m == WM_NCDESTROY) RemoveWindowSubclass(h, sub, id);
    return DefSubclassProc(h, m, w, l);
}
T(SetWindowSubclass) {
    HWND h = top();
    say("%d %d", SetWindowSubclass(h, sub, 1, 10), SetWindowSubclass(h, sub, 2, 20));
    say("sum %d", (int)SendMessageW(h, WM_USER, 0, 0));
    DWORD_PTR d = 0;
    say("%d %d", GetWindowSubclass(h, sub, 2, &d), (int)d);
    SetWindowSubclass(h, sub, 2, 25);
    say("sum %d", (int)SendMessageW(h, WM_USER, 0, 0));
    say("away %d", RemoveWindowSubclass(h, sub, 1));
    say("sum %d", (int)SendMessageW(h, WM_USER, 0, 0));
    say("again %d", RemoveWindowSubclass(h, sub, 1));
    say("no window %d", SetWindowSubclass(NULL, sub, 1, 1));
    DestroyWindow(h);
}
T(DefSubclassProc) {
    HWND h = top();
    say("not inside %d", (int)DefSubclassProc(h, WM_USER, 0, 0));
    SetWindowSubclass(h, sub, 3, 0);
    SetWindowTextW(h, L"through");
    wchar_t t[20];
    GetWindowTextW(h, t, 20);
    say("%ls", t);
    DestroyWindow(h);
}
