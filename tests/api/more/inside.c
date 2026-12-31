// libs: user32 gdi32 shell32 shlwapi
#include "made.h"
#include "base/wide.h"
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>

static BOOL CALLBACK language(HMODULE m, LPCSTR type, LPCSTR name, WORD l, LONG_PTR p) {
    if (IS_INTRESOURCE(name)) say("%x for number %d of type %d", l, (int)(INT_PTR)name, (int)(INT_PTR)type);
    else say("%x for %s of type %d", l, name, (int)(INT_PTR)type);
    return ++*(int *)p != 3;
}
T(EnumResourceLanguagesA) {
    HMODULE m = made();
    int n = 0;
    say("%d", EnumResourceLanguagesA(m, (LPCSTR)RT_RCDATA, MAKEINTRESOURCEA(7), language, (LONG_PTR)&n));
    say_e("stopped at the first", EnumResourceLanguagesA(m, (LPCSTR)RT_RCDATA, "data", language, (LONG_PTR)&n));
    say_e("no such name", EnumResourceLanguagesA(m, (LPCSTR)RT_RCDATA, "NOTHING", language, (LONG_PTR)&n));
    say_e("no such type", EnumResourceLanguagesA(m, "MYTYPE", "DATA", language, (LONG_PTR)&n));
    say_e("a program without any", EnumResourceLanguagesA(NULL, (LPCSTR)RT_RCDATA, "DATA", language, (LONG_PTR)&n));
    gone(m);
}
T(FindResourceExA) {
    HMODULE m = made();
    static const struct { LPCSTR type, name; WORD language; } all[] = {
        {(LPCSTR)10, MAKEINTRESOURCEA(7), 0x409}, {(LPCSTR)10, "#7", 0x407}, {"#10", MAKEINTRESOURCEA(7), 0xc07}, {(LPCSTR)10, "Data", 0x406},
        {(LPCSTR)10, MAKEINTRESOURCEA(8), 0x409}, {(LPCSTR)10, "NOTHING", 0}, {"MYTYPE", "DATA", 0},
    };
    for (int i = 0; i < _countof(all); i++) {
        SetLastError(0);
        HRSRC r = FindResourceExA(m, all[i].type, all[i].name, all[i].language);
        if (r) say("%d: %.*s", i, (int)SizeofResource(m, r), (char *)LockResource(LoadResource(m, r)));
        else say("%d: error %lu", i, GetLastError());
    }
    gone(m);
}
static void holds(const char *when) {
    HMODULE m = LoadLibraryExW(made_path(), NULL, LOAD_LIBRARY_AS_DATAFILE);
    HRSRC a = FindResourceA(m, "DATA", (LPCSTR)RT_RCDATA), b = FindResourceA(m, "NEW", (LPCSTR)RT_RCDATA);
    say("%s: loads %d, the old one %d, the new one %d", when, m != NULL, a != NULL, b != NULL);
    if (b) say("  %.*s", (int)SizeofResource(m, b), (char *)LockResource(LoadResource(m, b)));
    if (m) FreeLibrary(m);
}
T(BeginUpdateResourceW) {
    made_file();
    HANDLE u = BeginUpdateResourceW(made_path(), FALSE);
    say("%d", u != NULL);
    say_e("put in", UpdateResourceW(u, (LPCWSTR)RT_RCDATA, L"NEW", 0x409, "something", 9));
    say_e("thrown away", EndUpdateResourceW(u, TRUE));
    holds("as before");
    u = BeginUpdateResourceW(made_path(), FALSE);
    UpdateResourceW(u, (LPCWSTR)RT_RCDATA, L"NEW", 0x409, "something", 9);
    say_e("written", EndUpdateResourceW(u, FALSE));
    holds("added");
    u = BeginUpdateResourceW(made_path(), TRUE);
    UpdateResourceW(u, (LPCWSTR)RT_RCDATA, L"NEW", 0x409, "other", 5);
    say_e("written", EndUpdateResourceW(u, FALSE));
    holds("without the old ones");
    DeleteFileW(made_path());
    say_e("no file", BeginUpdateResourceW(made_path(), FALSE));
    HANDLE h = CreateFileW(made_path(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(h, "no program", 10, &n, NULL);
    CloseHandle(h);
    say_e("no program", BeginUpdateResourceW(made_path(), FALSE));
    say_e("NULL", BeginUpdateResourceW(NULL, FALSE));
    DeleteFileW(made_path());
}
T(LoadAcceleratorsA) {
    HMODULE m = made();
    ACCEL a[4] = {0};
    HACCEL h = LoadAcceleratorsA(m, "keys");
    say("%d, how many %d, again the same %d", h != NULL, CopyAcceleratorTableA(h, NULL, 0), LoadAcceleratorsA(m, "KEYS") == h);
    int n = CopyAcceleratorTableA(h, a, 4);
    for (int i = 0; i < n; i++) say("%x %x %d", a[i].fVirt, a[i].key, a[i].cmd);
    h = LoadAcceleratorsA(m, MAKEINTRESOURCEA(9));
    say("by number %d, how many %d", h != NULL, CopyAcceleratorTableA(h, NULL, 0));
    say_e("no such name", LoadAcceleratorsA(m, "NOTHING"));
    say_e("not in this program", LoadAcceleratorsA(NULL, "KEYS"));
    gone(m);
}
static void about(const char *what, HICON i) {
    ICONINFO f = {0};
    BITMAP b = {0};
    if (!i) {
        say("%s: none", what);
        return;
    }
    GetIconInfo(i, &f);
    GetObjectA(f.hbmColor ? f.hbmColor : f.hbmMask, sizeof b, &b);
    say("%s: icon %d, %ld x %ld, middle %lu,%lu, colours %d", what, f.fIcon, b.bmWidth, b.bmHeight, f.xHotspot, f.yHotspot, f.hbmColor != NULL);
    HDC d = CreateCompatibleDC(NULL);
    BITMAPINFO m = {{sizeof m.bmiHeader, 1, 1, 1, 32}};
    DWORD *bits;
    HBITMAP s = CreateDIBSection(d, &m, 0, (void **)&bits, NULL, 0);
    SelectObject(d, s);
    *bits = 0;
    DrawIconEx(d, 0, 0, i, 0, 0, 0, NULL, DI_NORMAL);
    GdiFlush();
    say("  first point %06lx", *bits & 0xffffff);
    DeleteDC(d), DeleteObject(s), DeleteObject(f.hbmColor), DeleteObject(f.hbmMask);
}
T(CreateIconFromResource) {
    DWORD n = icon_bits(room + 4, 32, 0xff123456);
    HICON i = CreateIconFromResource(room + 4, n, TRUE, 0x30000);
    about("icon", i);
    DestroyIcon(i);
    ((WORD *)room)[0] = 3, ((WORD *)room)[1] = 5;
    i = CreateIconFromResource(room, n + 4, FALSE, 0x30000);
    ICONINFO f = {0};
    GetIconInfo(i, &f);
    say("cursor %d: icon %d, tip %lu,%lu", i != NULL, f.fIcon, f.xHotspot, f.yHotspot);
    DeleteObject(f.hbmColor), DeleteObject(f.hbmMask);
    DestroyCursor(i);
    say("other version %d", (i = CreateIconFromResource(room + 4, n, TRUE, 0x40000)) != NULL);
    if (i) DestroyIcon(i);
    memset(room, 0xff, 64);
    say("no picture %d", CreateIconFromResource(room, 64, TRUE, 0x30000) != NULL);
    say("nothing %d", CreateIconFromResource(NULL, 0, TRUE, 0x30000) != NULL);
}
T(SHDefExtractIconW) {
    made_file();
    HICON big = NULL, little = NULL;
    HRESULT r = SHDefExtractIconW(made_path(), 0, 0, &big, &little, MAKELONG(32, 16));
    say("%lx", r);
    about("big", big), about("small", little);
    DestroyIcon(big), DestroyIcon(little);
    big = NULL;
    r = SHDefExtractIconW(made_path(), -1, 0, &big, NULL, 48);
    say("by its number %lx", r);
    about("made larger", big);
    DestroyIcon(big);
    big = little = NULL;
    r = SHDefExtractIconW(made_path(), 5, 0, &big, &little, MAKELONG(32, 16));
    say("no such icon %lx %d %d", r, big != NULL, little != NULL);
    DeleteFileW(made_path());
    r = SHDefExtractIconW(made_path(), 0, 0, &big, &little, MAKELONG(32, 16));
    say("no file %d %d %d", FAILED(r) || r == S_FALSE, big != NULL, little != NULL);
}
T(ExtractAssociatedIconW) {
    made_file();
    WCHAR path[MAX_PATH];
    WORD n = 0;
    wcscpy(path, made_path());
    HICON i = ExtractAssociatedIconW(NULL, path, &n);
    say("%d, id %d, path as before %d", n, i != NULL, !wcscmp(path, made_path()));
    about("its own", i);
    if (i) DestroyIcon(i);
    n = 7;
    i = ExtractAssociatedIconW(NULL, path, &n);
    say("no eighth one: %d", i != NULL);
    if (i) DestroyIcon(i);
    DeleteFileW(made_path());
    HANDLE h = CreateFileW(L"pd-text.pdnone", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(h);
    GetFullPathNameW(L"pd-text.pdnone", MAX_PATH, path, NULL);
    n = 0;
    i = ExtractAssociatedIconW(NULL, path, &n);
    say("unknown kind: %d, from another file %d", i != NULL, wcsstr(path, L"pd-text") == NULL);
    if (i) DestroyIcon(i);
    DeleteFileW(L"pd-text.pdnone");
}
T(SHLoadIndirectString) {
    made_file();
    WCHAR w[MAX_PATH + 40], from[MAX_PATH + 40];
    HRESULT r = SHLoadIndirectString(L"plain text", w, 40, NULL);
    say("%lx", r), say_w("as it is", w);
    swprintf(from, _countof(from), L"@%s,-1", made_path());
    r = SHLoadIndirectString(from, w, 40, NULL);
    say("%lx", r), say_w("number 1", w);
    r = SHLoadIndirectString(from, w, 4, NULL);
    say("little room %d", FAILED(r));
    swprintf(from, _countof(from), L"@%s,-3;a note", made_path());
    r = SHLoadIndirectString(from, w, 40, NULL);
    say("%lx", r), say_w("number 3", w);
    swprintf(from, _countof(from), L"@%s,-9", made_path());
    say("no such number %lx", SHLoadIndirectString(from, w, 40, NULL));
    say("no such file %lx", SHLoadIndirectString(L"@C:\\nowhere\\no.dll,-1", w, 40, NULL));
    r = SHLoadIndirectString(L"plain text", w, 4, NULL);
    say("text cut %lx", r);
    DeleteFileW(made_path());
}
