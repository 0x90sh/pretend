// libs: version
#include "api.h"
#include "wide.h"

static HMODULE lib;
static WCHAR path[MAX_PATH];
static HMODULE made(void) {
    if (lib) return lib;
    WCHAR me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetTempPathW(MAX_PATH, path);
    wcscat(path, L"pd-res.dll");
    CopyFileW(me, path, FALSE);
    HANDLE u = BeginUpdateResourceW(path, FALSE);
    UpdateResourceW(u, RT_RCDATA, L"DATA", 0, "hello resource", 14);
    UpdateResourceW(u, RT_RCDATA, MAKEINTRESOURCEW(7), 0x409, "seven", 5);
    UpdateResourceW(u, RT_RCDATA, MAKEINTRESOURCEW(7), 0x407, "sieben.", 7);
    UpdateResourceW(u, L"MYTYPE", L"ONE", 0x409, "1", 1);
    UpdateResourceW(u, L"MYTYPE", L"TWO", 0x409, "22", 2);
    UpdateResourceW(u, L"MYTYPE", MAKEINTRESOURCEW(300), 0x409, "333", 3);
    if (!EndUpdateResourceW(u, FALSE)) say("not made, error %lu", GetLastError());
    return lib = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
}
static void tell(const char *what, HRSRC r) {
    DWORD e = GetLastError();
    if (!r) {
        say("%s: error %lu", what, e);
        return;
    }
    say("%s: %lu bytes, \"%.*s\"", what, SizeofResource(made(), r), (int)SizeofResource(made(), r), (char *)LockResource(LoadResource(made(), r)));
}
T(FindResourceW) {
    HMODULE m = made();
    say("%d", m != NULL);
    tell("by name", FindResourceW(m, L"DATA", RT_RCDATA));
    tell("other case", FindResourceW(m, L"data", RT_RCDATA));
    tell("number as text", FindResourceW(m, L"DATA", L"#10"));
    tell("own type", FindResourceW(m, L"two", L"mytype"));
    tell("by number", FindResourceW(m, MAKEINTRESOURCEW(300), L"MYTYPE"));
    tell("no such name", FindResourceW(m, L"NOTHING", RT_RCDATA));
    tell("no such number", FindResourceW(m, MAKEINTRESOURCEW(8), RT_RCDATA));
    tell("no such type", FindResourceW(m, L"DATA", RT_BITMAP));
    tell("a program without any", FindResourceW(NULL, L"DATA", RT_RCDATA));
    HMODULE u = LoadLibraryW(L"user32.dll");
    say("an icon of user32 %d", FindResourceW(u, MAKEINTRESOURCEW(100), RT_GROUP_ICON) != NULL);
}
T(FindResourceA) {
    HMODULE m = made();
    tell("by name", FindResourceA(m, "data", (LPCSTR)RT_RCDATA));
    tell("own type", FindResourceA(m, "ONE", "MyType"));
    tell("number as text", FindResourceA(m, "#300", "MYTYPE"));
    tell("no such name", FindResourceA(m, "NOTHING", (LPCSTR)RT_RCDATA));
}
T(FindResourceExW) {
    HMODULE m = made();
    tell("english", FindResourceExW(m, RT_RCDATA, MAKEINTRESOURCEW(7), 0x409));
    tell("german", FindResourceExW(m, RT_RCDATA, MAKEINTRESOURCEW(7), 0x407));
    tell("neutral when asked for danish", FindResourceExW(m, RT_RCDATA, L"DATA", 0x406));
    tell("no danish", FindResourceExW(m, L"MYTYPE", L"ONE", 0x406));
    tell("no such name", FindResourceExW(m, RT_RCDATA, L"NOTHING", 0x409));
}
T(LoadResource) {
    HMODULE m = made();
    HRSRC r = FindResourceW(m, L"DATA", RT_RCDATA);
    HGLOBAL g = LoadResource(m, r);
    say("%d", g != NULL && !memcmp(LockResource(g), "hello", 5));
    say("twice the same %d", LoadResource(m, r) == g);
    say_e("NULL", LoadResource(m, NULL));
}
T(LockResource) {
    HMODULE m = made();
    HGLOBAL g = LoadResource(m, FindResourceW(m, L"DATA", RT_RCDATA));
    say("%d NULL %d", LockResource(g) == (void *)g, LockResource(NULL) == NULL);
}
T(SizeofResource) {
    HMODULE m = made();
    say("%lu", SizeofResource(m, FindResourceW(m, L"DATA", RT_RCDATA)));
    say_e("NULL", SizeofResource(m, NULL));
}
T(FreeResource) {
    HMODULE m = made();
    say("%d", FreeResource(LoadResource(m, FindResourceW(m, L"DATA", RT_RCDATA))));
}
static BOOL CALLBACK name(HMODULE m, LPCWSTR type, LPWSTR n, LONG_PTR p) {
    if (IS_INTRESOURCE(n)) say("number %d", (int)(INT_PTR)n);
    else say_w("name", n);
    return ++*(int *)p != 2 || type == RT_RCDATA;
}
static BOOL CALLBACK count(HMODULE m, LPCWSTR type, LPWSTR n, LONG_PTR p) {
    ++*(int *)p;
    return TRUE;
}
T(EnumResourceNamesW) {
    HMODULE m = made();
    int n = 0;
    say("%d", EnumResourceNamesW(m, RT_RCDATA, name, (LONG_PTR)&n));
    n = 0;
    say_e("stopped at the second", EnumResourceNamesW(m, L"MYTYPE", name, (LONG_PTR)&n));
    say_e("no such type", EnumResourceNamesW(m, RT_BITMAP, name, (LONG_PTR)&n));
    n = 0;
    say("icons of user32 %d", EnumResourceNamesW(LoadLibraryW(L"user32.dll"), RT_GROUP_ICON, count, (LONG_PTR)&n));
    say("more than three %d", n > 3);
}
static WCHAR *crt(void) {
    static WCHAR p[MAX_PATH];
    GetSystemDirectoryW(p, MAX_PATH);
    return wcscat(p, L"\\ucrtbase.dll");
}
T(GetFileVersionInfoSizeW) {
    DWORD zero = 5;
    say("%d", GetFileVersionInfoSizeW(crt(), &zero) > 500);
    say("%lu", zero);
    say("short name %d", GetFileVersionInfoSizeW(L"ucrtbase.dll", NULL) > 500);
    say_e("no file", GetFileVersionInfoSizeW(L"C:\\nowhere\\no.dll", &zero));
    say_e("no version in it", GetFileVersionInfoSizeW(path, &zero));
    say_e("NULL", GetFileVersionInfoSizeW(NULL, &zero));
}
T(GetFileVersionInfoSizeA) {
    char p[MAX_PATH];
    DWORD zero = 5;
    GetSystemDirectoryA(p, MAX_PATH);
    strcat(p, "\\ucrtbase.dll");
    say("%d", GetFileVersionInfoSizeA(p, &zero) == GetFileVersionInfoSizeW(crt(), NULL));
    say_e("no file", GetFileVersionInfoSizeA("no.dll", &zero));
}
static void *info(void) {
    DWORD n = GetFileVersionInfoSizeW(crt(), NULL);
    void *b = calloc(1, n);
    say("%d", GetFileVersionInfoW(crt(), 0, n, b));
    return b;
}
T(GetFileVersionInfoW) {
    WORD *b = info();
    say("%d", b[0] > 500);
    say_w("begins with", (WCHAR *)b + 3);
    BYTE less[64];
    memset(less, 0xcc, sizeof less);
    say_e("too small", GetFileVersionInfoW(crt(), 0, sizeof less, less));
    say_e("no file", GetFileVersionInfoW(L"C:\\nowhere\\no.dll", 0, sizeof less, less));
}
T(GetFileVersionInfoA) {
    DWORD n = GetFileVersionInfoSizeA("ucrtbase.dll", NULL);
    BYTE *b = calloc(1, n);
    VS_FIXEDFILEINFO *f = NULL;
    UINT size = 0;
    say("%d", GetFileVersionInfoA("ucrtbase.dll", 0, n, b));
    BOOL ok = VerQueryValueA(b, "\\", (void **)&f, &size);
    say("%d %u %lx", ok, size, f ? f->dwSignature : 0);
}
T(VerQueryValueW) {
    void *b = info();
    VS_FIXEDFILEINFO *f = NULL;
    UINT n = 0;
    BOOL ok = VerQueryValueW(b, L"\\", (void **)&f, &n);
    say("%d %u: %lx %lx type %lx os %lx", ok, n, f->dwSignature, f->dwStrucVersion, f->dwFileType, f->dwFileOS);
    say("windows 10 or later %d", HIWORD(f->dwProductVersionMS) == 10);
    WORD *t = NULL;
    ok = VerQueryValueW(b, L"\\VarFileInfo\\Translation", (void **)&t, &n);
    say("%d %u: %x %x", ok, n, t[0], t[1]);
    WCHAR *w = NULL;
    static const WCHAR *const all[] = {L"\\StringFileInfo\\040904B0\\CompanyName", L"\\stringfileinfo\\040904b0\\originalfilename", L"\\StringFileInfo\\040904B0\\FileDescription", L"StringFileInfo\\040904B0\\InternalName"};
    for (int i = 0; i < _countof(all); i++) {
        w = NULL, n = 0;
        ok = VerQueryValueW(b, all[i], (void **)&w, &n);
        say("%d %u", ok, n);
        say_w("  text", w);
    }
    w = NULL, n = 77;
    SetLastError(0);
    ok = VerQueryValueW(b, L"\\StringFileInfo\\040904B0\\Nothing", (void **)&w, &n);
    say("unknown %d %u %d, error %lu", ok, n, w == NULL, GetLastError());
    say_e("other language", VerQueryValueW(b, L"\\StringFileInfo\\040704B0\\CompanyName", (void **)&w, &n));
    free(b);
}
T(VerQueryValueA) {
    DWORD size = GetFileVersionInfoSizeA("ucrtbase.dll", NULL);
    BYTE *b = calloc(1, size);
    char *a = NULL;
    UINT n = 0;
    GetFileVersionInfoA("ucrtbase.dll", 0, size, b);
    BOOL ok = VerQueryValueA(b, "\\StringFileInfo\\040904B0\\CompanyName", (void **)&a, &n);
    say("%d %u", ok, n);
    say_a("text", a);
    say_e("unknown", VerQueryValueA(b, "\\StringFileInfo\\040904B0\\Nothing", (void **)&a, &n));
    free(b);
    if (lib) FreeLibrary(lib), DeleteFileW(path);
}
