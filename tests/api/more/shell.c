// libs: shell32 shlwapi ole32 uuid pathcch
#define COBJMACROS
#include "api.h"
#include "base/console.h"
#include <wchar.h>
#include <shlobj.h>
#include <shlwapi.h>
#define PATHCCH_NO_DEPRECATE
#include <pathcch.h>

T(SetCurrentProcessExplicitAppUserModelID) {
    if (elsewhere("SetCurrentProcessExplicitAppUserModelID")) return;
    WCHAR *s = NULL, big[200];
    HRESULT r = GetCurrentProcessExplicitAppUserModelID(&s);
    say("none yet %lx %d", r, s != NULL);
    say("%lx", SetCurrentProcessExplicitAppUserModelID(L"Pd.Test.Program.1"));
    r = GetCurrentProcessExplicitAppUserModelID(&s);
    say("%lx", r), say_w("now", s);
    CoTaskMemFree(s);
    wmemset(big, 'a', 200);
    for (int n = 128; n > 125; n--) big[n] = 0, say("%d letters %lx", n, SetCurrentProcessExplicitAppUserModelID(big));
    say("NULL %lx", SetCurrentProcessExplicitAppUserModelID(NULL));
    say("another one later %lx", SetCurrentProcessExplicitAppUserModelID(L"Pd.Other"));
    r = GetCurrentProcessExplicitAppUserModelID(&s);
    say_w("now", s);
    CoTaskMemFree(s);
}

static LONG held, asked;
static HRESULT STDMETHODCALLTYPE query(IShellItem *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IShellItem);
    *out = ok ? t : NULL;
    if (ok) InterlockedIncrement(&held);
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IShellItem *t) { return InterlockedIncrement(&held); }
static ULONG STDMETHODCALLTYPE drop(IShellItem *t) { return InterlockedDecrement(&held); }
static HRESULT STDMETHODCALLTYPE binds(IShellItem *t, IBindCtx *b, REFGUID h, REFIID id, void **out) { asked++, *out = NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE parent(IShellItem *t, IShellItem **out) { asked++, *out = NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE display(IShellItem *t, SIGDN how, LPWSTR *out) { asked++, *out = NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE attributes(IShellItem *t, SFGAOF mask, SFGAOF *out) { asked++, *out = 0; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE compare(IShellItem *t, IShellItem *o, SICHINTF how, int *out) { asked++, *out = 0; return E_FAIL; }
static IShellItemVtbl table = {query, add, drop, binds, parent, display, attributes, compare};
static IShellItem thing = {&table};
T(SHAddToRecentDocs) {
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    held = 1;
    SHAddToRecentDocs(SHARD_SHELLITEM, &thing);
    for (int i = 0; i < 100 && held != 1; i++) Sleep(20);
    say("a thing without a name: held %ld", held);
    SHAddToRecentDocs(0x7f, L"pd");
    say("a kind that does not exist");
    CoUninitialize();
}
T(QISearch) {
    struct { IUnknown one; void *other; } o = {{(IUnknownVtbl *)&table}, &table};
    static const QITAB faces[] = {{&IID_IShellItem, 0}, {&IID_IPersist, sizeof(void *)}, {0}};
    void *p = (void *)1;
    held = 1;
    HRESULT r = QISearch(&o, faces, &IID_IShellItem, &p);
    say("%lx, at %d, held %ld", r, p == &o, held);
    r = QISearch(&o, faces, &IID_IPersist, &p);
    say("%lx, at %d, held %ld", r, (int)((char *)p - (char *)&o) == sizeof(void *), held);
    r = QISearch(&o, faces, &IID_IUnknown, &p);
    say("the first one is also the plain one %lx %d", r, p == &o);
    p = (void *)1;
    r = QISearch(&o, faces, &IID_IStream, &p);
    say("not one of them %lx %d", r, p == NULL);
    say("no place %lx", QISearch(&o, faces, &IID_IShellItem, NULL));
}
T(PathCombineW) {
    static const WCHAR *const all[][2] = {{L"C:\\one", L"two.txt"}, {L"C:\\one\\", L"..\\two"}, {L"C:\\one", L"\\two"}, {L"C:\\one", L"D:\\two"}, {L"C:\\one", L".\\two\\.\\three"},
        {L"C:\\", L"..\\..\\x"}, {L"one", L"two"}, {L"C:\\one", NULL}, {NULL, L"two"}, {L"\\\\server\\share\\a", L"..\\..\\b"}, {L"C:\\one", L""}, {L"C:", L"two"}};
    WCHAR w[MAX_PATH];
    for (int i = 0; i < _countof(all); i++) {
        wcscpy(w, L"-");
        WCHAR *r = PathCombineW(w, all[i][0], all[i][1]);
        say("%d: %d", i, r == w), say_w("  text", w);
    }
    say("nothing at all %d %x", PathCombineW(w, NULL, NULL) == NULL, w[0]);
    WCHAR big[300];
    wmemset(big, 'a', 299), big[299] = 0;
    say("too long %d", PathCombineW(w, L"C:\\", big) == NULL);
}
T(PathCchCombine) {
    static const WCHAR *const all[][2] = {{L"C:\\one", L"two.txt"}, {L"C:\\one", L"..\\two"}, {L"C:\\one", L"\\two"}, {L"C:\\one", L"D:\\two"}, {L"C:\\one", NULL}, {NULL, L"two"}, {L"\\\\?\\C:\\one", L"..\\two"}, {L"C:\\one", L"two."}};
    WCHAR w[MAX_PATH];
    for (int i = 0; i < _countof(all); i++) {
        wcscpy(w, L"-");
        HRESULT r = PathCchCombine(w, MAX_PATH, all[i][0], all[i][1]);
        say("%d: %lx", i, r), say_w("  text", w);
    }
    say("little room %lx %x", PathCchCombine(w, 5, L"C:\\one", L"two"), w[0]);
    say("nothing at all %lx", PathCchCombine(w, MAX_PATH, NULL, NULL));
    say("no place %lx", PathCchCombine(NULL, MAX_PATH, L"a", L"b"));
}
T(PathCchSkipRoot) {
    static const WCHAR *const all[] = {L"C:\\one\\two", L"C:one", L"\\one", L"\\\\server\\share\\one", L"\\\\server\\share", L"\\\\?\\C:\\one", L"\\\\?\\UNC\\server\\share\\one",
        L"\\\\?\\Volume{5a1c7e0f-3b4d-4c5e-9122-334455667788}\\one", L"one\\two", L"", L"C:"};
    for (int i = 0; i < _countof(all); i++) {
        const WCHAR *end = NULL;
        HRESULT r = PathCchSkipRoot(all[i], &end);
        say("%ls: %lx, %d", all[i], r, end ? (int)(end - all[i]) : -1);
    }
    const WCHAR *end;
    say("NULL %lx %lx", PathCchSkipRoot(NULL, &end), PathCchSkipRoot(L"C:\\", NULL));
}
T(PathFindExtensionA) {
    static const char *const all[] = {"C:\\one\\two.txt", "two.tar.gz", "two", "C:\\one.dir\\two", ".hidden", "two.", "two.a b", "two.txt\\", "one/two.c/x", ""};
    for (int i = 0; i < _countof(all); i++) say("%s: \"%s\"", all[i], PathFindExtensionA(all[i]));
    say("NULL %d", PathFindExtensionA(NULL) == NULL);
}
T(PathIsUNCServerShareW) {
    static const WCHAR *const all[] = {L"\\\\server\\share", L"\\\\server", L"\\\\server\\share\\", L"\\\\server\\share\\one", L"server\\share", L"C:\\one", L"\\\\?\\C:\\one", L"\\\\", L"", L"\\\\server\\"};
    for (int i = 0; i < _countof(all); i++) say("%ls: %d", all[i], PathIsUNCServerShareW(all[i]));
    say("NULL %d", PathIsUNCServerShareW(NULL));
}
T(PathIsDirectoryEmptyW) {
    CreateDirectoryW(L"pd-empty", NULL);
    say("%d", PathIsDirectoryEmptyW(L"pd-empty"));
    CreateDirectoryW(L"pd-empty\\one", NULL);
    say("with a folder %d", PathIsDirectoryEmptyW(L"pd-empty"));
    RemoveDirectoryW(L"pd-empty\\one");
    CloseHandle(CreateFileW(L"pd-empty\\two", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, NULL));
    say("with a hidden file %d", PathIsDirectoryEmptyW(L"pd-empty\\"));
    say("a file %d", PathIsDirectoryEmptyW(L"pd-empty\\two"));
    DeleteFileW(L"pd-empty\\two");
    say("again %d", PathIsDirectoryEmptyW(L"pd-empty\\"));
    RemoveDirectoryW(L"pd-empty");
    say("gone %d, NULL %d", PathIsDirectoryEmptyW(L"pd-empty"), PathIsDirectoryEmptyW(NULL));
}
T(SHCreateDirectoryExW) {
    WCHAR here[MAX_PATH], path[MAX_PATH + 40];
    GetCurrentDirectoryW(MAX_PATH, here);
    swprintf(path, _countof(path), L"%s\\pd-deep\\two\\three", here);
    say("%d", SHCreateDirectoryExW(NULL, path, NULL));
    say("there %d", GetFileAttributesW(L"pd-deep\\two\\three") & FILE_ATTRIBUTE_DIRECTORY);
    say("again %d", SHCreateDirectoryExW(NULL, path, NULL));
    say("a short name %d", SHCreateDirectoryExW(NULL, L"pd-deep\\four", NULL));
    CloseHandle(CreateFileW(L"pd-deep\\file", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    swprintf(path, _countof(path), L"%s\\pd-deep\\file", here);
    say("a file is there %d", SHCreateDirectoryExW(NULL, path, NULL));
    wcscat(path, L"\\five");
    say("below a file %d", SHCreateDirectoryExW(NULL, path, NULL));
    swprintf(path, _countof(path), L"%s\\pd-deep\\wh?t", here);
    say("wrong letters %d", SHCreateDirectoryExW(NULL, path, NULL));
    RemoveDirectoryW(L"pd-deep\\four"), DeleteFileW(L"pd-deep\\file");
    say("cleaned %d", RemoveDirectoryW(L"pd-deep\\two\\three") && RemoveDirectoryW(L"pd-deep\\two") && RemoveDirectoryW(L"pd-deep"));
}
T(SHGetSettings) {
    SHELLFLAGSTATE f;
    SHELLSTATEA s = {0};
    memset(&f, 0, sizeof f);
    SHGetSettings(&f, 0);
    say("nothing asked %d", *(DWORD *)&f == 0);
    SHGetSettings(&f, SSF_SHOWALLOBJECTS | SSF_SHOWEXTENSIONS | SSF_DOUBLECLICKINWEBVIEW | SSF_SHOWSUPERHIDDEN);
    SHGetSetSettings(&s, SSF_SHOWALLOBJECTS | SSF_SHOWEXTENSIONS | SSF_DOUBLECLICKINWEBVIEW | SSF_SHOWSUPERHIDDEN, FALSE);
    say("as the other call: hidden %d, endings %d, double click %d", f.fShowAllObjects == s.fShowAllObjects, f.fShowExtensions == s.fShowExtensions, f.fDoubleClickInWebView == s.fDoubleClickInWebView);
    DWORD hide = 9, n = 4;
    LONG r = SHGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", L"HideFileExt", NULL, &hide, &n);
    say("as the registry %d", r || !!f.fShowExtensions == !hide);
}
T(UrlIsW) {
    static const WCHAR *const all[] = {L"http://pd.invalid/dir/?a=1", L"file:///C:/one/", L"mailto:me@pd.invalid", L"about:blank", L"C:\\one", L"no address", L"javascript:1", L"ftp://pd.invalid", L""};
    for (int i = 0; i < _countof(all); i++) {
        char line[40] = "";
        for (int k = URLIS_URL; k <= URLIS_HASQUERY; k++) sprintf(line + strlen(line), " %d", UrlIsW(all[i], k));
        say("%ls:%s", all[i], line);
    }
    say("no such question %d, NULL %d", UrlIsW(all[0], 77), UrlIsW(NULL, URLIS_URL));
}
