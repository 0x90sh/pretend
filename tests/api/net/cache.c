// The WinINet cache and cookies, with a server in this program. Only entries under
// `http://127.0.0.1:PORT/pdtest` and `pdtest:` are touched, and all of them are removed again.
#define COBJMACROS
#include "web.h"
#include <wininet.h>
#include <urlmon.h>
#include <wchar.h>
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

static const wchar_t *at(const wchar_t *what) {
    static wchar_t b[8][128];
    static int k;
    k = (k + 1) % 8;
    swprintf(b[k], 128, L"http://127.0.0.1:%d/pdtest/%ls", web(), what);
    return b[k];
}
static const char *thin(const wchar_t *w) {
    static char b[4][300];
    static int k;
    k = (k + 1) % 4;
    WideCharToMultiByte(CP_ACP, 0, w, -1, b[k], 300, NULL, NULL);
    return b[k];
}
static void away(const wchar_t *url) {
    DWORD n = 0;
    if (!DeleteUrlCacheEntryW(url) && GetLastError() == ERROR_SHARING_VIOLATION)
        for (int i = 0; i < 9 && UnlockUrlCacheEntryFileW(url, 0); i++) {}
    SetLastError(0);
    GetUrlCacheEntryInfoW(url, NULL, &n);
    if (GetLastError() != ERROR_FILE_NOT_FOUND) say("still there: %lu", GetLastError());
}
static void com(void) {
    static int on;
    if (!on++) CoInitialize(NULL);
}
static void shown(const wchar_t *file) {
    char b[64];
    DWORD n = 0;
    HANDLE h = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        say("no file, error %lu", GetLastError());
        return;
    }
    ReadFile(h, b, sizeof b, &n, NULL);
    CloseHandle(h);
    say("file [%.*s]", (int)n, b);
}
static union {
    INTERNET_CACHE_ENTRY_INFOW w;
    INTERNET_CACHE_ENTRY_INFOA a;
    BYTE b[4096];
} info;
static void entry(const wchar_t *url) {
    DWORD n = sizeof info;
    SetLastError(0);
    if (!GetUrlCacheEntryInfoW(url, &info.w, &n)) {
        say("no entry, error %lu", GetLastError());
        return;
    }
    INTERNET_CACHE_ENTRY_INFOW *i = &info.w;
    say("entry %s, type %lx, uses %lu, hits %lu, %lu bytes, ending %ls", wcscmp(i->lpszSourceUrlName, url) ? "other" : "same", i->CacheEntryType, i->dwUseCount, i->dwHitRate, i->dwSizeLow, i->lpszFileExtension ? i->lpszFileExtension : L"none");
    say("ends %s, changed %s, head %lu", i->ExpireTime.dwHighDateTime ? "some day" : "never", i->LastModifiedTime.dwHighDateTime ? "some day" : "never", i->dwHeaderInfoSize);
}
static const wchar_t *tail(const wchar_t *file) {
    const wchar_t *e = wcsrchr(file, L'\\');
    return e ? e + 1 : file;
}

struct heard {
    IBindStatusCallback i;
    LONG refs;
    DWORD how;
    int over, quiet, stop;
    ULONG last;
    char got[256];
    int n;
};
static HRESULT STDMETHODCALLTYPE h_ask(IBindStatusCallback *t, REFIID id, void **p) {
    if (IsEqualGUID(id, &IID_IUnknown) || IsEqualGUID(id, &IID_IBindStatusCallback)) {
        IBindStatusCallback_AddRef(t);
        *p = t;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE h_more(IBindStatusCallback *t) { return ++((struct heard *)t)->refs; }
static ULONG STDMETHODCALLTYPE h_less(IBindStatusCallback *t) { return --((struct heard *)t)->refs; }
static HRESULT STDMETHODCALLTYPE h_start(IBindStatusCallback *t, DWORD r, IBinding *b) {
    say("starts, binding %s", b ? "yes" : "no");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h_rank(IBindStatusCallback *t, LONG *p) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h_low(IBindStatusCallback *t, DWORD r) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE h_far(IBindStatusCallback *t, ULONG now, ULONG all, ULONG code, LPCWSTR text) {
    struct heard *h = (void *)t;
    if (code != h->last && code > BINDSTATUS_CONNECTING && !h->quiet) say("step %lu%s", code, text ? "" : " without a text");
    h->last = code;
    return h->stop && code == BINDSTATUS_BEGINDOWNLOADDATA ? E_ABORT : S_OK;
}
static HRESULT STDMETHODCALLTYPE h_stop(IBindStatusCallback *t, HRESULT r, LPCWSTR text) {
    say("stops: %lx", r);
    ((struct heard *)t)->over = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h_how(IBindStatusCallback *t, DWORD *f, BINDINFO *b) {
    DWORD n = b->cbSize;
    memset(b, 0, n);
    b->cbSize = n;
    *f = ((struct heard *)t)->how;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h_data(IBindStatusCallback *t, DWORD f, DWORD n, FORMATETC *e, STGMEDIUM *s) {
    struct heard *h = (void *)t;
    ULONG k;
    if (s && s->tymed == TYMED_ISTREAM)
        while (h->n < (int)sizeof h->got && SUCCEEDED(IStream_Read(s->pstm, h->got + h->n, sizeof h->got - h->n, &k)) && k) h->n += k;
    if (f & BSCF_LASTDATANOTIFICATION) say("all is there, %lu bytes", n);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h_object(IBindStatusCallback *t, REFIID id, IUnknown *u) { return S_OK; }
static IBindStatusCallbackVtbl h_table = {h_ask, h_more, h_less, h_start, h_rank, h_low, h_far, h_stop, h_how, h_data, h_object};
static struct heard listener(DWORD how) {
    struct heard h = {{&h_table}, 1, how};
    return h;
}
static void wait_for(struct heard *h) {
    MSG m;
    for (DWORD t = GetTickCount(); !h->over && GetTickCount() - t < 10000;) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    say("over %d, got [%.*s]", h->over, h->n, h->got);
}

T(URLDownloadToFileW) {
    com();
    web_asked = 0;
    const wchar_t *a = at(L"plain.txt"), *b = at(L"counted"), *c = at(L"none"), *d = at(L"never");
    __try {
        say("%lx", URLDownloadToFileW(NULL, a, L"pddown.txt", 0, NULL));
        shown(L"pddown.txt");
        entry(a);
        say("%ls", tail(info.w.lpszLocalFileName));
        for (int i = 0; i < 2; i++) {
            say("counted %lx", URLDownloadToFileW(NULL, b, L"pddown.txt", 0, NULL));
            shown(L"pddown.txt");
        }
        say("none %lx", URLDownloadToFileW(NULL, c, L"pddown.txt", 0, NULL));
        shown(L"pddown.txt");
        say("not to keep %lx", URLDownloadToFileW(NULL, d, L"pddown.txt", 0, NULL));
        shown(L"pddown.txt");
        entry(d);
        say("no folder %lx", URLDownloadToFileW(NULL, a, L"pdnofolder\\x.txt", 0, NULL));
        say("no server %lx", URLDownloadToFileW(NULL, L"http://127.0.0.1:1/pdtest", L"pddown.txt", 0, NULL));
        say("no such kind %lx", URLDownloadToFileW(NULL, L"pdtest:x", L"pddown.txt", 0, NULL));
        say("no address %lx", URLDownloadToFileW(NULL, L"", L"pddown.txt", 0, NULL));
    } __finally {
        away(a), away(b), away(c), away(d);
        DeleteFileW(L"pddown.txt");
    }
}
T(URLDownloadToFileA) {
    com();
    const wchar_t *a = at(L"plain"), *b = at(L"big");
    struct heard h = listener(0);
    __try {
        say("%lx", URLDownloadToFileA(NULL, thin(a), "pddown.txt", 0, &h.i));
        shown(L"pddown.txt");
        say("refs %ld", h.refs);
        h = listener(0);
        h.stop = 1;
        URLDownloadToFileA(NULL, thin(b), "pdstop.txt", 0, &h.i);
        shown(L"pdstop.txt");
    } __finally {
        away(a), away(b);
        DeleteFileW(L"pddown.txt"), DeleteFileW(L"pdstop.txt");
    }
}
T(URLDownloadToCacheFileW) {
    com();
    wchar_t f[MAX_PATH] = L"";
    const wchar_t *a = at(L"plain.txt");
    __try {
        say("%lx", URLDownloadToCacheFileW(NULL, a, f, MAX_PATH, 0, NULL));
        shown(f);
        entry(a);
        say("the same file %d", !lstrcmpiW(f, info.w.lpszLocalFileName));
        say("no room %lx", URLDownloadToCacheFileW(NULL, a, f, 5, 0, NULL));
        say("none %lx", URLDownloadToCacheFileW(NULL, at(L"none"), f, MAX_PATH, 0, NULL));
    } __finally {
        away(a), away(at(L"none"));
    }
}
T(URLDownloadToCacheFileA) {
    com();
    char f[MAX_PATH] = "";
    const wchar_t *a = at(L"two words");
    __try {
        say("%lx", URLDownloadToCacheFileA(NULL, thin(a), f, MAX_PATH, 0, NULL));
        say("%s", strrchr(f, '\\') ? strrchr(f, '\\') + 1 : "no name");
    } __finally {
        away(a), away(at(L"two%20words"));
    }
}
static void stream(IStream *s) {
    char b[64];
    ULONG n = 0;
    STATSTG t;
    HRESULT r = IStream_Read(s, b, sizeof b, &n);
    say("read %lx [%.*s]", r, (int)n, b);
    r = IStream_Stat(s, &t, STATFLAG_NONAME);
    say("stat %lx, %lu bytes, kind %lu", r, t.cbSize.LowPart, t.type);
    say("references left %lu", IStream_Release(s));
}
T(URLOpenBlockingStreamW) {
    com();
    IStream *s = NULL;
    const wchar_t *a = at(L"plain.txt");
    __try {
        say("%lx", URLOpenBlockingStreamW(NULL, a, &s, 0, NULL));
        if (s) stream(s);
        entry(a);
        s = NULL;
        say("none %lx %d", URLOpenBlockingStreamW(NULL, at(L"none"), &s, 0, NULL), s != NULL);
        say("no server %lx", URLOpenBlockingStreamW(NULL, L"http://127.0.0.1:1/pdtest", &s, 0, NULL));
    } __finally {
        away(a), away(at(L"none"));
    }
}
T(URLOpenBlockingStreamA) {
    com();
    IStream *s = NULL;
    const wchar_t *a = at(L"plain");
    struct heard h = listener(0);
    __try {
        say("%lx", URLOpenBlockingStreamA(NULL, thin(a), &s, 0, &h.i));
        if (s) stream(s);
    } __finally {
        away(a);
    }
}
T(URLOpenStreamW) {
    com();
    const wchar_t *a = at(L"plain");
    struct heard h = listener(BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA);
    h.quiet = 1;
    __try {
        say("%lx", URLOpenStreamW(NULL, a, 0, &h.i));
        wait_for(&h);
    } __finally {
        away(a);
    }
}
T(URLOpenPullStreamW) {
    com();
    const wchar_t *a = at(L"plain");
    struct heard h = listener(BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE);
    h.quiet = 1;
    __try {
        say("%lx", URLOpenPullStreamW(NULL, a, 0, &h.i));
        wait_for(&h);
    } __finally {
        away(a);
    }
}
T(CreateURLMonikerEx) {
    com();
    IMoniker *k = NULL;
    IBindCtx *c = NULL;
    IStream *s = NULL;
    const wchar_t *a = at(L"plain");
    struct heard h = listener(BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA);
    __try {
        say("%lx", CreateURLMonikerEx(NULL, a, &k, URL_MK_UNIFORM));
        say("%lx", CreateAsyncBindCtx(0, &h.i, NULL, &c));
        say("later %lx", IMoniker_BindToStorage(k, c, NULL, &IID_IStream, (void **)&s));
        wait_for(&h);
        if (s) IStream_Release(s);
        IBindCtx_Release(c);
        LPOLESTR name = NULL;
        CreateBindCtx(0, &c);
        say("name %lx, %d", IMoniker_GetDisplayName(k, c, NULL, &name), name && !wcscmp(name, a));
        CoTaskMemFree(name);
        struct heard g = listener(0);
        IBindStatusCallback *old = NULL;
        g.quiet = 1;
        say("told %lx", RegisterBindStatusCallback(c, &g.i, &old, 0));
        s = NULL;
        say("now %lx", IMoniker_BindToStorage(k, c, NULL, &IID_IStream, (void **)&s));
        say("over %d", g.over);
        if (s) IStream_Release(s);
        say("not told %lx", RevokeBindStatusCallback(c, &g.i));
        IBindCtx_Release(c);
        IMoniker_Release(k);
    } __finally {
        away(a);
    }
}

static void load(HINTERNET s, const wchar_t *what, const wchar_t *url, DWORD flags) {
    char b[256];
    DWORD n = 0, all = 0, code = 0, k = 4, how = 0;
    SetLastError(0);
    HINTERNET r = InternetOpenUrlW(s, url, NULL, 0, flags | INTERNET_FLAG_NO_UI, 0);
    if (!r) {
        say("%ls: error %lu", what, GetLastError());
        return;
    }
    while (all < sizeof b && InternetReadFile(r, b + all, sizeof b - all, &n) && n) all += n;
    HttpQueryInfoW(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &code, &k, NULL);
    k = 4;
    InternetQueryOptionW(r, INTERNET_OPTION_REQUEST_FLAGS, &how, &k);
    say("%ls: %lu [%.*s]%s", what, code, (int)all, b, how & INTERNET_REQFLAG_FROM_CACHE ? " from the cache" : "");
    InternetCloseHandle(r);
}
T(InternetOpenUrlW) {
    HINTERNET s = InternetOpenW(L"pdtest", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    web_asked = 0;
    const wchar_t *a = at(L"counted"), *b = at(L"tagged"), *c = at(L"never"), *d = at(L"moved"), *e = at(L"plain.txt");
    __try {
        load(s, L"first", a, 0);
        load(s, L"again", a, 0);
        load(s, L"new", a, INTERNET_FLAG_RELOAD);
        load(s, L"after that", a, 0);
        load(s, L"looks for a newer one", a, INTERNET_FLAG_RESYNCHRONIZE);
        load(s, L"not to be kept", a, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE);
        load(s, L"the kept one", a, 0);
        entry(a);
        load(s, L"tag", b, 0);
        load(s, L"tag again", b, 0);
        entry(b);
        load(s, L"never kept", c, 0);
        load(s, L"never kept again", c, 0);
        entry(c);
        load(s, L"moved", d, 0);
        entry(d);
        entry(e);
        load(s, L"none", at(L"none"), 0);
        entry(at(L"none"));
    } __finally {
        InternetCloseHandle(s);
        away(a), away(b), away(c), away(d), away(e), away(at(L"none"));
    }
}
T(InternetOpenUrlA) {
    web_asked = 0;
    const wchar_t *a = at(L"counted2"), *b = at(L"plain");
    HINTERNET s = InternetOpenW(L"pdtest", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET o = InternetOpenW(L"pdtest", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_FROM_CACHE);
    __try {
        load(s, L"first", a, 0);
        load(o, L"kept", a, 0);
        load(o, L"not kept", b, 0);
    } __finally {
        InternetCloseHandle(s), InternetCloseHandle(o);
        away(a), away(b);
    }
}

#define OWN L"pdtest:own/one.txt"
static wchar_t made[MAX_PATH];
static void make(const wchar_t *url, const char *text) {
    HANDLE h;
    DWORD n;
    FILETIME end = {0, 0x01f00000}, none = {0};
    say_e("create", CreateUrlCacheEntryW(url, (DWORD)strlen(text), L"txt", made, 0));
    h = CreateFileW(made, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
    say_e("commit", CommitUrlCacheEntryW(url, made, end, none, NORMAL_CACHE_ENTRY, L"HTTP/1.0 200 OK\r\n\r\n", 19, L"txt", NULL));
}
T(CreateUrlCacheEntryW) {
    wchar_t f[MAX_PATH] = L"";
    __try {
        say_e("ending", CreateUrlCacheEntryW(OWN, 5, L"txt", f, 0));
        say("%ls, there %d", tail(f), GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES);
        DeleteFileW(f);
        say_e("none", CreateUrlCacheEntryW(OWN, 0, NULL, f, 0));
        say("%ls", tail(f));
        DeleteFileW(f);
        say_e("no address", CreateUrlCacheEntryW(NULL, 5, L"txt", f, 0));
        say_e("no room", CreateUrlCacheEntryW(OWN, 5, L"txt", NULL, 0));
        char g[MAX_PATH] = "";
        say_e("letters", CreateUrlCacheEntryA("pdtest:own/a b?c=1", 5, "htm", g, 0));
        say("%s", strrchr(g, '\\') ? strrchr(g, '\\') + 1 : "no name");
        DeleteFileA(g);
        entry(OWN);
    } __finally {
        away(OWN);
    }
}
T(CommitUrlCacheEntryW) {
    __try {
        make(OWN, "hello");
        entry(OWN);
        say("the same file %d, head [%.15ls]", !lstrcmpiW(made, info.w.lpszLocalFileName), info.w.lpHeaderInfo);
        make(OWN, "hello again");
        entry(OWN);
        FILETIME none = {0};
        say_e("no file", CommitUrlCacheEntryW(OWN, NULL, none, none, COOKIE_CACHE_ENTRY | NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL));
        entry(OWN);
        say_e("a file that is not there", CommitUrlCacheEntryW(OWN, L"C:\\pdtest-none.txt", none, none, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL));
        entry(OWN);
        wchar_t own[MAX_PATH];
        GetFullPathNameW(L"pdown.txt", MAX_PATH, own, NULL);
        CloseHandle(CreateFileW(own, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        say_e("a file elsewhere", CommitUrlCacheEntryW(OWN, own, none, none, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL));
        entry(OWN);
    } __finally {
        away(OWN);
        DeleteFileW(L"pdown.txt");
    }
}
T(CommitUrlCacheEntryA) {
    char f[MAX_PATH] = "";
    FILETIME none = {0};
    __try {
        say_e("create", CreateUrlCacheEntryA("pdtest:own/one.txt", 0, "txt", f, 0));
        CloseHandle(CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        say_e("commit", CommitUrlCacheEntryA("pdtest:own/one.txt", f, none, none, STICKY_CACHE_ENTRY, (LPBYTE) "X: 1\r\n\r\n", 8, "txt", "pdtest:from"));
        entry(OWN);
        DWORD n = sizeof info;
        say_e("letters", GetUrlCacheEntryInfoA("pdtest:own/one.txt", &info.a, &n));
        say("%s [%.*s] %s", info.a.lpszSourceUrlName, (int)info.a.dwHeaderInfoSize, info.a.lpHeaderInfo, info.a.lpszFileExtension);
    } __finally {
        away(OWN);
    }
}
T(GetUrlCacheEntryInfoW) {
    __try {
        make(OWN, "hello");
        DWORD n = 0;
        say_e("no room", GetUrlCacheEntryInfoW(OWN, NULL, &n));
        DWORD need = n;
        n = need - 1;
        say_e("not enough", GetUrlCacheEntryInfoW(OWN, &info.w, &n));
        say("%d", n == need);
        say_e("enough", GetUrlCacheEntryInfoW(OWN, &info.w, &n));
        say("%lu, %d", info.w.dwStructSize, n <= need);
        say_e("another", GetUrlCacheEntryInfoW(L"pdtest:own/ONE.txt", &info.w, &n));
        say_e("no address", GetUrlCacheEntryInfoW(NULL, &info.w, &n));
        n = sizeof info;
        say_e("ex", GetUrlCacheEntryInfoExW(OWN, &info.w, &n, NULL, NULL, NULL, 0));
        say_e("ex without room", GetUrlCacheEntryInfoExW(OWN, NULL, NULL, NULL, NULL, NULL, 0));
        FILETIME t;
        GetSystemTimeAsFileTime(&t);
        ULONGLONG now = *(ULONGLONG *)&t, in = *(ULONGLONG *)&info.w.LastSyncTime, read = *(ULONGLONG *)&info.w.LastAccessTime;
        say("put in now %d, read now %d", now - in < 600000000, now - read < 600000000);
    } __finally {
        away(OWN);
    }
}
T(SetUrlCacheEntryInfoW) {
    static const DWORD fields[] = {CACHE_ENTRY_ATTRIBUTE_FC, CACHE_ENTRY_HITRATE_FC, CACHE_ENTRY_MODTIME_FC, CACHE_ENTRY_EXPTIME_FC, CACHE_ENTRY_ACCTIME_FC, CACHE_ENTRY_SYNCTIME_FC, CACHE_ENTRY_HEADERINFO_FC, CACHE_ENTRY_EXEMPT_DELTA_FC};
    __try {
        for (int i = 0; i < 8; i++) {
            make(OWN, "hello");
            INTERNET_CACHE_ENTRY_INFOW x = {sizeof x};
            x.CacheEntryType = STICKY_CACHE_ENTRY | NORMAL_CACHE_ENTRY;
            x.dwHitRate = 7;
            x.LastModifiedTime.dwHighDateTime = 0x01d00001;
            x.ExpireTime.dwHighDateTime = 0x01d00002;
            x.LastAccessTime.dwHighDateTime = 0x01d00003;
            x.LastSyncTime.dwHighDateTime = 0x01d00004;
            x.lpHeaderInfo = L"X: 2\r\n\r\n";
            x.dwHeaderInfoSize = 8;
            x.dwExemptDelta = 9;
            say_e("set", SetUrlCacheEntryInfoW(OWN, &x, fields[i]));
            DWORD n = sizeof info;
            GetUrlCacheEntryInfoW(OWN, &info.w, &n);
            FILETIME *t[] = {&info.w.LastModifiedTime, &info.w.ExpireTime, &info.w.LastAccessTime, &info.w.LastSyncTime};
            say("field %lx: type %lx, hits %lu, head %lu, delta %lu, times %d%d%d%d", fields[i], info.w.CacheEntryType, info.w.dwHitRate, info.w.dwHeaderInfoSize, info.w.dwExemptDelta, t[0]->dwHighDateTime == 0x01d00001, t[1]->dwHighDateTime == 0x01d00002, t[2]->dwHighDateTime == 0x01d00003, t[3]->dwHighDateTime == 0x01d00004);
        }
        INTERNET_CACHE_ENTRY_INFOW x = {sizeof x};
        say_e("none there", SetUrlCacheEntryInfoW(L"pdtest:own/none", &x, CACHE_ENTRY_HITRATE_FC));
    } __finally {
        away(OWN);
    }
}
T(RetrieveUrlCacheEntryFileW) {
    __try {
        make(OWN, "hello");
        DWORD n = 0;
        say_e("no room", RetrieveUrlCacheEntryFileW(OWN, NULL, &n, 0));
        n = sizeof info;
        say_e("retrieve", RetrieveUrlCacheEntryFileW(OWN, &info.w, &n, 0));
        say("uses %lu, hits %lu", info.w.dwUseCount, info.w.dwHitRate);
        shown(info.w.lpszLocalFileName);
        say_e("delete", DeleteUrlCacheEntryW(OWN));
        entry(OWN);
        say_e("unlock", UnlockUrlCacheEntryFileW(OWN, 0));
        entry(OWN);
        say_e("unlock again", UnlockUrlCacheEntryFileW(OWN, 0));
        n = sizeof info;
        say_e("none there", RetrieveUrlCacheEntryFileW(OWN, &info.w, &n, 0));
    } __finally {
        away(OWN);
    }
}
T(RetrieveUrlCacheEntryStreamW) {
    HANDLE s = NULL;
    __try {
        make(OWN, "hello");
        DWORD n = sizeof info;
        say_e("stream", s = RetrieveUrlCacheEntryStreamW(OWN, &info.w, &n, FALSE, 0));
        char b[16] = "";
        n = 3;
        say_e("read", ReadUrlCacheEntryStream(s, 1, b, &n, 0));
        say("%lu [%s]", n, b);
        n = sizeof b;
        say_e("read too far", ReadUrlCacheEntryStream(s, 9, b, &n, 0));
        say("%lu", n);
        entry(OWN);
        say_e("unlock", UnlockUrlCacheEntryStream(s, 0));
        s = NULL;
        entry(OWN);
        n = sizeof info;
        say_e("none there", RetrieveUrlCacheEntryStreamW(L"pdtest:own/none", &info.w, &n, FALSE, 0));
    } __finally {
        if (s) UnlockUrlCacheEntryStream(s, 0);
        away(OWN);
    }
}
T(DeleteUrlCacheEntryW) {
    __try {
        make(OWN, "hello");
        say_e("delete", DeleteUrlCacheEntryW(OWN));
        say("file there %d", GetFileAttributesW(made) != INVALID_FILE_ATTRIBUTES);
        say_e("again", DeleteUrlCacheEntryW(OWN));
        make(OWN, "hello");
        say_e("letters", DeleteUrlCacheEntryA("pdtest:own/one.txt"));
        say_e("no address", DeleteUrlCacheEntryW(NULL));
    } __finally {
        away(OWN);
    }
}

static void cookies(const wchar_t *what, const wchar_t *url) {
    wchar_t b[256] = L"";
    DWORD n = 256;
    SetLastError(0);
    if (InternetGetCookieW(url, NULL, b, &n)) say("%ls: %ls, %lu", what, b, n);
    else say("%ls: error %lu", what, GetLastError());
}
#define PAST L"; path=/pdtest; expires=Fri, 01-Jan-2016 00:00:00 GMT"
static void crumbs(void) {
    static const wchar_t *names[] = {L"pdone", L"pdtwo", L"pdthree", L"pdserver"};
    for (int i = 0; i < 4; i++) {
        InternetSetCookieW(at(L"c"), names[i], L"0" PAST);
        InternetSetCookieExW(at(L"c"), names[i], L"0" PAST, INTERNET_COOKIE_HTTPONLY, 0);
    }
    wchar_t b[256];
    DWORD n = 256;
    if (InternetGetCookieExW(at(L"c"), NULL, b, &n, INTERNET_COOKIE_HTTPONLY, NULL) && wcsstr(b, L"pd")) say("cookies are still there");
}
T(InternetSetCookieW) {
    wchar_t later[128];
    SYSTEMTIME t;
    GetSystemTime(&t);
    swprintf(later, 128, L"2; path=/pdtest; expires=Fri, 01-Jan-%d 00:00:00 GMT", t.wYear + 2);
    __try {
        cookies(L"none", at(L"c"));
        say_e("for now", InternetSetCookieW(at(L"c"), L"pdone", L"1; path=/pdtest"));
        say_e("for long", InternetSetCookieW(at(L"c"), L"pdtwo", later));
        cookies(L"both", at(L"c"));
        cookies(L"below", at(L"c/d/e"));
        cookies(L"another place", L"http://127.0.0.2/pdtest/c");
        say_e("whole", InternetSetCookieW(at(L"c"), NULL, L"pdthree=3; path=/pdtest"));
        cookies(L"three", at(L"c"));
        say_e("another value", InternetSetCookieW(at(L"c"), L"pdone", L"4; path=/pdtest"));
        cookies(L"changed", at(L"c"));
        say_e("away", InternetSetCookieW(at(L"c"), L"pdtwo", L"2" PAST));
        cookies(L"two", at(L"c"));
        say_e("no address", InternetSetCookieW(NULL, L"pdone", L"1"));
    } __finally {
        crumbs();
    }
}
T(InternetGetCookieExW) {
    wchar_t b[256] = L"";
    DWORD n = 256;
    HINTERNET s = InternetOpenW(L"pdtest", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    __try {
        say("%lu", InternetSetCookieExW(at(L"c"), L"pdone", L"1; path=/pdtest; HttpOnly", INTERNET_COOKIE_HTTPONLY, 0));
        cookies(L"hidden", at(L"c"));
        say_e("all", InternetGetCookieExW(at(L"c"), NULL, b, &n, INTERNET_COOKIE_HTTPONLY, NULL));
        say("%ls", b);
        load(s, L"gives", at(L"gives"), INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE);
        n = 256;
        say_e("both", InternetGetCookieExW(at(L"c"), NULL, b, &n, INTERNET_COOKIE_HTTPONLY, NULL));
        say("%ls", b);
        load(s, L"hears", at(L"hears"), INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE);
        n = 256;
        say_e("one", InternetGetCookieExW(at(L"c"), L"pdserver", b, &n, 0, NULL));
        say("%ls", b);
        n = 3;
        say_e("no room", InternetGetCookieExW(at(L"c"), L"pdserver", b, &n, 0, NULL));
    } __finally {
        InternetCloseHandle(s);
        crumbs();
    }
}
