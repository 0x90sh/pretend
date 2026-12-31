#include "api.h"

static int zero(const void *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (((const char *)p)[i]) return 0;
    return 1;
}
T(GetProcessHeap) {
    HANDLE all[64];
    DWORD n = GetProcessHeaps(64, all);
    say("%d %d", GetProcessHeap() != NULL, GetProcessHeap() == GetProcessHeap());
    int there = 0;
    for (DWORD i = 0; i < n; i++) there += all[i] == GetProcessHeap();
    say("in the list %d", there);
}
T(HeapAlloc) {
    HANDLE h = GetProcessHeap();
    char *p = HeapAlloc(h, HEAP_ZERO_MEMORY, 100), *q = HeapAlloc(h, 0, 0);
    say("%d empty %d aligned %d", p != NULL, zero(p, 100), ((ULONG_PTR)p & (2 * sizeof(void *) - 1)) == 0);
    say("nothing %d, size %d", q != NULL, (int)HeapSize(h, 0, q));
    char *big = HeapAlloc(h, HEAP_ZERO_MEMORY, 5 << 20);
    say("big %d empty %d", big != NULL, zero(big, 5 << 20));
    SetLastError(0);
    say("too much %d", HeapAlloc(h, 0, (SIZE_T)-1 >> 2) == NULL);
    __try {
        HeapAlloc(h, HEAP_GENERATE_EXCEPTIONS, (SIZE_T)-1 >> 2);
        say("no exception");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("exception %lx", GetExceptionCode());
    }
    HeapFree(h, 0, p), HeapFree(h, 0, q), HeapFree(h, 0, big);
}
T(HeapFree) {
    HANDLE h = GetProcessHeap();
    say("%d", HeapFree(h, 0, HeapAlloc(h, 0, 10)));
    say("NULL %d", HeapFree(h, 0, NULL));
}
T(HeapReAlloc) {
    HANDLE h = GetProcessHeap();
    char *p = HeapAlloc(h, 0, 10);
    memset(p, 'a', 10);
    p = HeapReAlloc(h, HEAP_ZERO_MEMORY, p, 1000);
    say("%d kept %d rest empty %d", (int)HeapSize(h, 0, p), p[0] == 'a' && p[9] == 'a', zero(p + 10, 990));
    say("grown in place at most: %d", HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 50 << 20) == NULL);
    say("smaller in place %d", HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 500) == p);
    p = HeapReAlloc(h, 0, p, 0);
    say("to nothing %d %d", p != NULL, (int)HeapSize(h, 0, p));
    HeapFree(h, 0, p);
    say_e("NULL", HeapReAlloc(h, 0, NULL, 10));
}
T(HeapSize) {
    HANDLE h = GetProcessHeap();
    static const int all[] = {0, 1, 15, 16, 17, 1000, 100000, 3 << 20};
    for (int i = 0; i < _countof(all); i++) {
        void *p = HeapAlloc(h, 0, all[i]);
        say("%d", (int)HeapSize(h, 0, p));
        HeapFree(h, 0, p);
    }
}
T(HeapCreate) {
    HANDLE h = HeapCreate(0, 0, 0);
    say("%d", h != NULL);
    void *p = HeapAlloc(h, 0, 100);
    say("%d", p != NULL);
    say("%d", HeapDestroy(h));
    h = HeapCreate(HEAP_NO_SERIALIZE, 0x1000, 0x10000);
    int n = 0;
    while (n < 1000 && HeapAlloc(h, 0, 1000)) n++;
    say("limited: full %d", n > 20 && n < 70);
    say("more than the limit %d", HeapAlloc(h, 0, 0x20000) == NULL);
    HeapDestroy(h);
    h = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
    unsigned char *f = HeapAlloc(h, 0, 16);
    f[0] = 0xb8, f[1] = 42, f[2] = f[3] = f[4] = 0, f[5] = 0xc3;
    say("code %d", ((int (*)(void))f)());
    HeapDestroy(h);
}
T(HeapDestroy) {
    HANDLE all[64], h = HeapCreate(0, 0, 0);
    DWORD before = GetProcessHeaps(64, all);
    say("%d", HeapDestroy(h));
    say("%d fewer", (int)(before - GetProcessHeaps(64, all)));
}
T(HeapValidate) {
    HANDLE h = HeapCreate(0, 0, 0);
    char *p = HeapAlloc(h, 0, 100);
    say("%d %d", HeapValidate(h, 0, p), HeapValidate(h, 0, NULL));
    say("inside a block %d", HeapValidate(h, 0, p + 16));
    HeapFree(h, 0, p);
    HeapDestroy(h);
}
T(HeapCompact) {
    HANDLE h = HeapCreate(0, 0, 0);
    HeapFree(h, 0, HeapAlloc(h, 0, 1000));
    say("%d", HeapCompact(h, 0) > 0);
    HeapDestroy(h);
}
T(HeapSetInformation) {
    ULONG lfh = 2;
    HANDLE h = HeapCreate(0, 0, 0);
    say("%d", HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0));
    say_e("low fragmentation", HeapSetInformation(h, HeapCompatibilityInformation, &lfh, sizeof lfh));
    say_e("too short", HeapSetInformation(h, HeapCompatibilityInformation, &lfh, 1));
    lfh = 9;
    say_e("unknown kind", HeapSetInformation(h, HeapCompatibilityInformation, &lfh, sizeof lfh));
    HEAP_OPTIMIZE_RESOURCES_INFORMATION o = {HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION};
    say_e("optimize", HeapSetInformation(NULL, HeapOptimizeResources, &o, sizeof o));
    HeapDestroy(h);
    h = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    lfh = 2;
    say_e("without locks", HeapSetInformation(h, HeapCompatibilityInformation, &lfh, sizeof lfh));
    HeapDestroy(h);
}
T(HeapQueryInformation) {
    ULONG kind = 77;
    SIZE_T n = 0;
    BOOL ok = HeapQueryInformation(GetProcessHeap(), HeapCompatibilityInformation, &kind, sizeof kind, &n);
    say("%d kind %lu size %d", ok, kind, (int)n);
    HANDLE h = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    ok = HeapQueryInformation(h, HeapCompatibilityInformation, &kind, sizeof kind, &n);
    say("%d kind %lu", ok, kind);
    HeapDestroy(h);
    say_e("too small", HeapQueryInformation(GetProcessHeap(), HeapCompatibilityInformation, &kind, 1, &n));
    say("needs %d", (int)n);
}
T(HeapWalk) {
    HANDLE h = HeapCreate(0, 0, 0);
    void *a = HeapAlloc(h, 0, 100), *b = HeapAlloc(h, 0, 2000), *c = HeapAlloc(h, 0, 2 << 20);
    PROCESS_HEAP_ENTRY e = {0};
    int found = 0, regions = 0, busy = 0;
    say("lock %d", HeapLock(h));
    while (HeapWalk(h, &e)) {
        busy += (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) != 0, regions += (e.wFlags & PROCESS_HEAP_REGION) != 0;
        if (e.lpData == a) found |= 1, say("a %lu", e.cbData);
        if (e.lpData == b) found |= 2, say("b %lu", e.cbData);
        if (e.lpData == c) found |= 4, say("c %d", e.cbData >= 2 << 20);
    }
    say("ends with %lu, found %d, regions %d, busy %d", GetLastError(), found, regions > 0, busy >= 3);
    HeapUnlock(h);
    HeapDestroy(h);
}
static HANDLE shared;
static DWORD WINAPI takes(void *p) {
    HeapFree(shared, 0, HeapAlloc(shared, 0, 5000));
    return 0;
}
T(HeapUnlock) {
    shared = HeapCreate(0, 0, 0);
    say("%d", HeapLock(shared));
    HANDLE t = CreateThread(NULL, 0, takes, NULL, 0, NULL);
    say("another one waits %lu", WaitForSingleObject(t, 50));
    say("%d", HeapUnlock(shared));
    say("goes on %lu", WaitForSingleObject(t, 5000));
    CloseHandle(t);
    HeapDestroy(shared);
}
T(LocalAlloc) {
    char *p = LocalAlloc(LPTR, 100);
    say("%d empty %d size %d flags %x", p != NULL, zero(p, 100), (int)LocalSize(p), LocalFlags(p));
    LocalFree(p);
    HLOCAL h = LocalAlloc(LHND, 50);
    say("movable: %d other place %d", h != NULL, LocalLock(h) != h);
    say("size %d locks %x", (int)LocalSize(h), LocalFlags(h));
    LocalUnlock(h), LocalFree(h);
    p = LocalAlloc(LMEM_FIXED, 0);
    say("nothing %d %d", p != NULL, (int)LocalSize(p));
    LocalFree(p);
    say_e("too much", LocalAlloc(LMEM_FIXED, (SIZE_T)-1 >> 2));
}
T(LocalFree) {
    say("%d", LocalFree(LocalAlloc(LMEM_FIXED, 10)) == NULL);
    say("NULL %d", LocalFree(NULL) == NULL);
}
T(GlobalAlloc) {
    char *p = GlobalAlloc(GPTR, 100);
    say("%d empty %d size %d flags %x", p != NULL, zero(p, 100), (int)GlobalSize(p), GlobalFlags(p));
    GlobalFree(p);
    HGLOBAL h = GlobalAlloc(GHND | GMEM_DDESHARE, 70);
    char *q = GlobalLock(h);
    say("movable %d empty %d flags %x", q != (char *)h, zero(q, 70), GlobalFlags(h));
    GlobalUnlock(h), GlobalFree(h);
    h = GlobalAlloc(GMEM_MOVEABLE, 0);
    say("nothing: flags %x, size %d", GlobalFlags(h), (int)GlobalSize(h));
    GlobalFree(h);
    say_e("too much", GlobalAlloc(GMEM_MOVEABLE, (SIZE_T)-1 >> 2));
}
T(GlobalFree) {
    say("%d", GlobalFree(GlobalAlloc(GMEM_FIXED, 10)) == NULL);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    GlobalLock(h);
    say("locked %d", GlobalFree(h) == NULL);
    say("NULL %d", GlobalFree(NULL) == NULL);
}
T(GlobalLock) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    char *p = GlobalLock(h);
    say("%d again the same %d", p != NULL, GlobalLock(h) == p);
    say("locks %x", GlobalFlags(h) & GMEM_LOCKCOUNT);
    GlobalUnlock(h), GlobalUnlock(h), GlobalFree(h);
    p = GlobalAlloc(GMEM_FIXED, 10);
    say("fixed %d", GlobalLock(p) == p);
    GlobalFree(p);
    say_e("NULL", GlobalLock(NULL));
}
T(GlobalUnlock) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    GlobalLock(h), GlobalLock(h);
    say_e("first", GlobalUnlock(h));
    say_e("second", GlobalUnlock(h));
    say_e("one too many", GlobalUnlock(h));
    GlobalFree(h);
    char *p = GlobalAlloc(GMEM_FIXED, 10);
    say_e("fixed", GlobalUnlock(p));
    GlobalFree(p);
}
T(GlobalSize) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 1234);
    say("%d", (int)GlobalSize(h));
    GlobalFree(h);
    say_e("NULL", GlobalSize(NULL));
}
T(GlobalReAlloc) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    strcpy(GlobalLock(h), "hello");
    GlobalUnlock(h);
    HGLOBAL g = GlobalReAlloc(h, 5000, GMEM_MOVEABLE | GMEM_ZEROINIT);
    char *p = GlobalLock(g);
    say("same handle %d size %d text %s rest empty %d", g == h, (int)GlobalSize(g), p, zero(p + 10, 4990));
    GlobalUnlock(g);
    g = GlobalReAlloc(h, 0, GMEM_MODIFY | GMEM_DISCARDABLE);
    say("modify %d %x", g == h, GlobalFlags(h));
    GlobalFree(h);
    char *f = GlobalAlloc(GPTR, 10);
    say_e("fixed can not grow far", GlobalReAlloc(f, 50 << 20, 0));
    f = GlobalReAlloc(f, 100000, GMEM_MOVEABLE);
    say("unless it may move %d", f != NULL);
    GlobalFree(f);
}
T(GlobalHandle) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 10);
    char *p = GlobalLock(h), *f = GlobalAlloc(GMEM_FIXED, 10);
    say("%d fixed %d", GlobalHandle(p) == h, GlobalHandle(f) == f);
    GlobalUnlock(h), GlobalFree(h), GlobalFree(f);
}
T(TlsAlloc) {
    DWORD a = TlsAlloc(), b = TlsAlloc(), all[1100];
    say("%d %d", a != TLS_OUT_OF_INDEXES, a != b);
    say("empty %d", TlsGetValue(a) == NULL);
    TlsFree(a), TlsFree(b);
    int n = 0;
    while (n < 1100 && (all[n] = TlsAlloc()) != TLS_OUT_OF_INDEXES) n++;
    say("all used: error %lu, more than 1000 %d", GetLastError(), n > 1000);
    say("a high one %d", TlsSetValue(all[n - 1], &n));
    say("%d", TlsGetValue(all[n - 1]) == &n);
    while (n--) TlsFree(all[n]);
}
static DWORD slot;
static DWORD WINAPI looks(void *p) {
    void *old = TlsGetValue(slot);
    TlsSetValue(slot, (void *)7);
    return old == NULL;
}
T(TlsSetValue) {
    slot = TlsAlloc();
    say("%d", TlsSetValue(slot, (void *)5));
    HANDLE t = CreateThread(NULL, 0, looks, NULL, 0, NULL);
    DWORD code;
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    say("empty in another thread %lu, here %d", code, (int)(INT_PTR)TlsGetValue(slot));
    TlsFree(slot);
    say_e("wrong number", TlsSetValue(5000, NULL));
}
T(TlsGetValue) {
    slot = TlsAlloc();
    SetLastError(5);
    say("%d", TlsGetValue(slot) == NULL);
    say("error is cleared: %lu", GetLastError());
    say_e("wrong number", TlsGetValue(5000));
    TlsFree(slot);
}
T(TlsFree) {
    DWORD a = TlsAlloc();
    TlsSetValue(a, (void *)5);
    say("%d", TlsFree(a));
    say_e("again", TlsFree(a));
    DWORD b = TlsAlloc();
    say("the same number again %d, empty %d", a == b, TlsGetValue(b) == NULL);
    TlsFree(b);
    say_e("wrong number", TlsFree(5000));
}
static LONG ended;
static void WINAPI at_end(void *p) {
    InterlockedExchangeAdd(&ended, (LONG)(INT_PTR)p);
}
static DWORD fiber_slot;
static DWORD WINAPI sets(void *p) {
    FlsSetValue(fiber_slot, (void *)10);
    return 0;
}
T(FlsAlloc) {
    fiber_slot = FlsAlloc(at_end);
    ended = 0;
    say("%d", fiber_slot != FLS_OUT_OF_INDEXES);
    HANDLE t = CreateThread(NULL, 0, sets, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    say("called at the end of the thread %ld", ended);
    FlsFree(fiber_slot);
}
T(FlsSetValue) {
    DWORD a = FlsAlloc(NULL);
    say("%d", FlsSetValue(a, (void *)3));
    say("%d", (int)(INT_PTR)FlsGetValue(a));
    FlsFree(a);
    say_e("wrong number", FlsSetValue(100000, NULL));
}
T(FlsGetValue) {
    DWORD a = FlsAlloc(NULL);
    say_e("empty", FlsGetValue(a));
    say_e("wrong number", FlsGetValue(100000));
    FlsFree(a);
}
T(FlsFree) {
    DWORD a = FlsAlloc(at_end);
    ended = 0;
    FlsSetValue(a, (void *)5);
    say("%d", FlsFree(a));
    say("called %ld", ended);
    say_e("again", FlsFree(a));
}
struct item {
    SLIST_ENTRY e;
    int n;
};
static struct item *item(int n) {
    struct item *i = _aligned_malloc(sizeof *i, MEMORY_ALLOCATION_ALIGNMENT);
    i->n = n;
    return i;
}
#define NEW_LIST(l) SLIST_HEADER *l = _aligned_malloc(sizeof *l, MEMORY_ALLOCATION_ALIGNMENT); InitializeSListHead(l)
T(InitializeSListHead) {
    NEW_LIST(l);
    say("%d %d", QueryDepthSList(l), InterlockedPopEntrySList(l) == NULL);
}
T(InterlockedPushEntrySList) {
    NEW_LIST(l);
    struct item *a = item(1);
    say("%d", InterlockedPushEntrySList(l, &a->e) == NULL);
    say("%d", InterlockedPushEntrySList(l, &item(2)->e) == &a->e);
    say("%d", QueryDepthSList(l));
}
T(InterlockedPopEntrySList) {
    NEW_LIST(l);
    for (int i = 0; i < 3; i++) InterlockedPushEntrySList(l, &item(i)->e);
    for (int i = 0; i < 3; i++) say("%d", ((struct item *)InterlockedPopEntrySList(l))->n);
    say("%d", InterlockedPopEntrySList(l) == NULL);
}
T(InterlockedFlushSList) {
    NEW_LIST(l);
    for (int i = 0; i < 3; i++) InterlockedPushEntrySList(l, &item(i)->e);
    for (SLIST_ENTRY *e = InterlockedFlushSList(l); e; e = e->Next) say("%d", ((struct item *)e)->n);
    say("%d", QueryDepthSList(l));
}
T(QueryDepthSList) {
    NEW_LIST(l);
    for (int i = 0; i < 70; i++) InterlockedPushEntrySList(l, &item(i)->e);
    say("%d", QueryDepthSList(l));
    InterlockedPopEntrySList(l);
    say("%d", QueryDepthSList(l));
}
// Imported functions in 32-bit programs, intrinsics in 64-bit ones.
#undef InterlockedIncrement
#undef InterlockedDecrement
#undef InterlockedExchange
#undef InterlockedCompareExchange
static void *old(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA("kernel32"), name);
}
T(InterlockedIncrement) {
    LONG(WINAPI *f)(volatile LONG *) = old("InterlockedIncrement");
    LONG n = -1, r = f ? f(&n) : 0;
    say("%d %ld", f != NULL, r);
}
T(InterlockedDecrement) {
    LONG(WINAPI *f)(volatile LONG *) = old("InterlockedDecrement");
    LONG n = 1, r = f ? f(&n) : 0;
    say("%d %ld", f != NULL, r);
}
T(InterlockedExchange) {
    LONG(WINAPI *f)(volatile LONG *, LONG) = old("InterlockedExchange");
    LONG n = 5, r = f ? f(&n, 9) : 0;
    say("%d %ld %ld", f != NULL, r, n);
}
T(InterlockedCompareExchange) {
    LONG(WINAPI *f)(volatile LONG *, LONG, LONG) = old("InterlockedCompareExchange");
    LONG n = 5, r = f ? f(&n, 9, 5) : 0, s = f ? f(&n, 1, 5) : 0;
    say("%d %ld %ld %ld", f != NULL, r, s, n);
}
T(EncodePointer) {
    void *p = EncodePointer((void *)at_end);
    say("%d %d", p != (void *)at_end, DecodePointer(p) == (void *)at_end);
    say("NULL as well %d", EncodePointer(NULL) != NULL);
}
T(DecodePointer) {
    say("%d", DecodePointer(EncodePointer((void *)0x1234)) == (void *)0x1234);
    say("the same each time %d", EncodePointer(&slot) == EncodePointer(&slot));
}
T(IsBadReadPtr) {
    static const char text[] = "constant";
    char *p = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_READWRITE);
    VirtualAlloc(p, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    say("%d %d %d", IsBadReadPtr(text, 8), IsBadReadPtr(NULL, 1), IsBadReadPtr(NULL, 0));
    say("%d %d %d", IsBadReadPtr(p, 0x1000), IsBadReadPtr(p + 0xfff, 2), IsBadReadPtr((void *)-16, 100));
    VirtualFree(p, 0, MEM_RELEASE);
}
T(IsBadWritePtr) {
    char b[8], *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_READONLY);
    say("%d %d %d %d", IsBadWritePtr(b, 8), IsBadWritePtr(p, 1), IsBadWritePtr(NULL, 1), IsBadWritePtr((void *)GetModuleHandleA(NULL), 4));
    VirtualFree(p, 0, MEM_RELEASE);
}
