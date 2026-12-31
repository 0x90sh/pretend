// libs: user32
// only: 64
// quiet
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long long u64;
typedef unsigned u32;
typedef u64 (*Fn)(u64, u64, u64, u64, u64, u64, u64, u64);
static HMODULE lib;
static u32 ch, id;
static u64 mem, size;

static u64 call(const char *name, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {
    Fn fn = (Fn)GetProcAddress(lib, name);
    if (!fn) {
        printf("no %s\n", name);
        ExitProcess(3);
    }
    return fn(a, b, c, d, e, f, 0, 0);
}
#define P(x) ((u64)(x))
#define D(n, a, b, c, d) (u32)call("NtDComposition" #n, P(a), P(b), P(c), P(d), 0, 0)
#define U(n, a, b, c) (u32)call("NtUser" #n, P(a), P(b), P(c), 0, 0, 0)
#define SAY(what, x) printf("%s %08x\n", what, x)
static void run(const char *what, int n, const u32 *b) {
    u32 done = 0x77, gone = 0x77, s;
    memcpy((void *)mem, b, n * 4);
    s = D(ProcessChannelBatchBuffer, ch, n * 4, &done, &gone);
    if (what) printf("%s: %08x done %x gone %x\n", what, s, done, gone);
}
#define B(what, ...) do { u32 b_[] = {__VA_ARGS__}; run(what, sizeof b_ / 4, b_); } while (0)
static void open(void) {
    size = 0x1000;
    ch = 0;
    mem = 0;
    SAY("channel", D(CreateChannel, &ch, &size, &mem, 0));
}
static void gone(const char *what) {
    u64 out[8];
    u32 n = 0x77, i, s = D(GetDeletedResources, ch, 8, out, &n);
    printf("  %s: %08x %x:", what, s, n);
    for (i = 0; i < n && i < 8; i++) printf(" %llx", out[i]);
    printf("\n");
}
static void commit(const char *what, u64 end) {
    u32 s, zero = 0x77;
    id = 0x77;
    s = D(CommitChannel, ch, &id, &zero, end);
    printf("%s: %08x commit %x second %x\n", what, s, id, zero);
}
static u32 batch(int kind) {
    u32 n = 0x77;
    D(GetBatchId, ch, kind, &n, 0);
    return n;
}
static u64 frame(int kind) {
    u64 n = 0;
    D(GetFrameId, kind, &n, 0, 0);
    return n;
}

static void channels(void) {
    u64 sizes[] = {0, 1, 0x1001, 0x100000}, m2;
    u32 i, c2, s;
    MEMORY_BASIC_INFORMATION mb;
    for (i = 0; i < 4; i++) {
        size = sizes[i];
        mem = 0;
        s = D(CreateChannel, &ch, &size, &mem, 0);
        printf("size %llx: %08x size %llx memory %d\n", sizes[i], s, size, mem != 0);
        if (mem) {
            VirtualQuery((void *)mem, &mb, sizeof mb);
            printf("  protection %lx type %lx size %llx\n", mb.Protect, mb.Type, (u64)mb.RegionSize);
        }
        SAY("  destroy", D(DestroyChannel, ch, 1, 0, 0));
        SAY("  again", D(DestroyChannel, ch, 1, 0, 0));
        if (mem) VirtualQuery((void *)mem, &mb, sizeof mb), printf("  still there %d\n", mb.State == MEM_COMMIT);
    }
    SAY("no number", D(CreateChannel, 0, &size, &mem, 0));
    SAY("no size", D(CreateChannel, &ch, 0, &mem, 0));
    SAY("no memory", D(CreateChannel, &ch, &size, 0, 0));
    SAY("wrong place", D(CreateChannel, 0x10, &size, &mem, 0));
    open();
    printf("commits of a new one %x %x\n", batch(0), batch(3));
    SAY("name", D(TelemetrySetApplicationId, ch, 6, L"ab", 0));
    SAY("name again", D(TelemetrySetApplicationId, ch, 6, L"ab", 0));
    SAY("odd name", D(TelemetrySetApplicationId, ch, 3, L"ab", 0));
    SAY("no name", D(TelemetrySetApplicationId, ch, 4, 0, 0));
    SAY("empty name", D(TelemetrySetApplicationId, ch, 0, L"ab", 0));
    SAY("name of no channel", D(TelemetrySetApplicationId, 0x999999, 4, L"ab", 0));
    SAY("connection", D(SetChannelConnectionId, ch, 0, 0, 0));
    m2 = 0;
    SAY("synchronize", D(Synchronize, ch, &m2, 0, 0));
    printf("  a number %d\n", m2 != 0);
    SAY("synchronize again", D(Synchronize, ch, &m2, 0, 0));
    SAY("commits, wrong channel", D(GetBatchId, 0x999999, 0, &c2, 0));
    SAY("commits, no place", D(GetBatchId, ch, 0, 0, 0));
    SAY("wait, wrong channel", D(WaitForChannel, 0x999999, 1, 0, 0));
}

static void commands(void) {
    u32 done = 0x77, n = 0x77;
    u64 out[16];
    SAY("wrong channel", D(ProcessChannelBatchBuffer, 0x999999, 0, &done, &n));
    SAY("no count", D(ProcessChannelBatchBuffer, ch, 0, 0, &n));
    printf("too long %08x", D(ProcessChannelBatchBuffer, ch, 0x1004, &done, &n));
    printf(" done %x gone %x\n", done, n);
    run("nothing", 0, 0);
    B("command 0", 0, 0, 0, 0);
    B("command 18", 0x18, 0, 0, 0);
    B("command ffffffff", 0xffffffff, 0, 0, 0);
    B("make, cut off", 2, 1, 0xb4);
    B("make 0", 2, 0, 0xb4, 0);
    B("make 1", 2, 1, 0xb4, 0);
    B("make 1 again", 2, 1, 0xb4, 0);
    B("make 5 3 100000", 2, 5, 0xb4, 0, 2, 3, 0xb4, 5, 2, 0x100000, 0xb4, 0);
    B("make kind 0", 2, 2, 0, 0);
    B("make kind 200", 2, 2, 0x200, 0);
    B("two, second wrong", 2, 6, 0xb4, 0, 2, 6, 0xb4, 0);
    B("release 6", 4, 6);
    B("release 6 again", 4, 6);
    B("release 0", 4, 0);
    B("float", 0xc, 1, 1, 0x40a00000);
    B("float, wrong property", 0xc, 1, 0x99, 0x40a00000);
    B("float, wrong thing", 0xc, 77, 1, 0x40a00000);
    B("float, no number", 0xc, 1, 1, 0x7fc00000);
    B("number", 0xb, 1, 8, 0, 1, 0);
    B("number too big", 0xb, 1, 8, 0, 77, 0);
    B("number, wrong property", 0xb, 1, 0x99, 0, 1, 0);
    B("bytes", 0xf, 1, 0xd, 0x10, 0, 0, 0x41a00000, 0x41a00000);
    B("bytes, wrong size", 0xf, 1, 0xd, 0xc, 0, 0, 0);
    B("bytes, cut off", 0xf, 1, 0xd, 0x10, 0);
    B("bytes, far too many", 0xf, 1, 0xd, 0xfffffff0, 0);
    B("names nothing", 0x10, 1, 4, 0);
    B("names what is not there", 0x10, 1, 4, 77);
    B("names a visual", 0x10, 1, 4, 3);
    B("handle", 0xd, 1, 0, 0, 0, 0);
    B("add", 0x14, 1, 3, 0, 0);
    B("add again", 0x14, 1, 3, 0, 0);
    B("add to itself", 0x14, 1, 1, 0, 0);
    B("add nothing", 0x14, 1, 77, 0, 0);
    B("add to nothing", 0x14, 77, 1, 0, 0);
    B("add beside what is no child", 0x14, 1, 5, 0, 5);
    B("add beside 3", 0x14, 1, 5, 0, 3);
    B("take away", 0x17, 1, 3);
    B("take away again", 0x17, 1, 3);
    B("take all away", 0x17, 1, 0);
    B("list on a visual", 0x11, 1, 0, 1, 3);
    B("tag", 0x13, 1, 0x1234, 0);
    B("tag again", 0x13, 1, 0x1234, 0);
    B("tag on nothing", 0x13, 77, 0x1234, 0);
    B("image", 2, 12, 0x29, 0);
    B("image, wrong handle", 0xd, 12, 0, 0, 0x1234, 0);
    B("image, wrong property", 0xd, 12, 3, 0, 0x1234, 0);
    B("release 1", 4, 1);
    n = 0x77;
    SAY("fetch 0", D(GetDeletedResources, ch, 0, out, &n));
    SAY("fetch 16", D(GetDeletedResources, ch, 16, out, &n));
    SAY("fetch, wrong channel", D(GetDeletedResources, 0x999999, 8, out, &n));
    printf("count untouched %d\n", n == 0x77);
    gone("fetch");
    gone("fetch again");
}

static void tags(void) {
    open();
    B("make", 2, 1, 0xb4, 0, 2, 2, 0xb4, 0, 2, 3, 0xb4, 0, 2, 4, 0xb4, 0, 2, 5, 0xb4, 0);
    B("tags", 0x13, 1, 0x11, 0, 0x13, 2, 0x22, 1, 0x13, 3, 0x33, 0, 0x13, 5, 0x55, 0);
    B("release 1 2", 4, 1, 4, 2);
    gone("both");
    B("5 in 4 in 3", 0x14, 3, 4, 0, 0, 0x14, 4, 5, 0, 0);
    B("release 5", 4, 5);
    gone("still used");
    B("make 5 again", 2, 5, 0xb4, 0);
    B("release 4", 4, 4);
    gone("still used");
    B("release 3", 4, 3);
    gone("the parent first");
    B("surface", 2, 10, 0x74, 0);
    B("tag", 0x13, 10, 0xa1, 0);
    gone("one use is enough");
    B("surface 11 in 5", 2, 11, 0x74, 0, 0x10, 5, 0xb, 11, 0x13, 11, 0xa2, 0);
    gone("two uses");
    B("not in 5", 0x10, 5, 0xb, 0);
    gone("one use");
    B("release 11", 4, 11);
    gone("only once");
    B("surface 12 with an image", 2, 12, 0x74, 0, 2, 13, 0x29, 0, 0x11, 12, 0, 1, 13, 0x13, 13, 0xa3, 0);
    B("release 13", 4, 13);
    gone("used by 12");
    B("release 12", 4, 12);
    gone("both");
    B("a circle", 2, 20, 0xb4, 0, 2, 21, 0xb4, 0, 0x14, 20, 21, 0, 0, 0x14, 21, 20, 0, 0, 0x13, 20, 0xa4, 0);
    B("release 20 21", 4, 20, 4, 21);
    gone("a circle stays");
    SAY("release all", D(ReleaseAllResources, ch, &id, 0, 0));
    B("make 5 once more", 2, 5, 0xb4, 0);
    SAY("destroy", D(DestroyChannel, ch, 1, 0, 0));
}

static void commits(void) {
    u32 s, i;
    u64 f, g;
    HANDLE ev = CreateEventA(0, 0, 0, 0), only;
    open();
    SAY("event, not there", D(SetChannelCommitCompletionEvent, ch, 0x1234, 0, 0));
    SAY("event, a process", D(SetChannelCommitCompletionEvent, ch, GetCurrentProcess(), 0, 0));
    DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &only, SYNCHRONIZE, 0, 0);
    SAY("event, only to wait", D(SetChannelCommitCompletionEvent, ch, only, 0, 0));
    SAY("event, none", D(SetChannelCommitCompletionEvent, ch, 0, 0, 0));
    SAY("event", D(SetChannelCommitCompletionEvent, ch, ev, 0, 0));
    SAY("event again", D(SetChannelCommitCompletionEvent, ch, ev, 0, 0));
    commit("new", 0);
    printf("event %lx\n", WaitForSingleObject(ev, 1000));
    commit("nothing", 0);
    D(WaitForChannel, ch, 1, 0, 0);
    for (i = 0; i < 6; i++) D(WaitForCompositorClock, 0, 0, 1000, 0);
    ResetEvent(ev);
    B("make 1", 2, 1, 0xb4, 0);
    commit("made", 0);
    printf("last %x\n", batch(0));
    printf("event %lx\n", WaitForSingleObject(ev, 1000));
    SAY("wait", D(WaitForChannel, ch, 1, 0, 0));
    printf("last %x reached %x\n", batch(0), batch(1));
    commit("nothing", 0);
    commit("nothing", 0);
    B("float", 0xc, 1, 1, 0x40a00000);
    commit("changed", 0);
    commit("nothing, with an end", 1);
    B("made and gone", 2, 9, 0xb4, 0, 4, 9);
    commit("made and gone", 0);
    B("tag", 0x13, 1, 5, 0);
    commit("tag", 0);
    B("release", 4, 1);
    commit("release", 0);
    s = D(CommitChannel, ch, 0, &i, 0);
    SAY("no place for the commit", s);
    id = 0x77;
    s = D(CommitChannel, ch, &id, 0, 0);
    printf("no place for the second %08x %x\n", s, id);
    SAY("wrong channel", D(CommitChannel, 0x999999, &id, &i, 0));
    for (i = 0; i < 4; i++) SAY("wait", D(WaitForChannel, ch, i, 0, 0));
    f = 0x77;
    s = D(GetFrameIdFromBatchId, ch, 0, &f, 0);
    printf("picture of commit 0 %08x %llx\n", s, f);
    s = D(GetFrameIdFromBatchId, ch, 1, &f, 0);
    s |= D(GetFrameIdFromBatchId, ch, batch(0), &g, 0);
    printf("pictures of commits %08x in order %d\n", s, f && f < g);
    f = 0x77;
    s = D(GetFrameIdFromBatchId, ch, batch(0) + 5, &f, 0);
    printf("picture of no commit %08x %llx\n", s, f);
    SAY("no place for the picture", D(GetFrameIdFromBatchId, ch, 1, 0, 0));
    SAY("destroy", D(DestroyChannel, ch, 1, 0, 0));
}

static void pictures(void) {
    HANDLE hs[40], m, bad = (HANDLE)0x1234;
    u64 f, st[3], old;
    u32 i, real, ids[8 * 7], ts[18], s;
    for (i = 0; i < 40; i++) hs[i] = CreateEventA(0, 1, 0, 0);
    m = CreateMutexA(0, 0, 0);
    SAY("clock", D(WaitForCompositorClock, 0, 0, 1000, 0));
    SAY("clock without end", D(WaitForCompositorClock, 0, 0, 0xffffffff, 0));
    SAY("clock and no time", D(WaitForCompositorClock, 0, 0, 0, 0));
    SAY("5 objects", D(WaitForCompositorClock, 5, hs, 1000, 0));
    SAY("32 objects", D(WaitForCompositorClock, 32, hs, 0, 0));
    SAY("33 objects", D(WaitForCompositorClock, 33, hs, 0, 0));
    SetEvent(hs[3]);
    SAY("the fourth", D(WaitForCompositorClock, 5, hs, 1000, 0));
    SAY("mutex", D(WaitForCompositorClock, 1, &m, 0, 0));
    SAY("wrong handle", D(WaitForCompositorClock, 1, &bad, 0, 0));
    f = frame(0);
    for (i = 0; i < 3; i++) D(WaitForCompositorClock, 0, 0, 1000, 0);
    printf("pictures go on %d, over is not before made %d\n", frame(0) >= f, frame(2) <= frame(0));
    SAY("picture, wrong kind", D(GetFrameId, 3, &f, 0, 0));
    SAY("picture, no place", D(GetFrameId, 0, 0, 0, 0));
    f = frame(2);
    real = 0;
    s = (u32)call("NtDCompositionGetStatistics", P(&f), P(st), 8, P(ids), P(&real), 0);
    printf("statistics %08x screens %d in order %d\n", s, real > 0, st[0] < st[1] && st[2] < 10000000);
    SAY("no room", (u32)call("NtDCompositionGetStatistics", P(&f), P(st), 0, 0, P(&real), 0));
    SAY("no place", (u32)call("NtDCompositionGetStatistics", P(&f), 0, 8, P(ids), P(&real), 0));
    s = D(GetTargetStatistics, &f, ids, ts, 0);
    printf("screen %08x length the same %d\n", s, ts[4] / 100 == st[2] / 100);
    ids[6] += 77;
    SAY("no such screen", D(GetTargetStatistics, &f, ids, ts, 0));
    for (old = 0; old < 2; old++) {
        f = old ? frame(0) + 100000 : 0;
        SAY("no such picture", (u32)call("NtDCompositionGetStatistics", P(&f), P(st), 8, P(ids), P(&real), 0));
    }
    SAY("faster", D(BoostCompositorClock, 1, 0, 0, 0));
    SAY("slower", D(BoostCompositorClock, 0, 0, 0, 0));
    SAY("slower again", D(BoostCompositorClock, 0, 0, 0, 0));
}

static HANDLE place(const char *what, HWND h, u32 layer) {
    HANDLE t = (HANDLE)0x77;
    u32 r;
    SetLastError(0);
    r = U(CreateDCompositionHwndTarget, h, layer, &t);
    printf("%s: %x error %lu %s\n", what, r, GetLastError(), t == (HANDLE)0x77 ? "untouched" : "handle");
    return r ? t : 0;
}
static void drop(const char *what, HWND h, u32 layer) {
    u32 r;
    SetLastError(0);
    r = U(DestroyDCompositionHwndTarget, h, layer, 0);
    printf("drop %s: %x error %lu\n", what, r, GetLastError());
}
static void windows(void) {
    WNDCLASSA c = {0};
    HWND h, k, m;
    HANDLE t, e = CreateEventA(0, 0, 0, 0), s = 0, s2 = 0;
    MEMORY_BASIC_INFORMATION mb;
    void *v;
    c.lpfnWndProc = DefWindowProcA;
    c.lpszClassName = "place";
    RegisterClassA(&c);
    h = CreateWindowA("place", "a", WS_OVERLAPPEDWINDOW, 10, 10, 300, 200, 0, 0, 0, 0);
    k = CreateWindowA("place", "b", WS_CHILD, 0, 0, 100, 100, h, 0, 0, 0);
    m = CreateWindowA("place", "c", 0, 0, 0, 100, 100, HWND_MESSAGE, 0, 0, 0);
    open();
    place("layer 0", h, 0);
    place("layer 0 again", h, 0);
    t = place("layer 1", h, 1);
    place("layer 2", h, 2);
    place("child", k, 1);
    place("only for messages", m, 0);
    place("desktop", GetDesktopWindow(), 0);
    place("no window", 0, 0);
    place("wrong window", (HWND)0x1234, 0);
    drop("0", h, 0);
    drop("0 again", h, 0);
    drop("5", h, 5);
    drop("wrong window", (HWND)0x1234, 0);
    place("layer 0 after that", h, 0);
    B("visual", 2, 1, 0xb4, 0);
    B("open", 3, 50, (u32)P(t), 0, 0xb4, 0);
    B("open twice", 3, 51, (u32)P(t), 0, 0xb4, 0);
    B("open as something else", 3, 52, (u32)P(t), 0, 0x2d, 0);
    B("open, wrong handle", 3, 53, 0x1234, 0, 0xb4, 0);
    B("open, an event", 3, 53, (u32)P(e), 0, 0xb4, 0);
    B("show", 0x10, 50, 0x34, 1);
    B("show what is not there", 0x10, 50, 0x34, 77);
    B("show itself", 0x10, 50, 0x34, 50);
    B("child of a window", 0x14, 50, 1, 0, 0);
    B("show nothing", 0x10, 50, 0x34, 0);
    t = 0;
    printf("picture of a window %x\n", U(GetDCompositionHwndBitmap, h, &t, 0));
    B("open it", 3, 54, (u32)P(t), 0, 0x2d, 0);
    B("memory", 2, 60, 0x9b, 0, 2, 61, 0x9b, 0);
    SAY("bind", D(CreateAndBindSharedSection, ch, 60, 0x4000, &s));
    SAY("bind again", D(CreateAndBindSharedSection, ch, 60, 0x4000, &s2));
    SAY("bind a visual", D(CreateAndBindSharedSection, ch, 1, 0x4000, &s2));
    SAY("bind nothing", D(CreateAndBindSharedSection, ch, 99, 0x4000, &s2));
    SAY("bind, size 0", D(CreateAndBindSharedSection, ch, 61, 0, &s2));
    SAY("bind, odd size", D(CreateAndBindSharedSection, ch, 61, 0x1001, &s2));
    v = MapViewOfFile(s, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 0);
    VirtualQuery(v, &mb, sizeof mb);
    printf("view %d size %llx protection %lx\n", v != 0, (u64)mb.RegionSize, mb.Protect);
    DestroyWindow(h);
    B("show in a window that is gone", 0x10, 50, 0x34, 1);
    commit("commit", 0);
    drop("a window that is gone", h, 0);
    B("release", 4, 50);
    SAY("destroy", D(DestroyChannel, ch, 1, 0, 0));
}

int main(void) {
    LoadLibraryA("user32.dll");
    lib = LoadLibraryA("win32u.dll");
    GetDesktopWindow();
    channels();
    commands();
    tags();
    commits();
    pictures();
    windows();
    return 0;
}
