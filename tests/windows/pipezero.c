// libs: advapi32
#include <windows.h>
#include <stdio.h>
static HANDLE a, b;
static OVERLAPPED o;
static char buf[64];
static void open(int msg) {
    static int n;
    char p[99];
    sprintf(p, "\\\\.\\pipe\\pd-zero-%lu-%d", GetCurrentProcessId(), n++);
    a = CreateNamedPipeA(p, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, 1, 4096, 4096,
                         0, 0);
    b = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, 0);
}
static void rd(const char *w, DWORD n) {
    ResetEvent(o.hEvent);
    DWORD g = 77;
    SetLastError(0);
    BOOL k = ReadFile(a, buf, n, &g, &o);
    DWORD e = GetLastError();
    printf("%s: %d %lu got %lu\n", w, k, k ? 0 : e, g);
}
static void end(const char *w) {
    DWORD g = 77;
    SetLastError(0);
    BOOL k = GetOverlappedResult(a, &o, &g, FALSE);
    DWORD e = GetLastError();
    printf("%s: %d %lu got %lu state %lx\n", w, k, k ? 0 : e, g, (unsigned long)o.Internal);
}
static void wr(const char *t, DWORD n) {
    DWORD g = 77;
    OVERLAPPED q = {0};
    q.hEvent = CreateEvent(0, 1, 0, 0);
    SetLastError(0);
    BOOL k = WriteFile(b, t, n, &g, &q);
    DWORD e = GetLastError();
    if (!k && e == ERROR_IO_PENDING) {
        printf("  write waits");
        CancelIo(b);
        GetOverlappedResult(b, &q, &g, TRUE);
        printf("\n");
    } else
        printf("  write %d %lu %lu\n", k, k ? 0 : e, g);
    CloseHandle(q.hEvent);
}
static void left(void) {
    DWORD n = 77, m = 77;
    BOOL k = PeekNamedPipe(a, 0, 0, 0, &n, &m);
    printf("  left %d %lu %lu\n", k, n, m);
}
int main(void) {
    o.hEvent = CreateEvent(0, 1, 0, 0);
    for (int m = 0; m < 2; m++) {
        printf("== %s\n", m ? "messages" : "bytes");
        open(m);
        rd("nothing there", 0);
        end(" now");
        left();
        wr("abc", 3);
        end(" after a write");
        left();
        rd("data there", 0);
        end(" now");
        left();
        rd("the data", 10);
        end(" now");
        left();
        rd("nothing there", 0);
        wr("", 0);
        end(" after an empty write");
        left();
        rd("a real read", 10);
        end(" now");
        wr("", 0);
        end(" after an empty write");
        left();
        wr("", 0);
        left();
        rd("after an empty write, empty", 0);
        end(" now");
        rd("after an empty write, real", 5);
        end(" now");
        CancelIo(a);
        end(" taken back");
        wr("abcdef", 6);
        rd("a part", 2);
        end(" now");
        rd("empty in the middle", 0);
        end(" now");
        left();
        rd("the rest", 10);
        end(" now");
        left();
        rd("nothing there", 0);
        CancelIo(a);
        end(" taken back");
        rd("nothing there", 0);
        CloseHandle(b);
        end(" the other one goes");
        rd("nobody there", 0);
        end(" now");
        CloseHandle(a);
        open(m);
        wr("xy", 2);
        CloseHandle(b);
        rd("gone, but data", 0);
        end(" now");
        rd("gone, the data", 5);
        end(" now");
        rd("gone, nothing left", 0);
        CloseHandle(a);
    }
    HANDLE r, w;
    CreatePipe(&r, &w, 0, 0);
    DWORD g = 77;
    WriteFile(w, "abc", 3, &g, 0);
    g = 77;
    BOOL k = ReadFile(r, buf, 0, &g, 0);
    printf("plain %d %lu\n", k, g);
    PeekNamedPipe(r, 0, 0, 0, &g, 0);
    printf("left %lu\n", g);
    CloseHandle(w);
    k = ReadFile(r, buf, 3, &g, 0);
    printf("rest %d %lu\n", k, g);
    SetLastError(0);
    k = ReadFile(r, buf, 0, &g, 0);
    printf("end %d %lu\n", k, GetLastError());
    HANDLE s = CreateNamedPipeA("\\\\.\\pipe\\pdends", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 512, 512, 0, 0);
    HANDLE c = CreateFileA("\\\\.\\pipe\\pdends", GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    k = DisconnectNamedPipe(c);
    printf("client hangs up %d %lu\n", k, k ? 0 : GetLastError());
    k = ConnectNamedPipe(c, 0);
    printf("client listens %d %lu\n", k, k ? 0 : GetLastError());
    k = ImpersonateNamedPipeClient(c);
    printf("client acts %d %lu\n", k, k ? 0 : GetLastError());
    k = WriteFile(c, "ab", 2, &g, 0) && ReadFile(s, buf, 8, &g, 0);
    printf("still there %d %lu\n", k, g);
    printf("server hangs up %d\n", DisconnectNamedPipe(s));
    k = DisconnectNamedPipe(s);
    printf("again %d %lu\n", k, k ? 0 : GetLastError());
    k = DisconnectNamedPipe(c);
    printf("client now %d %lu\n", k, k ? 0 : GetLastError());
    return 0;
}
