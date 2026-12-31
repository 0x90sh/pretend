#include <windows.h>
#include <stdio.h>
#include <string.h>
typedef struct { ULONG_PTR status, size; } Io;
typedef struct { ULONG type, way, max, count, in, have, out, room, state, end; } Local;
long __stdcall NtQueryInformationFile(HANDLE, Io *, void *, ULONG, int);
#pragma comment(lib, "ntdll")
static HANDLE server, client;
static char big[70000], got[70000];

static void open_pipe(DWORD size, DWORD mode) {
    server = CreateNamedPipeA("\\\\.\\pipe\\pd-pipeio", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, mode, 1, size, size, 0, 0);
    client = CreateFileA("\\\\.\\pipe\\pd-pipeio", GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, 0);
}
static void close_pipe(void) {
    CloseHandle(client);
    CloseHandle(server);
}
static void state(const char *what) {
    Io io;
    Local a = {0}, b = {0};
    long s = NtQueryInformationFile(server, &io, &a, sizeof a, 24), t = NtQueryInformationFile(client, &io, &b, sizeof b, 24);
    printf("  %s: server %lx have %lu room %lu state %lu, client %lx have %lu room %lu state %lu\n", what, s, a.have, a.room, a.state, t, b.have, b.room, b.state);
}
static void put(HANDLE h, OVERLAPPED *o, DWORD n) {
    memset(o, 0, sizeof *o);
    o->hEvent = CreateEventA(0, TRUE, FALSE, 0);
    BOOL ok = WriteFile(h, big, n, 0, o);
    printf("write %lu: %d %lu\n", n, ok, ok ? 0 : GetLastError());
}
static void take(HANDLE h, OVERLAPPED *o, DWORD n) {
    memset(o, 0, sizeof *o);
    o->hEvent = CreateEventA(0, TRUE, FALSE, 0);
    BOOL ok = ReadFile(h, got, n, 0, o);
    DWORD e = ok ? 0 : GetLastError(), k = 0;
    if (ok) GetOverlappedResult(h, o, &k, FALSE);
    printf("read %lu: %d %lu, %lu bytes\n", n, ok, e, k);
}
static void result(const char *what, HANDLE h, OVERLAPPED *o) {
    DWORD n = 77, wait = WaitForSingleObject(o->hEvent, 0);
    BOOL ok = GetOverlappedResult(h, o, &n, FALSE);
    printf("  %s: event %lx, %d %lu, %lu bytes\n", what, wait, ok, ok ? 0 : GetLastError(), n);
}
static OVERLAPPED left;
static DWORD WINAPI leaves(void *p) {
    static OVERLAPPED first;
    put(client, &first, 1000);
    if (!p) put(client, &left, 5000);
    else {
        memset(&left, 0, sizeof left);
        printf("without an event %d %lu\n", WriteFile(client, big, 5000, 0, &left), GetLastError());
    }
    return 0;
}
static HANDLE plain;
static DWORD WINAPI writer(void *p) {
    DWORD n = 77;
    BOOL ok = WriteFile(plain, big, 9000, &n, 0);
    return ok ? n : GetLastError();
}
static DWORD WINAPI later(void *h) {
    DWORD n = 0;
    Sleep(30);
    OVERLAPPED o = {0};
    o.hEvent = CreateEventA(0, TRUE, FALSE, 0);
    ReadFile(h, got, sizeof got, 0, &o);
    GetOverlappedResult(h, &o, &n, TRUE);
    return n;
}
int main(void) {
    OVERLAPPED a, b, c, r;
    for (int i = 0; i < sizeof big; i++) big[i] = (char)(i * 7 + i / 251);
    printf("bytes\n");
    open_pipe(4096, PIPE_TYPE_BYTE);
    state("empty");
    put(client, &a, 4096);
    state("full");
    put(client, &b, 1000);
    result("second", client, &b);
    take(server, &r, 4096);
    result("second", client, &b);
    state("one read");
    take(server, &r, 4096);
    state("all read");
    put(client, &a, 10000);
    result("large", client, &a);
    state("large");
    take(server, &r, 3000);
    result("large", client, &a);
    state("part of it");
    take(server, &r, 60000);
    result("large", client, &a);
    state("rest");
    put(client, &a, 10000);
    take(server, &r, 5000);
    result("large", client, &a);
    take(server, &r, 903);
    result("large", client, &a);
    take(server, &r, 1);
    result("large", client, &a);
    put(client, &b, 1);
    take(server, &r, 1);
    result("one more", client, &b);
    take(server, &r, 9000);
    put(client, &a, 9000);
    take(server, &r, 100);
    printf("cancel %d\n", CancelIoEx(client, &a));
    result("large", client, &a);
    state("given up");
    take(server, &r, 9000);
    state("a large read waits");
    put(client, &a, 6000);
    result("read", server, &r);
    result("write", client, &a);
    state("after it");
    take(server, &r, 100);
    put(client, &a, 4100);
    result("read", server, &r);
    result("write", client, &a);
    take(server, &r, 9000);
    take(server, &r, 500);
    state("a read waits");
    put(client, &a, 300);
    result("read", server, &r);
    put(client, &a, 4000);
    put(client, &b, 4000);
    put(client, &c, 50);
    printf("cancel %d\n", CancelIoEx(client, &b));
    result("second", client, &b);
    result("third", client, &c);
    state("cancelled");
    take(server, &r, 9000);
    result("third", client, &c);
    state("end");
    close_pipe();

    printf("messages\n");
    open_pipe(4096, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE);
    put(client, &a, 4096);
    put(client, &b, 100);
    put(client, &c, 0);
    result("second", client, &b);
    state("waiting");
    take(server, &r, 9000);
    result("second", client, &b);
    result("empty one", client, &c);
    take(server, &r, 9000);
    take(server, &r, 9000);
    state("end");
    close_pipe();

    printf("a reader that asks again and again\n");
    open_pipe(65536, PIPE_TYPE_BYTE);
    DWORD mode = PIPE_NOWAIT, all = 0, sum = 0, n;
    printf("mode %d\n", SetNamedPipeHandleState(client, &mode, 0, 0));
    for (int i = 0; i < 5; i++) {
        OVERLAPPED w = {0};
        w.hEvent = CreateEventA(0, TRUE, FALSE, 0);
        BOOL ok = WriteFile(server, big, 65536, 0, &w);
        if (!ok && GetLastError() != ERROR_IO_PENDING) printf("write %lu\n", GetLastError());
        for (int k = 0; k < 200; k++) {
            OVERLAPPED x = {0};
            if (!ReadFile(client, got, 30000, &n, &x)) {
                if (GetLastError() != ERROR_NO_DATA) printf("read %lu\n", GetLastError());
                break;
            }
            for (DWORD j = 0; j < n; j++) sum = sum * 31 + (unsigned char)got[j];
            all += n;
        }
        if (!GetOverlappedResult(server, &w, &n, TRUE) || n != 65536) printf("result %lu %lu\n", GetLastError(), n);
    }
    printf("%lu bytes, %08lx\n", all, sum);
    close_pipe();

    printf("a writer that does not wait\n");
    open_pipe(4096, PIPE_TYPE_BYTE);
    mode = PIPE_NOWAIT;
    SetNamedPipeHandleState(client, &mode, 0, 0);
    int sizes[] = {10000, 4000, 97, 96, 1};
    for (int i = 0; i < 5; i++) {
        OVERLAPPED w = {0};
        n = 77;
        BOOL ok = WriteFile(client, big, sizes[i], &n, &w);
        printf("write %d: %d %lu, %lu bytes\n", sizes[i], ok, ok ? 0 : GetLastError(), n);
        state("then");
    }
    take(server, &r, 9000);
    take(server, &r, 100);
    n = 77;
    OVERLAPPED w = {0};
    BOOL ok = WriteFile(client, big, 4200, &n, &w);
    printf("with a reader: %d %lu, %lu bytes\n", ok, ok ? 0 : GetLastError(), n);
    result("read", server, &r);
    close_pipe();

    printf("messages in pieces\n");
    open_pipe(4096, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE);
    put(client, &a, 6000);
    put(client, &b, 10);
    take(server, &r, 1000);
    result("large", client, &a);
    state("a part");
    take(server, &r, 1000);
    result("large", client, &a);
    result("small", client, &b);
    take(server, &r, 9000);
    take(server, &r, 9000);
    close_pipe();

    printf("closed with a write that waits\n");
    open_pipe(4096, PIPE_TYPE_BYTE);
    put(client, &a, 4000);
    put(client, &b, 4000);
    CloseHandle(client);
    result("second", server, &b);
    take(server, &r, 9000);
    take(server, &r, 9000);
    CloseHandle(server);

    printf("the thread that wrote ends\n");
    open_pipe(4096, PIPE_TYPE_BYTE);
    HANDLE one = CreateThread(0, 0, leaves, 0, 0, 0);
    WaitForSingleObject(one, INFINITE);
    state("without it");
    CloseHandle(one);
    HANDLE port = CreateIoCompletionPort(client, 0, 1, 0);
    one = CreateThread(0, 0, leaves, 0, 0, 0);
    WaitForSingleObject(one, INFINITE);
    state("with a port");
    take(server, &r, 9000);
    one = CreateThread(0, 0, leaves, (void *)1, 0, 0);
    WaitForSingleObject(one, INFINITE);
    state("with a port and no event");
    CloseHandle(port);
    close_pipe();

    printf("two threads\n");
    open_pipe(4096, PIPE_TYPE_BYTE);
    put(client, &a, 4096);
    put(client, &b, 5000);
    HANDLE t = CreateThread(0, 0, later, server, 0, 0);
    printf("wait %lx\n", WaitForSingleObject(b.hEvent, 5000));
    result("second", client, &b);
    WaitForSingleObject(t, INFINITE);
    close_pipe();

    printf("a thread that waits itself\n");
    HANDLE from;
    CreatePipe(&from, &plain, 0, 4096);
    t = CreateThread(0, 0, writer, 0, 0, 0);
    printf("wait %lx\n", WaitForSingleObject(t, 60));
    DWORD have = 0;
    printf("peek %d", PeekNamedPipe(from, got, 5000, &n, &have, 0));
    printf(" %lu %lu\n", n, have);
    ReadFile(from, got, 5000, &n, 0);
    printf("read %lu, wait %lx\n", n, WaitForSingleObject(t, 200));
    GetExitCodeThread(t, &n);
    printf("wrote %lu\n", n);
    PeekNamedPipe(from, 0, 0, 0, &have, 0);
    printf("have %lu\n", have);
    ReadFile(from, got, 5000, &n, 0);
    t = CreateThread(0, 0, writer, 0, 0, 0);
    WaitForSingleObject(t, 60);
    ReadFile(from, got, 100, &n, 0);
    printf("cancel %d", CancelSynchronousIo(t));
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &n);
    printf(" ended with %lu\n", n);
    PeekNamedPipe(from, 0, 0, 0, &have, 0);
    printf("have %lu\n", have);
    t = CreateThread(0, 0, writer, 0, 0, 0);
    WaitForSingleObject(t, 60);
    CloseHandle(from);
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &n);
    printf("other end closed: ended with %lu\n", n);
    return 0;
}
