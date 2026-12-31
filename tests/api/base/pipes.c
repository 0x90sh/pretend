#include "base/files.h"

static char name[100];
static const char *named(const char *what) {
    sprintf(name, "\\\\.\\pipe\\pdtest-%s-%lu", what, GetCurrentProcessId());
    return name;
}
static HANDLE server(const char *what, DWORD how, DWORD mode) {
    return CreateNamedPipeA(named(what), PIPE_ACCESS_DUPLEX | how, mode, 2, 512, 512, 0, NULL);
}
static HANDLE client(DWORD how) {
    return CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, how, NULL);
}

T(CreatePipe) {
    HANDLE r, w;
    char b[10] = {0};
    DWORD n = 0;
    say("%d", CreatePipe(&r, &w, NULL, 0));
    WriteFile(w, "hello", 5, &n, NULL);
    WriteFile(w, "you", 3, &n, NULL);
    int ok = ReadFile(r, b, 7, &n, NULL);
    say("%d %lu %s", ok, n, b);
    CloseHandle(w);
    ok = ReadFile(r, b, 7, &n, NULL);
    say("%d %lu %.1s", ok, n, b);
    say_e("other end closed", ReadFile(r, b, 7, &n, NULL));
    CloseHandle(r);
    SECURITY_ATTRIBUTES s = {sizeof s, NULL, TRUE};
    DWORD f;
    CreatePipe(&r, &w, &s, 100);
    GetHandleInformation(r, &f);
    say("inherited %lu", f);
    CloseHandle(r);
    say_e("nobody reads", WriteFile(w, "x", 1, &n, NULL));
    CloseHandle(w);
}
T(PeekNamedPipe) {
    HANDLE r, w;
    char b[10] = {0};
    DWORD n = 9, all = 9, left = 9;
    CreatePipe(&r, &w, NULL, 0);
    int ok = PeekNamedPipe(r, b, 10, &n, &all, &left);
    say("%d %lu %lu %lu", ok, n, all, left);
    WriteFile(w, "hello", 5, &n, NULL);
    ok = PeekNamedPipe(r, b, 3, &n, &all, &left);
    say("%d %lu %lu %lu %s", ok, n, all, left, b);
    ok = PeekNamedPipe(r, NULL, 0, NULL, &all, NULL);
    say("%d %lu", ok, all);
    say_e("the other end", PeekNamedPipe(w, NULL, 0, NULL, &all, NULL));
    CloseHandle(w);
    ok = PeekNamedPipe(r, NULL, 0, NULL, &all, NULL);
    say("closed, but not empty: %d %lu", ok, all);
    ReadFile(r, b, 10, &n, NULL);
    say_e("closed and empty", PeekNamedPipe(r, NULL, 0, NULL, &all, NULL));
    CloseHandle(r);
    HANDLE h = CreateFileA("NUL", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say_e("no pipe", PeekNamedPipe(h, NULL, 0, NULL, &all, NULL));
    CloseHandle(h);
}
T(CreateNamedPipeW) {
    WCHAR w[100];
    swprintf(w, 100, L"\\\\.\\pipe\\pdtest-new-%lu", GetCurrentProcessId());
    HANDLE a = CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL);
    say("%d", a != INVALID_HANDLE_VALUE);
    HANDLE b = CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL);
    say_e("second", b != INVALID_HANDLE_VALUE);
    say_e("third", CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("only the first", CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, 0, 2, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("another way", CreateNamedPipeW(w, PIPE_ACCESS_INBOUND, 0, 2, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
    CloseHandle(a);
    CloseHandle(b);
    say_e("no pipe name", CreateNamedPipeW(L"hello", PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("none allowed", CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX, 0, 0, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
    say_e("messages out of bytes", CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX, PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL) != INVALID_HANDLE_VALUE);
}
T(CreateNamedPipeA) {
    DWORD flags, out, in, most;
    HANDLE a = CreateNamedPipeA(named("a"), PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, PIPE_UNLIMITED_INSTANCES, 1000, 2000, 0, NULL);
    say("%d", GetNamedPipeInfo(a, &flags, &out, &in, &most));
    say("%lx %lu %lu %lu", flags, out, in, most);
    HANDLE c = client(0);
    DWORD state, now;
    say("%d", GetNamedPipeHandleStateA(c, &state, &now, NULL, NULL, NULL, 0));
    say("%lx %lu", state, now);
    say_e("another client", client(0) != INVALID_HANDLE_VALUE);
    CloseHandle(c);
    CloseHandle(a);
    say_e("gone", client(0) != INVALID_HANDLE_VALUE);
}
T(ConnectNamedPipe) {
    DWORD n;
    HANDLE s = server("c", FILE_FLAG_OVERLAPPED, 0);
    OVERLAPPED o = {0};
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    say_e("nobody yet", ConnectNamedPipe(s, &o));
    say("%lu", WaitForSingleObject(o.hEvent, 10));
    HANDLE c = client(0);
    say("%lu %d", WaitForSingleObject(o.hEvent, 5000), GetOverlappedResult(s, &o, &n, FALSE));
    say_e("again", ConnectNamedPipe(s, &o));
    CloseHandle(c);
    say_e("he is gone", ConnectNamedPipe(s, &o));
    CloseHandle(s);
    CloseHandle(o.hEvent);
    s = server("c", 0, PIPE_NOWAIT);
    say_e("no waiting", ConnectNamedPipe(s, NULL));
    c = client(0);
    say_e("he was faster", ConnectNamedPipe(s, NULL));
    CloseHandle(c);
    CloseHandle(s);
}
T(DisconnectNamedPipe) {
    char b[4];
    DWORD n;
    HANDLE s = server("d", 0, 0);
    HANDLE c = client(0);
    say_e("he was faster", ConnectNamedPipe(s, NULL));
    WriteFile(s, "abc", 3, &n, NULL);
    say_e("throw him out", DisconnectNamedPipe(s));
    say_e("he reads", ReadFile(c, b, 4, &n, NULL));
    say_e("write to him", WriteFile(s, "x", 1, &n, NULL));
    CloseHandle(c);
    c = client(0);
    say_e("before the next listening", c != INVALID_HANDLE_VALUE);
    CloseHandle(s);
    s = server("d", 0, 0);
    say_e("nobody there", DisconnectNamedPipe(s));
    say_e("now he can't come", client(0) != INVALID_HANDLE_VALUE);
    CloseHandle(s);
}
T(SetNamedPipeHandleState) {
    char b[10] = {0};
    DWORD n = 0, mode = PIPE_READMODE_MESSAGE;
    HANDLE s = server("s", 0, PIPE_TYPE_MESSAGE);
    HANDLE c = client(0);
    WriteFile(s, "hello", 5, &n, NULL);
    WriteFile(s, "you", 3, &n, NULL);
    say_e("messages", SetNamedPipeHandleState(c, &mode, NULL, NULL));
    SetLastError(0);
    int ok = ReadFile(c, b, 3, &n, NULL);
    say("%d %lu %.3s, error %lu", ok, n, b, GetLastError());
    ok = ReadFile(c, b, 10, &n, NULL);
    say("%d %lu %.2s", ok, n, b);
    ok = ReadFile(c, b, 10, &n, NULL);
    say("%d %lu %.3s", ok, n, b);
    mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    say_e("no waiting", SetNamedPipeHandleState(c, &mode, NULL, NULL));
    say_e("empty", ReadFile(c, b, 10, &n, NULL));
    mode = 0x77;
    say_e("wrong mode", SetNamedPipeHandleState(c, &mode, NULL, NULL));
    CloseHandle(c);
    CloseHandle(s);
    s = server("s", 0, 0);
    c = client(0);
    mode = PIPE_READMODE_MESSAGE;
    say_e("messages out of bytes", SetNamedPipeHandleState(c, &mode, NULL, NULL));
    CloseHandle(c);
    CloseHandle(s);
}
static DWORD WINAPI answers(void *s) {
    char b[20];
    DWORD n = 0;
    while (ReadFile(s, b, 20, &n, NULL)) {
        for (DWORD i = 0; i < n; i++) b[i] = (char)toupper(b[i]);
        WriteFile(s, b, n, &n, NULL);
    }
    return GetLastError();
}
T(TransactNamedPipe) {
    char b[20] = {0};
    DWORD n = 0, code = 0, mode = PIPE_READMODE_MESSAGE;
    HANDLE s = server("t", 0, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE);
    HANDLE c = client(0);
    say_e("before it reads messages", TransactNamedPipe(c, "x", 1, b, 20, &n, NULL));
    HANDLE t = CreateThread(NULL, 0, answers, s, 0, NULL);
    SetNamedPipeHandleState(c, &mode, NULL, NULL);
    int ok = TransactNamedPipe(c, "hello", 5, b, 20, &n, NULL);
    say("%d %lu %s", ok, n, b);
    say_e("too small", TransactNamedPipe(c, "again", 5, b, 2, &n, NULL));
    ok = ReadFile(c, b, 20, &n, NULL);
    say("%d %lu %.3s", ok, n, b);
    say("%d", CallNamedPipeA(name, "x", 1, b, 20, &n, NMPWAIT_NOWAIT));
    CloseHandle(c);
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &code);
    say("%lu", code);
    CloseHandle(t);
    CloseHandle(s);
}
T(WaitNamedPipeW) {
    WCHAR w[100];
    HANDLE s = server("w", 0, 0);
    swprintf(w, 100, L"%hs", name);
    say_e("free", WaitNamedPipeW(w, 10));
    HANDLE c = client(0);
    say_e("busy", WaitNamedPipeW(w, 10));
    CloseHandle(c);
    CloseHandle(s);
    say_e("not there", WaitNamedPipeW(w, 10));
    say_e("no pipe name", WaitNamedPipeW(L"hello", 10));
}
T(GetNamedPipeClientProcessId) {
    ULONG id = 0;
    HANDLE s = server("i", 0, 0);
    say_e("nobody", GetNamedPipeClientProcessId(s, &id));
    HANDLE c = client(0);
    say("%d", GetNamedPipeClientProcessId(s, &id));
    say("%d", id == GetCurrentProcessId());
    id = 0;
    say("%d", GetNamedPipeServerProcessId(c, &id));
    say("%d", id == GetCurrentProcessId());
    CloseHandle(c);
    CloseHandle(s);
    say_e("none", GetNamedPipeClientProcessId(NULL, &id));
}

T(GetOverlappedResult) {
    char b[10] = {0};
    DWORD n = 0;
    OVERLAPPED o = {0};
    HANDLE s = server("o", FILE_FLAG_OVERLAPPED, 0);
    HANDLE c = client(0);
    say_e("read", ReadFile(s, b, 10, NULL, &o));
    say_e("not yet", GetOverlappedResult(s, &o, &n, FALSE));
    say("still open: %d", !HasOverlappedIoCompleted(&o));
    say_e("a little", GetOverlappedResultEx(s, &o, &n, 10, FALSE));
    WriteFile(c, "abc", 3, &n, NULL);
    int ok = GetOverlappedResult(s, &o, &n, TRUE);
    say("%d %lu %s, status %lx", ok, n, b, (DWORD)o.Internal);
    ReadFile(s, b, 10, NULL, &o);
    CloseHandle(c);
    say_e("he is gone", GetOverlappedResult(s, &o, &n, TRUE));
    CloseHandle(s);
}
T(CancelIo) {
    char b[10];
    DWORD n = 0;
    OVERLAPPED o = {0};
    HANDLE s = server("x", FILE_FLAG_OVERLAPPED, 0), c = client(0);
    say_e("nothing to stop", CancelIo(s));
    ReadFile(s, b, 10, NULL, &o);
    say_e("one", CancelIo(s));
    say_e("its end", GetOverlappedResult(s, &o, &n, TRUE));
    CloseHandle(c);
    CloseHandle(s);
    say_e("none", CancelIo(NULL));
}
T(CancelIoEx) {
    char b[10];
    DWORD n = 0;
    OVERLAPPED one = {0}, two = {0};
    HANDLE s = server("y", FILE_FLAG_OVERLAPPED, 0), c = client(0);
    say_e("nothing to stop", CancelIoEx(s, NULL));
    ReadFile(s, b, 5, NULL, &one);
    ReadFile(s, b + 5, 5, NULL, &two);
    say_e("the second", CancelIoEx(s, &two));
    say_e("again", CancelIoEx(s, &two));
    say("the first goes on: %d", !HasOverlappedIoCompleted(&one));
    WriteFile(c, "x", 1, &n, NULL);
    int ok = GetOverlappedResult(s, &one, &n, TRUE);
    say("%d %lu", ok, n);
    CloseHandle(c);
    CloseHandle(s);
}
static DWORD WINAPI reads(void *h) {
    char b[4];
    DWORD n;
    return ReadFile(h, b, 4, &n, NULL) ? 0 : GetLastError();
}
T(CancelSynchronousIo) {
    HANDLE r, w;
    DWORD code = 0;
    CreatePipe(&r, &w, NULL, 0);
    say_e("this thread does nothing", CancelSynchronousIo(GetCurrentThread()));
    HANDLE t = CreateThread(NULL, 0, reads, r, 0, NULL);
    say("it reads: %lu", WaitForSingleObject(t, 50));
    say_e("stop it", CancelSynchronousIo(t));
    say("%lu", WaitForSingleObject(t, 5000));
    GetExitCodeThread(t, &code);
    say("%lu", code);
    CloseHandle(t);
    CloseHandle(r);
    CloseHandle(w);
}
T(CreateIoCompletionPort) {
    char b[10] = {0};
    DWORD n = 0;
    ULONG_PTR key = 0;
    OVERLAPPED o = {0}, later = {0}, *back = NULL;
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    say("%d", p != NULL);
    HANDLE s = server("p", FILE_FLAG_OVERLAPPED, 0), c = client(0);
    say("%d", CreateIoCompletionPort(s, p, 77, 0) == p);
    say_e("twice", CreateIoCompletionPort(s, p, 78, 0) != NULL);
    say_e("a file that waits", CreateIoCompletionPort(c, p, 79, 0) != NULL);
    say_e("no port", CreateIoCompletionPort(s, (HANDLE)16, 78, 0) != NULL);
    ReadFile(s, b, 10, NULL, &o);
    WriteFile(c, "abc", 3, &n, NULL);
    int ok = GetQueuedCompletionStatus(p, &n, &key, &back, 5000);
    say("%d %lu %lu %d %s", ok, n, (DWORD)key, back == &o, b);
    WriteFile(c, "de", 2, &n, NULL);
    ok = ReadFile(s, b, 10, &n, &o);
    say("at once: %d %lu", ok, n);
    ok = GetQueuedCompletionStatus(p, &n, &key, &back, 5000);
    say("and in the port: %d %lu", ok, n);
    // the lowest bit of hEvent keeps the completion out of the port
    o.hEvent = (HANDLE)((ULONG_PTR)CreateEventA(NULL, TRUE, FALSE, NULL) | 1);
    WriteFile(c, "f", 1, &n, NULL);
    ReadFile(s, b, 10, NULL, &o);
    say_e("quietly", GetQueuedCompletionStatus(p, &n, &key, &back, 10));
    ReadFile(s, b, 10, NULL, &later);
    CloseHandle(c);
    ok = GetQueuedCompletionStatus(p, &n, &key, &back, 5000);
    say("he is gone: %d, error %lu, %d", ok, GetLastError(), back != NULL);
    CloseHandle(s);
    CloseHandle(p);
}
T(PostQueuedCompletionStatus) {
    DWORD n = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *back = NULL;
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    say("%d %d", PostQueuedCompletionStatus(p, 5, 6, (OVERLAPPED *)7), PostQueuedCompletionStatus(p, 8, 9, NULL));
    int ok = GetQueuedCompletionStatus(p, &n, &key, &back, 0);
    say("%d %lu %lu %p", ok, n, (DWORD)key, back);
    ok = GetQueuedCompletionStatus(p, &n, &key, &back, 0);
    say("%d %lu %lu %d", ok, n, (DWORD)key, back == NULL);
    CloseHandle(p);
    say_e("no port", PostQueuedCompletionStatus(NULL, 0, 0, NULL));
}
static DWORD WINAPI takes(void *p) {
    DWORD n, all = 0;
    ULONG_PTR key;
    OVERLAPPED *o;
    while (GetQueuedCompletionStatus(p, &n, &key, &o, INFINITE)) all += n;
    return GetLastError() * 1000 + all;
}
T(GetQueuedCompletionStatus) {
    DWORD n = 3, code = 0;
    ULONG_PTR key = 4;
    OVERLAPPED *back = (void *)5;
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    say_e("nothing there", GetQueuedCompletionStatus(p, &n, &key, &back, 10));
    say("%lu %lu %d", n, (DWORD)key, back == NULL);
    HANDLE t = CreateThread(NULL, 0, takes, p, 0, NULL);
    for (int i = 1; i <= 10; i++) PostQueuedCompletionStatus(p, i, 0, NULL);
    Sleep(100);
    CloseHandle(p);
    say("%lu", WaitForSingleObject(t, 5000));
    GetExitCodeThread(t, &code);
    say("port closed: %lu", code);
    CloseHandle(t);
    say_e("none", GetQueuedCompletionStatus(NULL, &n, &key, &back, 0));
}
T(GetQueuedCompletionStatusEx) {
    OVERLAPPED_ENTRY e[4] = {0};
    ULONG n = 0;
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    for (int i = 1; i <= 6; i++) PostQueuedCompletionStatus(p, i, i * 10, NULL);
    int ok = GetQueuedCompletionStatusEx(p, e, 4, &n, 0, FALSE);
    say("%d %lu, %lu %lu, %lu %lu", ok, n, e[0].dwNumberOfBytesTransferred, (DWORD)e[0].lpCompletionKey, e[3].dwNumberOfBytesTransferred, (DWORD)e[3].lpCompletionKey);
    ok = GetQueuedCompletionStatusEx(p, e, 4, &n, 0, FALSE);
    say("%d %lu", ok, n);
    say_e("empty", GetQueuedCompletionStatusEx(p, e, 4, &n, 10, FALSE));
    say_e("no room", GetQueuedCompletionStatusEx(p, e, 0, &n, 10, FALSE));
    CloseHandle(p);
}
