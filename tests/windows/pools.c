#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <windows.h>
#pragma comment(lib, "ntdll")

typedef LONG NTSTATUS;
NTSTATUS NTAPI NtCreateIoCompletion(HANDLE *, ULONG, void *, ULONG);
NTSTATUS NTAPI NtCreateWorkerFactory(HANDLE *, ULONG, void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
NTSTATUS NTAPI NtSetInformationWorkerFactory(HANDLE, ULONG, void *, ULONG);
NTSTATUS NTAPI NtShutdownWorkerFactory(HANDLE, volatile LONG *);
NTSTATUS NTAPI NtWorkerFactoryWorkerReady(HANDLE);

static HANDLE factory, came, go;
static volatile LONG say, done;

static DWORD WINAPI worker(void *x) {
    if (InterlockedDecrement(&say) >= 0) NtWorkerFactoryWorkerReady(factory);
    ReleaseSemaphore(came, 1, NULL);
    WaitForSingleObject(go, INFINITE);
    ReleaseSemaphore(came, 1, NULL);
    ExitThread(0);
}
static void count(int threads, int ready) {
    HANDLE port;
    ULONG n = threads;
    volatile LONG users = 1000;
    say = ready;
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    NtCreateIoCompletion(&port, IO_COMPLETION_ALL_ACCESS, NULL, 0);
    NtCreateWorkerFactory(&factory, 0xf00ff, NULL, port, GetCurrentProcess(), worker, NULL, 10, 0, 0);
    NtSetInformationWorkerFactory(factory, 4, &n, sizeof n);
    int here = ready < threads ? ready + 1 : threads;
    for (int i = 0; i < here; i++) WaitForSingleObject(came, INFINITE);
    NTSTATUS s = NtShutdownWorkerFactory(factory, &users);
    printf("%d threads, %d ready: %lx, %ld users", threads, ready, s, users);
    s = NtShutdownWorkerFactory(factory, &users);
    printf(", again %lx, %ld users\n", s, users);
    SetEvent(go);
    for (int i = 0; i < threads; i++) WaitForSingleObject(came, i < here ? INFINITE : 100);
}

static void CALLBACK work(PTP_CALLBACK_INSTANCE i, void *x, PTP_WORK w) {
    InterlockedIncrement(&done);
}

int main(void) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    came = CreateSemaphoreA(NULL, 0, 100, NULL);
    count(0, 0);
    count(1, 0);
    count(1, 1);
    count(3, 3);
    int good = 1;
    for (int i = 0; i < 60; i++) {
        PTP_POOL p = CreateThreadpool(NULL);
        SetThreadpoolThreadMaximum(p, 128);
        SetThreadpoolThreadMinimum(p, i % 4);
        void *before[8];
        if (i % 3 == 1) SwitchToThread();
        CloseThreadpool(p);
        for (int k = 0; k < 8; k++) before[k] = malloc(0x1a0);
        for (int k = 0; k < 8; k++) free(before[k]);
        good &= HeapValidate(GetProcessHeap(), 0, NULL);
    }
    printf("heap %d\n", good);
    for (int i = 0; i < 20; i++) {
        TP_CALLBACK_ENVIRON e;
        PTP_POOL p = CreateThreadpool(NULL);
        InitializeThreadpoolEnvironment(&e);
        SetThreadpoolCallbackPool(&e, p);
        SetThreadpoolThreadMinimum(p, 2);
        PTP_WORK w = CreateThreadpoolWork(work, NULL, &e);
        for (int k = 0; k < 5; k++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpool(p);
        CloseThreadpoolWork(w);
    }
    printf("work %ld, heap %d\n", done, HeapValidate(GetProcessHeap(), 0, NULL));
    return 0;
}
