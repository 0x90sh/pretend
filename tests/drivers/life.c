/* Threads, waits, timers, DPCs, APCs, work items and IRQL. Every line checks something the
   documentation promises. */
#include <ntifs.h>

#define TAG 'efiL'
#define SAY(...) DbgPrint(__VA_ARGS__)

NTKERNELAPI VOID KeInitializeApc(PRKAPC a, PRKTHREAD t, int env, PVOID kernel, PVOID rundown, PVOID normal, KPROCESSOR_MODE mode, PVOID ctx);
NTKERNELAPI BOOLEAN KeInsertQueueApc(PRKAPC a, PVOID x, PVOID y, KPRIORITY boost);

static KEVENT Go, Done, Hit;
static KTIMER Timer;
static KDPC Dpc, Often;
static LONG Ticks, Count;
static KMUTEX Mutex;
static KSEMAPHORE Sem;
static FAST_MUTEX Fast;
static ERESOURCE Res;
static PDEVICE_OBJECT Device;

static LARGE_INTEGER Ms(LONG n)
{
    LARGE_INTEGER t;
    t.QuadPart = -10000LL * n;
    return t;
}
static VOID Worker(PVOID ctx)
{
    LARGE_INTEGER t = Ms(20);
    int i;
    KeWaitForSingleObject(&Go, Executive, KernelMode, FALSE, NULL);
    SAY("worker %d runs, system thread %d, pid %d\n", (int)(ULONG_PTR)ctx, PsIsSystemThread(PsGetCurrentThread()), (int)(ULONG_PTR)PsGetCurrentProcessId());
    for (i = 0; i < 3; i++) {
        KeWaitForSingleObject(&Mutex, Executive, KernelMode, FALSE, NULL);
        Count++;
        KeDelayExecutionThread(KernelMode, FALSE, &t);
        KeReleaseMutex(&Mutex, FALSE);
    }
    KeReleaseSemaphore(&Sem, 0, 1, FALSE);
    PsTerminateSystemThread(STATUS_SUCCESS);
}
static VOID OnTimer(PKDPC d, PVOID ctx, PVOID a, PVOID b)
{
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(a);
    UNREFERENCED_PARAMETER(b);
    SAY("dpc irql %d ctx %d executing %d\n", KeGetCurrentIrql(), (int)(ULONG_PTR)ctx, KeIsExecutingDpc() != 0);
    KeSetEvent(&Hit, 0, FALSE);
}
static VOID OnTick(PKDPC d, PVOID ctx, PVOID a, PVOID b)
{
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(a);
    UNREFERENCED_PARAMETER(b);
    if (InterlockedIncrement(&Ticks) == 5) {
        KeCancelTimer(&Timer);
        KeSetEvent(&Hit, 0, FALSE);
    }
}
static VOID OnWork(PDEVICE_OBJECT d, PVOID ctx)
{
    SAY("work item irql %d device ok %d ctx %d\n", KeGetCurrentIrql(), d == Device, (int)(ULONG_PTR)ctx);
    KeSetEvent(&Hit, 0, FALSE);
}
static VOID ApcFirst(PKAPC a, PVOID *normal, PVOID *ctx, PVOID *x, PVOID *y)
{
    UNREFERENCED_PARAMETER(normal);
    SAY("apc irql %d ctx %d args %d %d\n", KeGetCurrentIrql(), (int)(ULONG_PTR)*ctx, (int)(ULONG_PTR)*x, (int)(ULONG_PTR)*y);
    ExFreePoolWithTag(a, TAG);
}
static VOID ApcNormal(PVOID ctx, PVOID x, PVOID y)
{
    UNREFERENCED_PARAMETER(x);
    UNREFERENCED_PARAMETER(y);
    SAY("apc normal irql %d ctx %d\n", KeGetCurrentIrql(), (int)(ULONG_PTR)ctx);
}
static void Threads(void)
{
    HANDLE h;
    PETHREAD t[2];
    PVOID all[2];
    LARGE_INTEGER z = Ms(0), ms = Ms(50), a, b;
    int i;
    NTSTATUS s;

    for (i = 0; i < 2; i++) {
        s = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, Worker, (PVOID)(ULONG_PTR)(i + 1));
        s = ObReferenceObjectByHandle(h, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&t[i], NULL);
        all[i] = t[i];
        ZwClose(h);
    }
    z.QuadPart = 0;
    SAY("not yet %x\n", KeWaitForSingleObject(t[0], Executive, KernelMode, FALSE, &z));
    KeQuerySystemTime(&a);
    SAY("timeout %x\n", KeWaitForSingleObject(&Done, Executive, KernelMode, FALSE, &ms));
    KeQuerySystemTime(&b);
    SAY("waited between 50 and 80 ms %d\n", b.QuadPart - a.QuadPart >= 500000 && b.QuadPart - a.QuadPart < 800000);
    KeSetEvent(&Go, 0, FALSE);
    s = KeWaitForMultipleObjects(2, all, WaitAll, Executive, KernelMode, FALSE, NULL, NULL);
    SAY("both over %x, count %d, semaphore %d\n", s, Count, KeReadStateSemaphore(&Sem));
    SAY("exit %x\n", PsGetThreadExitStatus(t[0]));
    ObDereferenceObject(t[0]);
    ObDereferenceObject(t[1]);
}
static void Timers(void)
{
    LARGE_INTEGER t = Ms(10);
    PIO_WORKITEM w;

    KeInitializeTimer(&Timer);
    KeInitializeDpc(&Dpc, OnTimer, (PVOID)7);
    SAY("timer was set %d\n", KeSetTimer(&Timer, t, &Dpc));
    KeWaitForSingleObject(&Hit, Executive, KernelMode, FALSE, NULL);
    SAY("timer state %d\n", KeReadStateTimer(&Timer));
    KeInitializeTimerEx(&Timer, SynchronizationTimer);
    KeInitializeDpc(&Often, OnTick, NULL);
    KeSetTimerEx(&Timer, t, 10, &Often);
    KeWaitForSingleObject(&Hit, Executive, KernelMode, FALSE, NULL);
    SAY("ticks %d\n", Ticks);
    KeInitializeDpc(&Dpc, OnTimer, (PVOID)8);
    KeInsertQueueDpc(&Dpc, NULL, NULL);
    KeFlushQueuedDpcs();
    SAY("dpc done %d\n", KeReadStateEvent(&Hit) != 0);
    KeClearEvent(&Hit);
    w = IoAllocateWorkItem(Device);
    IoQueueWorkItem(w, OnWork, DelayedWorkQueue, (PVOID)9);
    KeWaitForSingleObject(&Hit, Executive, KernelMode, FALSE, NULL);
    IoFreeWorkItem(w);
}
static void Priorities(void)
{
    KIRQL old, more;
    KSPIN_LOCK l;
    PKAPC a = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KAPC), TAG);

    KeInitializeSpinLock(&l);
    KeRaiseIrql(APC_LEVEL, &old);
    KeInitializeApc(a, KeGetCurrentThread(), 0, ApcFirst, NULL, ApcNormal, KernelMode, (PVOID)3);
    SAY("apc queued %d\n", KeInsertQueueApc(a, (PVOID)1, (PVOID)2, 0));
    SAY("still at %d\n", KeGetCurrentIrql());
    KeLowerIrql(old);
    SAY("apc is over\n");
    KeInitializeDpc(&Dpc, OnTimer, (PVOID)10);
    KeAcquireSpinLock(&l, &more);
    KeInsertQueueDpc(&Dpc, NULL, NULL);
    SAY("dpc waits, irql %d\n", KeGetCurrentIrql());
    KeReleaseSpinLock(&l, more);
    SAY("dpc is over, irql %d\n", KeGetCurrentIrql());
}
static void Locks(void)
{
    ExAcquireFastMutex(&Fast);
    SAY("fast mutex irql %d, again %d\n", KeGetCurrentIrql(), ExTryToAcquireFastMutex(&Fast));
    ExReleaseFastMutex(&Fast);
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&Res, TRUE);
    SAY("resource mine %d shared %d\n", ExIsResourceAcquiredExclusiveLite(&Res), ExAcquireResourceSharedLite(&Res, FALSE));
    ExReleaseResourceLite(&Res);
    ExReleaseResourceLite(&Res);
    SAY("resource free %d\n", !ExIsResourceAcquiredExclusiveLite(&Res));
    KeLeaveCriticalRegion();
}
static KQUEUE Queue;
static LIST_ENTRY Items[3];
static LONG Seconds;
static VOID Feeds(PVOID x)
{
    LARGE_INTEGER t;
    UNREFERENCED_PARAMETER(x);
    t.QuadPart = -200000;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
    KeInsertQueue(&Queue, &Items[2]);
    PsTerminateSystemThread(0);
}
static VOID Second(PDEVICE_OBJECT d, PVOID context)
{
    if (d == Device && context == (PVOID)11 && InterlockedIncrement(&Seconds) == 2)
        KeSetEvent(&Hit, 0, FALSE);
}
static VOID Queues(VOID)
{
    LARGE_INTEGER t;
    HANDLE h;
    PLIST_ENTRY e;
    KeInitializeQueue(&Queue, 0);
    DbgPrint("queue had %d\n", KeInsertQueue(&Queue, &Items[0]));
    DbgPrint("then %d\n", KeInsertHeadQueue(&Queue, &Items[1]));
    e = KeRemoveQueue(&Queue, KernelMode, NULL);
    DbgPrint("first %d\n", (int)(e - Items));
    e = KeRemoveQueue(&Queue, KernelMode, NULL);
    DbgPrint("second %d\n", (int)(e - Items));
    t.QuadPart = -100000;
    DbgPrint("empty %x\n", (int)(LONG_PTR)KeRemoveQueue(&Queue, KernelMode, &t));
    if (NT_SUCCESS(PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, Feeds, NULL)))
        ZwClose(h);
    e = KeRemoveQueue(&Queue, KernelMode, NULL);
    DbgPrint("from a thread %d, left %d\n", (int)(e - Items), KeRundownQueue(&Queue) != NULL);
    KeClearEvent(&Hit);
    DbgPrint("timer of the device %x\n", IoInitializeTimer(Device, Second, (PVOID)11));
    IoStartTimer(Device);
    t.QuadPart = -50000000;
    DbgPrint("ticked %x\n", KeWaitForSingleObject(&Hit, Executive, KernelMode, FALSE, &t));
    IoStopTimer(Device);
    DbgPrint("%d times\n", Seconds);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    ExDeleteResourceLite(&Res);
    IoDeleteDevice(o->DeviceObject);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    NTSTATUS s;
    UNREFERENCED_PARAMETER(path);
    o->DriverUnload = Unload;
    s = IoCreateDevice(o, 0, NULL, FILE_DEVICE_UNKNOWN, 0, FALSE, &Device);
    if (!NT_SUCCESS(s))
        return s;
    KeInitializeEvent(&Go, NotificationEvent, FALSE);
    KeInitializeEvent(&Done, NotificationEvent, FALSE);
    KeInitializeEvent(&Hit, SynchronizationEvent, FALSE);
    KeInitializeMutex(&Mutex, 0);
    KeInitializeSemaphore(&Sem, 0, 10);
    ExInitializeFastMutex(&Fast);
    ExInitializeResourceLite(&Res);
    Threads();
    Timers();
    Priorities();
    Locks();
    Queues();
    return STATUS_SUCCESS;
}
