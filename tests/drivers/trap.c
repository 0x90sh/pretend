/* One request for each kind of fault. The first group is handled, every other one crashes the system
   with its documented bug check code. */
#include <ntifs.h>

#define CODE(n) CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900 + (n), METHOD_BUFFERED, FILE_ANY_ACCESS)

static UNICODE_STRING Link = RTL_CONSTANT_STRING(L"\\DosDevices\\PdTrap");
static KSPIN_LOCK Lock;
static KEVENT Never;
static volatile LONG Zero;
static HANDLE Own;
NTKERNELAPI BOOLEAN KeIsAttachedProcess(VOID);
NTKERNELAPI PUCHAR PsGetProcessImageFileName(PEPROCESS p);
static PVOID volatile Bad;

static KDPC Dpc;

static VOID Work(PDEVICE_OBJECT d, PVOID c)
{
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(c);
    *(volatile LONG *)Bad = 1;
}
static VOID OnDpc(PKDPC d, PVOID c, PVOID a, PVOID b)
{
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(c);
    UNREFERENCED_PARAMETER(a);
    UNREFERENCED_PARAMETER(b);
    Zero = 5 / Zero;
}
static ULONG Filter(PEXCEPTION_POINTERS p, PEXCEPTION_RECORD out)
{
    *out = *p->ExceptionRecord;
    return EXCEPTION_EXECUTE_HANDLER;
}
/* a handle made in the system process without OBJ_KERNEL_HANDLE, only valid there */
static VOID Attached(VOID)
{
    KAPC_STATE a;
    PEPROCESS p;
    HANDLE h = NULL;
    ULONG pid, build;
    NTSTATUS here = ZwSetEvent(Own, NULL), there;
    KeStackAttachProcess(PsInitialSystemProcess, &a);
    there = ZwSetEvent(Own, NULL);
    KeUnstackDetachProcess(&a);
    DbgPrint("handle of the system process: in the program %d, attached %x\n", NT_SUCCESS(here), there);
    for (pid = 400; pid < 4000; pid += 4) {
        if (!NT_SUCCESS(PsLookupProcessByProcessId(UlongToHandle(pid), &p)))
            continue;
        if (!strcmp((char *)PsGetProcessImageFileName(p), "csrss.exe")) {
            KeStackAttachProcess(p, &a);
            there = ZwCreateEvent(&h, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
            here = ZwSetEvent(h, NULL);
            ZwClose(h);
            build = *(volatile ULONG *)0x7ffe0260 == *(volatile ULONG *)0xfffff78000000260;
            KeUnstackDetachProcess(&a);
            DbgPrint("inside of csrss.exe: made %x, set %x, same build %d\n", there, here, build);
            pid = 4000;
        }
        ObDereferenceObject(p);
    }
}
static VOID Left(VOID)
{
    KAPC_STATE outer, inner;
    PEPROCESS home = PsGetCurrentProcess();
    KeStackAttachProcess(PsInitialSystemProcess, &outer);
    __try {
        KeStackAttachProcess(home, &inner);
        *(volatile LONG *)Bad = 1;
        KeUnstackDetachProcess(&inner);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    KeUnstackDetachProcess(&outer);
    __try {
        KeStackAttachProcess(PsInitialSystemProcess, &outer);
        KeStackAttachProcess(home, &inner);
        KeStackAttachProcess(PsInitialSystemProcess, &inner);
        KeUnstackDetachProcess(&outer);
        DbgPrint("back home %d, attached %d\n", PsGetCurrentProcess() == home, KeIsAttachedProcess());
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}
static VOID Caught(PIRP irp)
{
    EXCEPTION_RECORD r = { 0 };
    ULONG n = 0;
    PUCHAR user = irp->UserBuffer;
    Attached();
    Left();
    __try {
        *(volatile LONG *)Bad = 1;
    } __except (Filter(GetExceptionInformation(), &r)) {
        DbgPrint("write to 0: %x, params %d, kind %d, at %p\n", r.ExceptionCode, r.NumberParameters, (int)r.ExceptionInformation[0], (PVOID)r.ExceptionInformation[1]);
    }
    __try {
        n = 5 / Zero;
    } __except (Filter(GetExceptionInformation(), &r)) {
        DbgPrint("division: %x\n", r.ExceptionCode);
    }
    DbgPrint("result %d\n", n);
    __try {
        ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("raised: %x\n", GetExceptionCode());
    }
    __try {
        __try {
            ExRaiseAccessViolation();
        } __finally {
            DbgPrint("finally %d\n", AbnormalTermination());
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("outer: %x\n", GetExceptionCode());
    }
    __try {
        ProbeForRead((PVOID)0xffff800000000000, 8, 1);
        DbgPrint("probe let it through\n");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("probe kernel address: %x\n", GetExceptionCode());
    }
    __try {
        ProbeForWrite((PVOID)0x10003, 8, 4);
        DbgPrint("probe let it through\n");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("probe crooked address: %x\n", GetExceptionCode());
    }
    __try {
        ProbeForWrite(user, 16, 1);
        DbgPrint("probe of the program's memory is fine\n");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("probe of the program's memory: %x\n", GetExceptionCode());
    }
    DbgPrint("valid %d %d, irql %d\n", MmIsAddressValid(irp), MmIsAddressValid((PVOID)0xffffa00000000000), KeGetCurrentIrql());
}
static NTSTATUS Control(PDEVICE_OBJECT d, PIRP irp)
{
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(irp);
    LARGE_INTEGER t;
    PVOID p;
    KIRQL q;
    UNREFERENCED_PARAMETER(d);
    if (s->MajorFunction == IRP_MJ_DEVICE_CONTROL)
        switch (s->Parameters.DeviceIoControl.IoControlCode) {
        case CODE(0): Caught(irp); break;
        case CODE(1): *(volatile LONG *)Bad = 1; break;
        case CODE(2): *(volatile LONG *)0xffffa00000000000 = 1; break;
        case CODE(3): KeAcquireSpinLock(&Lock, &q); *(volatile LONG *)Bad = 1; break;
        case CODE(4): KeBugCheckEx(MANUALLY_INITIATED_CRASH, 1, 2, 3, 4);
        case CODE(5):
            p = ExAllocatePool2(POOL_FLAG_NON_PAGED, 64, 'paRT');
            ExFreePool(p);
            ExFreePool(p);
            break;
        case CODE(6):
            irp->IoStatus.Status = 0;
            IoCompleteRequest(irp, 0);
            break;
        case CODE(7):
            KeAcquireSpinLock(&Lock, &q);
            t.QuadPart = -10000000;
            KeWaitForSingleObject(&Never, Executive, KernelMode, FALSE, &t);
            break;
        case CODE(8): KeAcquireSpinLock(&Lock, &q); break;
        case CODE(9): __fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY);
        case CODE(11):
            IoQueueWorkItem(IoAllocateWorkItem(d), Work, DelayedWorkQueue, NULL);
            t.QuadPart = -10000000;
            KeWaitForSingleObject(&Never, Executive, KernelMode, FALSE, &t);
            break;
        case CODE(12):
            KeInitializeDpc(&Dpc, OnDpc, NULL);
            KeInsertQueueDpc(&Dpc, NULL, NULL);
            break;
        case CODE(10): KeLowerIrql(1); KeAcquireSpinLock(&Lock, &q); ExAcquireFastMutex((PFAST_MUTEX)&Never); break;
        }
    irp->IoStatus.Status = 0;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return 0;
}
static VOID Unload(PDRIVER_OBJECT o)
{
    IoDeleteSymbolicLink(&Link);
    IoDeleteDevice(o->DeviceObject);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\PdTrap");
    PDEVICE_OBJECT d;
    NTSTATUS s;
    UNREFERENCED_PARAMETER(path);
    KeInitializeSpinLock(&Lock);
    KeInitializeEvent(&Never, NotificationEvent, FALSE);
    ZwCreateEvent(&Own, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
    s = IoCreateDevice(o, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &d);
    if (!NT_SUCCESS(s))
        return s;
    IoCreateSymbolicLink(&Link, &name);
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLOSE] = o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    o->DriverUnload = Unload;
    return 0;
}
