/* A plug and play driver: AddDevice, start, an interface, pending and canceled requests, a queue,
   direct and neither buffers, and removal. */
#include <initguid.h>
#include <ntddk.h>

NTKERNELAPI PDEVICE_OBJECT IoGetAttachedDevice(PDEVICE_OBJECT d);

DEFINE_GUID(PdClass, 0x5f3c7a11, 0x1b2c, 0x4d5e, 0x8f, 0x90, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6);

typedef struct {
    PDEVICE_OBJECT Below;
    UNICODE_STRING Link;
    IO_REMOVE_LOCK Lock;
    LIST_ENTRY Waiting;
    KSPIN_LOCK Spin;
    IO_CSQ Queue;
    BOOLEAN Started;
} MORE;

#define DIRECT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define NEITHER CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_NEITHER, FILE_ANY_ACCESS)
#define WAITS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define WAKES CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

static VOID Insert(PIO_CSQ q, PIRP irp) { InsertTailList(&CONTAINING_RECORD(q, MORE, Queue)->Waiting, &irp->Tail.Overlay.ListEntry); }
static VOID Remove(PIO_CSQ q, PIRP irp) { UNREFERENCED_PARAMETER(q); RemoveEntryList(&irp->Tail.Overlay.ListEntry); }
static PIRP Peek(PIO_CSQ q, PIRP irp, PVOID x)
{
    MORE *m = CONTAINING_RECORD(q, MORE, Queue);
    PLIST_ENTRY n = irp ? irp->Tail.Overlay.ListEntry.Flink : m->Waiting.Flink;
    UNREFERENCED_PARAMETER(x);
    return n == &m->Waiting ? NULL : CONTAINING_RECORD(n, IRP, Tail.Overlay.ListEntry);
}
static VOID Take(PIO_CSQ q, PKIRQL i) { KeAcquireSpinLock(&CONTAINING_RECORD(q, MORE, Queue)->Spin, i); }
static VOID Give(PIO_CSQ q, KIRQL i) { KeReleaseSpinLock(&CONTAINING_RECORD(q, MORE, Queue)->Spin, i); }
static VOID Canceled(PIO_CSQ q, PIRP irp)
{
    UNREFERENCED_PARAMETER(q);
    DbgPrint("a waiting request is canceled, irql %d\n", KeGetCurrentIrql());
    irp->IoStatus.Status = STATUS_CANCELLED;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
}
static NTSTATUS Done(PIRP irp, NTSTATUS s, ULONG_PTR n)
{
    irp->IoStatus.Status = s;
    irp->IoStatus.Information = n;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return s;
}
static NTSTATUS Fine(PDEVICE_OBJECT d, PIRP irp)
{
    UNREFERENCED_PARAMETER(d);
    return Done(irp, STATUS_SUCCESS, 0);
}
static NTSTATUS Control(PDEVICE_OBJECT d, PIRP irp)
{
    MORE *m = d->DeviceExtension;
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(irp);
    ULONG in = s->Parameters.DeviceIoControl.InputBufferLength, out = s->Parameters.DeviceIoControl.OutputBufferLength, i;
    PUCHAR b;
    PIRP w;

    switch (s->Parameters.DeviceIoControl.IoControlCode) {
    case DIRECT:
        b = irp->MdlAddress ? MmGetSystemAddressForMdlSafe(irp->MdlAddress, NormalPagePriority | MdlMappingNoExecute) : NULL;
        DbgPrint("direct: in %d out %d, mdl %d, bytes %d\n", in, out, irp->MdlAddress != NULL, irp->MdlAddress ? MmGetMdlByteCount(irp->MdlAddress) : 0);
        if (!b || out < in)
            return Done(irp, STATUS_BUFFER_TOO_SMALL, 0);
        for (i = 0; i < in; i++)
            b[i] = ((PUCHAR)irp->AssociatedIrp.SystemBuffer)[in - 1 - i];
        return Done(irp, STATUS_SUCCESS, in);
    case NEITHER:
        __try {
            ProbeForRead(s->Parameters.DeviceIoControl.Type3InputBuffer, in, 1);
            ProbeForWrite(irp->UserBuffer, out, 1);
            for (i = 0; i < in && i < out; i++)
                ((PUCHAR)irp->UserBuffer)[i] = ((PUCHAR)s->Parameters.DeviceIoControl.Type3InputBuffer)[i] + 1;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return Done(irp, GetExceptionCode(), 0);
        }
        return Done(irp, STATUS_SUCCESS, i);
    case WAITS:
        IoCsqInsertIrp(&m->Queue, irp, NULL);
        return STATUS_PENDING;
    case WAKES:
        w = IoCsqRemoveNextIrp(&m->Queue, NULL);
        if (w)
            Done(w, STATUS_SUCCESS, 0);
        return Done(irp, w ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES, 0);
    }
    return Done(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}
static NTSTATUS Pnp(PDEVICE_OBJECT d, PIRP irp)
{
    MORE *m = d->DeviceExtension;
    UCHAR kind = IoGetCurrentIrpStackLocation(irp)->MinorFunction;
    NTSTATUS s = IoAcquireRemoveLock(&m->Lock, irp);

    if (!NT_SUCCESS(s))
        return Done(irp, s, 0);
    if (kind == IRP_MN_START_DEVICE) {
        if (IoForwardIrpSynchronously(m->Below, irp))
            s = irp->IoStatus.Status;
        if (NT_SUCCESS(s))
            s = IoSetDeviceInterfaceState(&m->Link, TRUE);
        m->Started = NT_SUCCESS(s);
        DbgPrint("start %x, below said %x\n", s, irp->IoStatus.Status);
        IoReleaseRemoveLock(&m->Lock, irp);
        return Done(irp, s, 0);
    }
    if (kind == IRP_MN_REMOVE_DEVICE) {
        DbgPrint("remove, interface off %x\n", IoSetDeviceInterfaceState(&m->Link, FALSE));
        irp->IoStatus.Status = STATUS_SUCCESS;
        IoSkipCurrentIrpStackLocation(irp);
        s = IoCallDriver(m->Below, irp);
        IoReleaseRemoveLockAndWait(&m->Lock, irp);
        RtlFreeUnicodeString(&m->Link);
        IoDetachDevice(m->Below);
        IoDeleteDevice(d);
        return s;
    }
    IoSkipCurrentIrpStackLocation(irp);
    s = IoCallDriver(m->Below, irp);
    IoReleaseRemoveLock(&m->Lock, irp);
    return s;
}
static NTSTATUS Power(PDEVICE_OBJECT d, PIRP irp)
{
    IoSkipCurrentIrpStackLocation(irp);
    return IoCallDriver(((MORE *)d->DeviceExtension)->Below, irp);
}
static NTSTATUS Add(PDRIVER_OBJECT o, PDEVICE_OBJECT pdo)
{
    PDEVICE_OBJECT d;
    MORE *m;
    WCHAR id[64];
    ULONG n = 0;
    HANDLE key;
    NTSTATUS s = IoCreateDevice(o, sizeof(MORE), NULL, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &d);
    if (!NT_SUCCESS(s))
        return s;
    m = d->DeviceExtension;
    IoInitializeRemoveLock(&m->Lock, 'kroW', 0, 0);
    InitializeListHead(&m->Waiting);
    KeInitializeSpinLock(&m->Spin);
    IoCsqInitialize(&m->Queue, Insert, Remove, Peek, Take, Give, Canceled);
    s = IoGetDeviceProperty(pdo, DevicePropertyHardwareID, sizeof(id), id, &n);
    DbgPrint("hardware id %x %ws, %d bytes\n", s, id, n);
    s = IoOpenDeviceRegistryKey(pdo, PLUGPLAY_REGKEY_DEVICE, KEY_READ, &key);
    DbgPrint("key of the device %x\n", s);
    if (NT_SUCCESS(s))
        ZwClose(key);
    s = IoRegisterDeviceInterface(pdo, &PdClass, NULL, &m->Link);
    DbgPrint("interface %x %wZ\n", s, &m->Link);
    m->Below = IoAttachDeviceToDeviceStack(d, pdo);
    DbgPrint("stack %d, below is the bus %d, top is ours %d\n", d->StackSize, m->Below == pdo, IoGetAttachedDevice(pdo) == d);
    d->Flags |= DO_BUFFERED_IO | DO_POWER_PAGABLE;
    d->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
static VOID Unload(PDRIVER_OBJECT o)
{
    DbgPrint("unload, devices left %d\n", o->DeviceObject != NULL);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNREFERENCED_PARAMETER(path);
    o->DriverExtension->AddDevice = Add;
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLOSE] = o->MajorFunction[IRP_MJ_CLEANUP] = Fine;
    o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    o->MajorFunction[IRP_MJ_PNP] = Pnp;
    o->MajorFunction[IRP_MJ_POWER] = Power;
    o->DriverUnload = Unload;
    return STATUS_SUCCESS;
}
