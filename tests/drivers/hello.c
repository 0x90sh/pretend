#include <ntddk.h>

static UNICODE_STRING Link = RTL_CONSTANT_STRING(L"\\DosDevices\\PdHello");

static NTSTATUS Done(PIRP irp, NTSTATUS s, ULONG_PTR n)
{
    irp->IoStatus.Status = s;
    irp->IoStatus.Information = n;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return s;
}
static NTSTATUS Open(PDEVICE_OBJECT d, PIRP irp)
{
    UNREFERENCED_PARAMETER(d);
    return Done(irp, STATUS_SUCCESS, 0);
}
static NTSTATUS Control(PDEVICE_OBJECT d, PIRP irp)
{
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(irp);
    ULONG n = s->Parameters.DeviceIoControl.InputBufferLength, i;
    PUCHAR b = irp->AssociatedIrp.SystemBuffer;
    UNREFERENCED_PARAMETER(d);
    if (s->Parameters.DeviceIoControl.IoControlCode != CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS))
        return Done(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    if (n > s->Parameters.DeviceIoControl.OutputBufferLength)
        return Done(irp, STATUS_BUFFER_TOO_SMALL, 0);
    for (i = 0; i < n; i++)
        b[i] ^= 0x5a;
    return Done(irp, STATUS_SUCCESS, n);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    IoDeleteSymbolicLink(&Link);
    IoDeleteDevice(o->DeviceObject);
    DbgPrint("hello is gone\n");
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNICODE_STRING name;
    PDEVICE_OBJECT d;
    NTSTATUS s;
    PVOID p;
    LARGE_INTEGER t;

    RtlInitUnicodeString(&name, L"\\Device\\PdHello");
    DbgPrint("hello from %wZ, pid %d, irql %d\n", path, (int)(ULONG_PTR)PsGetCurrentProcessId(), KeGetCurrentIrql());
    p = ExAllocatePool2(POOL_FLAG_NON_PAGED, 100, 'lleH');
    if (!p)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlFillMemory(p, 100, 0xcc);
    ExFreePoolWithTag(p, 'lleH');
    KeQuerySystemTime(&t);
    s = IoCreateDevice(o, 32, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &d);
    if (!NT_SUCCESS(s))
        return s;
    s = IoCreateSymbolicLink(&Link, &name);
    if (!NT_SUCCESS(s)) {
        IoDeleteDevice(d);
        return s;
    }
    o->MajorFunction[IRP_MJ_CREATE] = Open;
    o->MajorFunction[IRP_MJ_CLOSE] = Open;
    o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    o->DriverUnload = Unload;
    return STATUS_SUCCESS;
}
