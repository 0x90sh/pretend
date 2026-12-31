/* A driver whose two functions elsewhere.py takes away. Both are asked with requests, and what they
   answer has 4 bytes. */
#include <ntddk.h>
#include "../programs/elsewhere.c"

static UNICODE_STRING Link = RTL_CONSTANT_STRING(L"\\DosDevices\\PdMoved");

static unsigned Triple(unsigned x) { return x * 3; }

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
    ULONG n = s->Parameters.DeviceIoControl.InputBufferLength;
    PULONG b = irp->AssociatedIrp.SystemBuffer;
    UNREFERENCED_PARAMETER(d);
    if (s->Parameters.DeviceIoControl.OutputBufferLength < 4 || n < 4)
        return Done(irp, STATUS_BUFFER_TOO_SMALL, 0);
    if (s->Parameters.DeviceIoControl.IoControlCode == CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS))
        b[0] = first((PUCHAR)b, n);
    else
        b[0] = second((const unsigned *)b, n / 4, Triple);
    return Done(irp, STATUS_SUCCESS, 4);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    IoDeleteSymbolicLink(&Link);
    IoDeleteDevice(o->DeviceObject);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\PdMoved");
    PDEVICE_OBJECT d;
    NTSTATUS s = IoCreateDevice(o, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &d);
    UNREFERENCED_PARAMETER(path);
    if (!NT_SUCCESS(s))
        return s;
    IoCreateSymbolicLink(&Link, &name);
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLOSE] = Open;
    o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    o->DriverUnload = Unload;
    return STATUS_SUCCESS;
}
