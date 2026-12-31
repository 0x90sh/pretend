/* Input for `trace map` and `trace report`: some paths never run, one answer goes both ways, a small
   virtual machine jumps on its own data, and a callback and a request code are never used. */
#include <ntifs.h>
#include <intrin.h>

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG need);

static volatile LONG Seen;

static ULONG Machine(ULONG n)
{
    static const UCHAR code[] = { 1, 2, 3, 1, 1, 2, 3, 0 };
    ULONG a = 7, i, k;
    for (k = 0; k < n; k++)
        for (i = 0; code[i]; i++)
            switch (code[i]) {
            case 1: a += 3; break;
            case 2: a ^= 0x55; break;
            case 3: if (a > 0x10000000) a = 1; else a *= 3; break;
            }
    return a;
}
static VOID OnProcess(PEPROCESS p, HANDLE id, PPS_CREATE_NOTIFY_INFO info)
{
    UNREFERENCED_PARAMETER(p); UNREFERENCED_PARAMETER(id); UNREFERENCED_PARAMETER(info);
    InterlockedIncrement(&Seen);
}
static NTSTATUS Done(PIRP irp, NTSTATUS s)
{
    irp->IoStatus.Status = s;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return s;
}
static NTSTATUS Open(PDEVICE_OBJECT d, PIRP irp) { UNREFERENCED_PARAMETER(d); return Done(irp, 0); }
static NTSTATUS Control(PDEVICE_OBJECT d, PIRP irp)
{
    ULONG c = IoGetCurrentIrpStackLocation(irp)->Parameters.DeviceIoControl.IoControlCode;
    UNREFERENCED_PARAMETER(d);
    if (c == 0x222400) { DbgPrint("one\n"); return Done(irp, 0); }
    if (c == 0x222404) { DbgPrint("two\n"); return Done(irp, 0); }
    return Done(irp, STATUS_INVALID_DEVICE_REQUEST);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    UNICODE_STRING l = RTL_CONSTANT_STRING(L"\\DosDevices\\PdShut");
    PsSetCreateProcessNotifyRoutineEx(OnProcess, TRUE);
    IoDeleteSymbolicLink(&l);
    IoDeleteDevice(o->DeviceObject);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNICODE_STRING n = RTL_CONSTANT_STRING(L"\\Device\\PdShut"), l = RTL_CONSTANT_STRING(L"\\DosDevices\\PdShut");
    UNICODE_STRING key = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\Software\\PdNobodyHasThis");
    OBJECT_ATTRIBUTES a;
    PDEVICE_OBJECT d;
    UCHAR debugger[2] = { 0, 0 };
    int r[4], i;
    HANDLE h;
    UNREFERENCED_PARAMETER(path);
    if (NT_SUCCESS(ZwQuerySystemInformation(0x23, debugger, 2, NULL)) && debugger[0])
        DbgPrint("a debugger\n");
    __cpuid(r, 0x40000000);
    if (r[1] == 0x7263694d)
        DbgPrint("a hypervisor\n");
    for (i = 0; i < 5; i++) {
        __cpuidex(r, 4, i);
        if (r[0] & 0x1f) DbgPrint("cache %d\n", i);
    }
    InitializeObjectAttributes(&a, &key, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&h, KEY_READ, &a))) {
        DbgPrint("a key\n");
        ZwClose(h);
    }
    DbgPrint("machine %x\n", Machine(200));
    if (!NT_SUCCESS(IoCreateDevice(o, 0, &n, FILE_DEVICE_UNKNOWN, 0, FALSE, &d)))
        return STATUS_UNSUCCESSFUL;
    IoCreateSymbolicLink(&l, &n);
    PsSetCreateProcessNotifyRoutineEx(OnProcess, FALSE);
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLOSE] = Open;
    o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    o->DriverUnload = Unload;
    return 0;
}
