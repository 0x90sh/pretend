/* Edge cases: sizes at a limit, callback arguments, physical memory, driver objects and the registry.
   Expected behavior comes from the WDK, the PCI Local Bus Specification and the Intel SDM (volume 3,
   4.5). */
#include <ntifs.h>
#include <ntddk.h>
#include <ntstrsafe.h>
#include <intrin.h>
#include <ntimage.h>

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG need);
NTSYSAPI PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID base);
NTKERNELAPI NTSTATUS KdSystemDebugControl(ULONG c, PVOID in, ULONG n, PVOID out, ULONG m, PULONG got, KPROCESSOR_MODE mode);
NTKERNELAPI VOID KeGenericCallDpc(PKDEFERRED_ROUTINE r, PVOID c);
NTKERNELAPI VOID KeSignalCallDpcDone(PVOID a);
NTKERNELAPI LOGICAL KeSignalCallDpcSynchronize(PVOID a);
NTKERNELAPI NTSTATUS NTAPI ObCreateObjectType(PUNICODE_STRING name, PVOID init, PSECURITY_DESCRIPTOR sd, POBJECT_TYPE *type);
NTKERNELAPI NTSTATUS NTAPI ObCreateObject(KPROCESSOR_MODE probe, POBJECT_TYPE type, POBJECT_ATTRIBUTES a, KPROCESSOR_MODE mode, PVOID ctx, ULONG size, ULONG paged,
                                          ULONG nonpaged, PVOID *o);
NTSYSAPI PVOID NTAPI RtlPcToFileHeader(PVOID pc, PVOID *base);

static KEVENT Event;
static volatile LONG Count[4];
static PVOID Seen[2];

static VOID Pools(VOID)
{
    SIZE_T n;
    int good = 0;
    for (n = 4000; n < 4200; n += 8) {
        PVOID p = ExAllocatePool2(POOL_FLAG_NON_PAGED, n, 'egdE'), q = ExAllocatePool2(POOL_FLAG_PAGED, n, 'egdE');
        if (p && q) {
            RtlFillMemory(p, n, 0xaa);
            good += ((PUCHAR)p)[n - 1] == 0xaa && ((PUCHAR)q)[n - 1] == 0;
        }
        if (p)
            ExFreePoolWithTag(p, 'egdE');
        if (q)
            ExFreePoolWithTag(q, 'egdE');
    }
    DbgPrint("pool %d of 25\n", good);
}
static VOID Tick(PEX_TIMER t, PVOID c)
{
    Seen[0] = t;
    Seen[1] = c;
    KeSetEvent(&Event, 0, FALSE);
}
static VOID Timers(VOID)
{
    PEX_TIMER t = ExAllocateTimer(Tick, (PVOID)0x1234, 0);
    LARGE_INTEGER w;
    w.QuadPart = -10000000;
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    ExSetTimer(t, -10000, 0, NULL);
    DbgPrint("timer %x", KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, &w));
    DbgPrint(", itself %d, context %p\n", Seen[0] == t, Seen[1]);
    ExDeleteTimer(t, TRUE, TRUE, NULL);
}
DRIVER_INITIALIZE DriverEntry;
static int Traced;
static int Trace(void)
{
    PVOID f[32], base;
    int i, n = RtlCaptureStackBackTrace(0, 32, f, NULL);
    for (i = 0; i < n; i++)
        if (!RtlPcToFileHeader(f[i], &base))
            return 1;
    return n > 1 ? 2 : 0;
}
#pragma optimize("", off)
static VOID Deep(PVOID c)
{
    volatile UCHAR b[0x8000];
    ULONG_PTR low, high;
    int i;
    for (i = 0; i < sizeof b; i += 256)
        b[i] = (UCHAR)i;
    IoGetStackLimits(&low, &high);
    *(int *)c = (ULONG_PTR)b >= low && (ULONG_PTR)b < high && high - low <= 0x12000 && b[0x7f00] == 0;
    Traced = Trace();
}
#pragma optimize("", on)
static KDPC Dpc;
static ULONG Caught;
static VOID OnDpc(PKDPC d, PVOID c, PVOID a, PVOID b)
{
    ULONG_PTR low, high;
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(a);
    UNREFERENCED_PARAMETER(b);
    IoGetStackLimits(&low, &high);
    *(int *)c = (ULONG_PTR)&low >= low && (ULONG_PTR)&low < high && high - low <= 0x6000 && IoGetRemainingStackSize() < high - low;
    Traced = Trace();
    __try {
        ExRaiseStatus(STATUS_DATA_ERROR);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Caught = GetExceptionCode();
    }
    KeSetEvent(&Event, 0, FALSE);
}
static VOID Above(const char *what)
{
    ULONG_PTR low, high, here = (ULONG_PTR)_AddressOfReturnAddress();
    PVOID f[16], base, own;
    USHORT n = RtlCaptureStackBackTrace(1, 16, f, NULL), i, nt = 0;
    IoGetStackLimits(&low, &high);
    RtlPcToFileHeader((PVOID)KeBugCheckEx, &own);
    for (i = 0; i < n; i++)
        nt += RtlPcToFileHeader(f[i], &base) == own;
    DbgPrint("%s: room above %d, functions of the kernel %d\n", what, high - here >= 0x600, nt);
}
static VOID Stack(VOID)
{
    int good = 0;
    NTSTATUS s = KeExpandKernelStackAndCallout(Deep, &good, 0x10000);
    DbgPrint("large stack %x, right %d, way back %d", s, good, Traced);
    DbgPrint(", too large %x\n", KeExpandKernelStackAndCallout(Deep, &good, 0x100000));
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    KeInitializeDpc(&Dpc, OnDpc, &good);
    KeInsertQueueDpc(&Dpc, NULL, NULL);
    KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
    DbgPrint("in a DPC: limits right %d, way back %d, exception %x\n", good, Traced, Caught);
}
static VOID Each(PKDPC d, PVOID c, PVOID a, PVOID b)
{
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(c);
    if (KeSignalCallDpcSynchronize(b))
        InterlockedIncrement(&Count[0]);
    if (KeSignalCallDpcSynchronize(b))
        InterlockedIncrement(&Count[1]);
    InterlockedIncrement(&Count[2]);
    KeSignalCallDpcDone(a);
}
static VOID Added(PVOID c, PKE_PROCESSOR_CHANGE_NOTIFY_CONTEXT n, PNTSTATUS s)
{
    UNREFERENCED_PARAMETER(c);
    UNREFERENCED_PARAMETER(s);
    if (n->State == KeProcessorAddStartNotify || n->State == KeProcessorAddCompleteNotify)
        InterlockedIncrement(&Count[3]);
}
static VOID Bug(PVOID b, ULONG n)
{
    UNREFERENCED_PARAMETER(b);
    UNREFERENCED_PARAMETER(n);
}
static VOID Callbacks(VOID)
{
    static KBUGCHECK_CALLBACK_RECORD r;
    ULONG n = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    UNICODE_STRING no = RTL_CONSTANT_STRING(L"\\Callback\\EdgesNobody"), yes = RTL_CONSTANT_STRING(L"\\Callback\\PowerState");
    OBJECT_ATTRIBUTES a;
    PCALLBACK_OBJECT o = NULL;
    PVOID h;
    BOOLEAN one, two;
    KeGenericCallDpc(Each, NULL);
    DbgPrint("each processor %d, one is first %d %d\n", Count[2] == (LONG)n, Count[0], Count[1]);
    h = KeRegisterProcessorChangeCallback(Added, NULL, KE_PROCESSOR_CHANGE_ADD_EXISTING);
    DbgPrint("processors told %d\n", h && Count[3] == (LONG)n * 2);
    KeDeregisterProcessorChangeCallback(h);
    InitializeObjectAttributes(&a, &no, OBJ_CASE_INSENSITIVE, NULL, NULL);
    DbgPrint("callback nobody made %x", ExCreateCallback(&o, &a, FALSE, TRUE));
    InitializeObjectAttributes(&a, &yes, OBJ_CASE_INSENSITIVE, NULL, NULL);
    DbgPrint(", of the system %x\n", ExCreateCallback(&o, &a, FALSE, TRUE));
    if (o)
        ObDereferenceObject(o);
    KeInitializeCallbackRecord(&r);
    one = KeRegisterBugCheckCallback(&r, Bug, NULL, 0, (PUCHAR) "edges");
    two = KeRegisterBugCheckCallback(&r, Bug, NULL, 0, (PUCHAR) "edges");
    DbgPrint("bugcheck callback %d, again %d, gone %d\n", one, two, KeDeregisterBugCheckCallback(&r));
}
static ULONG64 Physical(ULONG64 at)
{
    MM_COPY_ADDRESS a;
    ULONG64 v = 0;
    SIZE_T n = 0;
    a.PhysicalAddress.QuadPart = at;
    MmCopyMemory(&v, a, 8, MM_COPY_MEMORY_PHYSICAL, &n);
    return n == 8 ? v : ~0ull;
}
static ULONG64 Walk(ULONG64 cr3, ULONG64 va)
{
    ULONG64 e = cr3;
    int i;
    for (i = 39; i >= 12; i -= 9) {
        e = Physical((e & 0xffffffffff000) + (va >> i & 511) * 8);
        if (!(e & 1))
            return 0;
        if (i < 39 && e & 0x80 && i > 12)
            return (e & 0xfffffffffe000 & ~((1ull << i) - 1)) + (va & ((1ull << i) - 1));
    }
    return (e & 0xffffffffff000) + (va & 0xfff);
}
static VOID Memory(VOID)
{
    PHYSICAL_ADDRESS high, zero, page;
    PUCHAR p, q;
    PMDL l;
    KAPC_STATE s;
    ULONG64 cr3, own = __readcr3(), base, entries = 0;
    volatile ULONG64 *pte;
    int i, row = 1;
    zero.QuadPart = 0;
    high.QuadPart = 0xffffffff;
    p = MmAllocateContiguousMemory(0x5000, high);
    for (i = 0; p && i < 5; i++)
        row &= MmGetPhysicalAddress(p + i * 0x1000).QuadPart == MmGetPhysicalAddress(p).QuadPart + i * 0x1000;
    DbgPrint("below 4 GB %d, in one row %d\n", p && MmGetPhysicalAddress(p).HighPart == 0, row);
    if (p)
        MmFreeContiguousMemory(p);
    high.QuadPart = ~0ull;
    l = MmAllocatePagesForMdlEx(zero, high, zero, 0x2000, MmCached, 0);
    q = l ? MmMapLockedPagesSpecifyCache(l, KernelMode, MmCached, NULL, FALSE, NormalPagePriority) : NULL;
    if (q) {
        q[0x1004] = 0x5a;
        DbgPrint("pages of a list %d %d, their bytes %d\n", MmGetPhysicalAddress(q).QuadPart >> 12 == (LONGLONG)MmGetMdlPfnArray(l)[0],
                 MmGetPhysicalAddress(q + 0x1000).QuadPart >> 12 == (LONGLONG)MmGetMdlPfnArray(l)[1], (Physical(((ULONG64)MmGetMdlPfnArray(l)[1] << 12) + 4) & 0xff) == 0x5a);
        MmUnmapLockedPages(q, l);
    }
    if (l) {
        MmFreePagesFromMdl(l);
        ExFreePool(l);
    }
    KeStackAttachProcess(PsInitialSystemProcess, &s);
    cr3 = __readcr3();
    KeUnstackDetachProcess(&s);
    page = MmGetPhysicalAddress((PVOID)DbgPrint);
    DbgPrint("walk %d, by the system %d, other process %d\n", Walk(own, (ULONG64)DbgPrint) == (ULONG64)page.QuadPart, Walk(cr3, (ULONG64)DbgPrint) == (ULONG64)page.QuadPart,
             own != cr3);
    p = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x4000, 'egdE');
    if (p) {
        ULONG need = 0;
        i = KeInitializeCrashDumpHeader(1, 0, p, 0x4000, &need);
        DbgPrint("dump header %x, %x bytes, %.8s, tables %d, ranges %d, pages %d\n", i, need, (PCSTR)p, *(ULONG64 *)(p + 0x10) == __readcr3(), *(ULONG *)(p + 0x88),
                 *(ULONG64 *)(p + 0x18) >> 47 == 0x1ffff);
        entries = *(ULONG64 *)(p + 0x18);
        base = *(ULONG64 *)(p + 0x80);
        DbgPrint("block for debuggers %d, hidden %d\n", MmIsAddressValid((PVOID)base), *(ULONG *)(base + 0x10) != 0x4742444b);
        ExFreePool(p);
    }
    DbgPrint("points %.3s %.*s %.4d %05d %-4.2x|\n", "abcdef", 2, "abcdef", -7, -7, 5);
    KeStackAttachProcess(PsInitialSystemProcess, &s);
    i = MmIsAddressValid((PVOID)0x7ffe0000) && *(volatile ULONG *)0x7ffe0260 == *(volatile ULONG *)0xfffff78000000260;
    KeUnstackDetachProcess(&s);
    DbgPrint("clock of programs %d\n", i);
    {
        KSPIN_LOCK_QUEUE *queue = (KSPIN_LOCK_QUEUE *)__readgsqword(0x28);
        PVOID kernel = NULL, in = NULL;
        /* a variable of the kernel, since the address of a function would be a jump in this file */
        RtlPcToFileHeader((PVOID)IoFileObjectType, &kernel);
        for (i = 0; i < 17; i++)
            if (queue[i].Lock && RtlPcToFileHeader((PVOID)queue[i].Lock, &in) != kernel)
                break;
        DbgPrint("numbered locks %d, the last in the kernel %d\n", i, kernel && in == kernel);
    }
    /* the self-map: the same index four times, also without the upper bits */
    for (i = 0, row = 0; i < 512; i++) {
        base = (ULONG64)i << 39 | (ULONG64)i << 30 | (ULONG64)i << 21 | (ULONG64)i << 12;
        row += (ULONG64)MmGetPhysicalAddress((PVOID)base).QuadPart == (own & 0xffffffffff000);
    }
    DbgPrint("tables found %d time\n", row);
    p = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x2000, 'egdE');
    if (p && entries) {
        ULONG64 at, e;
        page.QuadPart = own & 0xffffffffff000;
        base = (ULONG64)((LONG64)((ULONG64)MmGetVirtualForPhysical(page) << 16) >> 16) & ~0x7fffffffffull;
        at = base + ((ULONG64)p >> 9 & 0x7ffffffff8);
        e = entries + ((ULONG64)MmGetPhysicalAddress(p).QuadPart >> 12) * 0x30;
        DbgPrint("page: led to by its entry %d, used %d, state %d", *(ULONG64 *)(e + 8) == at, *(USHORT *)(e + 0x20), *(UCHAR *)(e + 0x22) & 7);
        DbgPrint(", its table %d", (*(ULONG64 *)(e + 0x28) & 0xffffffffff) == (ULONG64)MmGetPhysicalAddress((PVOID)at).QuadPart >> 12);
        e = entries + (own >> 12 & 0xffffffffff) * 0x30;
        DbgPrint(", the highest table is its own %d\n", (*(ULONG64 *)(e + 0x28) & 0xffffffffff) == (own >> 12 & 0xffffffffff));
        ExFreePool(p);
    }
    page.QuadPart = own & 0xffffffffff000;
    base = (ULONG64)MmGetVirtualForPhysical(page);
    p = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x3000, 'egdE');
    if (base && p) {
        base = (ULONG64)((LONG64)(base << 16) >> 16) & ~0x7fffffffffull;
        q = (PUCHAR)(((ULONG_PTR)p + 0xfff) & ~0xfffull);
        pte = (ULONG64 *)(base + ((ULONG64)q >> 9 & 0x7ffffffff8));
        q[8] = 1;
        cr3 = *pte;
        *pte = cr3 & ~1ull;
        __invlpg(q);
        i = MmIsAddressValid(q);
        row = *pte == (cr3 & ~1ull);
        *pte |= 1;
        __invlpg(q);
        q[8]++;
        DbgPrint("invalid %d, kept %d, back %d %d, entry valid %d\n", !i, row, MmIsAddressValid(q), q[8] == 2, MmIsAddressValid((PVOID)pte));
        ExFreePool(p);
    }
}
static VOID Dies(PVOID o)
{
    DbgPrint("object ends, right %d\n", *(ULONG *)o == 0x1111);
}
typedef struct {
    USHORT Length;
    USHORT Flags;
    ULONG Code, Invalid;
    GENERIC_MAPPING Map;
    ULONG Valid, Retain;
    POOL_TYPE Pool;
    ULONG Paged, NonPaged;
    PVOID Dump, Open, Close, Delete, Parse, Security, Name, Okay;
    ULONG Wait;
    USHORT WaitFlag, WaitPointer;
} TYPE_INIT;
static VOID Objects(VOID)
{
    UNICODE_STRING n = RTL_CONSTANT_STRING(L"PdEdge");
    TYPE_INIT i = { 0 };
    POBJECT_TYPE t = NULL;
    OBJECT_ATTRIBUTES a;
    PVOID o = NULL, p = NULL;
    HANDLE h = NULL, g = NULL;
    NTSTATUS s;
    i.Length = sizeof i;
    i.Valid = 0x1f0001;
    i.Pool = NonPagedPoolNx;
    i.Delete = Dies;
    s = ObCreateObjectType(&n, &i, NULL, &t);
    InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    DbgPrint("type %x", s);
    s = ObCreateObject(KernelMode, t, &a, KernelMode, NULL, 0x40, 0, 0, &o);
    DbgPrint(", object %x\n", s);
    if (!NT_SUCCESS(s))
        return;
    *(ULONG *)o = 0x1111;
    s = ObInsertObject(o, NULL, 1, 0, NULL, &h);
    DbgPrint("handle %x, second %x, ", s, ObOpenObjectByPointer(o, OBJ_KERNEL_HANDLE, NULL, 1, NULL, KernelMode, &g));
    s = ObReferenceObjectByHandle(h, 0, t, KernelMode, &p, NULL);
    DbgPrint("by its type %x %d, by another %x\n", s, p == o, ObReferenceObjectByHandle(h, 0, *PsProcessType, KernelMode, &p, NULL));
    ObDereferenceObject(o);
    ZwClose(h);
    DbgPrint("one handle is closed\n");
    ZwClose(g);
}
static NTSTATUS Text(PWSTR name, ULONG type, PVOID data, ULONG len, PVOID c, PVOID e)
{
    UNREFERENCED_PARAMETER(c);
    UNREFERENCED_PARAMETER(e);
    DbgPrint("value %ws type %d, %d bytes: %ws\n", name, type, len, (PWSTR)data);
    return STATUS_SUCCESS;
}
static VOID Registry(PUNICODE_STRING path)
{
    RTL_QUERY_REGISTRY_TABLE t[4] = { 0 };
    static const WCHAR List[] = L"one\0two\0three\0";
    UNICODE_STRING image = { 0 };
    PRTL_QUERY_REGISTRY_TABLE many;
    WCHAR at[128];
    NTSTATUS s;
    int i;
    RtlStringCchPrintfW(at, 128, L"%wZ\\Edge", path);
    RtlCreateRegistryKey(RTL_REGISTRY_ABSOLUTE, at);
    s = RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, at, L"List", REG_MULTI_SZ, (PVOID)List, sizeof List);
    DbgPrint("written %x\n", s);
    t[0].Flags = RTL_QUERY_REGISTRY_SUBKEY;
    t[0].Name = L"Edge";
    t[1].QueryRoutine = Text;
    t[1].Name = L"List";
    t[2].Flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_TOPKEY | RTL_QUERY_REGISTRY_REQUIRED;
    t[2].Name = L"ImagePath";
    t[2].EntryContext = &image;
    s = RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, path->Buffer, t, NULL, NULL);
    DbgPrint("all of them %x, back at the top %d\n", s, image.Length > 0);
    if (image.Buffer)
        RtlFreeUnicodeString(&image);
    RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, at, L"None", REG_MULTI_SZ, (PVOID)L"", 2);
    many = ExAllocatePool2(POOL_FLAG_PAGED, 5001 * sizeof *many, 'egdE');
    if (!many)
        return;
    for (i = 0; i < 5000; i++) {
        many[i].QueryRoutine = Text;
        many[i].Name = L"None";
    }
    DbgPrint("5000 empty lists %x\n", RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, at, many, NULL, NULL));
    ExFreePool(many);
}
static LONG Filter(PEXCEPTION_POINTERS e, PULONG64 at)
{
    *at = e->ContextRecord->Rip - (ULONG64)e->ExceptionRecord->ExceptionAddress;
    return EXCEPTION_EXECUTE_HANDLER;
}
static NTSTATUS Done(PDEVICE_OBJECT d, PIRP i, PVOID c)
{
    UNREFERENCED_PARAMETER(d);
    *(NTSTATUS *)c = i->IoStatus.Status;
    return STATUS_MORE_PROCESSING_REQUIRED;
}
static VOID Priorities(VOID)
{
    PKTHREAD t = KeGetCurrentThread();
    KPRIORITY one, two, was = KeQueryPriorityThread(t);
    one = KeSetBasePriorityThread(t, 2);
    two = KeSetBasePriorityThread(t, -1);
    DbgPrint("priority %d, further up %d, then %d", was, one, two);
    DbgPrint(", now %d", KeQueryPriorityThread(t));
    KeSetPriorityThread(t, was);
    KeSetBasePriorityThread(t, 0);
    DbgPrint(", at last %d\n", KeQueryPriorityThread(t));
}
static VOID Rest(VOID)
{
    /* xor eax, eax ; int 2dh ; nop ; ret */
    static const UCHAR Code[] = { 0x31, 0xc0, 0xcd, 0x2d, 0x90, 0xc3 };
    UNICODE_STRING null = RTL_CONSTANT_STRING(L"\\Device\\Null");
    ULONG64 off = 99;
    PFILE_OBJECT f;
    PDEVICE_OBJECT d;
    PVOID p, h;
    NTSTATUS s, told = 1;
    ULONG was, all = 0xffffffff, now = 0;
    __try {
        __debugbreak();
    } __except (Filter(GetExceptionInformation(), &off)) {
        DbgPrint("breakpoint %x, context at it %d\n", GetExceptionCode(), off == 0);
    }
#pragma warning(suppress : 4996 30030)
    p = ExAllocatePoolWithTag(NonPagedPoolExecute, 64, 'egdE');
    if (p) {
        RtlCopyMemory(p, Code, sizeof Code);
        __try {
            ((VOID(*)(VOID))p)();
            DbgPrint("int 2dh goes on, as with a debugger\n");
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("int 2dh %x\n", GetExceptionCode());
        }
        ExFreePool(p);
    }
    h = KeRegisterBoundCallback((PBOUND_CALLBACK)(PVOID)Rest);
    DbgPrint("bound callback %d, checked build %d, disks %d\n", h != NULL, PsGetVersion(NULL, NULL, NULL, NULL), IoGetConfigurationInformation()->DiskCount);
    if (NT_SUCCESS(IoGetDeviceObjectPointer(&null, FILE_READ_DATA, &f, &d))) {
        PIRP i = IoAllocateIrp(d->StackSize, FALSE);
        PIO_STACK_LOCATION l = IoGetNextIrpStackLocation(i);
        l->MajorFunction = IRP_MJ_DEVICE_CONTROL;
        l->Parameters.DeviceIoControl.IoControlCode = 0x222000;
        IoSetCompletionRoutine(i, Done, &told, TRUE, TRUE, TRUE);
        s = IoCallDriver(d, i);
        DbgPrint("lower device %x, its routine saw the same %d\n", s, told == s);
        IoFreeIrp(i);
        ObDereferenceObject(f);
    }
    HalGetBusDataByOffset(PCIConfiguration, 2, 0, &was, 0x10, 4);
    HalSetBusDataByOffset(PCIConfiguration, 2, 0, &all, 0x10, 4);
    HalGetBusDataByOffset(PCIConfiguration, 2, 0, &now, 0x10, 4);
    HalSetBusDataByOffset(PCIConfiguration, 2, 0, &was, 0x10, 4);
    DbgPrint("window of %x bytes\n", ~(now & ~15u) + 1);
}
static LONG Ends[2];
static NTSTATUS Open(PDEVICE_OBJECT d, PIRP i)
{
    UCHAR what = IoGetCurrentIrpStackLocation(i)->MajorFunction;
    UNREFERENCED_PARAMETER(d);
    if (what == IRP_MJ_CLEANUP)
        Ends[0]++;
    if (what == IRP_MJ_CLOSE)
        Ends[1]++;
    i->IoStatus.Status = STATUS_SUCCESS;
    i->IoStatus.Information = 0;
    IoCompleteRequest(i, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
NTSYSAPI PVOID NTAPI RtlFindExportedRoutineByName(PVOID base, PCSTR name);
typedef NTSTATUS (*VALIDATE)(PFILE_OBJECT, int, int, PVOID, PVOID, PLARGE_INTEGER, PUCHAR, int *, int *);
static VOID Signature(PVOID integrity)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\hal.dll");
    OBJECT_ATTRIBUTES o;
    IO_STATUS_BLOCK io;
    HANDLE h;
    PFILE_OBJECT file;
    UCHAR one[64] = {0}, two[64] = {0}, digest[64];
    LARGE_INTEGER time = {0};
    int size = sizeof(digest), kind = 0;
    VALIDATE f = integrity ? (VALIDATE)RtlFindExportedRoutineByName(integrity, "CiValidateFileObject") : NULL;
    NTSTATUS s;
    InitializeObjectAttributes(&o, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    s = ZwOpenFile(&h, GENERIC_READ | SYNCHRONIZE, &o, &io, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);
    if (!f || s) {
        DbgPrint("signature: %d %x\n", f != NULL, s);
        return;
    }
    s = ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, (PVOID *)&file, NULL);
    if (!s) {
        s = f(file, 0, 0, one, two, &time, digest, &size, &kind);
        ObDereferenceObject(file);
    }
    DbgPrint("signature %x, digest %d bytes, kind %x\n", s, size, kind);
    ZwClose(h);
}
static VOID Imports(VOID)
{
    PUCHAR nt = NULL;
    PVOID in;
    PIMAGE_IMPORT_DESCRIPTOR d;
    PULONG_PTR slot;
    int all = 0, good = 0, own = 0, integrity = 0;
    PVOID ci = NULL;
    RtlPcToFileHeader((PVOID)IoFileObjectType, (PVOID *)&nt);
    if (!nt)
        return;
    d = (PIMAGE_IMPORT_DESCRIPTOR)(nt + ((PIMAGE_NT_HEADERS)RtlImageNtHeader(nt))->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    for (; d->Name; d++) {
        if (!_strnicmp((PCSTR)nt + d->Name, "ext-ms-", 7))
            continue;
        for (slot = (PULONG_PTR)(nt + d->FirstThunk); *slot; slot++) {
            all++;
            in = NULL;
            good += RtlPcToFileHeader((PVOID)*slot, &in) != NULL;
            own += in == nt;
            if (!_stricmp((PCSTR)nt + d->Name, "CI.dll") && in)
                integrity++, ci = in;
        }
    }
    DbgPrint("functions of others in the kernel: %d, all there %d, none its own %d, integrity %d\n", all > 20, good == all, !own, integrity > 0);
    Signature(ci);
}
static VOID Files(PDRIVER_OBJECT o)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\PdEdges"), link = RTL_CONSTANT_STRING(L"\\??\\PdEdges");
    UNICODE_STRING again = RTL_CONSTANT_STRING(L"\\DosDevices\\PdEdges"), drive = RTL_CONSTANT_STRING(L"\\??\\C:");
    LARGE_INTEGER soon = { .QuadPart = -100000 };
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    PDEVICE_OBJECT d;
    PFILE_OBJECT f;
    HANDLE h;
    int late;
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLEANUP] = o->MajorFunction[IRP_MJ_CLOSE] = Open;
    if (!NT_SUCCESS(IoCreateDevice(o, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &d)))
        return;
    d->Flags &= ~DO_DEVICE_INITIALIZING;
    DbgPrint("link %x", IoCreateSymbolicLink(&link, &name));
    DbgPrint(", again %x", IoCreateSymbolicLink(&again, &name));
    DbgPrint(", over a drive %x", IoCreateSymbolicLink(&drive, &name));
    DbgPrint(", gone %x\n", IoDeleteSymbolicLink(&link));
    InitializeObjectAttributes(&a, &name, OBJ_KERNEL_HANDLE, NULL, NULL);
    for (late = 0; late < 2; late++) {
        if (!NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ, &a, &io, NULL, 0, 0, FILE_OPEN, 0, NULL, 0)))
            return;
        if (!NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, &f, NULL)))
            return;
        if (!late)
            ObDereferenceObject(f);
        ZwClose(h);
        DbgPrint("file closed, cleanup %d close %d", Ends[0], Ends[1]);
        if (late) {
            DbgPrint(", still of its device %d", f->DeviceObject == d);
            ObDereferenceObject(f);
        }
        KeDelayExecutionThread(KernelMode, FALSE, &soon);
        DbgPrint(", then %d %d\n", Ends[0], Ends[1]);
    }
    if (NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ, &a, &io, NULL, 0, 0, FILE_OPEN, 0, NULL, 0)) &&
        NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, &f, NULL))) {
        ZwClose(h);
        for (late = 0; late < 2; late++) {
            NTSTATUS s = ObOpenObjectByPointer(f, OBJ_KERNEL_HANDLE, NULL, GENERIC_READ, *IoFileObjectType, KernelMode, &h);
            DbgPrint("handle from the file %x, cleanup %d", s, Ends[0]);
            ZwClose(h);
            KeDelayExecutionThread(KernelMode, FALSE, &soon);
            DbgPrint(", then %d, close %d, still of its device %d\n", Ends[0], Ends[1], f->DeviceObject == d);
        }
        ObDereferenceObject(f);
        KeDelayExecutionThread(KernelMode, FALSE, &soon);
        DbgPrint("given back, cleanup %d close %d\n", Ends[0], Ends[1]);
    }
    DbgPrint("uses of the device %d\n", d->ReferenceCount);
    {
        UNICODE_STRING lib = RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\ntdll.dll");
        FILE_STANDARD_INFORMATION one = { 0 }, two = { 0 };
        ULONG used = 0;
        NTSTATUS s, t;
        InitializeObjectAttributes(&a, &lib, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        if (NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &a, &io, NULL, 0, FILE_SHARE_READ, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
            if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, &f, NULL))) {
                s = IoQueryFileInformation(f, FileStandardInformation, sizeof two, &two, &used);
                t = ZwQueryInformationFile(h, &io, &one, sizeof one, FileStandardInformation);
                DbgPrint("file by its object %x %x, %x bytes, same %d", s, t, used, one.EndOfFile.QuadPart > 0x10000 && one.EndOfFile.QuadPart == two.EndOfFile.QuadPart);
                DbgPrint(", too small %x", IoQueryFileInformation(f, FileStandardInformation, 4, &two, &used));
                two.EndOfFile.QuadPart = 0;
                s = FsRtlGetFileSize(f, &two.EndOfFile);
                DbgPrint(", its size %x %d\n", s, one.EndOfFile.QuadPart == two.EndOfFile.QuadPart);
                ObDereferenceObject(f);
            }
            {
                typedef NTSTATUS(NTAPI * MAKE)(PVOID *, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE, PFILE_OBJECT);
                UNICODE_STRING fn = RTL_CONSTANT_STRING(L"MmCreateSection");
                MAKE make = (MAKE)MmGetSystemRoutineAddress(&fn);
                LARGE_INTEGER whole = { 0 };
                PVOID section = NULL, view = NULL;
                SIZE_T size = 0;
                s = make ? make(&section, SECTION_MAP_READ, NULL, &whole, PAGE_READONLY, 0x1000000, h, NULL) : STATUS_NOT_FOUND;
                t = NT_SUCCESS(s) ? MmMapViewInSystemSpace(section, &view, &size) : s;
                DbgPrint("section %x, view %x", s, t);
                if (NT_SUCCESS(t)) {
                    PIMAGE_NT_HEADERS n = RtlImageNtHeader(view);
                    DbgPrint(", an image %d, whole %d, gone %x", n != NULL, n && size == n->OptionalHeader.SizeOfImage, MmUnmapViewInSystemSpace(view));
                }
                if (section)
                    ObDereferenceObject(section);
                s = make ? make(&section, SECTION_MAP_READ, NULL, &whole, PAGE_READONLY, 0x1000000, (HANDLE)0x7770, NULL) : 0;
                DbgPrint(", without a file %x\n", s);
            }
            DbgPrint("closed %x\n", ZwClose(h));
        }
    }
    IoDeleteDevice(d);
}
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG r);
NTKERNELAPI ULONG PsGetProcessSessionId(PEPROCESS p);
static VOID Firmware(VOID)
{
    UNICODE_STRING secure = RTL_CONSTANT_STRING(L"SecureBoot"), none = RTL_CONSTANT_STRING(L"PdNothing");
    GUID global = { 0x8be4df61, 0x93ca, 0x11d2, { 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c } };
    UCHAR v = 9, both[2] = { 9, 9 }, manifest[64];
    ULONG n = 1, how = 0, r;
    ULONG64 cycles;
    NTSTATUS s = ExGetFirmwareEnvironmentVariable(&secure, &global, &v, &n, &how);
    DbgPrint("secure boot %x: %d, %d bytes, attributes %x", s, v, n, how);
    s = ZwQuerySystemInformation(145, both, 2, &r);
    DbgPrint(", system information %x: %d %d\n", s, both[0], both[1]);
    n = 1;
    DbgPrint("no such variable %x", ExGetFirmwareEnvironmentVariable(&none, &global, &v, &n, NULL));
    DbgPrint(", cycles of a process %d", PsQueryTotalCycleTimeProcess(PsInitialSystemProcess, &cycles) > 0);
    DbgPrint(", no manifest %x", ZwQuerySystemInformation(179, manifest, sizeof manifest, &r));
    DbgPrint(", firmware %d, session of the system %d\n", ExGetFirmwareType(), PsGetProcessSessionId(PsInitialSystemProcess));
}
static PVOID Export(PUCHAR at, const char *name)
{
    PIMAGE_NT_HEADERS64 h = (PIMAGE_NT_HEADERS64)(at + ((PIMAGE_DOS_HEADER)at)->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY e = (PIMAGE_EXPORT_DIRECTORY)(at + h->OptionalHeader.DataDirectory[0].VirtualAddress);
    ULONG i, *names = (ULONG *)(at + e->AddressOfNames), *all = (ULONG *)(at + e->AddressOfFunctions);
    USHORT *numbers = (USHORT *)(at + e->AddressOfNameOrdinals);
    for (i = 0; i < e->NumberOfNames; i++)
        if (!strcmp((char *)at + names[i], name))
            return at + all[numbers[i]];
    return NULL;
}
static VOID Listed(VOID)
{
    typedef struct {
        PVOID section, mapped, base;
        ULONG size, flags;
        USHORT order[3], name;
        char path[256];
    } MODULE;
    UNICODE_STRING logs = RTL_CONSTANT_STRING(L"\\SystemRoot\\Logs"), file = RTL_CONSTANT_STRING(L"\\SystemRoot\\Logs\\PdEdges.log");
    char line[8] = "written", back[8] = { 0 };
    LARGE_INTEGER at = { 0 };
    NTSTATUS(*open)(PVOID *, PCWSTR, PCWSTR, ULONG) = NULL;
    NTSTATUS(*random)(PVOID, PUCHAR, ULONG, ULONG) = NULL;
    NTSTATUS(*shut)(PVOID, ULONG) = NULL;
    ULONG64 *list, chance[2] = { 0 };
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    ULONG need = 0, i;
    MODULE *m;
    HANDLE h;
    PVOID p = NULL;
    NTSTATUS s;
    ZwQuerySystemInformation(11, NULL, 0, &need);
    list = ExAllocatePool2(POOL_FLAG_PAGED, need + 0x1000, 'egdE');
    if (!list || !NT_SUCCESS(ZwQuerySystemInformation(11, list, need + 0x1000, &need)))
        return;
    for (i = 0, m = (MODULE *)(list + 1); i < (ULONG)*list; i++, m++) {
        if (_stricmp(m->path + m->name, "cng.sys"))
            continue;
        open = (NTSTATUS(*)(PVOID *, PCWSTR, PCWSTR, ULONG))Export(m->base, "BCryptOpenAlgorithmProvider");
        random = (NTSTATUS(*)(PVOID, PUCHAR, ULONG, ULONG))Export(m->base, "BCryptGenRandom");
        shut = (NTSTATUS(*)(PVOID, ULONG))Export(m->base, "BCryptCloseAlgorithmProvider");
    }
    ExFreePool(list);
    DbgPrint("found in the list %d\n", open && random && shut);
    if (!open || !random || !shut)
        return;
    s = open(&p, L"RNG", NULL, 0);
    DbgPrint("it answers %x", s);
    s = random(p, (PUCHAR)chance, sizeof chance, 0);
    DbgPrint(", chance %x %d\n", s, chance[0] != chance[1]);
    shut(p, 0);
    InitializeObjectAttributes(&a, &logs, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    s = ZwOpenFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &a, &io, 7, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    DbgPrint("logs %x\n", s);
    if (NT_SUCCESS(s))
        ZwClose(h);
    InitializeObjectAttributes(&a, &file, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &a, &io, NULL, 0, 0, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        s = ZwWriteFile(h, NULL, NULL, NULL, &io, line, sizeof line, NULL, NULL);
        DbgPrint("log file %x, %d bytes", s, (int)io.Information);
        s = ZwReadFile(h, NULL, NULL, NULL, &io, back, sizeof back, &at, NULL);
        DbgPrint(", back %x %s\n", s, back);
        ZwClose(h);
    }
    DbgPrint("debugger %x\n", KdSystemDebugControl(0, NULL, 0, NULL, 0, NULL, KernelMode));
}
static VOID Unload(PDRIVER_OBJECT o)
{
    UNREFERENCED_PARAMETER(o);
    Above("the end");
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    o->DriverUnload = Unload;
    Above("the start");
    Pools();
    Timers();
    Stack();
    Callbacks();
    Memory();
    Objects();
    Registry(path);
    Priorities();
    Rest();
    Files(o);
    Imports();
    Firmware();
    Listed();
    return STATUS_SUCCESS;
}
