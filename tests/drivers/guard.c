/* The checks of protection drivers, one at a time: request 0x222400 + 4*n runs test n, and test 0 runs
   all. They only read and compare; a healthy machine answers "fine" everywhere. */
#include <ntifs.h>
#include <ntddstor.h>
#include <intrin.h>

typedef struct _KAFFINITY_EX { USHORT Count, Size; ULONG Reserved; ULONG64 Bitmap[32]; } KAFFINITY_EX, *PKAFFINITY_EX;
#define CODE(n) CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900 + (n), METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TAG 'draG'

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG need);
NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS p);
NTKERNELAPI BOOLEAN PsIsProcessBeingDebugged(PEPROCESS p);
NTKERNELAPI PCHAR PsGetProcessImageFileName(PEPROCESS p);
NTSYSAPI PVOID NTAPI RtlPcToFileHeader(PVOID pc, PVOID *base);
NTKERNELAPI NTSTATUS MmCopyVirtualMemory(PEPROCESS from, PVOID a, PEPROCESS to, PVOID b, SIZE_T n, KPROCESSOR_MODE mode, PSIZE_T done);
NTKERNELAPI NTSTATUS ObReferenceObjectByName(PUNICODE_STRING n, ULONG f, PACCESS_STATE s, ACCESS_MASK a, POBJECT_TYPE t, KPROCESSOR_MODE m, PVOID c, PVOID *o);
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(HANDLE h, THREADINFOCLASS c, PVOID b, ULONG n, PULONG need);
#define THREAD_QUERY_INFORMATION 0x0040
NTHALAPI VOID NTAPI HalSendNMI(PKAFFINITY_EX a);
NTKERNELAPI VOID KeInitializeAffinityEx(PKAFFINITY_EX a);
NTKERNELAPI VOID KeAddProcessorAffinityEx(PKAFFINITY_EX a, ULONG i);
extern POBJECT_TYPE *IoDriverObjectType;
extern PLIST_ENTRY PsLoadedModuleList;
typedef struct { PLONG Table; PULONG_PTR Counter; ULONG_PTR Limit; PUCHAR Args; } SERVICES;

typedef struct { HANDLE Section; PVOID Mapped, Base; ULONG Size, Flags; USHORT Order, Init, Count, Name; UCHAR Path[256]; } MODULE;
typedef struct { ULONG Count; MODULE m[1]; } MODULES;
#pragma pack(push, 1)
typedef struct { USHORT Limit; ULONG_PTR Base; } TABLE;
typedef struct { USHORT Low, Cs; UCHAR Ist, Type; USHORT Mid; ULONG High, Zero; } GATE;
#pragma pack(pop)

static UNICODE_STRING Link = RTL_CONSTANT_STRING(L"\\DosDevices\\PdGuard");
static volatile LONG NmiSeen;
static MODULES *Mods;

static VOID Say(PCSTR name, BOOLEAN good) { DbgPrint("%s: %s\n", name, good ? "fine" : "SUSPICIOUS"); }
static PVOID Ask(ULONG c, PULONG n)
{
    ULONG need = 0;
    PVOID p;
    NTSTATUS s = ZwQuerySystemInformation(c, &need, 0, &need);
    need += 0x10000;
    p = ExAllocatePool2(POOL_FLAG_NON_PAGED, need, TAG);
    if (!p)
        return NULL;
    s = ZwQuerySystemInformation(c, p, need, n);
    if (!NT_SUCCESS(s)) {
        DbgPrint("information %d: %x\n", c, s);
        ExFreePoolWithTag(p, TAG);
        return NULL;
    }
    return p;
}
static MODULE *Inside(PVOID at)
{
    ULONG i;
    for (i = 0; Mods && i < Mods->Count; i++)
        if ((PUCHAR)at >= (PUCHAR)Mods->m[i].Base && (PUCHAR)at < (PUCHAR)Mods->m[i].Base + Mods->m[i].Size)
            return &Mods->m[i];
    return NULL;
}

static VOID Debugger(VOID)
{
    struct { BOOLEAN On, NotPresent; } kd = { 1, 0 };
    ULONG n;
    ZwQuerySystemInformation(35, &kd, sizeof(kd), &n);
    Say("debugger", !kd.On && kd.NotPresent && !*KdDebuggerEnabled && *KdDebuggerNotPresent && !(SharedUserData->KdDebuggerEnabled & 3) && KdRefreshDebuggerNotPresent());
    Say("own process is not debugged", !PsIsProcessBeingDebugged(PsGetCurrentProcess()));
    Say("debug registers", !(__readdr(7) & 0xff));
}
static VOID Hypervisor(VOID)
{
    int a[4], b[4];
    ULONG64 t, least = ~0ULL, v = 0;
    ULONG code = 0;
    int i, n;
    BOOLEAN faults = FALSE;
    __cpuid(a, 1);
    Say("no hypervisor bit", !(a[2] >> 31 & 1));
    __cpuid(a, 0x40000000);
    __cpuid(b, 0x40000001);
    Say("no hypervisor name", a[1] != 0x7263694d && a[1] != 0x4b4d564b && a[1] != 0x61774d56);
    for (i = 0; i < 64; i++) {
        t = __rdtsc();
        __cpuid(a, 1);
        t = __rdtsc() - t;
        if (t < least)
            least = t;
    }
    /* cpuid takes 100 to 250 cycles on a real processor, more than 1000 under a hypervisor */
    Say("time of cpuid", least < 1000);
    for (i = 0; i < 3; i++) {
        faults = FALSE;
        __try {
            if (i < 2)
                v = __readmsr(i ? 0x4b564d00 : 0x40000000);
            else
                __writemsr(0x4b564d01, 1);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            faults = TRUE;
            code = GetExceptionCode();
        }
        if (!faults)
            break;
    }
    Say("registers of a hypervisor fault", faults && code == STATUS_PRIVILEGED_INSTRUCTION);
    /* IA32_MTRRCAP and IA32_MCG_CAP are read-only, a write faults (Intel SDM volume 4) */
    for (i = n = 0; i < 2; i++) {
        __try {
            __writemsr(i ? 0xfe : 0x179, 0);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            n += GetExceptionCode() == STATUS_PRIVILEGED_INSTRUCTION;
        }
    }
    Say("registers that only tell", n == 2);
    faults = FALSE;
    v = 0;
    __cpuidex(a, 7, 0);
    __try {
        t = __readmsr(0x1d9);
        __writemsr(0x1d9, t | 1);
        v = __readmsr(0x1d9) & 1;
        __writemsr(0x1d9, t);
        t = __readmsr(0x1c9);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        faults = TRUE;
    }
    Say("one list of the last jumps", (a[3] >> 19 & 1) ? faults && !v : !faults);
    faults = FALSE;
    __try {
        size_t x = 0;
        __vmx_vmread(0x681e, &x);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        faults = TRUE;
        code = GetExceptionCode();
    }
    Say("vmread faults", faults && code == STATUS_ILLEGAL_INSTRUCTION);
    Say("cr4 has no vmx", !(__readcr4() >> 13 & 1));
    UNREFERENCED_PARAMETER(v);
}
/* x64 does not export the service table. The syscall entry loads it: lea r10, [table] ; lea r11, [shadow] */
static SERVICES *Services(VOID)
{
    PUCHAR b = (PUCHAR)__readmsr(0xc0000082);
    ULONG i;
    for (i = 0; i < 0x1000; i++)
        if (b[i] == 0x4c && b[i + 1] == 0x8d && b[i + 2] == 0x15 && b[i + 7] == 0x4c && b[i + 8] == 0x8d && b[i + 9] == 0x1d)
            return (SERVICES *)(b + i + 7 + *(PLONG)(b + i + 3));
    return NULL;
}
static VOID Tables(VOID)
{
    SERVICES *s = Services();
    TABLE t;
    GATE *g;
    ULONG i, bad = 0;
    PVOID nt = Mods ? Mods->m[0].Base : NULL;
    __sidt(&t);
    g = (GATE *)t.Base;
    for (i = 0; i < 256; i++) {
        PVOID at = (PVOID)(g[i].Low | (ULONG_PTR)g[i].Mid << 16 | (ULONG_PTR)g[i].High << 32);
        MODULE *m = at ? Inside(at) : NULL;
        if (at && (!m || m->Base != nt))
            bad++;
    }
    Say("interrupts go to the kernel", !bad);
    for (i = 0, bad = 0; s && i < s->Limit; i++) {
        PVOID at = (PUCHAR)s->Table + (s->Table[i] >> 4);
        MODULE *m = Inside(at);
        if (!m || m->Base != nt)
            bad++;
    }
    Say("system calls go to the kernel", !bad && i > 400);
    Say("entry of system calls", Inside((PVOID)__readmsr(0xc0000082)) && Inside((PVOID)__readmsr(0xc0000082))->Base == nt);
}
static VOID Code(VOID)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\ntoskrnl.exe");
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    HANDLE h;
    PUCHAR head, page, base = Mods ? Mods->m[0].Base : NULL;
    LARGE_INTEGER at;
    ULONG sections, i, k, diff = 0, pages = 0;
    NTSTATUS s;
    InitializeObjectAttributes(&a, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    s = ZwOpenFile(&h, GENERIC_READ | SYNCHRONIZE, &a, &io, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(s) || !base) {
        DbgPrint("the kernel's file: %x\n", s);
        return;
    }
    head = ExAllocatePool2(POOL_FLAG_PAGED, 0x2000, TAG);
    page = head + 0x1000;
    at.QuadPart = 0;
    if (head && NT_SUCCESS(ZwReadFile(h, NULL, NULL, NULL, &io, head, 0x1000, &at, NULL))) {
        PUCHAR nt = head + *(PLONG)(head + 0x3c), sec;
        sections = *(PUSHORT)(nt + 6);
        sec = nt + 24 + *(PUSHORT)(nt + 20);
        for (i = 0; i < sections; i++, sec += 40) {
            ULONG rva = *(PULONG)(sec + 12), raw = *(PULONG)(sec + 20);
            if (RtlCompareMemory(sec, ".text", 5) != 5)
                continue;
            for (k = 0; k < 8; k++) {
                at.QuadPart = raw + k * 0x7000;
                if (!NT_SUCCESS(ZwReadFile(h, NULL, NULL, NULL, &io, page, 0x1000, &at, NULL)))
                    break;
                pages++;
                diff += 0x1000 - (ULONG)RtlCompareMemory(page, base + rva + k * 0x7000, 0x1000) ? 1 : 0;
            }
            break;
        }
    }
    if (head)
        ExFreePoolWithTag(head, TAG);
    ZwClose(h);
    Say("code of the kernel is that of the file", pages == 8 && diff == 0);
}
static VOID Dispatch(VOID)
{
    static const PCWSTR names[] = { L"\\Driver\\Disk", L"\\Driver\\kbdclass", L"\\FileSystem\\Ntfs" };
    ULONG i, k;
    for (i = 0; i < 3; i++) {
        UNICODE_STRING n;
        PDRIVER_OBJECT o;
        ULONG bad = 0;
        NTSTATUS s;
        RtlInitUnicodeString(&n, names[i]);
        s = ObReferenceObjectByName(&n, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID *)&o);
        if (!NT_SUCCESS(s)) {
            DbgPrint("%wZ: %x\n", &n, s);
            continue;
        }
        for (k = 0; k <= IRP_MJ_MAXIMUM_FUNCTION; k++)
            if (!Inside(o->MajorFunction[k]))
                bad++;
        DbgPrint("%wZ: %s\n", &n, bad ? "SUSPICIOUS" : "fine");
        ObDereferenceObject(o);
    }
}
static VOID Threads(VOID)
{
    ULONG id, seen = 0, bad = 0;
    for (id = 4; id < 0x4000; id += 4) {
        PETHREAD t;
        HANDLE h;
        PVOID start = NULL;
        if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)id, &t)))
            continue;
        if (PsIsSystemThread(t) && NT_SUCCESS(ObOpenObjectByPointer(t, OBJ_KERNEL_HANDLE, NULL, THREAD_QUERY_INFORMATION, *PsThreadType, KernelMode, &h))) {
            if (NT_SUCCESS(ZwQueryInformationThread(h, ThreadQuerySetWin32StartAddress, &start, sizeof(start), NULL))) {
                seen++;
                if (!Inside(start))
                    bad++;
            }
            ZwClose(h);
        }
        ObDereferenceObject(t);
    }
    DbgPrint("system threads %s\n", seen > 5 ? "seen" : "missing");
    Say("system threads start in drivers", !bad);
}
static VOID Stacks(VOID)
{
    PVOID f[32];
    ULONG i, n = RtlWalkFrameChain(f, 32, 0), bad = 0;
    for (i = 0; i < n; i++)
        if (f[i] > MmSystemRangeStart && !Inside(f[i]))
            bad++;
    Say("own stack leads to the kernel", n >= 3 && !bad);
    n = RtlCaptureStackBackTrace(0, 32, f, NULL);
    Say("the same by the other function", n >= 2 && Inside(f[n > 1 ? 1 : 0]));
}
static BOOLEAN Nmi(PVOID context, BOOLEAN handled)
{
    UNREFERENCED_PARAMETER(context);
    InterlockedIncrement(&NmiSeen);
    return handled || TRUE;
}
static VOID Interrupts(VOID)
{
    PVOID h = KeRegisterNmiCallback(Nmi, NULL);
    KAFFINITY_EX *a = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KAFFINITY_EX), TAG);
    NmiSeen = 0;
    if (h && a) {
        KeInitializeAffinityEx(a);
        KeAddProcessorAffinityEx(a, KeGetCurrentProcessorNumberEx(NULL));
        HalSendNMI(a);
    }
    DbgPrint("nmi callback %d, came %d\n", h != NULL, NmiSeen);
    if (a)
        ExFreePoolWithTag(a, TAG);
    if (h)
        KeDeregisterNmiCallback(h);
}
static VOID Handles(VOID)
{
    typedef struct { PVOID Object; ULONG_PTR Pid, Handle; ULONG Access; USHORT Trace, Type; ULONG Attributes, Reserved; } ONE;
    struct { ULONG_PTR Count, Reserved; ONE h[1]; } *all;
    ULONG n;
    ULONG_PTR i, me = 0, good = 0;
    HANDLE h;
    all = Ask(64, &n);
    if (!all)
        return;
    ExFreePoolWithTag(all, TAG);
    if (!NT_SUCCESS(ObOpenObjectByPointer(PsInitialSystemProcess, OBJ_KERNEL_HANDLE, NULL, PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, &h)))
        return;
    all = Ask(64, &n);
    for (i = 0; all && i < all->Count; i++)
        if (all->h[i].Pid == 4) {
            me++;
            if (all->h[i].Object == PsInitialSystemProcess && (all->h[i].Handle | 0xffffffff80000000) == (ULONG_PTR)h)
                good++;
        }
    if (all)
        ExFreePoolWithTag(all, TAG);
    ZwClose(h);
    DbgPrint("handles of the system %d, own one found %d\n", me > 0, good == 1);
}
static VOID Pools(VOID)
{
    typedef struct { ULONG_PTR At; SIZE_T Size; ULONG Tag; ULONG Pad; } BIG;
    struct { ULONG Count; ULONG Pad; BIG b[1]; } *all;
    PVOID p = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x12340, 'gBvR');
    ULONG n, i, hit = 0;
    all = Ask(66, &n);
    for (i = 0; all && i < all->Count; i++)
        if ((all->b[i].At & ~1ULL) == (ULONG_PTR)p)
            hit = all->b[i].Tag == 'gBvR' && all->b[i].Size >= 0x12340 && (all->b[i].At & 1);
    Say("big pool lists what we have", hit != 0);
    if (all)
        ExFreePoolWithTag(all, TAG);
    ExFreePoolWithTag(p, 'gBvR');
}
static VOID Integrity(VOID)
{
    struct { ULONG Size, Options; } ci = { 8, 0 };
    struct { BOOLEAN On, Can; } sb = { 0, 0 };
    ULONG n;
    ZwQuerySystemInformation(103, &ci, sizeof(ci), &n);
    ZwQuerySystemInformation(145, &sb, sizeof(sb), &n);
    Say("drivers need signatures", (ci.Options & 1) && !(ci.Options & 2));
    Say("secure boot", sb.On && sb.Can);
}
static VOID Hardware(VOID)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\Harddisk0\\DR0");
    struct { ULONG Provider, Action, Id, Length; UCHAR Data[1]; } *smb;
    STORAGE_PROPERTY_QUERY q = { StorageDeviceProperty, PropertyStandardQuery };
    PSTORAGE_DEVICE_DESCRIPTOR d;
    PFILE_OBJECT f;
    PDEVICE_OBJECT dev;
    IO_STATUS_BLOCK io;
    KEVENT e;
    PIRP irp;
    ULONG n = 0;
    NTSTATUS s;
    smb = ExAllocatePool2(POOL_FLAG_PAGED, 0x4000, TAG);
    if (!smb)
        return;
    smb->Provider = 'RSMB';
    smb->Action = 1;
    smb->Length = 0x3ff0;
    s = ZwQuerySystemInformation(76, smb, 0x4000, &n);
    DbgPrint("tables of the firmware %x, some %d\n", s, n > 200);
    ExFreePoolWithTag(smb, TAG);
    s = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &f, &dev);
    if (!NT_SUCCESS(s)) {
        DbgPrint("the disk %x\n", s);
        return;
    }
    d = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x400, TAG);
    KeInitializeEvent(&e, NotificationEvent, FALSE);
    irp = d ? IoBuildDeviceIoControlRequest(IOCTL_STORAGE_QUERY_PROPERTY, dev, &q, sizeof(q), d, 0x400, FALSE, &e, &io) : NULL;
    if (irp) {
        s = IoCallDriver(dev, irp);
        if (s == STATUS_PENDING) {
            KeWaitForSingleObject(&e, Executive, KernelMode, FALSE, NULL);
            s = io.Status;
        }
        DbgPrint("disk %x, serial number %d\n", s, NT_SUCCESS(s) && d->SerialNumberOffset && ((PUCHAR)d)[d->SerialNumberOffset]);
    }
    if (d)
        ExFreePoolWithTag(d, TAG);
    ObDereferenceObject(f);
}
static VOID Memory(VOID)
{
    ULONG build = 0;
    SIZE_T n = 0;
    NTSTATUS s = MmCopyVirtualMemory(PsGetCurrentProcess(), (PVOID)0x7ffe0260, PsInitialSystemProcess, &build, 4, KernelMode, &n);
    DbgPrint("memory of a program %x, build %d\n", s, build == SharedUserData->NtBuildNumber);
    s = MmCopyVirtualMemory(PsGetCurrentProcess(), (PVOID)0x10, PsInitialSystemProcess, &build, 4, KernelMode, &n);
    DbgPrint("nothing there %x\n", s);
}
static VOID Clock(VOID)
{
    LARGE_INTEGER f, a = KeQueryPerformanceCounter(&f), b, t;
    ULONG64 c = __rdtsc(), i = KeQueryInterruptTimePrecise((PULONG64)&t);
    t.QuadPart = -300000;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
    b = KeQueryPerformanceCounter(NULL);
    c = __rdtsc() - c;
    i = KeQueryInterruptTimePrecise((PULONG64)&t) - i;
    b.QuadPart = (b.QuadPart - a.QuadPart) * 10000000 / f.QuadPart;
    Say("clocks agree", b.QuadPart >= 300000 && b.QuadPart < 600000 && i + 1000 > (ULONG64)b.QuadPart && i < (ULONG64)b.QuadPart + 1000 && c / 100 > 200000);
}

/* An absent PCI device reads as 0xffff through HalGetBusDataByOffset, and as all ones through the
   configuration ports. */
static ULONG Port(ULONG bus, ULONG device, ULONG func, ULONG at)
{
    __outdword(0xcf8, 0x80000000 | bus << 16 | device << 11 | func << 8 | at);
    return __indword(0xcfc);
}
static VOID Cards(VOID)
{
    ULONG bus, slot, found = 0, same = 0, net = 0, none = 0;
    PCI_COMMON_HEADER h;
    for (bus = 0; bus < 4; bus++)
        for (slot = 0; slot < 256; slot++) {
            ULONG n = HalGetBusDataByOffset(PCIConfiguration, bus, slot, &h, 0, sizeof h), id = Port(bus, slot & 31, slot >> 5, 0);
            if (n == sizeof h) {
                found++;
                same += id == ((ULONG)h.DeviceID << 16 | h.VendorID) && Port(bus, slot & 31, slot >> 5, 8) >> 24 == h.BaseClass;
                net += h.BaseClass == PCI_CLASS_NETWORK_CTLR && h.VendorID == 0x8086;
            } else if (id == 0xffffffff && (n == 0 || n == 2 && h.VendorID == PCI_INVALID_VENDORID))
                none++;
        }
    Say("pci devices", found > 5 && same == found && net == 1 && found + none == 4 * 256);
    Say("ports without a device", __inbyte(0x455) == 0xff && __inword(0x640) == 0xffff && __indword(0x1000) == 0xffffffff);
    /* IA32_P5_MC_ADDR and IA32_P5_MC_TYPE still exist and are empty (Intel SDM volume 4) */
    Say("the first registers", __readmsr(0) == 0 && __readmsr(1) == 0);
}
static VOID (*const Tests[])(VOID) = { Debugger, Hypervisor, Tables, Code, Dispatch, Threads, Stacks, Interrupts, Handles, Pools, Integrity, Hardware, Memory, Clock, Cards };

static NTSTATUS Control(PDEVICE_OBJECT d, PIRP irp)
{
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(irp);
    ULONG n, i, k;
    UNREFERENCED_PARAMETER(d);
    if (s->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        i = (s->Parameters.DeviceIoControl.IoControlCode - CODE(0)) / 4;
        Mods = Ask(11, &n);
        for (k = 0; k < RTL_NUMBER_OF(Tests); k++)
            if (!i || i == k + 1) {
                __try {
                    Tests[k]();
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    DbgPrint("test %d ended with %x\n", k + 1, GetExceptionCode());
                }
            }
        if (Mods)
            ExFreePoolWithTag(Mods, TAG);
        Mods = NULL;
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
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\PdGuard");
    PDEVICE_OBJECT d;
    NTSTATUS s = IoCreateDevice(o, 0, &name, FILE_DEVICE_UNKNOWN, 0, FALSE, &d);
    UNREFERENCED_PARAMETER(path);
    if (!NT_SUCCESS(s))
        return s;
    IoCreateSymbolicLink(&Link, &name);
    o->MajorFunction[IRP_MJ_CREATE] = o->MajorFunction[IRP_MJ_CLOSE] = o->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    o->DriverUnload = Unload;
    return 0;
}
