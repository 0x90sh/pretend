/* The same question asked through a function, a structure in memory, processor registers and page
   tables. Every line ends with 1 when the answers agree. */
#include <ntifs.h>
#include <intrin.h>

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG need);
NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS p);
NTKERNELAPI PCHAR PsGetProcessImageFileName(PEPROCESS p);
NTKERNELAPI PVOID PsGetProcessSectionBaseAddress(PEPROCESS p);
NTSYSAPI PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID base);
NTSYSAPI PVOID NTAPI RtlPcToFileHeader(PVOID pc, PVOID *base);
extern PLIST_ENTRY PsLoadedModuleList;
__declspec(dllimport) ULONG NtBuildNumber;

#pragma pack(push, 1)
typedef struct { USHORT Limit; ULONG_PTR Base; } TABLE;
typedef struct { USHORT Low, Cs; UCHAR Ist, Type; USHORT Mid; ULONG High, Zero; } GATE;
#pragma pack(pop)
typedef struct { HANDLE Section; PVOID Mapped, Base; ULONG Size, Flags; USHORT Order, Init, Count, Name; UCHAR Path[256]; } MODULE;
typedef struct { ULONG Count; MODULE m[1]; } MODULES;
typedef struct { ULONG Next, Threads; LARGE_INTEGER R[3], Create, User, Kernel; UNICODE_STRING Name; LONG Priority; HANDLE Pid, Parent; } PROC;
typedef struct { LIST_ENTRY Links; PVOID x[4]; PVOID Base, Entry; ULONG Size; UNICODE_STRING Full, Name; } LDR;

static PVOID Ask(ULONG c, PULONG n)
{
    ULONG need = 0;
    PVOID p;
    ZwQuerySystemInformation(c, &need, 0, &need);
    need += 0x4000;
    p = ExAllocatePool2(POOL_FLAG_NON_PAGED, need, 'tatS');
    if (p && !NT_SUCCESS(ZwQuerySystemInformation(c, p, need, n))) {
        ExFreePool(p);
        return NULL;
    }
    return p;
}
static ULONG OffsetIn(PVOID f)
{
    PUCHAR b = f;
    int i;
    for (i = 0; i < 32; i++)
        if (b[i] == 0x48 && b[i + 1] == 0x8b && (b[i + 2] & 0xc7) == 0x81)
            return *(PULONG)(b + i + 3);
    return 0;
}
static VOID Processes(VOID)
{
    ULONG n = 0, off = OffsetIn((PVOID)PsGetProcessId), listed = 0, found = 0, same = 0;
    PLIST_ENTRY head, l;
    PROC *p, *all = Ask(5, &n);
    /* the links follow the process id since Windows Vista */
    head = (PLIST_ENTRY)((PUCHAR)PsInitialSystemProcess + off + 8);
    for (l = head->Flink; l != head && listed < 10000; l = l->Flink) {
        PEPROCESS e = (PEPROCESS)((PUCHAR)l - off - 8), x;
        PVOID base = NULL;
        if (RtlPcToFileHeader(l, &base) && base)
            continue;
        listed++;
        if (l->Flink->Blink != l)
            DbgPrint("broken list\n");
        if (NT_SUCCESS(PsLookupProcessByProcessId(PsGetProcessId(e), &x))) {
            same += x == e;
            ObDereferenceObject(x);
        }
    }
    for (p = all; p;) {
        if (p->Pid)
            found++;
        p = p->Next ? (PROC *)((PUCHAR)p + p->Next) : NULL;
    }
    DbgPrint("processes: list and call agree %d, all can be looked up %d\n", listed + 1 == found, same == listed);
    if (listed + 1 != found)
        DbgPrint("in the list %d, in the call %d\n", listed + 1, found);
    if (all)
        ExFreePool(all);
}
static VOID Modules(PDRIVER_OBJECT o)
{
    ULONG n = 0, i, same = 0, listed = 0;
    MODULES *m = Ask(11, &n);
    PLIST_ENTRY l;
    PVOID nt = NULL, f;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"KeSetEvent");
    for (l = PsLoadedModuleList->Flink; l != PsLoadedModuleList; l = l->Flink) {
        LDR *d = (LDR *)l;
        if (m && listed < m->Count && m->m[listed].Base == d->Base && m->m[listed].Size == d->Size)
            same++;
        listed++;
    }
    f = MmGetSystemRoutineAddress(&name);
    RtlPcToFileHeader(f, &nt);
    DbgPrint("modules: agree %d, first is nt %d, function is there %d\n", m && listed == m->Count && same == listed, m && m->m[0].Base == nt, f == (PVOID)KeSetEvent);
    DbgPrint("image of nt: header %d, size %d\n", *(PUSHORT)nt == 0x5a4d, m && *(PULONG)((PUCHAR)RtlImageNtHeader(nt) + 0x50) == m->m[0].Size);
    for (i = 0; m && i < m->Count; i++)
        if (m->m[i].Base == o->DriverStart)
            DbgPrint("this driver: section %d, size %d, entry in it %d\n", ((LDR *)o->DriverSection)->Base == o->DriverStart, m->m[i].Size == o->DriverSize,
                     (PUCHAR)o->DriverInit > (PUCHAR)o->DriverStart && (PUCHAR)o->DriverInit < (PUCHAR)o->DriverStart + o->DriverSize);
    if (m)
        ExFreePool(m);
}
static LONG Ids[64], Same;
static ULONG_PTR Number(ULONG_PTR c)
{
    int a[4];
    unsigned int aux = 99;
    ULONG n = KeGetCurrentProcessorNumberEx(NULL);
    UNREFERENCED_PARAMETER(c);
    __cpuid(a, 1);
    __rdtscp(&aux);
    if (n < 64)
        Ids[n] = (ULONG)a[1] >> 24;
    if (aux == n)
        Same++;
    return 0;
}
static VOID Processor(VOID)
{
    ULONG i, j, n = KeQueryActiveProcessorCount(NULL), twice = 0;
    ULONG64 before;
    TABLE idt, gdt;
    GATE *g;
    PVOID base = NULL;
    ULONG_PTR isr, lstar = __readmsr(0xc0000082);
    PKPCR pcr = KeGetPcr();
    int c[4];
    __sidt(&idt);
    _sgdt(&gdt);
    g = (GATE *)idt.Base + 14;
    isr = g->Low | (ULONG_PTR)g->Mid << 16 | (ULONG_PTR)g->High << 32;
    DbgPrint("tables: idt %d, gdt %d, limit %x\n", (PVOID)idt.Base == (PVOID)pcr->IdtBase, (PVOID)gdt.Base == (PVOID)pcr->GdtBase, idt.Limit);
    DbgPrint("page fault goes to nt %d, cs %x, type %x\n", RtlPcToFileHeader((PVOID)isr, &base) && base, g->Cs, g->Type);
    DbgPrint("system calls go to nt %d, star %x\n", RtlPcToFileHeader((PVOID)lstar, &base) && base, (ULONG)(__readmsr(0xc0000081) >> 32));
    DbgPrint("gs is the kpcr %d, thread %d, irql %d\n", (PKPCR)__readmsr(0xc0000101) == pcr, (PVOID)__readgsqword(0x188) == (PVOID)KeGetCurrentThread(), __readcr8() == KeGetCurrentIrql());
    DbgPrint("cr0 %x, wp %d, smep %d, smap %d, efer %x\n", (ULONG)__readcr0(), (int)(__readcr0() >> 16 & 1), (int)(__readcr4() >> 20 & 1), (int)(__readcr4() >> 21 & 1), (ULONG)__readmsr(0xc0000080));
    __cpuid(c, 1);
    DbgPrint("hypervisor bit %d, debug registers %d\n", c[2] < 0, __readdr(7) == 0x400);
    KeIpiGenericCall(Number, 0);
    for (i = 0; i < n; i++)
        for (j = 0; j < i; j++)
            twice += Ids[i] == Ids[j];
    DbgPrint("numbers of cpuid that come twice %d, rdtscp right %d\n", twice, Same == (LONG)n);
    __cpuid(c, 6);
    before = __readmsr(0xe8);
    DbgPrint("frequency counters %d, running %d\n", c[2] & 1, __readmsr(0xe8) > before);
    __cpuid(c, 0x40000000);
    DbgPrint("processors %d %d\n", KeQueryActiveProcessorCount(NULL) == KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), KeQueryMaximumProcessorCount() >= KeQueryActiveProcessorCount(NULL));
}
static VOID Pages(VOID)
{
    static ULONG Data = 0x12345678;
    PHYSICAL_ADDRESS cr3, a;
    PULONG64 top;
    ULONG64 base = 0, pte, code;
    ULONG i;
    PULONG map;
    SIZE_T got = 0;
    ULONG copy = 0;
    MM_COPY_ADDRESS from;
    cr3.QuadPart = __readcr3() & ~0xfffULL;
    top = MmGetVirtualForPhysical(cr3);
    for (i = 256; top && i < 512; i++)
        if ((top[i] & 0xffffffffff000ULL) == (ULONG64)cr3.QuadPart)
            base = 0xffff000000000000ULL | (ULONG64)i << 39;
    DbgPrint("page tables: found %d\n", base != 0);
    if (!base)
        return;
    pte = *(PULONG64)(base + ((ULONG64)&Data >> 9 & 0x7ffffffff8ULL));
    code = *(PULONG64)(base + ((ULONG64)(PVOID)Pages >> 9 & 0x7ffffffff8ULL));
    a = MmGetPhysicalAddress(&Data);
    DbgPrint("entry: there %d, writable %d, not runnable %d, frame %d\n", (int)(pte & 1), (int)(pte >> 1 & 1), (int)(pte >> 63), (pte & 0xffffffffff000ULL) == ((ULONG64)a.QuadPart & ~0xfffULL));
    DbgPrint("code: there %d, writable %d, runnable %d\n", (int)(code & 1), (int)(code >> 1 & 1), !(code >> 63));
    from.PhysicalAddress = a;
    DbgPrint("physical copy %x, same %d\n", MmCopyMemory(&copy, from, 4, MM_COPY_MEMORY_PHYSICAL, &got), copy == Data && got == 4);
    from.PhysicalAddress.QuadPart = 0x7fffffffff000;
    DbgPrint("physical copy of nothing %x\n", MmCopyMemory(&copy, from, 4, MM_COPY_MEMORY_PHYSICAL, &got));
    a.QuadPart &= ~0xfffULL;
    map = MmMapIoSpaceEx(a, PAGE_SIZE, PAGE_READWRITE);
    if (map) {
        map[((ULONG_PTR)&Data & 0xfff) / 4] = 0x55aa;
        DbgPrint("second view: same memory %d\n", Data == 0x55aa);
        MmUnmapIoSpace(map, PAGE_SIZE);
    } else
        DbgPrint("no second view of memory that is in use\n");
}
static VOID Clock(VOID)
{
    LARGE_INTEGER a, b, t, f;
    ULONG64 i = KeQueryInterruptTime();
    KeQuerySystemTime(&a);
    t.QuadPart = -500000;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
    KeQuerySystemTime(&b);
    i = KeQueryInterruptTime() - i;
    KeQueryPerformanceCounter(&f);
    DbgPrint("50 ms: system time %d, interrupt time %d, counter %d\n", (b.QuadPart - a.QuadPart) / 10000 >= 50 && (b.QuadPart - a.QuadPart) / 10000 < 80, i / 10000 >= 50 && i / 10000 < 80, f.QuadPart == 10000000);
    DbgPrint("shared page: build %d, debugger %d, secure boot %d\n", SharedUserData->NtBuildNumber == (NtBuildNumber & 0xffff), SharedUserData->KdDebuggerEnabled, SharedUserData->DbgSecureBootEnabled);
}
static VOID Integrity(VOID)
{
    struct { ULONG Size, Options; } ci = { 8, 0 };
    struct { BOOLEAN Enabled, NotPresent; } kd = { 9, 9 };
    struct { BOOLEAN Enabled, Capable; } sb = { 9, 9 };
    ULONG n;
    NTSTATUS s = ZwQuerySystemInformation(103, &ci, sizeof(ci), &n);
    DbgPrint("integrity %x: on %d, test signing %d, memory integrity %d\n", s, ci.Options & 1, ci.Options >> 1 & 1, ci.Options >> 10 & 1);
    s = ZwQuerySystemInformation(35, &kd, sizeof(kd), &n);
    DbgPrint("debugger %x: %d %d, variables %d\n", s, kd.Enabled, kd.NotPresent, kd.Enabled == *KdDebuggerEnabled && kd.NotPresent == *KdDebuggerNotPresent);
    s = ZwQuerySystemInformation(145, &sb, sizeof(sb), &n);
    DbgPrint("secure boot %x: %d %d\n", s, sb.Enabled, sb.Capable);
    DbgPrint("refresh of the debugger %x\n", KdRefreshDebuggerNotPresent());
}
static VOID Threads(VOID)
{
    PETHREAD t = PsGetCurrentThread();
    ULONG_PTR low, high;
    PVOID base = NULL;
    IoGetStackLimits(&low, &high);
    DbgPrint("thread: number %d, process %d, system %d, stack %d, size %x\n", PsGetThreadId(t) == PsGetCurrentThreadId(), PsGetThreadProcess(t) == PsInitialSystemProcess, PsIsSystemThread(t),
             (ULONG_PTR)&low > low && (ULONG_PTR)&low < high, (ULONG)(high - low));
    DbgPrint("called from nt %d\n", RtlPcToFileHeader(_ReturnAddress(), &base) != NULL);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNREFERENCED_PARAMETER(path);
    __try {
        Threads();
        Clock();
        Processor();
        Integrity();
        Modules(o);
        Processes();
        Pages();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("an exception %x\n", GetExceptionCode());
    }
    return STATUS_UNSUCCESSFUL;
}
