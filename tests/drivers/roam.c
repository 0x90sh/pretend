/* Attaches to every process and reads its memory whenever a program loads a library, in the thread of
   that program. Afterwards the program has to find its own memory again. */
#include <ntifs.h>

NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS p);
NTKERNELAPI BOOLEAN KeIsAttachedProcess(VOID);
NTKERNELAPI POBJECT_TYPE ObGetObjectType(PVOID o);
NTKERNELAPI PUCHAR PsGetProcessImageFileName(PEPROCESS p);
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG need);
NTSYSAPI PVOID NTAPI RtlFindExportedRoutineByName(PVOID base, PCCH name);
typedef struct { PVOID a, b, Base; ULONG Size, Flags; USHORT c, d, e, Name; UCHAR Path[256]; } MODULE;
typedef struct { ULONG Count; MODULE M[1]; } MODULES;
typedef NTSTATUS (*VALIDATE)(PFILE_OBJECT, int, int, PVOID, PVOID, PLARGE_INTEGER, PUCHAR, int *, int *);
typedef PVOID (*FREE)(PVOID);
static VALIDATE Validate;
static FREE Release;
static int Times;

static PVOID Find(const char *name)
{
    ULONG n = 0, i;
    PVOID base = NULL;
    MODULES *l;
    ZwQuerySystemInformation(11, NULL, 0, &n);
    l = ExAllocatePool2(POOL_FLAG_PAGED, n + 0x1000, 'maoR');
    if (l && NT_SUCCESS(ZwQuerySystemInformation(11, l, n + 0x1000, &n)))
        for (i = 0; i < l->Count; i++)
            if (!_stricmp((char *)l->M[i].Path + l->M[i].Name, name))
                base = l->M[i].Base;
    if (l)
        ExFreePool(l);
    return base;
}
static NTSTATUS Signed(PCWSTR path)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    HANDLE h;
    PFILE_OBJECT f;
    KAPC_STATE away;
    ULONG64 *room = ExAllocatePool2(POOL_FLAG_NON_PAGED, 0x400, 'maoR');
    int n = 64, kind = 0;
    LARGE_INTEGER time = { 0 };
    NTSTATUS s;
    if (!room)
        return STATUS_NO_MEMORY;
    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&a, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    s = ZwOpenFile(&h, GENERIC_READ | SYNCHRONIZE, &a, &io, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_SYNCHRONOUS_IO_NONALERT);
    if (NT_SUCCESS(s)) {
        s = ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, (PVOID *)&f, NULL);
        if (NT_SUCCESS(s)) {
            KeStackAttachProcess(PsInitialSystemProcess, &away);
            s = Validate(f, 0, 0, room, room + 32, &time, (PUCHAR)(room + 64), &n, &kind);
            Release(room);
            Release(room + 32);
            KeUnstackDetachProcess(&away);
            ObDereferenceObject(f);
        }
        ZwClose(h);
    }
    ExFreePool(room);
    return s;
}

static int Read(volatile ULONG *at)
{
    __try {
        return *at != 0x12345678;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
static volatile PEPROCESS Target;
static volatile LONG Looks, Done;
static VOID Watcher(PVOID c)
{
    LARGE_INTEGER t;
    int n;
    UNREFERENCED_PARAMETER(c);
    t.QuadPart = -10000;
    for (n = 0; n < 60; n++) {
        KAPC_STATE a;
        KeStackAttachProcess(Target, &a);
        if (Read((ULONG *)0x7ffe0260))
            Looks++;
        KeDelayExecutionThread(KernelMode, FALSE, &t);
        if (PsGetCurrentProcess() == Target && Read((ULONG *)PsGetProcessPeb(Target)))
            Looks++;
        KeUnstackDetachProcess(&a);
        KeDelayExecutionThread(KernelMode, FALSE, &t);
    }
    Done = 1;
    PsTerminateSystemThread(0);
}
static HANDLE Program;
static ULONG Threads, Images;
static VOID Process(PEPROCESS p, HANDLE pid, PPS_CREATE_NOTIFY_INFO i)
{
    if (!i || Program || !i->ImageFileName || !wcsstr(i->ImageFileName->Buffer, L"walk.exe"))
        return;
    Program = pid;
    DbgPrint("program %s starts, id %d, command line %d, from the system %d\n", PsGetProcessImageFileName(p), PsGetProcessId(p) == pid,
             i->CommandLine && wcsstr(i->CommandLine->Buffer, L"walk.exe") != NULL, i->ParentProcessId == UlongToHandle(4));
}
static VOID Thread(HANDLE pid, HANDLE tid, BOOLEAN create)
{
    PETHREAD t = NULL;
    if (!Program || pid != Program || !create || Threads++)
        return;
    DbgPrint("its first thread %d, images before it %d\n", NT_SUCCESS(PsLookupThreadByThreadId(tid, &t)) && PsGetThreadProcessId(t) == pid, Images);
    if (t)
        ObDereferenceObject(t);
}
static VOID Early(PUNICODE_STRING name, HANDLE pid, PIMAGE_INFO i)
{
    if (Program && pid == Program && name && name->Buffer && Images++ < 2)
        DbgPrint("image %ws, in its own thread %d, a program %d\n", wcsrchr(name->Buffer, L'\\') + 1, PsGetCurrentProcessId() == pid,
                 *(USHORT *)i->ImageBase == 0x5a4d);
}
/* Walks the handle tables of all processes and removes the right to set the program's event.
   _HANDLE_TABLE_ENTRY: 1 bit unlocked, 16 bits reference count, 3 bits attributes, 44 bits object
   header, then 25 bits of access. */
typedef struct { volatile LONG64 Low; ULONG Rights, Rest; } ENTRY;
typedef BOOLEAN(NTAPI *SEEN)(PVOID table, ENTRY *e, HANDLE h, PVOID c);
typedef BOOLEAN(NTAPI *ENUM)(PVOID table, SEEN f, PVOID c, PHANDLE at);
static ULONG Entries, Files, Taken;
static BOOLEAN NTAPI Entry(PVOID table, ENTRY *e, HANDLE h, PVOID c)
{
    PVOID o = (PVOID)((ULONG64)(e->Low >> 20) << 4 | 0xffff000000000000 | 0);
    UCHAR b[512];
    ULONG n;
    UNREFERENCED_PARAMETER(table);
    UNREFERENCED_PARAMETER(h);
    o = (PUCHAR)o + 0x30;
    Entries++;
    if (ObGetObjectType(o) == *IoFileObjectType)
        Files++;
    if (*(BOOLEAN *)c && ObGetObjectType(o) == *ExEventObjectType && NT_SUCCESS(ObQueryNameString(o, (POBJECT_NAME_INFORMATION)b, sizeof b, &n)) &&
        ((PUNICODE_STRING)b)->Length > 12 && wcsstr(((PUNICODE_STRING)b)->Buffer, L"PdWalk")) {
        Taken += (e->Rights & EVENT_MODIFY_STATE) != 0;
        e->Rights &= ~EVENT_MODIFY_STATE;
    }
    InterlockedOr64(&e->Low, 1);
    return FALSE;
}
static VOID Handles(PEPROCESS home)
{
    UNICODE_STRING a = RTL_CONSTANT_STRING(L"ExEnumHandleTable");
    ENUM each = (ENUM)MmGetSystemRoutineAddress(&a);
    RTL_OSVERSIONINFOW v = { sizeof v };
    ULONG n, at, tables = 0, all = 0, mine = 0;
    PUCHAR first;
    /* _EPROCESS.ObjectTable */
    at = NT_SUCCESS(RtlGetVersion(&v)) && v.dwBuildNumber >= 26100 ? 0x300 : 0x570;
    first = *(PUCHAR *)((PUCHAR)PsInitialSystemProcess + at);
    if (!each || !first) {
        DbgPrint("no way to the handles: %d %d\n", each != NULL, first != NULL);
        return;
    }
    DbgPrint("table of the system %d %d\n", *(ULONG *)(first + 0x28), *(PEPROCESS *)(first + 0x10) == PsInitialSystemProcess);
    for (n = 4; n < 20000; n += 4) {
        PEPROCESS p;
        PVOID t;
        BOOLEAN own;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(UlongToHandle(n), &p)))
            continue;
        own = p == home;
        all++;
        if ((t = *(PVOID *)((PUCHAR)p + at)) != NULL) {
            ULONG before = Entries;
            tables++;
            each(t, Entry, &own, NULL);
            if (own)
                mine = Entries - before;
        }
        ObDereferenceObject(p);
    }
    DbgPrint("handle tables: of all %d, of the program more than ten %d, files %d, its event %d\n", tables == all, mine > 10, Files > 0, Taken);
}
static VOID Image(PUNICODE_STRING name, HANDLE pid, PIMAGE_INFO i)
{
    ULONG n, seen = 0, page = 0, peb = 0, twice = 0, away = 0;
    PEPROCESS p, home = PsGetCurrentProcess();
    ULONG mine;
    if (!pid || pid == PsGetCurrentProcessId() && i->SystemModeImage || !name || !wcsstr(name->Buffer, L"version.dll"))
        return;
    mine = *(volatile ULONG *)i->ImageBase;
    if (!Target) {
        HANDLE h;
        Handles(home);
        Target = home;
        if (NT_SUCCESS(PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, Watcher, NULL)))
            ZwClose(h);
    }
    {
        KAPC_STATE away;
        LARGE_INTEGER t;
        t.QuadPart = -2000000;
        KeStackAttachProcess(PsInitialSystemProcess, &away);
        KeDelayExecutionThread(KernelMode, FALSE, &t);
        KeUnstackDetachProcess(&away);
    }
    if (Validate && Release) {
        NTSTATUS a = Signed(L"\\SystemRoot\\System32\\kernel32.dll"), b = Signed(L"\\SystemRoot\\System32\\Wldap32.dll");
        DbgPrint("signed %x, in a catalog %x, its memory %d\n", a, b, Read((ULONG *)i->ImageBase) && *(volatile ULONG *)i->ImageBase == mine);
    }
    for (n = 4; n < 20000; n += 4) {
        KAPC_STATE a, b;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(UlongToHandle(n), &p)))
            continue;
        seen++;
        KeStackAttachProcess(p, &a);
        away += KeIsAttachedProcess() == (p != home);
        page += Read((ULONG *)0x7ffe0260);
        if (PsGetProcessPeb(p))
            peb += Read((ULONG *)PsGetProcessPeb(p));
        KeStackAttachProcess(PsInitialSystemProcess, &b);
        twice += PsGetCurrentProcess() == PsInitialSystemProcess;
        away += KeIsAttachedProcess();
        KeUnstackDetachProcess(&b);
        twice -= PsGetCurrentProcess() != p;
        KeUnstackDetachProcess(&a);
        away -= KeIsAttachedProcess();
        ObDereferenceObject(p);
    }
    DbgPrint("library %d: many processes %d, all visited %d, knows where it is %d, home %d, its memory %d\n", ++Times, seen > 20, twice == seen, away == 2 * seen, PsGetCurrentProcess() == home,
             Read((ULONG *)i->ImageBase) && *(volatile ULONG *)i->ImageBase == mine);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    UNREFERENCED_PARAMETER(o);
    PsRemoveLoadImageNotifyRoutine(Image);
    PsRemoveLoadImageNotifyRoutine(Early);
    PsRemoveCreateThreadNotifyRoutine(Thread);
    PsSetCreateProcessNotifyRoutineEx(Process, TRUE);
    while (Target && !Done) {
        LARGE_INTEGER t;
        t.QuadPart = -10000;
        KeDelayExecutionThread(KernelMode, FALSE, &t);
    }
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    PVOID ci = Find("CI.dll");
    UNREFERENCED_PARAMETER(path);
    if (ci) {
        Validate = (VALIDATE)RtlFindExportedRoutineByName(ci, "CiValidateFileObject");
        Release = (FREE)RtlFindExportedRoutineByName(ci, "CiFreePolicyInfo");
    }
    o->DriverUnload = Unload;
    DbgPrint("hears of programs %x, threads %x, images %x\n", PsSetCreateProcessNotifyRoutineEx(Process, FALSE), PsSetCreateThreadNotifyRoutine(Thread),
             PsSetLoadImageNotifyRoutine(Early));
    return PsSetLoadImageNotifyRoutine(Image);
}
