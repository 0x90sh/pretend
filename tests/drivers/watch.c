/* Logs processes, threads, images, handles and the registry. Blocks forbidden.exe, strips rights from
   handles to guarded.exe and protects the value Locked. */
#include <ntifs.h>

#define PROCESS_TERMINATE 0x0001
#define PROCESS_VM_OPERATION 0x0008
#define PROCESS_VM_READ 0x0010
#define PROCESS_VM_WRITE 0x0020
NTKERNELAPI PCHAR PsGetProcessImageFileName(PEPROCESS p);

static PVOID Handles;
static LARGE_INTEGER Registry;
static HANDLE Guarded;
static PEPROCESS Kept;
static LONG Threads;
static LONG Attached, Returned;

static BOOLEAN EndsWith(PCUNICODE_STRING s, PCWSTR end)
{
    UNICODE_STRING e, t;
    RtlInitUnicodeString(&e, end);
    if (!s || s->Length < e.Length)
        return FALSE;
    t.Buffer = s->Buffer + (s->Length - e.Length) / 2;
    t.Length = t.MaximumLength = e.Length;
    return RtlEqualUnicodeString(&t, &e, TRUE);
}
static VOID Process(PEPROCESS p, HANDLE pid, PPS_CREATE_NOTIFY_INFO i)
{
    if (!i) {
        DbgPrint("process %s ends, status %x\n", PsGetProcessImageFileName(p), PsGetProcessExitStatus(p));
        if (pid == Guarded) {
            Guarded = NULL;
            ObReferenceObject(p);
            Kept = p;
        }
        return;
    }
    DbgPrint("process %s starts, same pid %d, parent same as creator %d, irql %d\n", PsGetProcessImageFileName(p), PsGetProcessId(p) == pid,
             i->ParentProcessId == i->CreatingThreadId.UniqueProcess, KeGetCurrentIrql());
    DbgPrint("image %wZ command %wZ exact %d\n", i->ImageFileName, i->CommandLine, i->FileOpenNameAvailable);
    if (EndsWith(i->ImageFileName, L"\\forbidden.exe"))
        i->CreationStatus = STATUS_ACCESS_DENIED;
    if (EndsWith(i->ImageFileName, L"\\guarded.exe"))
        Guarded = pid;
}
static VOID Thread(HANDLE pid, HANDLE tid, BOOLEAN begins)
{
    PETHREAD t;
    InterlockedIncrement(&Threads);
    if (NT_SUCCESS(PsLookupThreadByThreadId(tid, &t))) {
        DbgPrint("thread %s, of its process %d\n", begins ? "starts" : "ends", PsGetThreadProcessId(t) == pid);
        ObDereferenceObject(t);
    }
}
static VOID Image(PUNICODE_STRING name, HANDLE pid, PIMAGE_INFO i)
{
    if (EndsWith(name, L"\\version.dll") || i->SystemModeImage)
        DbgPrint("image %wZ, pid 0 %d, system %d, aligned %d, extended %d\n", name, pid == NULL, i->SystemModeImage, ((ULONG_PTR)i->ImageBase & 0xfff) == 0,
                 i->ExtendedInfoPresent);
}
static OB_PREOP_CALLBACK_STATUS Before(PVOID context, POB_PRE_OPERATION_INFORMATION i)
{
    PACCESS_MASK a = &i->Parameters->CreateHandleInformation.DesiredAccess;
    if (i->ObjectType != *PsProcessType || PsGetProcessId(i->Object) != Guarded || !Guarded)
        return OB_PREOP_SUCCESS;
    DbgPrint("handle to guarded.exe, operation %d, kernel %d, wants %x, context %d\n", i->Operation, i->KernelHandle, *a, (int)(ULONG_PTR)context);
    *a &= ~(PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_TERMINATE);
    i->CallContext = (PVOID)77;
    return OB_PREOP_SUCCESS;
}
static VOID After(PVOID context, POB_POST_OPERATION_INFORMATION i)
{
    UNREFERENCED_PARAMETER(context);
    if (i->CallContext == (PVOID)77)
        DbgPrint("handle given, status %x, access %x\n", i->ReturnStatus, i->Parameters->CreateHandleInformation.GrantedAccess);
}
static NTSTATUS Key(PVOID context, PVOID what, PVOID data)
{
    REG_NOTIFY_CLASS c = (REG_NOTIFY_CLASS)(ULONG_PTR)what;
    PCUNICODE_STRING name;
    UNREFERENCED_PARAMETER(context);
    if (c == RegNtPreSetValueKey) {
        PREG_SET_VALUE_KEY_INFORMATION s = data;
        if (!s->ObjectContext && NT_SUCCESS(CmSetCallbackObjectContext(s->Object, &Registry, (PVOID)77, NULL)))
            Attached++;
        if (NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&Registry, s->Object, NULL, &name, 0))) {
            DbgPrint("value %wZ of %wZ, type %d, %d bytes\n", s->ValueName, name, s->Type, s->DataSize);
            CmCallbackReleaseKeyObjectIDEx(name);
        }
        if (EndsWith(s->ValueName, L"Locked"))
            return STATUS_ACCESS_DENIED;
    }
    if (c == RegNtPostSetValueKey) {
        PREG_POST_OPERATION_INFORMATION p = data;
        DbgPrint("value was set, status %x, context %d\n", p->Status, (int)(ULONG_PTR)p->ObjectContext);
    }
    if (c == RegNtCallbackObjectContextCleanup && ((PREG_CALLBACK_CONTEXT_CLEANUP_INFORMATION)data)->ObjectContext == (PVOID)77)
        Returned++;
    return STATUS_SUCCESS;
}
static VOID Unload(PDRIVER_OBJECT o)
{
    UNREFERENCED_PARAMETER(o);
    if (Kept) {
        HANDLE h = NULL;
        NTSTATUS s = ObOpenObjectByPointer(Kept, OBJ_KERNEL_HANDLE, NULL, PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, &h);
        DbgPrint("a handle to a process that has ended: %x, status %x\n", s, PsGetProcessExitStatus(Kept));
        if (h)
            ZwClose(h);
        {
            KAPC_STATE a;
            ULONG code = 0;
            KeStackAttachProcess(Kept, &a);
            __try {
                DbgPrint("reads %x\n", *(volatile ULONG *)0x7ffe0260);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                code = GetExceptionCode();
            }
            KeUnstackDetachProcess(&a);
            DbgPrint("inside of it: %x, back %d\n", code, PsGetCurrentProcess() == PsInitialSystemProcess);
        }
        ObDereferenceObject(Kept);
    }
    ObUnRegisterCallbacks(Handles);
    CmUnRegisterCallback(Registry);
    DbgPrint("all contexts returned %d\n", Attached > 0 && Attached == Returned);
    PsRemoveLoadImageNotifyRoutine(Image);
    PsRemoveCreateThreadNotifyRoutine(Thread);
    PsSetCreateProcessNotifyRoutineEx(Process, TRUE);
    DbgPrint("watch is gone, saw threads %d\n", Threads > 0);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    OB_OPERATION_REGISTRATION op[2] = { 0 };
    OB_CALLBACK_REGISTRATION r = { 0 };
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"321000");
    NTSTATUS s;

    UNREFERENCED_PARAMETER(path);
    op[0].ObjectType = PsProcessType;
    op[1].ObjectType = PsThreadType;
    op[0].Operations = op[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    op[0].PreOperation = op[1].PreOperation = Before;
    op[0].PostOperation = op[1].PostOperation = After;
    r.Version = OB_FLT_REGISTRATION_VERSION;
    r.OperationRegistrationCount = 2;
    r.RegistrationContext = (PVOID)5;
    r.OperationRegistration = op;
    r.Altitude = altitude;
    s = ObRegisterCallbacks(&r, &Handles);
    DbgPrint("handles %x\n", s);
    if (!NT_SUCCESS(s))
        return s;
    DbgPrint("same altitude again %x\n", ObRegisterCallbacks(&r, &r.RegistrationContext));
    s = PsSetCreateProcessNotifyRoutineEx(Process, FALSE);
    DbgPrint("processes %x, again %x\n", s, PsSetCreateProcessNotifyRoutineEx(Process, FALSE));
    DbgPrint("threads %x\n", PsSetCreateThreadNotifyRoutine(Thread));
    DbgPrint("images %x\n", PsSetLoadImageNotifyRoutine(Image));
    RtlInitUnicodeString(&altitude, L"321001");
    DbgPrint("registry %x\n", CmRegisterCallbackEx(Key, &altitude, o, NULL, &Registry, NULL));
    o->DriverUnload = Unload;
    return STATUS_SUCCESS;
}
