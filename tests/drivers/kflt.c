/* A minifilter that enlists in a transaction (FltEnlistInTransaction). The real fltMgr.sys runs a
   transaction manager and a resource manager of its own and passes the notifications on. */
#include <fltKernel.h>

static PFLT_FILTER Filter;
static PFLT_INSTANCE Instance;

static NTSTATUS FLTAPI Setup(PCFLT_RELATED_OBJECTS o, FLT_INSTANCE_SETUP_FLAGS f, DEVICE_TYPE d, FLT_FILESYSTEM_TYPE t)
{
    UNREFERENCED_PARAMETER(f);
    UNREFERENCED_PARAMETER(d);
    UNREFERENCED_PARAMETER(t);
    Instance = o->Instance;
    return STATUS_SUCCESS;
}
static NTSTATUS FLTAPI Heard(PCFLT_RELATED_OBJECTS o, PFLT_CONTEXT c, ULONG what)
{
    DbgPrint("  hears %x, context %d, a transaction %d\n", what, *(int *)c, o->Transaction != NULL);
    return STATUS_SUCCESS;
}
static VOID FLTAPI Gone(PFLT_CONTEXT c, FLT_CONTEXT_TYPE t)
{
    DbgPrint("  context %d of kind %x is gone\n", *(int *)c, t);
}
static NTSTATUS FLTAPI Unload(FLT_FILTER_UNLOAD_FLAGS f)
{
    UNREFERENCED_PARAMETER(f);
    FltUnregisterFilter(Filter);
    return STATUS_SUCCESS;
}
static VOID Once(int number, NOTIFICATION_MASK mask, BOOLEAN commit)
{
    OBJECT_ATTRIBUTES a;
    PKTRANSACTION t;
    PFLT_CONTEXT c;
    HANDLE h;
    InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateTransaction(&h, TRANSACTION_ALL_ACCESS, &a, NULL, NULL, 0, 0, 0, NULL, NULL)))
        return;
    ObReferenceObjectByHandle(h, 0, *TmTransactionObjectType, KernelMode, &t, NULL);
    if (NT_SUCCESS(FltAllocateContext(Filter, FLT_TRANSACTION_CONTEXT, sizeof(int), PagedPool, &c))) {
        *(int *)c = number;
        DbgPrint("%d: context %x, ", number, FltSetTransactionContext(Instance, t, FLT_SET_CONTEXT_KEEP_IF_EXISTS, c, NULL));
        DbgPrint("enlisted %x\n", FltEnlistInTransaction(Instance, t, c, mask));
        DbgPrint("once more %x\n", FltEnlistInTransaction(Instance, t, c, mask));
        FltReleaseContext(c);
    }
    DbgPrint("%s %x\n", commit ? "commit" : "roll back", commit ? ZwCommitTransaction(h, TRUE) : ZwRollbackTransaction(h, TRUE));
    ObDereferenceObject(t);
    ZwClose(h);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    static const FLT_CONTEXT_REGISTRATION contexts[] = { { FLT_TRANSACTION_CONTEXT, 0, Gone, sizeof(int), 'tlfK' }, { FLT_CONTEXT_END } };
    FLT_REGISTRATION r = { sizeof r, FLT_REGISTRATION_VERSION };
    NTSTATUS s;
    UNREFERENCED_PARAMETER(path);
    r.ContextRegistration = contexts;
    r.FilterUnloadCallback = Unload;
    r.InstanceSetupCallback = Setup;
    r.TransactionNotificationCallback = Heard;
    s = FltRegisterFilter(o, &r, &Filter);
    if (!NT_SUCCESS(s))
        return s;
    s = FltStartFiltering(Filter);
    DbgPrint("filters %x, on a volume %d\n", s, Instance != NULL);
    if (!Instance)
        return s;
    Once(1, TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, TRUE);
    Once(2, FLT_MAX_TRANSACTION_NOTIFICATIONS, TRUE);
    Once(3, TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, FALSE);
    return STATUS_SUCCESS;
}
