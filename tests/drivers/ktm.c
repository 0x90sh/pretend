/* A kernel resource manager whose callback follows the phases of a transaction (TmEnableCallbacks).
   Phases and status values are the same as in user mode, see tests/windows/ktm.c. */
#include <ntifs.h>

NTKERNELAPI PKTRANSACTION TmCurrentTransaction(VOID);
extern POBJECT_TYPE *TmTransactionObjectType, *TmEnlistmentObjectType, *TmResourceManagerObjectType;

static PKRESOURCEMANAGER Rm;
static HANDLE Tm, RmHandle;
/* what the callback does: 0 answers at once, 1 later, 2 rolls back on prepare, 3 reports a failure, 4
   raises an exception, 5 waits for another transaction that is rolled back meanwhile, 6 ends its
   thread */
static int How;
static KEVENT Later;
static PKTRANSACTION Now;
static PKENLISTMENT Left;
static HANDLE LeftHandle;

static NTSTATUS Heard(PKENLISTMENT e, PVOID rm, PVOID key, ULONG what, PLARGE_INTEGER clock, ULONG more, PVOID extra)
{
    NTSTATUS s = STATUS_SUCCESS;
    DbgPrint("  %d hears %x at clock %d, manager %d, %d more, irql %d\n", (int)(ULONG_PTR)key, what, clock->LowPart, (int)(ULONG_PTR)rm, more, KeGetCurrentIrql());
    UNREFERENCED_PARAMETER(extra);
    if (How == 1) {
        KeSetEvent(&Later, 0, FALSE);
        return STATUS_PENDING;
    }
    if (what == TRANSACTION_NOTIFY_PREPARE && How == 3)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (How == 4)
        ExRaiseStatus(STATUS_NOT_FOUND);
    if (How == 6) {
        How = 0;
        PsTerminateSystemThread(0);
    }
    if (Now)
        DbgPrint("  still active %d\n", TmIsTransactionActive(Now));
    if (How == 5 && what == TRANSACTION_NOTIFY_PREPARE) {
        LARGE_INTEGER limit;
        limit.QuadPart = -50000000;
        DbgPrint("  the other one was told %x\n", KeWaitForSingleObject(&Later, Executive, KernelMode, FALSE, &limit));
    }
    if (How == 5 && what == TRANSACTION_NOTIFY_ROLLBACK)
        KeSetEvent(&Later, 0, FALSE);
    switch (what) {
    case TRANSACTION_NOTIFY_PREPREPARE: s = TmPrePrepareComplete(e, clock); break;
    case TRANSACTION_NOTIFY_PREPARE: s = How == 2 ? TmRollbackEnlistment(e, NULL) : TmPrepareComplete(e, clock); break;
    case TRANSACTION_NOTIFY_COMMIT: s = TmCommitComplete(e, NULL); break;
    case TRANSACTION_NOTIFY_ROLLBACK: s = TmRollbackComplete(e, NULL); break;
    }
    DbgPrint("  answered %x\n", s);
    return STATUS_SUCCESS;
}
static HANDLE Begin(PKTRANSACTION *t)
{
    OBJECT_ATTRIBUTES a;
    HANDLE h = NULL;
    InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    ZwCreateTransaction(&h, TRANSACTION_ALL_ACCESS, &a, NULL, NULL, 0, 0, 0, NULL, NULL);
    ObReferenceObjectByHandle(h, 0, *TmTransactionObjectType, KernelMode, t, NULL);
    return h;
}
static HANDLE Enlist(PKTRANSACTION t, ULONG mask, int key, PKENLISTMENT *e)
{
    OBJECT_ATTRIBUTES a;
    HANDLE h = NULL;
    NTSTATUS s;
    InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    s = TmCreateEnlistment(&h, KernelMode, ENLISTMENT_ALL_ACCESS, &a, Rm, t, 0, mask, (PVOID)(ULONG_PTR)key);
    if (!NT_SUCCESS(s)) {
        DbgPrint("enlist: %x\n", s);
        return NULL;
    }
    ObReferenceObjectByHandle(h, 0, *TmEnlistmentObjectType, KernelMode, e, NULL);
    return h;
}
static VOID End(HANDLE th, PKTRANSACTION t, HANDLE eh, PKENLISTMENT e)
{
    TRANSACTION_BASIC_INFORMATION b = { 0 };
    ZwQueryInformationTransaction(th, TransactionBasicInformation, &b, sizeof b, NULL);
    DbgPrint("outcome %d, active %d\n", b.Outcome, TmIsTransactionActive(t));
    ObDereferenceObject(e);
    ZwClose(eh);
    ObDereferenceObject(t);
    ZwClose(th);
}
static VOID Second(PVOID e)
{
    KeWaitForSingleObject(&Later, Executive, KernelMode, FALSE, NULL);
    DbgPrint("later: %x\n", TmPrepareComplete(e, NULL));
    KeWaitForSingleObject(&Later, Executive, KernelMode, FALSE, NULL);
    DbgPrint("later: %x\n", TmCommitComplete(e, NULL));
    PsTerminateSystemThread(0);
}
static VOID Other(PVOID t)
{
    LARGE_INTEGER a_while;
    a_while.QuadPart = -100000;
    KeDelayExecutionThread(KernelMode, FALSE, &a_while);
    DbgPrint("other: roll back %x\n", TmRollbackTransaction(t, TRUE));
    PsTerminateSystemThread(0);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    UNREFERENCED_PARAMETER(o);
    ObDereferenceObject(Left);
    ZwClose(LeftHandle);
    ZwClose(RmHandle);
    ObDereferenceObject(Rm);
    ZwClose(Tm);
}
#define FULL (TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK)
static VOID More(VOID)
{
    OBJECT_ATTRIBUTES a;
    TRANSACTION_BASIC_INFORMATION b = { 0 };
    PKRESOURCEMANAGER keep = Rm, rm;
    PKTRANSACTION t, u;
    PKENLISTMENT e, f;
    HANDLE th, uh, eh, fh, thread, h;
    GUID g = { 0x55667788, 1, 2, { 3 } };
    int i;
    InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    DbgPrint("the routine leaves with an exception\n");
    for (i = 0; i < 2; i++) {
        th = Begin(&t);
        eh = Enlist(t, FULL, 10 + i, &e);
        How = i ? 0 : 4;
        __try {
            DbgPrint("roll back %x\n", TmRollbackTransaction(t, TRUE));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("exception %x\n", GetExceptionCode());
        }
        End(th, t, eh, e);
    }

    DbgPrint("two at the same time\n");
    How = 5;
    KeClearEvent(&Later);
    th = Begin(&t);
    uh = Begin(&u);
    eh = Enlist(t, FULL, 12, &e);
    fh = Enlist(u, FULL, 13, &f);
    PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, &a, NULL, NULL, Other, u);
    DbgPrint("commit %x\n", TmCommitTransaction(t, TRUE));
    ZwWaitForSingleObject(thread, FALSE, NULL);
    ZwClose(thread);
    End(uh, u, fh, f);
    End(th, t, eh, e);

    DbgPrint("its thread ends in the routine\n");
    How = 6;
    th = Begin(&t);
    eh = Enlist(t, FULL, 18, &e);
    LeftHandle = Enlist(t, FULL, 19, &Left);
    PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, &a, NULL, NULL, Other, t);
    ZwWaitForSingleObject(thread, FALSE, NULL);
    ZwClose(thread);
    End(th, t, eh, e);

    DbgPrint("in the steps\n");
    How = 0;
    th = Begin(&t);
    Now = t;
    eh = Enlist(t, FULL, 14, &e);
    DbgPrint("commit %x\n", TmCommitTransaction(t, TRUE));
    Now = NULL;
    End(th, t, eh, e);

    DbgPrint("only a pointer to the enlistment\n");
    for (i = 0; i < 2; i++) {
        th = Begin(&t);
        eh = Enlist(t, FULL, 15 + i, &e);
        ZwClose(eh);
        ZwQueryInformationTransaction(th, TransactionBasicInformation, &b, sizeof b, NULL);
        DbgPrint("outcome %d\n", b.Outcome);
        DbgPrint("end %x\n", i ? TmRollbackTransaction(t, TRUE) : TmCommitTransaction(t, TRUE));
        ZwQueryInformationTransaction(th, TransactionBasicInformation, &b, sizeof b, NULL);
        DbgPrint("outcome %d\n", b.Outcome);
        ObDereferenceObject(e);
        ObDereferenceObject(t);
        ZwClose(th);
    }

    DbgPrint("only a pointer to the resource manager\n");
    ZwCreateResourceManager(&h, RESOURCEMANAGER_ALL_ACCESS, Tm, &g, &a, RESOURCE_MANAGER_VOLATILE, NULL);
    ObReferenceObjectByHandle(h, 0, *TmResourceManagerObjectType, KernelMode, &rm, NULL);
    TmEnableCallbacks(rm, Heard, (PVOID)78);
    Rm = rm;
    th = Begin(&t);
    eh = Enlist(t, FULL, 17, &e);
    ZwClose(h);
    ZwQueryInformationTransaction(th, TransactionBasicInformation, &b, sizeof b, NULL);
    DbgPrint("outcome %d\n", b.Outcome);
    Rm = keep;
    ObDereferenceObject(rm);
    ZwQueryInformationTransaction(th, TransactionBasicInformation, &b, sizeof b, NULL);
    DbgPrint("without the pointer %d\n", b.Outcome);
    DbgPrint("commit %x\n", TmCommitTransaction(t, TRUE));
    End(th, t, eh, e);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    static const GUID id = { 0x11223344, 1, 2, { 3 } };
    TRANSACTIONMANAGER_BASIC_INFORMATION b = { 0 };
    OBJECT_ATTRIBUTES a;
    PKTRANSACTION t;
    PKENLISTMENT e, f;
    HANDLE th, eh, fh, thread;
    GUID g = id, got = { 0 };
    PVOID key = NULL;
    BOOLEAN last = 7;
    NTSTATUS s;
    UNREFERENCED_PARAMETER(path);
    o->DriverUnload = Unload;
    KeInitializeEvent(&Later, SynchronizationEvent, FALSE);
    InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    DbgPrint("manager %x\n", ZwCreateTransactionManager(&Tm, TRANSACTIONMANAGER_ALL_ACCESS, &a, NULL, TRANSACTION_MANAGER_VOLATILE, 0));
    DbgPrint("resource manager %x\n", ZwCreateResourceManager(&RmHandle, RESOURCEMANAGER_ALL_ACCESS, Tm, &g, &a, RESOURCE_MANAGER_VOLATILE, NULL));
    DbgPrint("its object %x\n", ObReferenceObjectByHandle(RmHandle, 0, *TmResourceManagerObjectType, KernelMode, &Rm, NULL));
    DbgPrint("no routine %x\n", TmEnableCallbacks(Rm, NULL, NULL));
    DbgPrint("routine %x\n", TmEnableCallbacks(Rm, Heard, (PVOID)77));
    DbgPrint("recover %x\n", TmRecoverResourceManager(Rm));
    DbgPrint("no transaction in this thread %d\n", TmCurrentTransaction() == NULL);

    DbgPrint("all steps\n");
    th = Begin(&t);
    eh = Enlist(t, TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, 1, &e);
    fh = Enlist(t, TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, 2, &f);
    TmGetTransactionId(t, &got);
    DbgPrint("an id %d, active %d\n", got.Data1 != 0, TmIsTransactionActive(t));
    DbgPrint("commit %x\n", ZwCommitTransaction(th, TRUE));
    ObDereferenceObject(f);
    ZwClose(fh);
    End(th, t, eh, e);

    DbgPrint("answers from another thread\n");
    How = 1;
    th = Begin(&t);
    eh = Enlist(t, TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, 3, &e);
    PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, &a, NULL, NULL, Second, e);
    DbgPrint("commit %x\n", TmCommitTransaction(t, TRUE));
    ZwWaitForSingleObject(thread, FALSE, NULL);
    ZwClose(thread);
    End(th, t, eh, e);

    DbgPrint("it undoes it\n");
    How = 2;
    th = Begin(&t);
    eh = Enlist(t, TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, 4, &e);
    DbgPrint("commit %x\n", ZwCommitTransaction(th, TRUE));
    End(th, t, eh, e);

    DbgPrint("somebody else does\n");
    How = 0;
    th = Begin(&t);
    eh = Enlist(t, TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, 5, &e);
    DbgPrint("key %x", TmReferenceEnlistmentKey(e, &key));
    DbgPrint(" is %d, ", (int)(ULONG_PTR)key);
    s = TmDereferenceEnlistmentKey(e, &last);
    DbgPrint("back %x last %d, ", s, last);
    s = TmDereferenceEnlistmentKey(e, &last);
    DbgPrint("back %x last %d, ", s, last);
    DbgPrint("once more %x %x\n", TmDereferenceEnlistmentKey(e, NULL), TmReferenceEnlistmentKey(e, &key));
    DbgPrint("roll back %x\n", TmRollbackTransaction(t, TRUE));
    DbgPrint("too late %x %x\n", TmCommitTransaction(t, TRUE), TmPrepareComplete(e, NULL));
    End(th, t, eh, e);

    DbgPrint("it leaves early\n");
    th = Begin(&t);
    eh = Enlist(t, TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK, 6, &e);
    DbgPrint("only read %x\n", TmReadOnlyEnlistment(e, NULL));
    DbgPrint("commit %x\n", ZwCommitTransaction(th, TRUE));
    End(th, t, eh, e);

    s = ZwQueryInformationTransactionManager(Tm, TransactionManagerBasicInformation, &b, sizeof b, NULL);
    DbgPrint("clock %x %d\n", s, b.VirtualClock.LowPart);
    More();
    return STATUS_SUCCESS;
}
