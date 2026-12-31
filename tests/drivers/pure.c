#include <ntifs.h>
#include <ntstrsafe.h>

NTKERNELAPI PUCHAR PsGetProcessImageFileName(PEPROCESS p);
NTKERNELAPI POBJECT_TYPE ObGetObjectType(PVOID o);

#define TAG 'eruP'
#define SAY(...) DbgPrint(__VA_ARGS__)

typedef struct { LIST_ENTRY l; int n; } ITEM;
typedef struct { ULONG key; ULONG value; } PAIR;

static RTL_GENERIC_COMPARE_RESULTS NTAPI Compare(PRTL_AVL_TABLE t, PVOID a, PVOID b)
{
    ULONG x = ((PAIR *)a)->key, y = ((PAIR *)b)->key;
    UNREFERENCED_PARAMETER(t);
    return x < y ? GenericLessThan : x > y ? GenericGreaterThan : GenericEqual;
}
static PVOID NTAPI Take(PRTL_AVL_TABLE t, CLONG n)
{
    UNREFERENCED_PARAMETER(t);
    return ExAllocatePool2(POOL_FLAG_NON_PAGED, n, TAG);
}
static VOID NTAPI Give(PRTL_AVL_TABLE t, PVOID p)
{
    UNREFERENCED_PARAMETER(t);
    ExFreePoolWithTag(p, TAG);
}
static void Texts(void)
{
    UNICODE_STRING a, b, c;
    ANSI_STRING s;
    WCHAR room[64];
    GUID g;
    ULONG n = 0;

    RtlInitUnicodeString(&a, L"Hello World");
    RtlInitUnicodeString(&b, L"hello world");
    SAY("compare %d %d\n", RtlCompareUnicodeString(&a, &b, FALSE) != 0, RtlCompareUnicodeString(&a, &b, TRUE));
    SAY("equal %d prefix %d\n", RtlEqualUnicodeString(&a, &b, TRUE), RtlPrefixUnicodeString(&b, &a, TRUE));
    if (NT_SUCCESS(RtlUnicodeStringToAnsiString(&s, &a, TRUE))) {
        SAY("ansi %Z\n", &s);
        RtlFreeAnsiString(&s);
    }
    if (NT_SUCCESS(RtlUpcaseUnicodeString(&c, &a, TRUE))) {
        SAY("upper %wZ\n", &c);
        RtlFreeUnicodeString(&c);
    }
    RtlInitUnicodeString(&b, L"0x1F");
    RtlUnicodeStringToInteger(&b, 0, &n);
    SAY("number %u\n", n);
    RtlInitUnicodeString(&b, L"{12345678-1234-5678-9ABC-DEF012345678}");
    if (NT_SUCCESS(RtlGUIDFromString(&b, &g)) && NT_SUCCESS(RtlStringFromGUID(&g, &c))) {
        SAY("guid %wZ\n", &c);
        RtlFreeUnicodeString(&c);
    }
    RtlStringCbPrintfW(room, sizeof(room), L"%04d|%-5s|%x", 42, L"ab", 0xbeef);
    SAY("format %ws\n", room);
    RtlHashUnicodeString(&a, TRUE, HASH_STRING_ALGORITHM_X65599, &n);
    SAY("hash %x\n", n);
}
static void Numbers(void)
{
    TIME_FIELDS f;
    LARGE_INTEGER t;
    RTL_BITMAP map;
    ULONG bits[4] = { 0 }, seed = 7;

    t.QuadPart = 0x01d9000000000000;
    RtlTimeToTimeFields(&t, &f);
    SAY("time %d-%d-%d %d:%d:%d\n", f.Year, f.Month, f.Day, f.Hour, f.Minute, f.Second);
    RtlInitializeBitMap(&map, bits, 128);
    RtlSetBits(&map, 10, 20);
    SAY("bits %u set, clear run at %u, next at %u\n", RtlNumberOfSetBits(&map), RtlFindClearBits(&map, 40, 0), RtlFindClearBits(&map, 8, 12));
    SAY("random %x\n", RtlRandom(&seed));
    SAY("compare memory %u\n", (ULONG)RtlCompareMemory("abcdef", "abcxef", 6));
    SAY("crc %x\n", RtlCrc32("123456789", 9, 0));
}
static void Trees(void)
{
    RTL_AVL_TABLE t;
    PAIR p, *q;
    ULONG i, sum = 0;
    BOOLEAN fresh;

    RtlInitializeGenericTableAvl(&t, Compare, Take, Give, NULL);
    for (i = 0; i < 50; i++) {
        p.key = i * 7 % 50;
        p.value = i;
        RtlInsertElementGenericTableAvl(&t, &p, sizeof(p), &fresh);
    }
    p.key = 14;
    q = RtlLookupElementGenericTableAvl(&t, &p);
    for (i = 0, q = RtlEnumerateGenericTableAvl(&t, TRUE); q; q = RtlEnumerateGenericTableAvl(&t, FALSE), i++)
        sum += q->key * i;
    SAY("tree %u elements, sum %u\n", RtlNumberGenericTableElementsAvl(&t), sum);
    for (i = 0; i < 50; i++) {
        p.key = i;
        RtlDeleteElementGenericTableAvl(&t, &p);
    }
    SAY("tree empty %d\n", RtlIsGenericTableEmptyAvl(&t));
}
static void Locks(void)
{
    KSPIN_LOCK l;
    KIRQL old;
    KLOCK_QUEUE_HANDLE h;
    NPAGED_LOOKASIDE_LIST look;
    EX_RUNDOWN_REF down;
    LIST_ENTRY head;
    ITEM a, b;
    PVOID p, q;

    KeInitializeSpinLock(&l);
    KeAcquireSpinLock(&l, &old);
    SAY("spin irql %d old %d lock %d\n", KeGetCurrentIrql(), old, (int)l);
    KeReleaseSpinLock(&l, old);
    KeAcquireInStackQueuedSpinLock(&l, &h);
    SAY("queued irql %d held %d\n", KeGetCurrentIrql(), l != 0);
    KeReleaseInStackQueuedSpinLock(&h);
    SAY("irql %d lock %d\n", KeGetCurrentIrql(), (int)l);
    InitializeListHead(&head);
    a.n = 1;
    b.n = 2;
    ExInterlockedInsertTailList(&head, &a.l, &l);
    ExInterlockedInsertHeadList(&head, &b.l, &l);
    p = ExInterlockedRemoveHeadList(&head, &l);
    SAY("list %d\n", CONTAINING_RECORD(p, ITEM, l)->n);
    ExInitializeNPagedLookasideList(&look, NULL, NULL, 0, 64, TAG, 0);
    p = ExAllocateFromNPagedLookasideList(&look);
    ExFreeToNPagedLookasideList(&look, p);
    q = ExAllocateFromNPagedLookasideList(&look);
    SAY("lookaside same %d\n", p == q);
    ExFreeToNPagedLookasideList(&look, q);
    ExDeleteNPagedLookasideList(&look);
    ExInitializeRundownProtection(&down);
    SAY("rundown %d", ExAcquireRundownProtection(&down));
    ExReleaseRundownProtection(&down);
    ExWaitForRundownProtectionRelease(&down);
    SAY("rundown after %d\n", ExAcquireRundownProtection(&down));
}
static void Security(void)
{
    SECURITY_DESCRIPTOR sd;
    UCHAR room[200];
    PACL acl = (PACL)room;
    BOOLEAN there, usual;
    PACL back = NULL;
    NTSTATUS s;

    RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    RtlCreateAcl(acl, sizeof(room), ACL_REVISION);
    s = RtlAddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, SeExports->SeLocalSystemSid);
    SAY("ace %x\n", s);
    RtlSetDaclSecurityDescriptor(&sd, TRUE, acl, FALSE);
    RtlGetDaclSecurityDescriptor(&sd, &there, &back, &usual);
    SAY("acl %d %d, %u bytes, valid %d\n", there, back == acl, RtlLengthSecurityDescriptor(&sd), RtlValidSecurityDescriptor(&sd));
    SAY("sid %u bytes\n", RtlLengthSid(SeExports->SeAliasAdminsSid));
}
static void Objects(void)
{
    PEPROCESS p = PsGetCurrentProcess();

    SAY("process %u %s, id again %u\n", (ULONG)(ULONG_PTR)PsGetProcessId(p), (char *)PsGetProcessImageFileName(p), (ULONG)(ULONG_PTR)PsGetCurrentProcessId());
    SAY("system %d, thread is of it %d\n", p == PsInitialSystemProcess, PsGetThreadProcess(PsGetCurrentThread()) == p);
    SAY("type %d %d\n", ObGetObjectType(p) == *PsProcessType, ObGetObjectType(PsGetCurrentThread()) == *PsThreadType);
    SAY("mode %d, time %d\n", ExGetPreviousMode(), KeQueryTimeIncrement());
    KeEnterCriticalRegion();
    SAY("apcs off %d\n", KeAreApcsDisabled());
    KeLeaveCriticalRegion();
    SAY("apcs off %d\n", KeAreApcsDisabled());
}
static VOID Unload(PDRIVER_OBJECT o)
{
    UNREFERENCED_PARAMETER(o);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNREFERENCED_PARAMETER(path);
    o->DriverUnload = Unload;
    Texts();
    Numbers();
    Trees();
    Locks();
    Security();
    Objects();
    return STATUS_SUCCESS;
}
