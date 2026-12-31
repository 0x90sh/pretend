/* Calls into a loaded driver it does not import: finds it in the list of modules and resolves the
   function from its export table. Also writes a file from its own memory. */
#include <fltKernel.h>

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG kind, PVOID to, ULONG len, PULONG need);
NTSYSAPI PVOID NTAPI RtlFindExportedRoutineByName(PVOID image, PCCH name);
typedef struct { ULONG Count; struct { PVOID Section, Mapped, Base; ULONG Size, Flags; USHORT Load, Init, Loads, Name; UCHAR Path[256]; } M[1]; } MODULES;
typedef NTSTATUS (*REGISTER)(PDRIVER_OBJECT, const FLT_REGISTRATION *, PFLT_FILTER *);
typedef VOID (*UNREGISTER)(PFLT_FILTER);

static PVOID Find(PCCH name)
{
    ULONG i, need = 0;
    PVOID at = NULL;
    MODULES *l;
    ZwQuerySystemInformation(11, NULL, 0, &need);
    l = ExAllocatePool2(POOL_FLAG_PAGED, need + 0x1000, 'etaL');
    if (!l)
        return NULL;
    if (NT_SUCCESS(ZwQuerySystemInformation(11, l, need + 0x1000, NULL)))
        for (i = 0; i < l->Count; i++)
            if (!_stricmp((char *)l->M[i].Path + l->M[i].Name, name))
                at = l->M[i].Base;
    ExFreePool(l);
    return at;
}
static VOID File(VOID)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\SystemRoot\\Temp\\late.bin");
    LARGE_INTEGER at = { 0 };
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    char b[8] = "late", c[8] = { 0 };
    HANDLE h;
    NTSTATUS s;
    PFILE_OBJECT f;
    ULONG len = 0;
    int n;
    InitializeObjectAttributes(&a, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    s = ZwCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &a, &io, NULL, 0, 0, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(s))
        return;
    s = ZwWriteFile(h, NULL, NULL, NULL, &io, b, 5, &at, NULL);
    DbgPrint("written %x, %d bytes", s, (int)io.Information);
    s = ZwReadFile(h, NULL, NULL, NULL, &io, c, 8, &at, NULL);
    DbgPrint(", read back %x: %s\n", s, c);
    if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, (PVOID *)&f, NULL))) {
        FILE_STANDARD_INFORMATION i = { 0 };
        for (n = 0; n < 2; n++) {
            i.EndOfFile.QuadPart = 0;
            s = IoQueryFileInformation(f, FileStandardInformation, sizeof i, &i, &len);
            DbgPrint("by its object %x: %d bytes, %d of the answer\n", s, (int)i.EndOfFile.QuadPart, len);
        }
        ObDereferenceObject(f);
    }
    ZwClose(h);
    ZwDeleteFile(&a);
}
static VOID Unload(PDRIVER_OBJECT o) { UNREFERENCED_PARAMETER(o); }
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    FLT_REGISTRATION r = { sizeof r, FLT_REGISTRATION_VERSION };
    PVOID m = Find("fltmgr.sys");
    REGISTER reg = m ? (REGISTER)RtlFindExportedRoutineByName(m, "FltRegisterFilter") : NULL;
    UNREGISTER end = m ? (UNREGISTER)RtlFindExportedRoutineByName(m, "FltUnregisterFilter") : NULL;
    PFLT_FILTER f = NULL;
    NTSTATUS s;
    KIRQL q, q2;
    UNREFERENCED_PARAMETER(path);
    o->DriverUnload = Unload;
    DbgPrint("filter manager in the list %d, its functions %d\n", m != NULL, reg && end);
    if (reg && end) {
        KeRaiseIrql(APC_LEVEL, &q);
        s = reg(o, &r, &f);
        q2 = KeGetCurrentIrql();
        KeLowerIrql(q);
        DbgPrint("registered %x at %d\n", s, q2);
        if (f)
            end(f);
    }
    File();
    return STATUS_SUCCESS;
}
