/* Asks CI.dll who signed three files: one with an embedded signature, one listed in a catalog, and
   this unsigned driver. CiValidateFileObject is undocumented: file, two flags, signer, time stamp,
   time, hash, hash length, kind. */
#include <ntifs.h>
#include <ntimage.h>

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG c, PVOID b, ULONG n, PULONG need);
NTSYSAPI PVOID NTAPI RtlFindExportedRoutineByName(PVOID base, PCCH name);
typedef struct { PVOID a, b, Base; ULONG Size, Flags; USHORT c, d, e, Name; UCHAR Path[256]; } MODULE;
typedef struct { ULONG Count; MODULE M[1]; } MODULES;
typedef NTSTATUS (*VALIDATE)(PFILE_OBJECT, int, int, PVOID, PVOID, PLARGE_INTEGER, PUCHAR, int *, int *);
typedef PVOID (*FREE)(PVOID);

static PVOID Find(const char *name)
{
    ULONG n = 0, i;
    PVOID base = NULL;
    MODULES *l;
    ZwQuerySystemInformation(11, NULL, 0, &n);
    l = ExAllocatePool2(POOL_FLAG_PAGED, n + 0x1000, 'ngiS');
    if (l && NT_SUCCESS(ZwQuerySystemInformation(11, l, n + 0x1000, &n)))
        for (i = 0; i < l->Count; i++)
            if (!_stricmp((char *)l->M[i].Path + l->M[i].Name, name))
                base = l->M[i].Base;
    if (l)
        ExFreePool(l);
    return base;
}
static VOID Ask(VALIDATE validate, FREE release, PCWSTR path)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    HANDLE h;
    PFILE_OBJECT f;
    ULONG64 signer[32] = { 0 }, stamp[32] = { 0 };
    UCHAR hash[64] = { 0 };
    int n = sizeof hash, kind = 0;
    LARGE_INTEGER time = { 0 };
    NTSTATUS s;
    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&a, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    s = ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &a, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(s)) {
        DbgPrint("%ws cannot be opened %x\n", path, s);
        return;
    }
    if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, (PVOID *)&f, NULL))) {
        s = validate(f, 0, 0, signer, stamp, &time, hash, &n, &kind);
        DbgPrint("%ws: %x, hash of %d bytes, kind %x, signer known %d\n", path, s, NT_SUCCESS(s) ? n : 0, NT_SUCCESS(s) ? kind : 0, signer[1] != 0 || signer[2] != 0);
        release(signer);
        release(stamp);
        ObDereferenceObject(f);
    }
    ZwClose(h);
}
static VOID Map(VOID)
{
    UNICODE_STRING dir = RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
    UNICODE_STRING some = RTL_CONSTANT_STRING(L"Microsoft-OneCore-CoreSystem-Core-*"), name;
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK io;
    HANDLE d, h, s;
    FILE_NAMES_INFORMATION *n = ExAllocatePool2(POOL_FLAG_PAGED, 0x1000, 'ngiS');
    BOOLEAN first = TRUE;
    int mapped = 0;
    InitializeObjectAttributes(&a, &dir, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!n || !NT_SUCCESS(ZwOpenFile(&d, FILE_LIST_DIRECTORY | SYNCHRONIZE, &a, &io, 7, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT)))
        return;
    while (NT_SUCCESS(ZwQueryDirectoryFile(d, NULL, NULL, NULL, &io, n, 0x1000, FileNamesInformation, TRUE, &some, first))) {
        PVOID at = NULL;
        SIZE_T size = 0;
        first = FALSE;
        name.Buffer = n->FileName;
        name.Length = name.MaximumLength = (USHORT)n->FileNameLength;
        InitializeObjectAttributes(&a, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, d, NULL);
        if (!NT_SUCCESS(ZwOpenFile(&h, GENERIC_READ | SYNCHRONIZE, &a, &io, 7, FILE_SYNCHRONOUS_IO_NONALERT)))
            continue;
        InitializeObjectAttributes(&a, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwCreateSection(&s, SECTION_MAP_READ, &a, NULL, PAGE_READONLY, SEC_COMMIT, h))) {
            if (NT_SUCCESS(ZwMapViewOfSection(s, ZwCurrentProcess(), &at, 0, 0, NULL, &size, ViewUnmap, 0, PAGE_READONLY))) {
                mapped += *(UCHAR *)at == 0x30;
                ZwUnmapViewOfSection(ZwCurrentProcess(), at);
            }
            ZwClose(s);
        }
        ZwClose(h);
    }
    ZwClose(d);
    ExFreePool(n);
    DbgPrint("catalogs mapped before: %d\n", mapped > 0);
}
static VOID Unload(PDRIVER_OBJECT o) { UNREFERENCED_PARAMETER(o); }
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    PVOID ci = Find("CI.dll");
    VALIDATE validate = ci ? (VALIDATE)RtlFindExportedRoutineByName(ci, "CiValidateFileObject") : NULL;
    FREE release = ci ? (FREE)RtlFindExportedRoutineByName(ci, "CiFreePolicyInfo") : NULL;
    UNREFERENCED_PARAMETER(path);
    o->DriverUnload = Unload;
    if (!validate || !release)
        return STATUS_NOT_FOUND;
    Map();
    Ask(validate, release, L"\\SystemRoot\\System32\\kernel32.dll");
    Ask(validate, release, L"\\SystemRoot\\System32\\Wldap32.dll");
    Ask(validate, release, L"\\SystemRoot\\System32\\drivers\\sign.sys");
    return STATUS_SUCCESS;
}
