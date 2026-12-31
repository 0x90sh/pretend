/* A minifilter that logs opens, writes and changes of files, protects guarded.txt from deletion and
   renaming, and blocks opening secret.txt. */
#include <fltKernel.h>

static PFLT_FILTER Filter;
static LONG Writes;

static BOOLEAN Is(PCUNICODE_STRING name, PCWSTR last)
{
    UNICODE_STRING e;
    RtlInitUnicodeString(&e, last);
    return RtlEqualUnicodeString(name, &e, TRUE);
}
static PFLT_FILE_NAME_INFORMATION NameOf(PFLT_CALLBACK_DATA d)
{
    PFLT_FILE_NAME_INFORMATION n = NULL;
    NTSTATUS s = FltGetFileNameInformation(d, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &n);
    if (!NT_SUCCESS(s))
        return NULL;
    if (NT_SUCCESS(FltParseFileNameInformation(n)))
        return n;
    FltReleaseFileNameInformation(n);
    return NULL;
}
static FLT_PREOP_CALLBACK_STATUS BeforeCreate(PFLT_CALLBACK_DATA d, PCFLT_RELATED_OBJECTS o, PVOID *context)
{
    PFLT_FILE_NAME_INFORMATION n = NameOf(d);
    UNREFERENCED_PARAMETER(o);
    *context = NULL;
    if (!n)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (Is(&n->Extension, L"txt")) {
        DbgPrint("opens %wZ, volume %wZ, kernel %d\n", &n->Name, &n->Volume, d->RequestorMode == KernelMode);
        if (Is(&n->FinalComponent, L"secret.txt")) {
            FltReleaseFileNameInformation(n);
            d->IoStatus.Status = STATUS_ACCESS_DENIED;
            d->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        *context = (PVOID)7;
    }
    FltReleaseFileNameInformation(n);
    return *context ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
}
static FLT_POSTOP_CALLBACK_STATUS AfterCreate(PFLT_CALLBACK_DATA d, PCFLT_RELATED_OBJECTS o, PVOID context, FLT_POST_OPERATION_FLAGS f)
{
    BOOLEAN folder = FALSE;
    UNREFERENCED_PARAMETER(f);
    if (NT_SUCCESS(d->IoStatus.Status))
        FltIsDirectory(o->FileObject, o->Instance, &folder);
    DbgPrint("opened %x, did %d, folder %d, context %d\n", d->IoStatus.Status, (int)d->IoStatus.Information, folder, (int)(ULONG_PTR)context);
    return FLT_POSTOP_FINISHED_PROCESSING;
}
static FLT_PREOP_CALLBACK_STATUS BeforeWrite(PFLT_CALLBACK_DATA d, PCFLT_RELATED_OBJECTS o, PVOID *context)
{
    PUCHAR b = NULL;
    UNREFERENCED_PARAMETER(o);
    UNREFERENCED_PARAMETER(context);
    if (d->Iopb->Parameters.Write.MdlAddress)
        b = MmGetSystemAddressForMdlSafe(d->Iopb->Parameters.Write.MdlAddress, NormalPagePriority);
    else
        b = d->Iopb->Parameters.Write.WriteBuffer;
    InterlockedIncrement(&Writes);
    __try {
        DbgPrint("writes %d bytes at %d, first %02x\n", d->Iopb->Parameters.Write.Length, (int)d->Iopb->Parameters.Write.ByteOffset.QuadPart, b ? b[0] : 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("the bytes cannot be read\n");
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
static FLT_PREOP_CALLBACK_STATUS BeforeSet(PFLT_CALLBACK_DATA d, PCFLT_RELATED_OBJECTS o, PVOID *context)
{
    FILE_INFORMATION_CLASS c = d->Iopb->Parameters.SetFileInformation.FileInformationClass;
    PFLT_FILE_NAME_INFORMATION n;
    BOOLEAN stop;
    UNREFERENCED_PARAMETER(o);
    UNREFERENCED_PARAMETER(context);
    if (c != FileDispositionInformation && c != FileDispositionInformationEx && c != FileRenameInformation && c != FileRenameInformationEx)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    n = NameOf(d);
    if (!n)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    stop = Is(&n->FinalComponent, L"guarded.txt");
    DbgPrint("changes %wZ, class %d, stopped %d\n", &n->FinalComponent, c, stop);
    FltReleaseFileNameInformation(n);
    if (!stop)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    d->IoStatus.Status = STATUS_ACCESS_DENIED;
    return FLT_PREOP_COMPLETE;
}
static NTSTATUS Setup(PCFLT_RELATED_OBJECTS o, FLT_INSTANCE_SETUP_FLAGS f, DEVICE_TYPE t, FLT_FILESYSTEM_TYPE fs)
{
    UNREFERENCED_PARAMETER(o);
    DbgPrint("instance, flags %x, device %d, file system %d\n", f, t, fs);
    return STATUS_SUCCESS;
}
static NTSTATUS Unload(FLT_FILTER_UNLOAD_FLAGS f)
{
    UNREFERENCED_PARAMETER(f);
    FltUnregisterFilter(Filter);
    DbgPrint("filter is gone, saw writes %d\n", Writes);
    return STATUS_SUCCESS;
}
static const FLT_OPERATION_REGISTRATION Operations[] = {
    { IRP_MJ_CREATE, 0, BeforeCreate, AfterCreate },
    { IRP_MJ_WRITE, 0, BeforeWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, BeforeSet, NULL },
    { IRP_MJ_OPERATION_END }
};
static const FLT_REGISTRATION Registration = { sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0, NULL, Operations, Unload, Setup };

NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    NTSTATUS s;
    UNREFERENCED_PARAMETER(path);
    s = FltRegisterFilter(o, &Registration, &Filter);
    DbgPrint("register %x\n", s);
    if (!NT_SUCCESS(s))
        return s;
    s = FltStartFiltering(Filter);
    DbgPrint("start %x\n", s);
    if (!NT_SUCCESS(s))
        FltUnregisterFilter(Filter);
    return s;
}
