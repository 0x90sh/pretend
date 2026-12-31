// The flattened checksum of tests/programs/flat.c in the kernel, printed with DbgPrint while loading.
#include <ntddk.h>
#include <stdio.h>
#define printf DbgPrint
#define main sums
#include "../programs/flat.c"

NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNREFERENCED_PARAMETER(o);
    UNREFERENCED_PARAMETER(path);
    sums();
    return STATUS_SUCCESS;
}
