/* Event sources of three kinds: one whose events describe themselves like those of TraceLoggingProvider.h, one like the
   macros of mc.exe, and one for WPP messages. They write only while a trace session listens. `listen` starts it when
   the driver is loaded, `listens` before that. What Windows passes to the callbacks and what the bytes mean is documented
   in wdm.h, evntprov.h, TraceLoggingProvider.h and the templates of WPP. */
#include <ntddk.h>

typedef VOID CLASSIC(LPCGUID id, UCHAR code, PVOID enable, PVOID context);
typedef NTSTATUS REGISTER(LPCGUID id, ULONG type, CLASSIC *callback, PVOID context, PREGHANDLE handle);
typedef NTSTATUS MESSAGE(ULONG64 logger, ULONG flags, LPCGUID id, USHORT number, ...);

static const GUID Ids[3] = {
    { 0x8d0f6a31, 0x52c4, 0x4f7e, { 0x9a, 0x1b, 0x3c, 0x77, 0x10, 0xe2, 0x45, 0x01 } },
    { 0x8d0f6a32, 0x52c4, 0x4f7e, { 0x9a, 0x1b, 0x3c, 0x77, 0x10, 0xe2, 0x45, 0x02 } },
    { 0x8d0f6a33, 0x52c4, 0x4f7e, { 0x9a, 0x1b, 0x3c, 0x77, 0x10, 0xe2, 0x45, 0x03 } },
};
/* the size of all bytes, then the name of the provider */
static const char Traits[] = "\x11\0" "Pretend.Listen";
/* the size of all bytes without the zero at the end, no tags, the name of the event, names and types of its fields */
static const char Started[] = "\x21\0" "\0" "Started\0" "Path\0" "\x01" "Count\0" "\x08" "Status\0" "\x88\x0e";

static REGHANDLE Handles[3];
static MESSAGE *Message;
static ULONG64 Logger;
static BOOLEAN On[2];

static VOID NTAPI Enabled(LPCGUID source, ULONG code, UCHAR level, ULONGLONG any, ULONGLONG all, PEVENT_FILTER_DESCRIPTOR filter, PVOID context)
{
    int i = (int)(ULONG_PTR)context;
    On[i] = code == 1;
    DbgPrint("source %d: code %d, level %x, keywords %I64x and %I64x, empty id %d, filter %d, has its handle %d\n", i, code, level, any, all, source->Data1 == 0, filter != NULL, Handles[i] != 0);
}
static VOID Told(LPCGUID id, UCHAR code, PVOID enable, PVOID context)
{
    Logger = *(ULONG64 *)enable;
    DbgPrint("messages %d: code %d, level %x, flags %x, id %x\n", (int)(ULONG_PTR)context, code, ((UCHAR *)enable)[2], ((ULONG *)enable)[1], id->Data1);
}
static VOID Part(PEVENT_DATA_DESCRIPTOR d, const void *at, ULONG size, ULONG kind)
{
    d->Ptr = (ULONGLONG)(ULONG_PTR)at;
    d->Size = size;
    d->Reserved = kind;
}
static VOID Write(VOID)
{
    static const WCHAR path[] = L"C:\\in.sys";
    EVENT_DESCRIPTOR event = { 0, 0, 11, 4, 0, 0, 0x10 };
    EVENT_DATA_DESCRIPTOR d[5];
    ULONG count = 3, status = 0xc0000022;
    Part(&d[0], Traits, sizeof(Traits), 2);
    Part(&d[1], Started, sizeof(Started) - 1, 1);
    Part(&d[2], path, sizeof(path), 0);
    Part(&d[3], &count, sizeof(count), 0);
    Part(&d[4], &status, sizeof(status), 0);
    if (On[0])
        EtwWriteTransfer(Handles[0], &event, NULL, NULL, 5, d);
    event.Id = 300;
    event.Channel = 0;
    event.Keyword = 0;
    if (On[1] && EtwEventEnabled(Handles[1], &event))
        EtwWrite(Handles[1], &event, NULL, 3, &d[2]);
    if (Logger)
        Message(Logger, 0x2b, &Ids[2], 10, path, sizeof(path), &count, sizeof(count), (PVOID)0);
}
static VOID Unload(PDRIVER_OBJECT o)
{
    int i;
    UNREFERENCED_PARAMETER(o);
    Write();
    for (i = 0; i < 3; i++)
        EtwUnregister(Handles[i]);
    DbgPrint("unregistered\n");
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    UNICODE_STRING a = RTL_CONSTANT_STRING(L"EtwRegisterClassicProvider"), b = RTL_CONSTANT_STRING(L"WmiTraceMessage");
    REGISTER *classic = (REGISTER *)MmGetSystemRoutineAddress(&a);
    int i;
    UNREFERENCED_PARAMETER(path);
    Message = (MESSAGE *)MmGetSystemRoutineAddress(&b);
    if (!classic || !Message)
        return STATUS_NOT_FOUND;
    for (i = 0; i < 2; i++)
        EtwRegister(&Ids[i], Enabled, (PVOID)(ULONG_PTR)i, &Handles[i]);
    EtwSetInformation(Handles[0], EventProviderSetTraits, (PVOID)Traits, sizeof(Traits));
    classic(&Ids[2], 0, Told, (PVOID)5, &Handles[2]);
    DbgPrint("registered, a session listens: %d %d\n", EtwProviderEnabled(Handles[0], 4, 0x10), EtwProviderEnabled(Handles[1], 4, 0));
    Write();
    o->DriverUnload = Unload;
    return STATUS_SUCCESS;
}
