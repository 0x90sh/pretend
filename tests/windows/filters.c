// libs: ntdll fltlib
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <fltuser.h>
#include <stdio.h>
static HANDLE last;
static NTSTATUS open(const wchar_t *name, DWORD access) {
    UNICODE_STRING u;
    OBJECT_ATTRIBUTES o;
    IO_STATUS_BLOCK s;
    RtlInitUnicodeString(&u, name);
    InitializeObjectAttributes(&o, &u, OBJ_CASE_INSENSITIVE, 0, 0);
    if (last) CloseHandle(last);
    last = 0;
    return NtCreateFile(&last, access, &o, &s, 0, 0, 3, FILE_OPEN, 0, 0, 0);
}
int main(void) {
    const wchar_t *ports[] = {L"\\pdNoSuchPort", L"pdNoSuchPort", L"\\Device\\Null", L"\\Device", L"\\pdNo\\Such", L""};
    for (int i = 0; i < 6; i++) {
        HANDLE h = 0;
        HRESULT r = FilterConnectCommunicationPort(ports[i], 0, 0, 0, 0, &h);
        printf("port \"%ls\": %lx %d\n", ports[i], r, h == INVALID_HANDLE_VALUE);
        r = FilterConnectCommunicationPort(ports[i], 0, "ab", 2, 0, &h);
        printf("  with something to say: %lx\n", r);
    }
    BYTE b[4096];
    DWORD n = 0;
    HANDLE f = 0;
    HFILTER x = 0;
    HFILTER_INSTANCE y = 0;
    printf("filters: %lx\n", FilterFindFirst(FilterAggregateStandardInformation, b, sizeof b, &n, &f));
    printf("volumes: %lx\n", FilterVolumeFindFirst(FilterVolumeStandardInformation, b, sizeof b, &n, &f));
    printf("instances: %lx\n", FilterInstanceFindFirst(L"FileInfo", InstanceBasicInformation, b, sizeof b, &n, &f));
    printf("a filter: %lx %lx\n", FilterCreate(L"pdnone", &x), FilterCreate(L"FileInfo", &x));
    printf("an instance: %lx\n", FilterInstanceCreate(L"pdnone", L"C:\\", 0, &y));
    printf("load, unload: %lx %lx\n", FilterLoad(L"pdnone"), FilterUnload(L"pdnone"));

    DWORD wants[] = {0, 1, 2, 4, 0x10, 0x20, 0x80, 0x100, 0x10000, 0x20000, 0x40000, 0x100000, 0x2000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000};
    for (int i = 0; i < 17; i++) printf("access %lx: %lx\n", wants[i], open(L"\\??\\FltMgr", wants[i]));
    printf("with more behind the name: %lx\n", open(L"\\??\\FltMgr\\x", 0x80));
    printf("the door without a name: %lx %lx\n", open(L"\\??\\FltMgrMsg", 0x80), open(L"\\Device\\FltMgrMsg", 0x100003));

    HANDLE h = CreateFileA("\\\\.\\FltMgr", 0, 3, 0, OPEN_EXISTING, 0, 0);
    DWORD codes[] = {0x84024, 0x84028, 0x8402c, 0x8400c, 0x88004, 0x88008, 0x8401f, 0x80000, 0x90000, 0x222000};
    for (int i = 0; i < 10; i++) {
        n = 7;
        BOOL ok = DeviceIoControl(h, codes[i], b, 64, b, 64, &n, 0);
        printf("request %lx: %d %lu %lu\n", codes[i], ok, ok ? 0 : GetLastError(), n);
    }

    DWORD hello[2] = {0x63706c43, 1}, second[2] = {0x63706c43, 2};
    HANDLE p = 0, first = 0;
    printf("cloud, nothing said: %lx, half: %lx\n", FilterConnectCommunicationPort(L"\\CLDMSGPORT", 0, 0, 0, 0, &p), FilterConnectCommunicationPort(L"\\CLDMSGPORT", 0, hello, 4, 0, &p));
    printf("the second kind before the first: %lx\n", FilterConnectCommunicationPort(L"\\CLDMSGPORT", 0, second, 8, 0, &p));
    printf("the first: %lx\n", FilterConnectCommunicationPort(L"\\CLDMSGPORT", 0, hello, 8, 0, &first));
    HRESULT r = FilterConnectCommunicationPort(L"\\CLDMSGPORT", 0, second, 8, 0, &p);
    OVERLAPPED o = {0};
    o.hEvent = CreateEventA(0, 1, 0, 0);
    HRESULT q = FilterGetMessage(p, (FILTER_MESSAGE_HEADER *)b, sizeof b, &o);
    printf("cloud: %lx, a message: %lx, wait %lx\n", r, q, WaitForSingleObject(o.hEvent, 50));
    if (r) return 1;
    CancelIo(p);
    n = 7;
    BOOL ok = GetOverlappedResult(p, &o, &n, TRUE);
    printf("taken back: %d %lu %lu\n", ok, ok ? 0 : GetLastError(), n);
    CloseHandle(p);
    CloseHandle(first);
    printf("after the first has gone: %lx\n", FilterConnectCommunicationPort(L"\\CLDMSGPORT", 0, second, 8, 0, &p));
    HRESULT(WINAPI * progress)(HANDLE *) = (void *)GetProcAddress(LoadLibraryA("cldapi.dll"), "CfOpenProgressEvent");
    HANDLE e = 0;
    r = progress(&e);
    printf("progress: %lx %d, %lx\n", r, e != 0, WaitForSingleObject(e, 0));
    printf("change it: %d %lu\n", OpenEventW(EVENT_MODIFY_STATE, 0, L"Global\\CfProgressEvent") != 0, GetLastError());
    return 0;
}
