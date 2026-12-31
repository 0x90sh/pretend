// libs: advapi32
#define WIN32_NO_STATUS
#include "api.h"
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winternl.h>

#define NT(result, name, ...) result(NTAPI *name)(__VA_ARGS__) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), #name)
#define ME GetCurrentProcess()

T(RtlGetLastNtStatus) {
    NT(LONG, RtlGetLastNtStatus, void);
    NT(ULONG, RtlNtStatusToDosError, LONG);
    CreateFileA("pd-nothing.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("no file %lx, error %lu", RtlGetLastNtStatus(), GetLastError());
    CreateFileA("pd-nothing\\nothing.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("no folder %lx, error %lu", RtlGetLastNtStatus(), GetLastError());
    SetLastError(5);
    say("another error set %lx", RtlGetLastNtStatus());
    CloseHandle(CreateEventA(NULL, FALSE, FALSE, NULL));
    say("after what works %lx", RtlGetLastNtStatus());
    ULONG e = RtlNtStatusToDosError(STATUS_DISK_FULL);
    say("one that was looked up %lx, %lu", RtlGetLastNtStatus(), e);
}
static HANDLE got;
static LONG opens(const WCHAR *name, HANDLE in, ACCESS_MASK rights, ULONG share, ULONG how, ULONG_PTR *info) {
    NT(LONG, NtOpenFile, HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
    UNICODE_STRING s;
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK b = {0};
    s.Buffer = (WCHAR *)name, s.Length = (USHORT)(wcslen(name) * 2), s.MaximumLength = s.Length + 2;
    InitializeObjectAttributes(&a, &s, OBJ_CASE_INSENSITIVE, in, NULL);
    b.Information = 77, got = NULL;
    LONG r = NtOpenFile(&got, rights, &a, &b, share, how);
    *info = b.Information;
    return r;
}
T(NtOpenFile) {
    WCHAR here[MAX_PATH] = L"\\??\\", path[MAX_PATH + 40];
    ULONG_PTR i;
    DWORD n;
    char text[10] = "";
    GetCurrentDirectoryW(MAX_PATH - 4, here + 4);
    HANDLE h = CreateFileA("pd-open.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, "content", 7, &n, NULL);
    CloseHandle(h);
    swprintf(path, _countof(path), L"%s\\PD-open.TXT", here);
    LONG r = opens(path, NULL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT, &i);
    ReadFile(got, text, 7, &n, NULL);
    say("%lx, %d, %s", r, (int)i, text);
    HANDLE one = got;
    say("to write while it is read %lx", opens(path, NULL, FILE_GENERIC_WRITE, FILE_SHARE_READ, 0, &i));
    CloseHandle(one);
    HANDLE dir;
    say("the folder %lx", opens(here, NULL, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, &i));
    dir = got;
    say("from the folder %lx", opens(L"pd-open.txt", dir, FILE_READ_ATTRIBUTES, 7, 0, &i));
    CloseHandle(got);
    r = opens(L"pd-none.txt", dir, FILE_READ_ATTRIBUTES, 7, 0, &i);
    say("no such file %lx", r);
    say("no such folder %lx", opens(L"pd-none\\pd.txt", dir, FILE_READ_ATTRIBUTES, 7, 0, &i));
    say("a file as folder %lx", opens(L"pd-open.txt", dir, FILE_READ_ATTRIBUTES, 7, FILE_DIRECTORY_FILE, &i));
    say("the folder as file %lx", opens(here, NULL, FILE_READ_ATTRIBUTES, 7, FILE_NON_DIRECTORY_FILE, &i));
    say("a name of the other kind %lx", opens(here + 4, NULL, FILE_READ_ATTRIBUTES, 7, 0, &i));
    say("wrong letters %lx", opens(L"pd*.txt", dir, FILE_READ_ATTRIBUTES, 7, 0, &i));
    CloseHandle(dir);
    DeleteFileA("pd-open.txt");
}
T(RtlAllocateHeap) {
    NT(void *, RtlAllocateHeap, HANDLE, ULONG, SIZE_T);
    NT(BOOLEAN, RtlFreeHeap, HANDLE, ULONG, void *);
    NT(SIZE_T, RtlSizeHeap, HANDLE, ULONG, void *);
    HANDLE h = HeapCreate(0, 0x10000, 0x100000);
    BYTE *p = RtlAllocateHeap(h, HEAP_ZERO_MEMORY, 100);
    int sum = 0;
    for (int i = 0; i < 100; i++) sum += p[i];
    say("%d, sum %d, size %d, straight %d", p != NULL, sum, (int)RtlSizeHeap(h, 0, p), (ULONG_PTR)p % (2 * sizeof p) == 0);
    say("valid %d", HeapValidate(h, 0, p));
    say("freed %d", RtlFreeHeap(h, 0, p));
    p = RtlAllocateHeap(h, 0, 0);
    say("no bytes %d, size %d", p != NULL, (int)RtlSizeHeap(h, 0, p));
    RtlFreeHeap(h, 0, p);
    say_e("more than there is", RtlAllocateHeap(h, 0, 0x200000));
    ULONG code = 0;
    __try { RtlAllocateHeap(h, HEAP_GENERATE_EXCEPTIONS, 0x200000); } __except (code = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {}
    say("raised %lx", code);
    p = RtlAllocateHeap(GetProcessHeap(), 0, 10);
    say("as HeapAlloc: size %d", (int)HeapSize(GetProcessHeap(), 0, p));
    say("freed %d", HeapFree(GetProcessHeap(), 0, p));
    HeapDestroy(h);
}
T(NtCancelIoFileEx) {
    NT(LONG, NtCancelIoFileEx, HANDLE, void *, IO_STATUS_BLOCK *);
    HANDLE a = CreateNamedPipeA("\\\\.\\pipe\\pd-cancel", PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 100, 100, 0, NULL);
    HANDLE b = CreateFileA("\\\\.\\pipe\\pd-cancel", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    IO_STATUS_BLOCK s;
    OVERLAPPED o[2] = {0};
    char text[2][10];
    say("nothing to cancel %lx", NtCancelIoFileEx(a, NULL, &s));
    for (int i = 0; i < 2; i++) o[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL), ReadFile(a, text[i], 10, NULL, &o[i]);
    LONG r = NtCancelIoFileEx(a, &o[1], &s);
    say("second one %lx, told %lx", r, s.Status);
    r = WaitForSingleObject(o[1].hEvent, 5000);
    say("event %lx, result %lx", r, (DWORD)o[1].Internal);
    say("first one still waits %lx", (DWORD)o[0].Internal);
    say("again %lx", NtCancelIoFileEx(a, &o[1], &s));
    say("all %lx", NtCancelIoFileEx(a, NULL, &s));
    WaitForSingleObject(o[0].hEvent, 5000);
    say("result %lx", (DWORD)o[0].Internal);
    say("no handle %lx", NtCancelIoFileEx((HANDLE)0x5550, NULL, &s));
    CloseHandle(o[0].hEvent), CloseHandle(o[1].hEvent), CloseHandle(a), CloseHandle(b);
}
T(NtQueryVirtualMemory) {
    NT(LONG, NtQueryVirtualMemory, HANDLE, void *, int, void *, SIZE_T, SIZE_T *);
    BYTE *p = VirtualAlloc(NULL, 0x5000, MEM_RESERVE, PAGE_READWRITE);
    MEMORY_BASIC_INFORMATION m = {0};
    SIZE_T n = 0;
    VirtualAlloc(p + 0x1000, 0x2000, MEM_COMMIT, PAGE_READONLY);
    for (int i = 0; i < 4; i += i ? 2 : 1) {
        LONG r = NtQueryVirtualMemory(ME, p + i * 0x1000 + 5, 0, &m, sizeof m, &n);
        say("%d: %lx %d, from %d, %x bytes, %lx %lx %lx %lx", i, r, n == sizeof m, (int)((BYTE *)m.BaseAddress - p), (int)m.RegionSize, m.AllocationProtect, m.State, m.Protect, m.Type);
    }
    VirtualFree(p, 0, MEM_RELEASE);
    NtQueryVirtualMemory(ME, p, 0, &m, sizeof m, NULL);
    say("free: %lx %lx, belongs to nothing %d", m.State, m.Protect, m.AllocationBase == NULL);
    struct { UNICODE_STRING s; WCHAR w[600]; } f = {0};
    LONG r = NtQueryVirtualMemory(ME, GetModuleHandleA(NULL), 2, &f, sizeof f, &n);
    say("file %lx, a device %d, ends in .exe %d", r, !wcsncmp(f.s.Buffer, L"\\Device\\", 8), !_wcsnicmp(f.s.Buffer + f.s.Length / 2 - 4, L".exe", 4));
    say("no file there %lx", NtQueryVirtualMemory(ME, &m, 2, &f, sizeof f, &n));
    say("little room %lx", NtQueryVirtualMemory(ME, &m, 0, &m, 10, &n));
    say("unknown question %lx", NtQueryVirtualMemory(ME, &m, 99, &f, sizeof f, &n));
    say("no process %lx", NtQueryVirtualMemory(NULL, &m, 0, &m, sizeof m, &n));
    say("too high %lx", NtQueryVirtualMemory(ME, (void *)~0xfffull, 0, &m, sizeof m, &n));
}
T(NtQueryInformationToken) {
    NT(LONG, NtQueryInformationToken, HANDLE, int, void *, ULONG, ULONG *);
    static __declspec(align(8)) BYTE a[4096], b[4096];
    HANDLE t;
    ULONG n = 0, m = 0;
    OpenProcessToken(ME, TOKEN_QUERY, &t);
    LONG r = NtQueryInformationToken(t, TokenUser, a, 0, &n);
    say("how long %lx %d", r, n > sizeof(TOKEN_USER));
    r = NtQueryInformationToken(t, TokenUser, a, sizeof a, &m);
    say("user %lx %d, a sid %d", r, m == n, IsValidSid(((TOKEN_USER *)a)->User.Sid));
    GetTokenInformation(t, TokenUser, b, sizeof b, &n);
    say("as the other call %d %d", n == m, EqualSid(((TOKEN_USER *)a)->User.Sid, ((TOKEN_USER *)b)->User.Sid));
    r = NtQueryInformationToken(t, TokenType, a, 4, &n);
    say("kind %lx %lu, %lu", r, *(ULONG *)a, n);
    r = NtQueryInformationToken(t, TokenGroups, a, sizeof a, &n);
    int all = 0;
    for (DWORD i = 0; i < ((TOKEN_GROUPS *)a)->GroupCount; i++) all += IsWellKnownSid(((TOKEN_GROUPS *)a)->Groups[i].Sid, WinWorldSid);
    say("groups %lx, everyone %d", r, all);
    r = NtQueryInformationToken(t, TokenElevationType, a, 4, &n);
    say("raised %lx %d", r, *(ULONG *)a >= 1 && *(ULONG *)a <= 3);
    say("level of one that takes over %lx", NtQueryInformationToken(t, TokenImpersonationLevel, a, 4, &n));
    say("unknown question %lx", NtQueryInformationToken(t, 999, a, 4, &n));
    say("wrong size %lx", NtQueryInformationToken(t, TokenType, a, 2, &n));
    say("its own %lx", NtQueryInformationToken((HANDLE)-4, TokenType, a, 4, &n));
    say("no token %lx", NtQueryInformationToken(ME, TokenType, a, 4, &n));
    say("no handle %lx", NtQueryInformationToken((HANDLE)0x5550, TokenType, a, 4, &n));
    CloseHandle(t);
}
T(RtlGetNtVersionNumbers) {
    NT(void, RtlGetNtVersionNumbers, DWORD *, DWORD *, DWORD *);
    NT(LONG, RtlGetVersion, OSVERSIONINFOW *);
    DWORD a = 0, b = 77, c = 0;
    OSVERSIONINFOW v = {sizeof v};
    RtlGetNtVersionNumbers(&a, &b, &c);
    RtlGetVersion(&v);
    say("%lu.%lu, kind %lx", a, b, c >> 28);
    say("a build of windows 10 or later %d, close to the other call %d", (c & 0xffff) >= 10240, (c & 0xffff) <= v.dwBuildNumber);
    RtlGetNtVersionNumbers(NULL, NULL, &c);
    say("only the build %d", c != 0);
}
static VOID CALLBACK called(ULONG_PTR p) {
    ++*(int *)p;
}
static DWORD WINAPI leaves(void *mutex) {
    return WaitForSingleObject(mutex, 0);
}
T(NtWaitForSingleObject) {
    NT(LONG, NtWaitForSingleObject, HANDLE, BOOLEAN, LARGE_INTEGER *);
    HANDLE e = CreateEventA(NULL, FALSE, TRUE, NULL), m = CreateMutexA(NULL, FALSE, NULL);
    LARGE_INTEGER none = {0}, soon, past;
    int count = 0;
    soon.QuadPart = -100000, past.QuadPart = 1;
    say("set %lx", NtWaitForSingleObject(e, FALSE, NULL));
    say("no more %lx", NtWaitForSingleObject(e, FALSE, &none));
    say("10 ms %lx, a time long ago %lx", NtWaitForSingleObject(e, FALSE, &soon), NtWaitForSingleObject(e, FALSE, &past));
    QueueUserAPC(called, GetCurrentThread(), (ULONG_PTR)&count);
    LONG r = NtWaitForSingleObject(e, FALSE, &soon);
    say("a call waits %lx %d", r, count);
    r = NtWaitForSingleObject(e, TRUE, NULL);
    say("a call came %lx %d", r, count);
    HANDLE t = CreateThread(NULL, 0, leaves, m, 0, NULL);
    say("a thread %lx", NtWaitForSingleObject(t, FALSE, NULL));
    say("a mutex left behind %lx", NtWaitForSingleObject(m, FALSE, NULL));
    say("twice mine %lx", NtWaitForSingleObject(m, FALSE, NULL));
    HANDLE weak;
    DuplicateHandle(ME, e, ME, &weak, EVENT_MODIFY_STATE, FALSE, 0);
    say("no right %lx", NtWaitForSingleObject(weak, FALSE, &none));
    say("no handle %lx", NtWaitForSingleObject((HANDLE)0x5550, FALSE, &none));
    HKEY k;
    RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &k);
    say("a key %lx", NtWaitForSingleObject(k, FALSE, &none));
    RegCloseKey(k), CloseHandle(weak), CloseHandle(t), CloseHandle(m), CloseHandle(e);
}
T(NtQueryWnfStateData) {
    NT(LONG, NtQueryWnfStateData, const ULONG64 *, const void *, const void *, ULONG *, void *, ULONG *);
    NT(LONG, NtCreateWnfStateName, ULONG64 *, int, int, BOOLEAN, const void *, ULONG, void *);
    NT(LONG, NtUpdateWnfStateData, const ULONG64 *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    NT(LONG, NtDeleteWnfStateName, const ULONG64 *);
    SECURITY_DESCRIPTOR all;
    InitializeSecurityDescriptor(&all, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&all, TRUE, NULL, FALSE);
    ULONG64 name = 0;
    ULONG stamp = 77, n = 16;
    char b[16] = "";
    say("made %lx", NtCreateWnfStateName(&name, 3, 4, FALSE, NULL, 16, &all));
    LONG r = NtQueryWnfStateData(&name, NULL, NULL, &stamp, b, &n);
    say("empty %lx, stamp %lu, %lu bytes", r, stamp, n);
    NtUpdateWnfStateData(&name, "news", 5, NULL, NULL, 0, 0);
    NtUpdateWnfStateData(&name, "newer", 6, NULL, NULL, 0, 0);
    n = 16;
    r = NtQueryWnfStateData(&name, NULL, NULL, &stamp, b, &n);
    say("%lx, stamp %lu, %lu bytes, %s", r, stamp, n, b);
    n = 3;
    r = NtQueryWnfStateData(&name, NULL, NULL, &stamp, b, &n);
    say("little room %lx, %lu bytes", r, n);
    say("deleted %lx", NtDeleteWnfStateName(&name));
    n = 16;
    say("after that %lx", NtQueryWnfStateData(&name, NULL, NULL, &stamp, b, &n));
    name = 0;
    say("no name %lx", NtQueryWnfStateData(&name, NULL, NULL, &stamp, b, &n));
    // WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED
    static const ULONG64 quiet = 0x0d83063ea3bf1c75;
    n = 16;
    r = NtQueryWnfStateData(&quiet, NULL, NULL, &stamp, b, &n);
    say("quiet hours %lx, one number or none %d", r, n == 4 || n == 0);
}
