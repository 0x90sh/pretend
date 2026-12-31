/* Starts copies of itself from a section, in the steps that NtCreateUserProcess does alone, and
 * waits for their exit codes. 64-bit only, and only for the emulator. */
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll")

typedef struct {
    void *start;
    ULONG zero;
    SIZE_T reserve, commit;
    BYTE rest[32];
} Image;
typedef struct {
    void *old[2], *top, *limit, *low;
} Stack;

NTSTATUS NTAPI NtCreateSection(HANDLE *, ACCESS_MASK, void *, void *, ULONG, ULONG, HANDLE);
NTSTATUS NTAPI NtQuerySection(HANDLE, ULONG, void *, SIZE_T, void *);
NTSTATUS NTAPI NtCreateProcess(HANDLE *, ACCESS_MASK, void *, HANDLE, BOOLEAN, HANDLE, HANDLE, HANDLE);
NTSTATUS NTAPI NtCreateProcessEx(HANDLE *, ACCESS_MASK, void *, HANDLE, ULONG, HANDLE, HANDLE, HANDLE, ULONG);
NTSTATUS NTAPI NtCreateThread(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, CONTEXT *, Stack *, BOOLEAN);
NTSTATUS NTAPI NtCreateThreadEx(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
NTSTATUS NTAPI RtlCreateProcessParametersEx(BYTE **, UNICODE_STRING *, void *, void *, UNICODE_STRING *, void *, void *, void *, void *, void *, ULONG);
BYTE *NTAPI RtlDeNormalizeProcessParams(BYTE *);

/* Writes parameters whose texts are named by offsets. Only the environment has an address. */
static void give_params(HANDLE p, void *peb, WCHAR *me, WCHAR *line) {
    BYTE *own = *(BYTE **)(__readgsqword(0x60) + 0x20), *b;
    UNICODE_STRING image, command;
    RtlInitUnicodeString(&image, me);
    RtlInitUnicodeString(&command, line);
    if (RtlCreateProcessParametersEx(&b, &image, 0, 0, &command, 0, 0, 0, 0, 0, 1)) return;
    /* the standard handles are inherited, but the console is not */
    DuplicateHandle(GetCurrentProcess(), *(HANDLE *)(own + 0x10), p, (HANDLE *)(b + 0x10), 0, FALSE, DUPLICATE_SAME_ACCESS);
    memcpy(b + 0x20, own + 0x20, 24);
    ULONG len = *(ULONG *)b;
    SIZE_T more = *(SIZE_T *)(b + 0x3f0);
    BYTE *there = VirtualAllocEx(p, 0, len + more, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WriteProcessMemory(p, there + len, *(void **)(b + 0x80), more, 0);
    RtlDeNormalizeProcessParams(b);
    *(BYTE **)(b + 0x80) = there + len;
    WriteProcessMemory(p, there, b, len, 0);
    WriteProcessMemory(p, (BYTE *)peb + 0x20, &there, 8, 0);
}

static HANDLE on_own_stack(HANDLE p, void *start, void *arg) {
    static __declspec(align(16)) CONTEXT c;
    CLIENT_ID id = {0};
    Stack s = {0};
    HANDLE t = 0;
    s.low = VirtualAllocEx(p, 0, 0x100000, MEM_RESERVE, PAGE_READWRITE);
    s.top = (BYTE *)s.low + 0x100000;
    s.limit = VirtualAllocEx(p, (BYTE *)s.top - 0x10000, 0x10000, MEM_COMMIT, PAGE_READWRITE);
    VirtualAllocEx(p, (BYTE *)s.limit - 0x3000, 0x3000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    RtlCaptureContext(&c);
    c.Rip = (DWORD64)GetProcAddress(GetModuleHandleA("ntdll"), "RtlUserThreadStart");
    c.Rcx = (DWORD64)start, c.Rdx = (DWORD64)arg, c.Rsp = (DWORD64)s.top;
    NTSTATUS r = NtCreateThread(&t, THREAD_ALL_ACCESS, 0, p, &id, &c, &s, TRUE);
    printf("thread %lx, its number is right: %d", r, GetThreadId(t) == (DWORD)(ULONG_PTR)id.UniqueThread);
    printf(", suspended %lu\n", ResumeThread(t));
    return t;
}

int main(int n, char **v) {
    static WCHAR me[300], line[400];
    if (n > 1) {
        printf("copy %s says hello\n", v[1]);
        return 40 + atoi(v[1]);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameW(0, me, 300);
    for (int i = 1; i < 3; i++) {
        HANDLE s = 0, p = 0, t = 0, me_too = GetCurrentProcess();
        PROCESS_BASIC_INFORMATION about = {0};
        Image image = {0};
        DWORD code = 0;
        HANDLE f = CreateFileW(me, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
        NTSTATUS r = NtCreateSection(&s, SECTION_ALL_ACCESS, 0, 0, PAGE_READONLY, SEC_IMAGE, f);
        CloseHandle(f);
        NtQuerySection(s, 1, &image, sizeof image, 0);
        if (i == 1) r |= NtCreateProcessEx(&p, PROCESS_ALL_ACCESS, 0, me_too, 4, s, 0, 0, 0);
        else r |= NtCreateProcess(&p, PROCESS_ALL_ACCESS, 0, me_too, TRUE, s, 0, 0);
        NtQueryInformationProcess(p, ProcessBasicInformation, &about, sizeof about, 0);
        printf("process %lx, has not ended: %d\n", r, WaitForSingleObject(p, 0) == WAIT_TIMEOUT);
        swprintf(line, 400, L"\"%s\" %d", me, i);
        give_params(p, about.PebBaseAddress, me, line);
        if (i == 1) {
            r = NtCreateThreadEx(&t, THREAD_ALL_ACCESS, 0, p, image.start, about.PebBaseAddress, 0, 0, image.commit, image.reserve, 0);
            printf("thread %lx\n", r);
        } else t = on_own_stack(p, image.start, about.PebBaseAddress);
        printf("ended: %d", WaitForSingleObject(p, 30000) == WAIT_OBJECT_0);
        GetExitCodeProcess(p, &code);
        printf(", code %lu\n", code);
        CloseHandle(t), CloseHandle(p), CloseHandle(s);
    }
    return 0;
}
