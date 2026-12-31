// Mitigations that a program enables for itself, each in a process of its own because they cannot be
// undone.
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG_PTR(NTAPI *Call)(ULONG_PTR);

static char own[MAX_PATH];
static unsigned char code[] = {0xb8, 42, 0, 0, 0, 0xc3};

static void set(PROCESS_MITIGATION_POLICY kind, DWORD flags) {
    BOOL r = SetProcessMitigationPolicy(kind, &flags, sizeof flags);
    DWORD e = r ? 0 : GetLastError(), now = 0;
    BOOL g = GetProcessMitigationPolicy(GetCurrentProcess(), kind, &now, sizeof now);
    printf("policy %d with %lx: %d %lu, now %d %lx\n", kind, flags, r, e, g, now);
}
static void say(const char *what, int ok) {
    DWORD e = ok ? 0 : GetLastError();
    printf("  %s: %d %lu\n", what, ok, e);
}

static void memory(void) {
    DWORD old;
    void *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    say("alloc rwx", p != NULL);
    p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE);
    say("alloc x", p != NULL);
    p = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    say("reserve rwx", p != NULL);
    p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    say("alloc rw", p != NULL);
    memcpy(p, code, sizeof code);
    say("to rx", VirtualProtect(p, 0x1000, PAGE_EXECUTE_READ, &old));
    say("to rwx", VirtualProtect(p, 0x1000, PAGE_EXECUTE_READWRITE, &old));
    say("to r", VirtualProtect(p, 0x1000, PAGE_READONLY, &old));
    char *mine = (char *)((size_t)memory & ~(size_t)0xfff);
    say("own code to rwx", VirtualProtect(mine, 0x1000, PAGE_EXECUTE_READWRITE, &old));
    say("own code to rwc", VirtualProtect(mine, 0x1000, PAGE_EXECUTE_WRITECOPY, &old));
    say("own code to rx", VirtualProtect(mine, 0x1000, PAGE_EXECUTE_READ, &old));
    say("own code to r and back", VirtualProtect(GetModuleHandleA("version"), 0x1000, PAGE_READONLY, &old));
    static int data[1024];
    char *head = (char *)GetModuleHandleA(NULL);
    say("own data to rx", VirtualProtect(data, 4, PAGE_EXECUTE_READ, &old));
    say("own data to rwx", VirtualProtect(data, 4, PAGE_EXECUTE_READWRITE, &old));
    say("own data to rwc", VirtualProtect(data, 4, PAGE_EXECUTE_WRITECOPY, &old));
    say("own head to rx", VirtualProtect(head, 4, PAGE_EXECUTE_READ, &old));
    say("own head to x", VirtualProtect(head, 4, PAGE_EXECUTE, &old));
    say("own head to rw", VirtualProtect(head, 4, PAGE_READWRITE, &old));
    say("written head to rx", (head[4]++, VirtualProtect(head, 4, PAGE_EXECUTE_READ, &old)));
    mine = (char *)GetModuleHandleA("version") + 0x1000;
    say("code to rw", VirtualProtect(mine, 4, PAGE_READWRITE, &old));
    say("code back to rx", VirtualProtect(mine, 4, PAGE_EXECUTE_READ, &old));
    say("code to r", VirtualProtect(mine, 4, PAGE_READONLY, &old));
    say("code back to rx", VirtualProtect(mine, 4, PAGE_EXECUTE_READ, &old));
    p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE, PAGE_READWRITE);
    say("commit x inside", VirtualAlloc(p, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READ) != NULL);
    p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE, PAGE_NOACCESS);
    say("commit rw inside", VirtualAlloc(p, 0x1000, MEM_COMMIT, PAGE_READWRITE) != NULL);
    HANDLE f = CreateFileA(own, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE s = CreateFileMappingA(f, NULL, PAGE_EXECUTE_READ, 0, 0, NULL);
    say("file section rx", s != NULL);
    say("file view rx", MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0) != NULL);
    p = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
    say("file view r", p != NULL);
    say("file view to rx", VirtualProtect(p, 0x1000, PAGE_EXECUTE_READ, &old));
    s = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    say("image view", MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0) != NULL);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 0x1000, NULL);
    say("section rwx", m != NULL);
    say("view rx", MapViewOfFile(m, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0) != NULL);
    say("view rw", MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) != NULL);
    say("load a library", LoadLibraryA("version.dll") != NULL);
}
static DWORD WINAPI thread_out(void *x) {
    DWORD out = 1;
    say("thread opts out", SetThreadInformation(GetCurrentThread(), ThreadDynamicCodePolicy, &out, sizeof out));
    say("alloc rwx", VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) != NULL);
    return 0;
}
static void child(void) {
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi = {0};
    char line[MAX_PATH + 20];
    sprintf(line, "\"%s\" nothing", own);
    BOOL r = CreateProcessA(own, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    say("start a process", r);
    if (r) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}
static void handles(void) {
    __try {
        say("event", SetEvent((HANDLE)0x7777774));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("  event: exception %lx\n", GetExceptionCode());
    }
    __try {
        say("close", CloseHandle((HANDLE)0x7777774));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("  close: exception %lx\n", GetExceptionCode());
    }
    __try {
        HANDLE e = CreateEventA(NULL, 0, 0, NULL);
        DWORD n;
        say("event as a file", WriteFile(e, "x", 1, &n, NULL));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("  event as a file: exception %lx\n", GetExceptionCode());
    }
}
static void started(DWORD64 policy, DWORD64 second, DWORD kids) {
    char room[256], line[MAX_PATH + 20];
    STARTUPINFOEXA si = {{sizeof si}};
    PROCESS_INFORMATION pi = {0};
    SIZE_T n = sizeof room;
    DWORD64 both[2] = {policy, second};
    si.lpAttributeList = (void *)room;
    InitializeProcThreadAttributeList((void *)room, 2, 0, &n);
    if (policy | second)
        say("attribute", UpdateProcThreadAttribute((void *)room, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, both, second ? 16 : 8, NULL, NULL));
    if (kids)
        say("attribute", UpdateProcThreadAttribute((void *)room, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &kids, 4, NULL, NULL));
    sprintf(line, "\"%s\" 20", own);
    fflush(stdout);
    BOOL r = CreateProcessA(own, line, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi);
    printf("%llx %llx %lx\n", policy, second, kids);
    say("start", r);
    fflush(stdout);
    if (r)
        WaitForSingleObject(pi.hProcess, INFINITE);
}
static void now(void) {
    static const int kinds[] = {2, 3, 4, 6, 8, 9, 10, 13, 14, 16};
    for (int i = 0; i < 10; i++) {
        DWORD v = 0;
        GetProcessMitigationPolicy(GetCurrentProcess(), kinds[i], &v, sizeof v);
        printf("  %d:%lx", kinds[i], v);
    }
    puts("");
}
static void library(void) {
    char to[MAX_PATH];
    sprintf(to, "%s.copy.dll", own);
    CopyFileA(own, to, FALSE);
    HMODULE h = LoadLibraryA(to);
    say("library without a signature", h != NULL);
    if (h)
        FreeLibrary(h);
    DeleteFileA(to);
    say("library of Windows", LoadLibraryA("winmm.dll") != NULL);
}
static void window(void) {
    Call c = (Call)GetProcAddress(LoadLibraryA("win32u.dll"), "NtUserGetThreadState");
    say("user32", LoadLibraryA("user32.dll") != NULL);
    if (c)
        printf("  a call into the window system: %lx\n", (long)c(0));
}

int main(int n, char **v) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 14);
    GetModuleFileNameA(NULL, own, MAX_PATH);
    if (n > 1) {
        int kind = atoi(v[1]);
        switch (kind) {
        case 1: {
            DWORD old;
            char *early = VirtualAlloc(NULL, 0x3000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            VirtualProtect(early, 0x1000, PAGE_EXECUTE_READ, &old);
            LoadLibraryA("version.dll");
            set(ProcessDynamicCodePolicy, 1);
            memory();
            say("early rx to x", VirtualProtect(early, 4, PAGE_EXECUTE, &old));
            say("early rx to rwx", VirtualProtect(early, 4, PAGE_EXECUTE_READWRITE, &old));
            say("early rwx to rwx", VirtualProtect(early + 0x1000, 4, PAGE_EXECUTE_READWRITE, &old));
            say("early rwx to rx", VirtualProtect(early + 0x2000, 4, PAGE_EXECUTE_READ, &old));
            say("both", VirtualProtect(early + 0x1000, 0x2000, PAGE_EXECUTE_READ, &old));
            set(ProcessDynamicCodePolicy, 0);
            fflush(stdout);
            TerminateProcess(GetCurrentProcess(), 1);
        }
        case 2:
            set(ProcessDynamicCodePolicy, 3);
            WaitForSingleObject(CreateThread(NULL, 0, thread_out, NULL, 0, NULL), INFINITE);
            say("alloc rwx", VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) != NULL);
            break;
        case 3:
            set(ProcessChildProcessPolicy, 1);
            child();
            set(ProcessChildProcessPolicy, 0);
            break;
        case 4:
            set(ProcessStrictHandleCheckPolicy, 1);
            set(ProcessStrictHandleCheckPolicy, 3);
            handles();
            set(ProcessStrictHandleCheckPolicy, 0);
            break;
        case 5:
            set(ProcessSignaturePolicy, 1);
            library();
            set(ProcessSignaturePolicy, 0);
            break;
        case 6:
            set(ProcessSystemCallDisablePolicy, 1);
            window();
            set(ProcessSystemCallDisablePolicy, 0);
            break;
        case 7:
            set(ProcessExtensionPointDisablePolicy, 1);
            set(ProcessFontDisablePolicy, 1);
            set(ProcessImageLoadPolicy, 1);
            set(ProcessImageLoadPolicy, 7);
            set(ProcessSideChannelIsolationPolicy, 1);
            set(ProcessRedirectionTrustPolicy, 1);
            set(ProcessControlFlowGuardPolicy, 1);
            set(ProcessUserShadowStackPolicy, 1);
            set(ProcessDEPPolicy, 1);
            say("no more places by chance", SetProcessMitigationPolicy(ProcessASLRPolicy, &(DWORD){0}, 4));
            library();
            child();
            break;
        case 8:
            set(ProcessDynamicCodePolicy, 8);
            set(ProcessDynamicCodePolicy, 4);
            set(ProcessDynamicCodePolicy, 0x100);
            set(ProcessChildProcessPolicy, 2);
            set(ProcessChildProcessPolicy, 4);
            set(ProcessChildProcessPolicy, 8);
            set(ProcessSignaturePolicy, 8);
            set(ProcessSignaturePolicy, 4);
            set(ProcessSignaturePolicy, 2);
            set(ProcessSystemCallDisablePolicy, 2);
            set(ProcessFontDisablePolicy, 2);
            set(ProcessImageLoadPolicy, 8);
            set(ProcessPayloadRestrictionPolicy, 1);
            set(ProcessSystemCallFilterPolicy, 1);
            break;
        case 9:
            LoadLibraryA("user32.dll");
            set(ProcessSystemCallDisablePolicy, 1);
            window();
            break;
        case 10:
            started(0, 0, 0);
            started(1ull << 44, 0, 0);
            started(3ull << 44, 0, 0);
            started(1ull << 36, 0, 0);
            started(3ull << 36, 0, 0);
            started(1ull << 24, 0, 0);
            started(1ull << 28, 0, 0);
            started(1ull << 32, 0, 0);
            started(1ull << 48 | 1ull << 52 | 1ull << 56 | 1ull << 60, 0, 0);
            started(3ull << 48, 0, 0);
            started(2ull << 44 | 2ull << 36, 0, 0);
            started(0, 1ull << 16, 0);
            started(0, 1ull << 24, 0);
            started(1ull << 36, 1ull << 20, 0);
            started(0, 0, 1);
            started(0, 0, 2);
            break;
        case 11:
            set(ProcessSignaturePolicy, 1);
            set(ProcessDynamicCodePolicy, 1);
            set(ProcessChildProcessPolicy, 2);
            set(ProcessStrictHandleCheckPolicy, 3);
            set(ProcessFontDisablePolicy, 1);
            started(0, 0, 0);
            break;
        case 20:
            now();
            if (0)
                child();
            break;
        }
        fflush(stdout);
        return kind;
    }
    for (int i = 1; i < 12; i++) {
        STARTUPINFOA si = {sizeof si};
        PROCESS_INFORMATION pi = {0};
        char line[MAX_PATH + 20];
        sprintf(line, "\"%s\" %d", own, i);
        printf("%d\n", i);
        fflush(stdout);
        CreateProcessA(own, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD e = 0;
        GetExitCodeProcess(pi.hProcess, &e);
        printf("ended %lx\n", e);
    }
    return 0;
}
