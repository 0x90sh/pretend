// libs: advapi32
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>
#include <winternl.h>

static char self[MAX_PATH];
static void yes(const char *what, int ok) { printf("%s: %d error %lu\n", what, ok != 0, ok ? 0 : GetLastError()); }

static int start(const char *args, DWORD flags, HANDLE out, PROCESS_INFORMATION *p) {
    char cmd[400];
    STARTUPINFOA si = {sizeof si};
    sprintf(cmd, "\"%s\" %s", self, args);
    if (out) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = si.hStdError = out;
    }
    fflush(stdout);
    return CreateProcessA(NULL, cmd, NULL, NULL, TRUE, flags, NULL, NULL, &si, p);
}
static DWORD finish(PROCESS_INFORMATION *p) {
    DWORD c = 0;
    WaitForSingleObject(p->hProcess, INFINITE);
    GetExitCodeProcess(p->hProcess, &c);
    CloseHandle(p->hProcess);
    CloseHandle(p->hThread);
    return c;
}

static int child(int n, char **v) {
    if (!strcmp(v[1], "code")) return atoi(v[2]);
    if (!strcmp(v[1], "talk")) {
        char b[100] = "nothing";
        printf("child says %s, variable %s\n", v[2], getenv("PD_TEST") ? getenv("PD_TEST") : "none");
        fprintf(stderr, "and an error\n");
        return 4;
    }
    if (!strcmp(v[1], "event")) {
        HANDLE h = (HANDLE)(size_t)strtoull(v[2], NULL, 16);
        return SetEvent(h) ? 1 : 2;
    }
    if (!strcmp(v[1], "wait")) {
        Sleep(INFINITE);
        return 0;
    }
    if (!strcmp(v[1], "echo")) {
        char line[100];
        while (fgets(line, 100, stdin)) printf("<%s>\n", strtok(line, "\r\n"));
        return 0;
    }
    if (!strcmp(v[1], "alert")) {
        SleepEx(INFINITE, TRUE);
        return 9;
    }
    return 1;
}

#ifdef _WIN64
static const unsigned char body[] = {0x48, 0x83, 0xec, 0x28, 0xb8, 0, 0, 0, 0, 0x01, 0xc1, 0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xd0};
#define ADD 5
#define CALL 13
#else
static const unsigned char body[] = {0x8b, 0x44, 0x24, 0x04, 0x05, 0, 0, 0, 0, 0x50, 0xb8, 0, 0, 0, 0, 0xff, 0xd0};
#define ADD 5
#define CALL 11
#endif
static void *plant(HANDLE p, int add) {
    unsigned char b[sizeof body];
    void *to = VirtualAllocEx(p, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), *f = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "ExitProcess");
    SIZE_T n = 0;
    DWORD old;
    memcpy(b, body, sizeof b);
    memcpy(b + ADD, &add, 4);
    memcpy(b + CALL, &f, sizeof f);
    yes("write", WriteProcessMemory(p, to, b, sizeof b, &n) && n == sizeof b);
    yes("protect", VirtualProtectEx(p, to, 4096, PAGE_EXECUTE_READ, &old));
    char back[sizeof body];
    yes("read", ReadProcessMemory(p, to, back, sizeof back, &n) && !memcmp(b, back, sizeof back));
    return to;
}

static void injected(void) {
    PROCESS_INFORMATION p;
    start("wait", CREATE_SUSPENDED, NULL, &p);
    void *at = plant(p.hProcess, 100);
    HANDLE t = CreateRemoteThread(p.hProcess, NULL, 0, at, (void *)11, 0, NULL);
    yes("remote thread", t != NULL);
    printf("ends with %lu\n", finish(&p));

    start("wait", CREATE_SUSPENDED, NULL, &p);
    at = plant(p.hProcess, 200);
    yes("apc", QueueUserAPC(at, p.hThread, 12));
    ResumeThread(p.hThread);
    printf("ends with %lu\n", finish(&p));

    start("wait", CREATE_SUSPENDED, NULL, &p);
    at = plant(p.hProcess, 300);
    CONTEXT c = {.ContextFlags = CONTEXT_FULL};
    yes("get", GetThreadContext(p.hThread, &c));
#ifdef _WIN64
    c.Rcx = (DWORD64)at;
    // the start address is the first argument of the initial function, its own argument the second
    c.Rdx = 13;
#else
    c.Eax = (DWORD)at;
    c.Ebx = 13;
#endif
    yes("set", SetThreadContext(p.hThread, &c));
    ResumeThread(p.hThread);
#ifdef _WIN64
    printf("ends with %lu\n", finish(&p));
#else
    printf("ends %d\n", finish(&p) >= 300);
#endif

    start("wait", CREATE_SUSPENDED, NULL, &p);
    typedef NTSTATUS(NTAPI * Map)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
    Map map = (Map)GetProcAddress(GetModuleHandleA("ntdll"), "NtMapViewOfSection");
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
    void *mine = NULL, *theirs = NULL;
    SIZE_T size = 0;
    printf("map %lx", map(s, GetCurrentProcess(), &mine, 0, 0, NULL, &size, 2, 0, PAGE_READWRITE));
    size = 0;
    printf(" %lx\n", map(s, p.hProcess, &theirs, 0, 0, NULL, &size, 2, 0, PAGE_EXECUTE_READ));
    void *f = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "ExitProcess");
    int add = 400;
    memcpy(mine, body, sizeof body);
    memcpy((char *)mine + ADD, &add, 4);
    memcpy((char *)mine + CALL, &f, sizeof f);
    CreateRemoteThread(p.hProcess, NULL, 0, theirs, (void *)14, 0, NULL);
    printf("ends with %lu\n", finish(&p));
}

int main(int n, char **v) {
    if (n > 1) return child(n, v);
    PROCESS_INFORMATION p;
    char b[2000];
    DWORD got = 0;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    yes("start", start("code 33", 0, NULL, &p));
    printf("code %lu\n", finish(&p));
    yes("missing", CreateProcessA("none.exe", NULL, NULL, NULL, 0, 0, NULL, NULL, &(STARTUPINFOA){sizeof(STARTUPINFOA)}, &p));

    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE r, w;
    CreatePipe(&r, &w, &sa, 0);
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    SetEnvironmentVariableA("PD_TEST", "set");
    yes("talk", start("talk hello", 0, w, &p));
    CloseHandle(w);
    size_t all = 0;
    while (ReadFile(r, b + all, sizeof b - 1 - (DWORD)all, &got, NULL) && got) all += got;
    b[all] = 0;
    printf("%lu:\n%s", GetLastError(), b);
    printf("code %lu\n", finish(&p));
    CloseHandle(r);

    CreatePipe(&r, &w, &sa, 0);
    SIZE_T room = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &room);
    STARTUPINFOEXA sx = {{sizeof sx}};
    sx.lpAttributeList = malloc(room);
    InitializeProcThreadAttributeList(sx.lpAttributeList, 1, 0, &room);
    UpdateProcThreadAttribute(sx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &w, sizeof w, NULL, NULL);
    sx.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    sx.StartupInfo.hStdOutput = sx.StartupInfo.hStdError = w;
    sprintf(b, "\"%s\" talk list", self);
    yes("with a list", CreateProcessA(NULL, b, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &sx.StartupInfo, &p));
    CloseHandle(w);
    all = 0;
    while (ReadFile(r, b + all, sizeof b - 1 - (DWORD)all, &got, NULL) && got) all += got;
    b[all] = 0;
    printf("%s", b);
    printf("code %lu\n", finish(&p));
    CloseHandle(r);

    HANDLE e = CreateEventW(&sa, FALSE, FALSE, NULL);
    sprintf(b, "event %p", e);
    start(b, 0, NULL, &p);
    printf("event %lu code %lu\n", WaitForSingleObject(e, 10000), finish(&p));

    start("wait", 0, NULL, &p);
    printf("running %lu\n", WaitForSingleObject(p.hProcess, 50));
    DWORD c;
    GetExitCodeProcess(p.hProcess, &c);
    printf("still %lu\n", c);
    yes("terminate", TerminateProcess(p.hProcess, 88));
    printf("code %lu\n", finish(&p));

    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {0};
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    yes("limits", SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li));
    start("wait", 0, NULL, &p);
    yes("assign", AssignProcessToJobObject(job, p.hProcess));
    BOOL in = FALSE;
    IsProcessInJob(p.hProcess, job, &in);
    printf("in job %d\n", in);
    CloseHandle(job);
    finish(&p);
    printf("killed with the job\n");

    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = {sizeof pe};
    int me = 0;
    for (BOOL ok = Process32FirstW(s, &pe); ok; ok = Process32NextW(s, &pe)) me += pe.th32ProcessID == GetCurrentProcessId() && !_wcsicmp(pe.szExeFile, L"process.exe");
    printf("in the list %d\n", me);
    CloseHandle(s);
    DWORD ids[2048], bytes = 0, found = 0;
    yes("numbers", K32EnumProcesses(ids, sizeof ids, &bytes));
    for (DWORD i = 0; i < bytes / 4; i++) found += ids[i] == GetCurrentProcessId();
    printf("in the numbers %lu\n", found);
    s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    MODULEENTRY32W mo = {sizeof mo};
    int kernel = 0;
    for (BOOL ok = Module32FirstW(s, &mo); ok; ok = Module32NextW(s, &mo)) kernel += !_wcsicmp(mo.szModule, L"kernel32.dll");
    printf("kernel32 %d\n", kernel);
    CloseHandle(s);
    wchar_t image[300];
    DWORD len = 300;
    yes("image name", QueryFullProcessImageNameW(GetCurrentProcess(), 0, image, &len));
    printf("%ls\n", wcsrchr(image, '\\'));
    HANDLE o = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
    yes("open", o != NULL);
    yes("open none", OpenProcess(PROCESS_ALL_ACCESS, FALSE, 0x7fffff0) != NULL);
    yes("open system", OpenProcess(PROCESS_ALL_ACCESS, FALSE, 4) != NULL);
    injected();
    return 0;
}
