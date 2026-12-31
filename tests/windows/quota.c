// libs: psapi
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

#define MB (1 << 20)
static HANDLE job, port;
static DWORD ids[8];
static int count;

static void fresh(void) {
    job = CreateJobObjectA(0, 0);
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT p = {(void *)7, port};
    SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &p, sizeof p);
    count = 0;
}
static void limit(const char *what, DWORD flags, SIZE_T one, SIZE_T all, LONGLONG one_time, LONGLONG all_time) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION l = {0};
    l.BasicLimitInformation.LimitFlags = flags;
    l.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = one_time;
    l.BasicLimitInformation.PerJobUserTimeLimit.QuadPart = all_time;
    l.ProcessMemoryLimit = one, l.JobMemoryLimit = all;
    SetLastError(0);
    BOOL ok = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &l, sizeof l);
    printf("%s: %d %lu\n", what, ok, GetLastError());
}
static void hear(DWORD last) {
    DWORD what;
    ULONG_PTR key;
    OVERLAPPED *o;
    while (GetQueuedCompletionStatus(port, &what, &key, &o, last ? 20000 : 100)) {
        int who = 0;
        for (int i = 0; i < count; i++) if (ids[i] == (DWORD)(ULONG_PTR)o) who = i + 1;
        printf("  port: %lu, process %d\n", what, who);
        if (what == last) return;
    }
}
static HANDLE start(const char *what) {
    char me[MAX_PATH], line[600];
    GetModuleFileNameA(0, me, sizeof me);
    sprintf(line, "\"%s\" %s", me, what);
    STARTUPINFOA s = {sizeof s};
    PROCESS_INFORMATION p;
    if (!CreateProcessA(0, line, 0, 0, 0, CREATE_SUSPENDED, 0, 0, &s, &p)) return 0;
    ids[count++] = p.dwProcessId;
    if (!AssignProcessToJobObject(job, p.hProcess)) {
        printf("not into the job: %lu\n", GetLastError());
        TerminateProcess(p.hProcess, 3);
    }
    ResumeThread(p.hThread);
    CloseHandle(p.hThread);
    return p.hProcess;
}
static void end(const char *what, HANDLE h) {
    DWORD r = WaitForSingleObject(h, 20000), code = 0;
    GetExitCodeProcess(h, &code);
    printf("%s: %lx, code %lx\n", what, r, code);
    CloseHandle(h);
}
static void account(void) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a = {0};
    QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &a, sizeof a, 0);
    printf("  %lu processes, %lu left, %lu ended by a limit, used time %d, in this period %d\n", a.TotalProcesses, a.ActiveProcesses, a.TotalTerminatedProcesses,
           a.TotalUserTime.QuadPart > 1000000, a.ThisPeriodTotalUserTime.QuadPart > 1000000);
}
static void *more(const char *what, void *at, SIZE_T n, DWORD kind) {
    SetLastError(0);
    void *p = VirtualAlloc(at, n, kind, PAGE_READWRITE);
    printf("%s: %d %lu\n", what, p != 0, p ? 0 : GetLastError());
    return p;
}

static void time_of_one(void) {
    fresh();
    limit("time of a process", JOB_OBJECT_LIMIT_PROCESS_TIME, 0, 0, 2000000, 0);
    HANDLE h = start("spin");
    FILETIME a, b, k, u;
    WaitForSingleObject(h, 20000);
    GetProcessTimes(h, &a, &b, &k, &u);
    printf("it used time %d\n", u.dwLowDateTime > 1000000);
    end("busy", h);
    hear(4);
    account();
}
static void time_of_all(void) {
    fresh();
    limit("time of a job", JOB_OBJECT_LIMIT_JOB_TIME, 0, 0, 0, 2000000);
    printf("job before %lx\n", WaitForSingleObject(job, 0));
    end("busy", start("spin"));
    hear(4);
    account();
    printf("job after %lx\n", WaitForSingleObject(job, 0));
    CloseHandle(start("quick"));
    limit("a new period", JOB_OBJECT_LIMIT_JOB_TIME, 0, 0, 0, 2000000);
    printf("job %lx\n", WaitForSingleObject(job, 0));
    end("quick", start("quick"));
    hear(4);
    account();
}
static void only_told(void) {
    JOBOBJECT_END_OF_JOB_TIME_INFORMATION e = {JOB_OBJECT_POST_AT_END_OF_JOB};
    JOBOBJECT_BASIC_LIMIT_INFORMATION l = {0};
    fresh();
    limit("only told", JOB_OBJECT_LIMIT_JOB_TIME, 0, 0, 0, 2000000);
    SetInformationJobObject(job, JobObjectEndOfJobTimeInformation, &e, sizeof e);
    limit("kept", JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME, 0, 0, 0, 0);
    QueryInformationJobObject(job, JobObjectBasicLimitInformation, &l, sizeof l, 0);
    printf("limits %lx, %lld\n", l.LimitFlags, l.PerJobUserTimeLimit.QuadPart);
    HANDLE h = start("spin");
    hear(1);
    printf("still runs %lx, job %lx\n", WaitForSingleObject(h, 0), WaitForSingleObject(job, 0));
    QueryInformationJobObject(job, JobObjectBasicLimitInformation, &l, sizeof l, 0);
    printf("limits %lx, %lld\n", l.LimitFlags, l.PerJobUserTimeLimit.QuadPart);
    TerminateProcess(h, 9);
    end("ended by us", h);
    hear(4);
    account();
}
static void memory_of_one(void) {
    PROCESS_MEMORY_COUNTERS c = {sizeof c};
    fresh();
    ids[count++] = GetCurrentProcessId();
    printf("in: %d\n", AssignProcessToJobObject(job, GetCurrentProcess()));
    GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c);
    limit("16 MB more for a process", JOB_OBJECT_LIMIT_PROCESS_MEMORY, c.PagefileUsage + 16 * MB, 0, 0, 0);
    void *a = more("8 MB", 0, 8 * MB, MEM_COMMIT | MEM_RESERVE);
    more("16 MB", 0, 16 * MB, MEM_COMMIT | MEM_RESERVE);
    char *b = more("64 MB, only reserved", 0, 64 * MB, MEM_RESERVE);
    more("16 MB of them", b, 16 * MB, MEM_COMMIT);
    more("1 MB of them", b, MB, MEM_COMMIT);
    printf("heap: %d\n", HeapAlloc(GetProcessHeap(), 0, 20 * MB) != 0);
    HANDLE t = CreateThread(0, 64 * MB, (LPTHREAD_START_ROUTINE)Sleep, 0, CREATE_SUSPENDED, 0);
    printf("thread with 64 MB of stack: %d %lu\n", t != 0, t ? 0 : GetLastError());
    VirtualFree(a, 0, MEM_RELEASE);
    more("12 MB after 8 were given back", 0, 12 * MB, MEM_COMMIT | MEM_RESERVE);
    hear(0);
    limit("less than it has", JOB_OBJECT_LIMIT_PROCESS_MEMORY, MB, 0, 0, 0);
    more("a page it has", b, 0x1000, MEM_COMMIT);
    more("a new page", b + 8 * MB, 0x1000, MEM_COMMIT);
    limit("nothing", JOB_OBJECT_LIMIT_PROCESS_MEMORY, 0, 0, 0, 0);
    limit("less than a page", JOB_OBJECT_LIMIT_JOB_MEMORY, 0, 4095, 0, 0);
    limit("no limits", 0, 0, 0, 0, 0);
    more("16 MB without limits", 0, 16 * MB, MEM_COMMIT | MEM_RESERVE);
}
static void memory_of_all(void) {
    fresh();
    limit("60 MB for all", JOB_OBJECT_LIMIT_JOB_MEMORY, 0, 60 * MB, 0, 0);
    HANDLE go = CreateEventA(0, 1, 0, "pd-quota-go"), ready = CreateEventA(0, 0, 0, "pd-quota-ready");
    HANDLE one = start("big");
    WaitForSingleObject(ready, 20000);
    end("the second", start("big"));
    SetEvent(go);
    end("the first", one);
    hear(4);
    account();
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "spin")) for (;;);
    if (argc > 1 && !strcmp(argv[1], "big")) {
        void *p = VirtualAlloc(0, 40 * MB, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD e = GetLastError();
        SetEvent(OpenEventA(EVENT_MODIFY_STATE, 0, "pd-quota-ready"));
        if (p) WaitForSingleObject(OpenEventA(SYNCHRONIZE, 0, "pd-quota-go"), 20000);
        return p ? 1 : e;
    }
    if (argc > 1) return 5;
    setvbuf(stdout, 0, _IONBF, 0);
    time_of_one();
    time_of_all();
    only_told();
    memory_of_one();
    memory_of_all();
    return 0;
}
