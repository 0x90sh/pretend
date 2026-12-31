#include "api.h"
#include <tlhelp32.h>
#include <psapi.h>

static int detaches;
static void at_end(void) {
    if (detaches) printf("  last words\n");
}
static void child(void) {
    const char *l = strstr(GetCommandLineA(), " child ");
    char b[200];
    DWORD n;
    if (!l) return;
    l += 7;
    if (!strncmp(l, "exit ", 5)) {
        detaches = 1;
        ExitProcess(atoi(l + 5));
    }
    if (!strncmp(l, "sleep", 5)) Sleep(20000);
    if (!strncmp(l, "crash", 5)) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        *(volatile int *)16 = 1;
    }
    if (!strncmp(l, "echo", 4))
        while (ReadFile(GetStdHandle(STD_INPUT_HANDLE), b, 200, &n, NULL) && n) {
            for (DWORD i = 0; i < n; i++) b[i] = (char)toupper(b[i]);
            WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n, &n, NULL);
        }
    if (!strncmp(l, "env", 3)) {
        n = GetEnvironmentVariableA("PDTEST", b, 200);
        b[n] = 0;
        printf("%s|", b);
        n = GetCurrentDirectoryA(200, b);
        printf("%s", b + (n > 8 ? n - 8 : 0));
    }
    if (!strncmp(l, "handle ", 7)) {
        HANDLE h = (HANDLE)(ULONG_PTR)atoi(l + 7);
        ExitProcess(SetEvent(h) ? 1 : GetLastError());
    }
    fflush(stdout);
    ExitProcess(0);
}
#pragma section(".CRT$XCU", read)
__declspec(allocate(".CRT$XCU")) void (*const before_main)(void) = child;

static char line[700];
static char *self(const char *what) {
    char p[600];
    GetModuleFileNameA(NULL, p, 600);
    sprintf(line, "\"%s\" child %s", p, what);
    return line;
}
static PROCESS_INFORMATION pi;
static int start(const char *what, DWORD how) {
    STARTUPINFOA si = {sizeof si};
    memset(&pi, 0, sizeof pi);
    return CreateProcessA(NULL, self(what), NULL, NULL, FALSE, how, NULL, NULL, &si, &pi);
}
static DWORD ended(void) {
    DWORD code = 99;
    if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, 98);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

T(CreateProcessW) {
    WCHAR cmd[] = L"cmd.exe /c exit 3", no[] = L"nothing.exe", words[] = L"/c exit 4", path[300];
    STARTUPINFOW si = {sizeof si};
    say("%d", CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
    say("%d %d %d %d", pi.hProcess != NULL, pi.hThread != NULL, pi.dwProcessId != 0, pi.dwThreadId != 0);
    say("%lu", ended());
    say_e("not there", CreateProcessW(NULL, no, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    say_e("no program", CreateProcessW(L"C:\\Windows\\win.ini", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    say_e("a folder", CreateProcessW(L"C:\\Windows", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    say_e("no such folder", CreateProcessW(NULL, wcscpy(path, L"cmd.exe /c exit 1"), NULL, NULL, FALSE, 0, NULL, L"C:\\nowhere", &si, &pi));
    GetSystemDirectoryW(path, 200);
    wcscat(path, L"\\cmd.exe");
    say("name and words apart %d", CreateProcessW(path, words, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
    say("%lu", ended());
}
static int run_with(char *cmd, HANDLE in, HANDLE out, char *env, const char *dir) {
    STARTUPINFOA si = {sizeof si};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in;
    si.hStdOutput = si.hStdError = out;
    return CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, env, dir, &si, &pi);
}
T(CreateProcessA) {
    SECURITY_ATTRIBUTES s = {sizeof s, NULL, TRUE};
    HANDLE in[2], out[2];
    char b[200];
    DWORD n;
    CreatePipe(&in[0], &in[1], &s, 0);
    CreatePipe(&out[0], &out[1], &s, 0);
    SetHandleInformation(in[1], HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out[0], HANDLE_FLAG_INHERIT, 0);
    say("%d", run_with(self("echo"), in[0], out[1], NULL, NULL));
    CloseHandle(in[0]);
    CloseHandle(out[1]);
    WriteFile(in[1], "some words", 10, &n, NULL);
    n = 0;
    int ok = ReadFile(out[0], b, 200, &n, NULL);
    say("%d %.*s", ok, n, b);
    CloseHandle(in[1]);
    say_e("until it ends", ReadFile(out[0], b, 200, &n, NULL));
    say("%lu", ended());
    CloseHandle(out[0]);
    CreatePipe(&out[0], &out[1], &s, 0);
    say("%d", run_with(self("env"), NULL, out[1], "PDTEST=its own\0SystemRoot=C:\\Windows\0", "C:\\Windows"));
    CloseHandle(out[1]);
    for (DWORD k = n = 0; ReadFile(out[0], b + n, 100, &k, NULL); n += k);
    say("%.*s", n, b);
    say("%lu", ended());
    CloseHandle(out[0]);
    HANDLE e = CreateEventA(&s, TRUE, FALSE, NULL);
    sprintf(b, "handle %d", (int)(ULONG_PTR)e);
    run_with(self(b), NULL, NULL, NULL, NULL);
    say("handle inherited: %lu %lu", ended(), WaitForSingleObject(e, 0));
    ResetEvent(e);
    start(b, 0);
    say("not inherited: %lu %lu", ended(), WaitForSingleObject(e, 0));
    CloseHandle(e);
    start("crash", 0);
    say("crash: %lx", ended());
}
T(ExitProcess) {
    start("exit 7", CREATE_NO_WINDOW);
    say("%lu", ended());
    start("exit -1", CREATE_NO_WINDOW);
    say("%lx", ended());
}
T(TerminateProcess) {
    start("sleep", CREATE_NO_WINDOW);
    say("%lu", WaitForSingleObject(pi.hProcess, 20));
    say("%d", TerminateProcess(pi.hProcess, 42));
    say("%lu", WaitForSingleObject(pi.hProcess, 5000));
    say_e("again", TerminateProcess(pi.hProcess, 43));
    say("%lu", ended());
    say_e("none", TerminateProcess(NULL, 1));
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    say_e("no right", TerminateProcess(h, 1));
    CloseHandle(h);
}
T(GetExitCodeProcess) {
    DWORD code = 0;
    say("%d", GetExitCodeProcess(GetCurrentProcess(), &code));
    say("still active: %lu", code);
    say_e("none", GetExitCodeProcess(NULL, &code));
}
T(GetCurrentProcess) {
    say("%d", GetCurrentProcess() == (HANDLE)-1);
}
T(GetCurrentProcessId) {
    say("%d, a multiple of 4 %d", GetCurrentProcessId() == GetProcessId(GetCurrentProcess()), GetCurrentProcessId() % 4 == 0);
}
T(GetProcessId) {
    start("exit 0", CREATE_NO_WINDOW);
    say("%d", GetProcessId(pi.hProcess) == pi.dwProcessId);
    ended();
    say_e("none", GetProcessId(NULL));
    say_e("a thread", GetProcessId(GetCurrentThread()));
}
T(OpenProcess) {
    say_e("this one", OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()));
    say_e("nobody", OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0));
    say_e("the system", OpenProcess(PROCESS_VM_READ, FALSE, 4));
    say_e("no number", OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, 0x7ffffff0));
    start("sleep", CREATE_NO_WINDOW);
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, pi.dwProcessId);
    say("%d", h != NULL);
    TerminateProcess(h, 5);
    say("%lu", WaitForSingleObject(h, 5000));
    CloseHandle(h);
    say("%lu", ended());
}
T(QueryFullProcessImageNameW) {
    WCHAR a[600], b[600];
    DWORD n = 600;
    say("%d", QueryFullProcessImageNameW(GetCurrentProcess(), 0, a, &n));
    GetModuleFileNameW(NULL, b, 600);
    say("%d %d", n == wcslen(a), !_wcsicmp(a, b));
    n = 600;
    say("%d", QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_NATIVE, a, &n));
    say("%.22ls", a);
    n = 5;
    say_e("too small", QueryFullProcessImageNameW(GetCurrentProcess(), 0, a, &n));
    say_e("none", QueryFullProcessImageNameW(NULL, 0, a, &n));
}
T(IsWow64Process) {
    BOOL w = 9;
    SYSTEM_INFO i;
    GetNativeSystemInfo(&i);
    say("%d", IsWow64Process(GetCurrentProcess(), &w));
    say("%d, a pointer has %d bytes, processor %d", w, (int)sizeof(void *), i.wProcessorArchitecture);
    say_e("none", IsWow64Process(NULL, &w));
}
T(ProcessIdToSessionId) {
    DWORD s = 99;
    say("%d", ProcessIdToSessionId(GetCurrentProcessId(), &s));
    say("a person's: %d, on the screen: %d", s > 0 && s < 99, s == WTSGetActiveConsoleSessionId());
    say("the system's: %d", ProcessIdToSessionId(4, &s));
    say("%lu", s);
    say_e("no number", ProcessIdToSessionId(0x7ffffff0, &s));
}

T(SetPriorityClass) {
    DWORD was = GetPriorityClass(GetCurrentProcess());
    DWORD all[] = {IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, ABOVE_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS};
    for (int i = 0; i < 5; i++) {
        int ok = SetPriorityClass(GetCurrentProcess(), all[i]);
        say("%d %lx", ok, GetPriorityClass(GetCurrentProcess()));
    }
    say_e("wrong", SetPriorityClass(GetCurrentProcess(), 0x33));
    say_e("real time", SetPriorityClass(GetCurrentProcess(), REALTIME_PRIORITY_CLASS));
    say("%lx", GetPriorityClass(GetCurrentProcess()));
    SetPriorityClass(GetCurrentProcess(), was);
}
T(GetPriorityClass) {
    say_e("none", GetPriorityClass(NULL));
    start("sleep", CREATE_NO_WINDOW | IDLE_PRIORITY_CLASS);
    say("%lx", GetPriorityClass(pi.hProcess));
    TerminateProcess(pi.hProcess, 0);
    ended();
}
T(GetProcessAffinityMask) {
    DWORD_PTR mine = 0, all = 0;
    SYSTEM_INFO i;
    GetSystemInfo(&i);
    say("%d", GetProcessAffinityMask(GetCurrentProcess(), &mine, &all));
    say("%d %d", mine == all, all == i.dwActiveProcessorMask);
    say_e("none", GetProcessAffinityMask(NULL, &mine, &all));
}
T(SetProcessAffinityMask) {
    DWORD_PTR mine = 0, all = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &all);
    say("%d", SetProcessAffinityMask(GetCurrentProcess(), 1));
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &all);
    say("%lu, on processor %lu", (DWORD)mine, GetCurrentProcessorNumber());
    say_e("nowhere", SetProcessAffinityMask(GetCurrentProcess(), 0));
    say("%d", SetProcessAffinityMask(GetCurrentProcess(), all));
}
T(SetProcessShutdownParameters) {
    DWORD level = 0, flags = 9;
    say("%d", SetProcessShutdownParameters(0x120, SHUTDOWN_NORETRY));
    say("%d", GetProcessShutdownParameters(&level, &flags));
    say("%lx %lx", level, flags);
    say_e("wrong flags", SetProcessShutdownParameters(0x120, 0x40));
    say("%d", SetProcessShutdownParameters(0x280, 0));
}
T(SetThreadExecutionState) {
    say("%lx", SetThreadExecutionState(ES_SYSTEM_REQUIRED));
    say("%lx", SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED));
    say("%lx", SetThreadExecutionState(ES_CONTINUOUS));
    say("%lx", SetThreadExecutionState(0x100));
}
T(FlushProcessWriteBuffers) {
    FlushProcessWriteBuffers();
    say("nothing happens");
}
T(K32GetProcessMemoryInfo) {
    PROCESS_MEMORY_COUNTERS_EX a = {0}, b = {0};
    say("%d", K32GetProcessMemoryInfo(GetCurrentProcess(), (void *)&a, sizeof a));
    say("size %d, most ever %d, used %d", a.cb == sizeof a || a.cb == 0, a.PeakWorkingSetSize >= a.WorkingSetSize, a.WorkingSetSize > 500000);
    char *p = VirtualAlloc(NULL, 20 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(p, 1, 20 << 20);
    K32GetProcessMemoryInfo(GetCurrentProcess(), (void *)&b, sizeof b);
    say("20 MB more: %d %d", b.PrivateUsage - a.PrivateUsage >= 20 << 20, b.WorkingSetSize - a.WorkingSetSize >= 15 << 20);
    say("faults %d", b.PageFaultCount > a.PageFaultCount);
    VirtualFree(p, 0, MEM_RELEASE);
    say_e("too small", K32GetProcessMemoryInfo(GetCurrentProcess(), (void *)&a, 8));
    say_e("none", K32GetProcessMemoryInfo(NULL, (void *)&a, sizeof a));
}

T(CreateToolhelp32Snapshot) {
    MODULEENTRY32 m = {sizeof m};
    THREADENTRY32 t = {sizeof t};
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    say("%d", Module32First(h, &m));
    say("the program first %d", m.modBaseAddr == (BYTE *)GetModuleHandleA(NULL));
    int found = 0;
    while (Module32Next(h, &m)) found |= !_stricmp(m.szModule, "ntdll.dll") | !_stricmp(m.szModule, "kernel32.dll") << 1;
    say("%d, error %lu", found, GetLastError());
    CloseHandle(h);
    h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    say("%d", Thread32First(h, &t));
    found = 0;
    do found += t.th32ThreadID == GetCurrentThreadId() && t.th32OwnerProcessID == GetCurrentProcessId();
    while (Thread32Next(h, &t));
    say("this thread %d", found);
    CloseHandle(h);
    say_e("no process", CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0x7ffffff0) != INVALID_HANDLE_VALUE);
    say_e("nothing wanted", CreateToolhelp32Snapshot(0, 0) != INVALID_HANDLE_VALUE);
    HEAPLIST32 l = {sizeof l};
    h = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, GetCurrentProcessId());
    say("heaps %d", Heap32ListFirst(h, &l));
    CloseHandle(h);
}
static int find(DWORD id, PROCESSENTRY32W *e) {
    int n = 0;
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W i = {sizeof i};
    for (int ok = Process32FirstW(h, &i); ok; ok = Process32NextW(h, &i))
        if (i.th32ProcessID == id) *e = i, n++;
    CloseHandle(h);
    return n;
}
T(Process32FirstW) {
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W i = {sizeof i};
    say("%d", Process32FirstW(h, &i));
    say("%lu %ls, threads %d", i.th32ProcessID, i.szExeFile, i.cntThreads > 0);
    i.dwSize = 20;
    say_e("wrong size", Process32FirstW(h, &i));
    CloseHandle(h);
    say_e("none", Process32FirstW(NULL, &i));
}
T(Process32NextW) {
    PROCESSENTRY32W i;
    say("the system %d", find(4, &i));
    say("%ls, child of %lu", i.szExeFile, i.th32ParentProcessID);
    say("this one %d", find(GetCurrentProcessId(), &i));
    say("%ls, threads %d", i.szExeFile, i.cntThreads > 0);
    start("sleep", CREATE_NO_WINDOW);
    say("a child %d", find(pi.dwProcessId, &i));
    say("%d %ls", i.th32ParentProcessID == GetCurrentProcessId(), i.szExeFile);
    TerminateProcess(pi.hProcess, 0);
    ended();
}

T(CreateJobObjectW) {
    SetLastError(5);
    HANDLE j = CreateJobObjectW(NULL, L"pdtest-job");
    say("%d, error %lu", j != NULL, GetLastError());
    HANDLE k = CreateJobObjectW(NULL, L"pdtest-job");
    say("again %d, error %lu", k != NULL, GetLastError());
    CloseHandle(k);
    k = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, L"pdtest-job");
    say("%d", k != NULL);
    CloseHandle(k);
    CloseHandle(j);
}
T(AssignProcessToJobObject) {
    HANDLE j = CreateJobObjectW(NULL, NULL);
    BOOL in = 9;
    start("sleep", CREATE_SUSPENDED | CREATE_NO_WINDOW);
    say("%d", AssignProcessToJobObject(j, pi.hProcess));
    say("%d", IsProcessInJob(pi.hProcess, j, &in));
    say("%d", in);
    IsProcessInJob(GetCurrentProcess(), j, &in);
    say("this one %d", in);
    say("%lu", ResumeThread(pi.hThread));
    say("%d", TerminateJobObject(j, 17));
    say("%lu", ended());
    say_e("none", AssignProcessToJobObject(j, NULL));
    CloseHandle(j);
}
T(SetInformationJobObject) {
    HANDLE j = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION e = {0};
    e.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    say("%d", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &e, sizeof e));
    start("sleep", CREATE_NO_WINDOW);
    AssignProcessToJobObject(j, pi.hProcess);
    CloseHandle(j);
    say("goes with the job: %lu", ended());
    j = CreateJobObjectW(NULL, NULL);
    e.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    e.BasicLimitInformation.ActiveProcessLimit = 1;
    say("%d", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &e, sizeof e));
    JOBOBJECT_BASIC_UI_RESTRICTIONS u = {JOB_OBJECT_UILIMIT_WRITECLIPBOARD};
    say("%d", SetInformationJobObject(j, JobObjectBasicUIRestrictions, &u, sizeof u));
    say_e("wrong size", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &e, 10));
    e.BasicLimitInformation.LimitFlags = 0x80000000;
    say_e("wrong flags", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &e, sizeof e));
    say_e("wrong class", SetInformationJobObject(j, 99, &e, sizeof e));
    HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = {(void *)77, p};
    say("%d", SetInformationJobObject(j, JobObjectAssociateCompletionPortInformation, &a, sizeof a));
    start("exit 0", DETACHED_PROCESS | CREATE_SUSPENDED);
    AssignProcessToJobObject(j, pi.hProcess);
    ResumeThread(pi.hThread);
    DWORD what = 0;
    ULONG_PTR key;
    OVERLAPPED *who;
    while (what != JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO && GetQueuedCompletionStatus(p, &what, &key, &who, 10000)) say("message %lu, key %lu, from it %d", what, (DWORD)key, (DWORD)(ULONG_PTR)who == pi.dwProcessId);
    ended();
    CloseHandle(p);
    CloseHandle(j);
}
T(QueryInformationJobObject) {
    HANDLE j = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION e;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION b;
    JOBOBJECT_BASIC_PROCESS_ID_LIST l = {0};
    DWORD n = 0;
    memset(&e, 0xcc, sizeof e);
    say("%d", QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &e, sizeof e, &n));
    say("%d %lx", n == sizeof e, e.BasicLimitInformation.LimitFlags);
    start("sleep", CREATE_NO_WINDOW);
    AssignProcessToJobObject(j, pi.hProcess);
    say("%d", QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &b, sizeof b, NULL));
    say("%lu %lu %lu", b.TotalProcesses, b.ActiveProcesses, b.TotalTerminatedProcesses);
    say("%d", QueryInformationJobObject(j, JobObjectBasicProcessIdList, &l, sizeof l, NULL));
    say("%lu %lu %d", l.NumberOfAssignedProcesses, l.NumberOfProcessIdsInList, l.ProcessIdList[0] == pi.dwProcessId);
    TerminateJobObject(j, 0);
    ended();
    QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &b, sizeof b, NULL);
    say("%lu %lu", b.TotalProcesses, b.ActiveProcesses);
    say_e("too small", QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &e, 10, NULL));
    CloseHandle(j);
}

T(InitializeProcThreadAttributeList) {
    SIZE_T n = 0, three = 0;
    say_e("how much", InitializeProcThreadAttributeList(NULL, 1, 0, &n));
    InitializeProcThreadAttributeList(NULL, 3, 0, &three);
    say("%lu %lu", (DWORD)n, (DWORD)three);
    void *l = malloc(n);
    say_e("enough", InitializeProcThreadAttributeList(l, 1, 0, &n));
    DeleteProcThreadAttributeList(l);
    n--;
    say_e("too small", InitializeProcThreadAttributeList(l, 1, 0, &n));
    free(l);
}
T(UpdateProcThreadAttribute) {
    char room[400];
    SIZE_T n = sizeof room;
    LPPROC_THREAD_ATTRIBUTE_LIST l = (void *)room;
    SECURITY_ATTRIBUTES s = {sizeof s, NULL, TRUE};
    HANDLE a = CreateEventA(&s, TRUE, FALSE, NULL), b = CreateEventA(&s, TRUE, FALSE, NULL);
    InitializeProcThreadAttributeList(l, 1, 0, &n);
    say("%d", UpdateProcThreadAttribute(l, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &a, sizeof a, NULL, NULL));
    say_e("no room for two", UpdateProcThreadAttribute(l, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &b, sizeof b, NULL, NULL));
    STARTUPINFOEXA si = {{sizeof si}};
    si.lpAttributeList = l;
    char what[40];
    sprintf(what, "handle %d", (int)(ULONG_PTR)a);
    say("%d", CreateProcessA(NULL, self(what), NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, NULL, NULL, (void *)&si, &pi));
    say("the one in the list: %lu %lu", ended(), WaitForSingleObject(a, 0));
    sprintf(what, "handle %d", (int)(ULONG_PTR)b);
    CreateProcessA(NULL, self(what), NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, NULL, NULL, (void *)&si, &pi);
    say("the other: %lu %lu", ended(), WaitForSingleObject(b, 0));
    DeleteProcThreadAttributeList(l);
    CloseHandle(a);
    CloseHandle(b);
}
T(DeleteProcThreadAttributeList) {
    char room[400];
    SIZE_T n = sizeof room;
    LPPROC_THREAD_ATTRIBUTE_LIST l = (void *)room;
    DWORD64 policy = PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE;
    InitializeProcThreadAttributeList(l, 2, 0, &n);
    say_e("a policy", UpdateProcThreadAttribute(l, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &policy, sizeof policy, NULL, NULL));
    say_e("unknown", UpdateProcThreadAttribute(l, 0, 0x2ffff, &policy, sizeof policy, NULL, NULL));
    DeleteProcThreadAttributeList(l);
    say("done");
}
