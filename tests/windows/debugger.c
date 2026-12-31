// libs: ntdll
#include <windows.h>
#include <stdio.h>

static LONG WINAPI last(EXCEPTION_POINTERS *p) {
    printf("  the child's own handler: %lx\n", p->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI other(void *p) {
    return (DWORD)(ULONG_PTR)p;
}
static int child(const char *what) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "events")) {
        printf("  debugged: %d\n", IsDebuggerPresent());
        DebugBreak();
        printf("  behind the breakpoint\n");
        OutputDebugStringA("a word");
        AddVectoredExceptionHandler(1, last);
        RaiseException(0xe0000001, 0, 0, NULL);
        printf("  behind the first\n");
        RaiseException(0xe0000002, 0, 0, NULL);
        printf("  behind the second\n");
        FreeLibrary(LoadLibraryA("version.dll"));
        WaitForSingleObject(CreateThread(NULL, 0, other, (void *)7, 0, NULL), INFINITE);
        return 5;
    }
    if (!strcmp(what, "fault")) {
        *(volatile int *)NULL = 1;
        return 6;
    }
    for (int i = 0; i < 300; i++) Sleep(20);
    return 8;
}
static HANDLE start(const char *what, DWORD flags, PROCESS_INFORMATION *p) {
    char line[MAX_PATH + 40] = "\"";
    STARTUPINFOA s = {sizeof s};
    s.dwFlags = STARTF_USESTDHANDLES;
    s.hStdOutput = s.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
    SetHandleInformation(s.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    GetModuleFileNameA(NULL, line + 1, MAX_PATH);
    strcat(strcat(line, "\" "), what);
    if (!CreateProcessA(NULL, line, NULL, NULL, TRUE, flags | CREATE_NO_WINDOW, NULL, NULL, &s, p)) printf("does not start: %lu\n", GetLastError());
    return p->hProcess;
}
static const char *name(HANDLE file) {
    static char path[MAX_PATH];
    if (!GetFinalPathNameByHandleA(file, path, MAX_PATH, 0)) return "?";
    return _strlwr(strrchr(path, '\\') + 1);
}
static void watch(int handled) {
    DEBUG_EVENT e;
    int going = 1, breaks = 0;
    void *version = NULL;
    while (going && WaitForDebugEvent(&e, 10000)) {
        DWORD how = DBG_CONTINUE;
        switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            printf("process: %s, handles %d %d, starts %d\n", name(e.u.CreateProcessInfo.hFile), e.u.CreateProcessInfo.hProcess != NULL, e.u.CreateProcessInfo.hThread != NULL, e.u.CreateProcessInfo.lpStartAddress != NULL);
            CloseHandle(e.u.CreateProcessInfo.hFile);
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            if (e.u.CreateThread.lpStartAddress == other) printf("thread\n");
            break;
        case LOAD_DLL_DEBUG_EVENT: {
            const char *n = name(e.u.LoadDll.hFile);
            if (!strcmp(n, "ntdll.dll")) printf("library %s\n", n);
            if (!strcmp(n, "version.dll")) printf("library %s\n", n), version = e.u.LoadDll.lpBaseOfDll;
            CloseHandle(e.u.LoadDll.hFile);
            break;
        }
        case UNLOAD_DLL_DEBUG_EVENT:
            if (version && e.u.UnloadDll.lpBaseOfDll == version) printf("library gone\n");
            break;
        case OUTPUT_DEBUG_STRING_EVENT:
            printf("text of %u bytes, wide %u\n", e.u.DebugString.nDebugStringLength, e.u.DebugString.fUnicode);
            break;
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord;
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT || r->ExceptionCode == 0x4000001f) {
                if (!breaks++) break;
                printf("breakpoint, first %lu\n", e.u.Exception.dwFirstChance);
                break;
            }
            printf("exception %lx, first %lu, flags %lx, %lu more\n", r->ExceptionCode, e.u.Exception.dwFirstChance, r->ExceptionFlags, r->NumberParameters);
            if (!handled || r->ExceptionCode == 0xe0000002) how = DBG_EXCEPTION_NOT_HANDLED;
            break;
        }
        case EXIT_THREAD_DEBUG_EVENT:
            if (e.u.ExitThread.dwExitCode == 7) printf("thread gone\n");
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            printf("process gone: %lx\n", e.u.ExitProcess.dwExitCode);
            going = 0;
        }
        if (!ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how)) printf("goes not on: %lu\n", GetLastError());
    }
    if (going) printf("no event: %lu\n", GetLastError());
}
int main(int n, char **v) {
    PROCESS_INFORMATION p;
    DEBUG_EVENT e;
    BOOL y = 9;
    DWORD c = 0;
    if (n > 1) return child(v[1]);
    setvbuf(stdout, NULL, _IONBF, 0);

    BOOL ok = WaitForDebugEvent(&e, 0);
    printf("nothing debugged: %d %lu\n", ok, GetLastError());
    printf("goes on: %d\n", ContinueDebugEvent(4, 4, DBG_CONTINUE));

    start("events", DEBUG_ONLY_THIS_PROCESS, &p);
    CheckRemoteDebuggerPresent(p.hProcess, &y);
    printf("child has a debugger: %d\n", y);
    ok = DebugActiveProcess(p.dwProcessId);
    printf("twice: %d %lu\n", ok, GetLastError());
    watch(1);
    WaitForSingleObject(p.hProcess, INFINITE), GetExitCodeProcess(p.hProcess, &c);
    printf("ended with %lx\n", c);

    start("fault", DEBUG_ONLY_THIS_PROCESS, &p);
    watch(0);
    WaitForSingleObject(p.hProcess, INFINITE), GetExitCodeProcess(p.hProcess, &c);
    printf("ended with %lx\n", c);

    start("wait", 0, &p);
    Sleep(300);
    printf("attached: %d\n", DebugActiveProcess(p.dwProcessId));
    int first = WaitForDebugEvent(&e, 5000) ? e.dwDebugEventCode : 0;
    printf("first event %d\n", first);
    CloseHandle(e.u.CreateProcessInfo.hFile);
    ok = ContinueDebugEvent(p.dwProcessId, 1, DBG_CONTINUE);
    printf("wrong thread: %d %lu\n", ok, GetLastError());
    printf("stays: %d, detached: %d\n", DebugSetProcessKillOnExit(FALSE), DebugActiveProcessStop(p.dwProcessId));
    ok = DebugActiveProcessStop(p.dwProcessId);
    printf("again: %d %lu\n", ok, GetLastError());
    CheckRemoteDebuggerPresent(p.hProcess, &y);
    printf("has a debugger: %d, runs %d\n", y, WaitForSingleObject(p.hProcess, 100) == WAIT_TIMEOUT);
    TerminateProcess(p.hProcess, 3);
    ok = DebugActiveProcess(0x7ffffff0);
    printf("nobody: %d %lu\n", ok, GetLastError());
    return 0;
}
