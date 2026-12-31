// libs: advapi32 user32
#include <intrin.h>
#include <stdio.h>
#include <windows.h>

typedef LONG (WINAPI *Nt)();
static Nt nt(const char *n) {
    return (Nt)GetProcAddress(GetModuleHandleA("ntdll"), n);
}
static int number(void) {
    int r[4];
    __cpuidex(r, 0xb, 0);
    return r[3];
}
static DWORD count;
#define TRY(text, call) (SetLastError(0), ok = (int)(call), printf("%s: %d %lu\n", text, ok, GetLastError()))
static DWORD WINAPI where(void *p) {
    DWORD_PTR all, mine;
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &all);
    *(DWORD *)p = GetCurrentProcessorNumber();
    return (DWORD)SetThreadAffinityMask(GetCurrentThread(), mine) == (DWORD)mine;
}

static int child(void) {
    DWORD_PTR mine, whole;
    BOOL in;
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &whole);
    IsProcessInJob(GetCurrentProcess(), NULL, &in);
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {0};
    QueryInformationJobObject(NULL, JobObjectBasicUIRestrictions, &ui, sizeof ui, NULL);
    printf("child: all processors %d, only the third %d, class %lx, priority %d, errors %x, limits of its job %lx\n", mine == whole, mine == 4, GetPriorityClass(GetCurrentProcess()), GetThreadPriority(GetCurrentThread()), GetErrorMode(), ui.UIRestrictionsClass);
    return !in;
}
static void start(const char *text, DWORD flags, LPPROC_THREAD_ATTRIBUTE_LIST list) {
    char me[300], line[300];
    STARTUPINFOEXA si = {{sizeof si}, list};
    PROCESS_INFORMATION pi;
    GetModuleFileNameA(NULL, me, 300);
    sprintf(line, "\"%s\" child", me);
    printf("%s ", text), fflush(stdout);
    if (!CreateProcessA(NULL, line, NULL, NULL, FALSE, flags | (list ? EXTENDED_STARTUPINFO_PRESENT : 0), NULL, NULL, &si.StartupInfo, &pi))
        return (void)printf("failed %lu\n", GetLastError());
    WaitForSingleObject(pi.hProcess, INFINITE);
}
static BYTE base_of(HANDLE h) {
    struct { ULONG_PTR a, b, mask, prio, pid, parent; } b = {0};
    nt("NtQueryInformationProcess")(h, 0, &b, sizeof b, NULL);
    return (BYTE)b.prio;
}

int main(int argc, char **argv) {
    int ok;
    if (argc > 1)
        return child();
    SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    count = si.dwNumberOfProcessors > 32 ? 32 : si.dwNumberOfProcessors;
    DWORD_PTR all = count == 32 ? 0xffffffff : ((DWORD_PTR)1 << count) - 1, before;

    int seen[64] = {0}, right = 0, aux = 0, other = 0, basic = 0;
    for (DWORD i = 0; i < count; i++) {
        before = SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << i);
        if (i && before != (DWORD_PTR)1 << (i - 1))
            printf("the mask before %lu was another one\n", i);
        unsigned a;
        __rdtscp(&a);
        PROCESSOR_NUMBER p;
        GetCurrentProcessorNumberEx(&p);
        right += GetCurrentProcessorNumber() == i && p.Number == i;
        aux += (a & 0xfff) == i;
        int r[4], n = number();
        __cpuid(r, 1);
        other += (r[1] >> 24 & 0xff) == (n & 0xff);
        int j = 0;
        while (j < basic && seen[j] != n)
            j++;
        if (j == basic)
            seen[basic++] = n;
    }
    printf("runs where it is told: %d, rdtscp %d, cpuid agrees with itself %d, each has its own number %d\n", right == count, aux == count, other == count, basic == count);
    GROUP_AFFINITY g = {0};
    GetThreadGroupAffinity(GetCurrentThread(), &g);
    printf("group %d, mask is the last one: %d\n", g.Group, g.Mask == (DWORD_PTR)1 << (count - 1));
    struct { LONG exit; void *teb; HANDLE pid, tid; ULONG_PTR mask; LONG priority, base; } b;
    printf("query %lx", nt("NtQueryInformationThread")(GetCurrentThread(), 0, &b, sizeof b, NULL));
    printf(", the same mask: %d\n", b.mask == g.Mask);
    TRY("no processor", (int)SetThreadAffinityMask(GetCurrentThread(), 0));
    printf("back to all: %d\n", SetThreadAffinityMask(GetCurrentThread(), all) == (DWORD_PTR)1 << (count - 1));

    DWORD_PTR mine, whole;
    printf("process on one: %d", SetProcessAffinityMask(GetCurrentProcess(), 2));
    GetProcessAffinityMask(GetCurrentProcess(), &mine, &whole);
    printf(", own mask %d, of the system the old one %d, runs on %lu\n", (int)mine, whole == all || count == 32, GetCurrentProcessorNumber());
    DWORD at = 77, code;
    HANDLE t = CreateThread(NULL, 0, where, &at, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    SetLastError(0);
    printf("a new thread runs on %lu, its mask is that of the process: %lu\n", at, code);
    printf("outside of the process: %d %lu\n", (int)SetThreadAffinityMask(GetCurrentThread(), 1), GetLastError());
    SetProcessAffinityMask(GetCurrentProcess(), all);

    DWORD old = SetThreadIdealProcessor(GetCurrentThread(), 1);
    printf("the ideal one: %d", old < count);
    printf(", then %lu", SetThreadIdealProcessor(GetCurrentThread(), 0));
    printf(", then %lu", SetThreadIdealProcessor(GetCurrentThread(), MAXIMUM_PROCESSORS));
    printf(", none of them: %ld\n", (long)SetThreadIdealProcessor(GetCurrentThread(), 200));
    PROCESSOR_NUMBER ideal = {7, 7, 7};
    ok = GetThreadIdealProcessorEx(GetCurrentThread(), &ideal);
    printf("asked: %d, %d %d\n", ok, ideal.Group, ideal.Number);

    BOOL off;
    GetThreadPriorityBoost(GetCurrentThread(), &off);
    printf("boost off: %d", off);
    SetThreadPriorityBoost(GetCurrentThread(), TRUE);
    GetThreadPriorityBoost(GetCurrentThread(), &off);
    printf(", then %d\n", off);
    MEMORY_PRIORITY_INFORMATION mp = {77};
    GetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &mp, sizeof mp);
    printf("memory priority %lu", mp.MemoryPriority);
    mp.MemoryPriority = 2;
    printf(", set %d", SetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &mp, sizeof mp));
    mp.MemoryPriority = 77;
    GetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &mp, sizeof mp);
    printf(", now %lu\n", mp.MemoryPriority);
    ULONG io = 77;
    printf("disk priority %lx", nt("NtQueryInformationThread")(GetCurrentThread(), 22, &io, 4, NULL));
    printf(" %lu", io), io = 1;
    printf(", set %lx", nt("NtSetInformationThread")(GetCurrentThread(), 22, &io, 4));
    nt("NtQueryInformationThread")(GetCurrentThread(), 22, &io, 4, NULL);
    printf(", now %lu\n", io);
    ok = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    printf("background: %d %d", ok, GetThreadPriority(GetCurrentThread()));
    ok = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
    printf(", back %d %d\n", ok, GetThreadPriority(GetCurrentThread()));

    HANDLE token;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token);
    static BYTE all_groups[8000], old_groups[8000];
    DWORD n;
    GetTokenInformation(token, TokenGroups, all_groups, sizeof all_groups, &n);
    TOKEN_GROUPS *tg = (void *)all_groups, one = {1};
    DWORD must = 0, may = 0;
    for (DWORD i = 0; i < tg->GroupCount; i++) {
        DWORD a = tg->Groups[i].Attributes;
        must += a & SE_GROUP_MANDATORY && a & SE_GROUP_ENABLED, may += !(a & SE_GROUP_MANDATORY) && a & SE_GROUP_ENABLED;
        if (a & SE_GROUP_MANDATORY && a & SE_GROUP_ENABLED)
            one.Groups[0] = tg->Groups[i];
    }
    one.Groups[0].Attributes = 0;
    TRY("a group that must be on, off", AdjustTokenGroups(token, FALSE, &one, sizeof old_groups, (void *)old_groups, &n));
    BYTE nobody[] = {1, 1, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0};
    one.Groups[0].Sid = nobody;
    TRY("a group it does not have", AdjustTokenGroups(token, FALSE, &one, 0, NULL, NULL));
    TRY("all as they were made", AdjustTokenGroups(token, TRUE, NULL, 0, NULL, NULL));

    BYTE sd[SECURITY_DESCRIPTOR_MIN_LENGTH];
    InitializeSecurityDescriptor(sd, 1);
    PRIVILEGE_SET ps = {0};
    TRY("a line in the security log", PrivilegedServiceAuditAlarmA("a", "b", token, &ps, TRUE));
    TRY("about an object", ObjectPrivilegeAuditAlarmA("a", token, token, 1, &ps, TRUE));
    TRY("a handle closed", ObjectCloseAuditAlarmA("a", token, TRUE));
    HANDLE f = CreateFileA("kept.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SetFilePointer(f, 5000, NULL, FILE_BEGIN), SetEndOfFile(f);
    TRY("valid data without writing it", SetFileValidData(f, 4000));

    HKEY k;
    DWORD flags;
    RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\pd kept", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL);
    for (ULONG c = 0; c < 9; c++) {
        flags = 1;
        BYTE info[64];
        LONG s = nt("NtSetInformationKey")(k, c, &flags, 4), q;
        q = nt("NtQueryKey")(k, 5, info, sizeof info, &n);
        printf("key setting %lu: %lx, flags after it %lx: %lx %lx %lx\n", c, s, q, ((ULONG *)info)[0], ((ULONG *)info)[1], ((ULONG *)info)[2]);
    }
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\pd kept");
    HANDLE job = CreateJobObjectA(NULL, NULL);
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {JOB_OBJECT_UILIMIT_HANDLES};
    printf("limits of a job for windows: %d", SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui));
    ui.UIRestrictionsClass = 0;
    ok = QueryInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui, NULL);
    printf(" %d %lx\n", ok, ui.UIRestrictionsClass);

    SetErrorMode(1);
    start("as it is,", 0, NULL);
    SetErrorMode(3);
    SetProcessAffinityMask(GetCurrentProcess(), 4);
    start("one processor, high,", HIGH_PRIORITY_CLASS, NULL);
    SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS);
    printf("priority of a slow process %d, of its thread", base_of(GetCurrentProcess()));
    LONG level = 0;
    nt("NtQueryInformationThread")(GetCurrentThread(), 25, &level, 4, NULL);
    printf(" %ld", level);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    nt("NtQueryInformationThread")(GetCurrentThread(), 25, &level, 4, NULL);
    printf(", higher %ld", level);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    nt("NtQueryInformationThread")(GetCurrentThread(), 25, &level, 4, NULL);
    printf(", as high as it goes %ld %d\n", level, GetThreadPriority(GetCurrentThread()));
    start("of a slow one, own errors,", CREATE_DEFAULT_ERROR_MODE, NULL);
    SIZE_T len = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &len);
    LPPROC_THREAD_ATTRIBUTE_LIST list = malloc(len);
    InitializeProcThreadAttributeList(list, 1, 0, &len);
    UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job, sizeof job, NULL, NULL);
    start("in a job,", NORMAL_PRIORITY_CLASS, list);

    SetProcessAffinityMask(GetCurrentProcess(), all);
    InitializeProcThreadAttributeList(list, 1, 0, &len);
    GROUP_AFFINITY only = {2};
    UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY, &only, sizeof only, NULL, NULL);
    t = CreateRemoteThreadEx(GetCurrentProcess(), NULL, 0, where, &at, 0, list, NULL);
    WaitForSingleObject(t, INFINITE);
    printf("a thread for the second processor runs on %lu\n", at);

    {
        ULONG v[2] = {0, 0}, need = 0;
        BYTE b = 9;
        Nt sys = nt("NtQuerySystemInformation"), get = nt("NtQueryInformationProcess"), set = nt("NtSetInformationProcess");
        LONG r = sys(58, v, 4, &need);
        printf("lines %lx %lu %lu\n", r, need, v[0]);
        r = get((HANDLE)-1, 70, &b, 1, &need);
        printf("private %lx %lu %d,", r, need, b);
        r = set((HANDLE)-1, 70, NULL, 0);
        printf(" %lx,", r);
        r = get((HANDLE)-1, 70, &b, 1, &need);
        printf(" %lx %d\n", r, b);
        for (ULONG i = 0; i < 4; i++) {
            v[0] = i % 3, v[1] = i;
            r = set((HANDLE)-1, 97, v, 8);
            v[0] = v[1] = 9;
            printf("leap seconds %lx, %lx", r, get((HANDLE)-1, 97, v, 8, &need));
            printf(" %lx %lx\n", v[0], v[1]);
        }
        FILETIME f = {0x4fa0a000, 0x1d2639b};
        SYSTEMTIME s;
        FileTimeToSystemTime(&f, &s);
        printf("%d:%d:%d\n", s.wHour, s.wMinute, s.wSecond);
    }

    TRY("a wrong handle", CloseHandle((HANDLE)0x12344));
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY strict = {0};
    strict.RaiseExceptionOnInvalidHandleReference = strict.HandleExceptionsPermanentlyEnabled = 1;
    printf("strict %d\n", SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &strict, sizeof strict));
    __try {
        TRY("a wrong handle", CloseHandle((HANDLE)0x12344));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("exception %lx\n", GetExceptionCode());
    }
    __try {
        TRY("a question with one", GetHandleInformation((HANDLE)0x12344, &n));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("exception %lx\n", GetExceptionCode());
    }
    return 0;
}
