// Emulator only: creates and deletes scheduled tasks.
// libs: ole32 oleaut32 taskschd uuid
// act: wait
// says: connect 0, version 1.6
// says: create 0, path \pdtest\One, state 3, next run 1
// says: again without update 800700b7
// says: xml has context 1, account 1, no usual settings 1
// says: it ran by its trigger: result 0, wrote trigger
// says: it ran by hand: 0, result 5, wrote by hand
// says: two starts: 0 8004131f, running 1 state 4 name 1
// says: stopped: 0, result 41306, running 0
// says: off: 80041326, state 1
// says: bad xml 8004131a, unknown element 80041316, bad value 80041318, no action 80041319, empty 80041319
// says: for the system 80070005, at log on 80070005, unknown user 80070534
// says: times 4: 2030-01-01 10:00:00, 2030-01-01 10:30:00, 2030-01-03 10:00:00, 2030-01-03 10:30:00
// says: a month 2: 2030-02-28 08:15:00, 2030-03-31 08:15:00
// says: rights D:(A;;FA;;;SY)(A;;FR;;;WD) at the start 1
// says: folder with tasks 80070091, deleted 0 0 0 0, folder 0, gone 80070002
// says: standard task 0, delete it 80070005, change it 80070005
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <taskschd.h>

static ITaskService *s;
static ITaskFolder *root, *f;
static VARIANT none;
static BSTR b(const wchar_t *t) { return SysAllocString(t); }
static VARIANT text(const wchar_t *t) {
    VARIANT v = {VT_BSTR};
    v.bstrVal = b(t);
    return v;
}
#define HEAD L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
#define RUN(x) L"<Actions><Exec><Command>cmd.exe</Command><Arguments>/c " x L"</Arguments></Exec></Actions></Task>"
static HRESULT add(const wchar_t *name, const wchar_t *xml, LONG flags, TASK_LOGON_TYPE how, IRegisteredTask **t) {
    IRegisteredTask *own = NULL;
    HRESULT h = ITaskFolder_RegisterTask(f, b(name), b(xml), flags, none, none, how, none, t ? t : &own);
    if (own) IRegisteredTask_Release(own);
    return h;
}
static HRESULT as(const wchar_t *user, TASK_LOGON_TYPE how) {
    IRegisteredTask *t;
    return ITaskFolder_RegisterTask(f, b(L"Bad"), b(HEAD RUN(L"rem")), 6, text(user), none, how, none, &t);
}
static LONG result(IRegisteredTask *t) {
    LONG r = -1;
    IRegisteredTask_get_LastTaskResult(t, &r);
    return r;
}
static int state(IRegisteredTask *t) {
    TASK_STATE r = 0;
    IRegisteredTask_get_State(t, &r);
    return r;
}
static void wrote(void) {
    char line[100] = "";
    FILE *in = fopen("out.txt", "r");
    if (in) fgets(line, 100, in), fclose(in);
    line[strcspn(line, " \r\n") == 2 ? 7 : strcspn(line, " \r\n")] = 0;
    printf("wrote %s\n", line);
    DeleteFileA("out.txt");
}
static void times(const char *what, const wchar_t *trigger) {
    IRegisteredTask *t;
    wchar_t xml[2000];
    swprintf(xml, 2000, HEAD L"<Triggers>%ls</Triggers>" RUN(L"rem"), trigger);
    if (add(L"Times", xml, 6, TASK_LOGON_INTERACTIVE_TOKEN, &t)) { printf("%s: not made\n", what); return; }
    SYSTEMTIME from = {2029, 12, 0, 31}, to = {2030, 4, 0, 1}, *at = NULL;
    DWORD n = 4;
    IRegisteredTask_GetRunTimes(t, &from, &to, &n, &at);
    printf("%s %lu:", what, n);
    for (DWORD i = 0; i < n; i++) printf("%s %d-%02d-%02d %02d:%02d:%02d", i ? "," : "", at[i].wYear, at[i].wMonth, at[i].wDay, at[i].wHour, at[i].wMinute, at[i].wSecond);
    puts("");
    IRegisteredTask_Release(t);
}

int main(void) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&s);
    HRESULT h = ITaskService_Connect(s, none, none, none, none);
    DWORD v = 0;
    ITaskService_get_HighestVersion(s, &v);
    printf("connect %lx, version %lu.%lu\n", h, v >> 16, v & 0xffff);
    ITaskService_GetFolder(s, b(L"\\"), &root);
    ITaskFolder_CreateFolder(root, b(L"pdtest"), none, &f);

    wchar_t dir[MAX_PATH], at[40];
    GetCurrentDirectoryW(MAX_PATH, dir);
    SYSTEMTIME now;
    FILETIME ft;
    GetLocalTime(&now), SystemTimeToFileTime(&now, &ft);
    *(ULONGLONG *)&ft += 5 * 10000000ull;
    FileTimeToSystemTime(&ft, &now);
    swprintf(at, 40, L"%04d-%02d-%02dT%02d:%02d:%02d", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    ITaskDefinition *d;
    ITaskService_NewTask(s, 0, &d);
    ITriggerCollection *tc;
    ITrigger *tr;
    ITaskDefinition_get_Triggers(d, &tc);
    ITriggerCollection_Create(tc, TASK_TRIGGER_TIME, &tr);
    ITrigger_put_StartBoundary(tr, at);
    IActionCollection *ac;
    IAction *a;
    IExecAction *e;
    ITaskDefinition_get_Actions(d, &ac);
    IActionCollection_Create(ac, TASK_ACTION_EXEC, &a);
    IAction_QueryInterface(a, &IID_IExecAction, (void **)&e);
    IExecAction_put_Path(e, b(L"%SystemRoot%\\system32\\cmd.exe"));
    IExecAction_put_Arguments(e, b(L"/c echo trigger> out.txt"));
    IExecAction_put_WorkingDirectory(e, dir);
    IRegisteredTask *t;
    h = ITaskFolder_RegisterTaskDefinition(f, b(L"One"), d, TASK_CREATE, none, none, TASK_LOGON_INTERACTIVE_TOKEN, none, &t);
    BSTR p = NULL, x = NULL;
    IRegisteredTask_get_Path(t, &p);
    DATE next = 0;
    IRegisteredTask_get_NextRunTime(t, &next);
    printf("create %lx, path %ls, state %d, next run %d\n", h, p, state(t), next > 40000);
    IRegisteredTask *no;
    printf("again without update %lx\n", ITaskFolder_RegisterTaskDefinition(f, b(L"One"), d, TASK_CREATE, none, none, TASK_LOGON_INTERACTIVE_TOKEN, none, &no));
    IRegisteredTask_get_Xml(t, &x);
    printf("xml has context %d, account %d, no usual settings %d\n", !!wcsstr(x, L"<Actions Context=\"Author\">"), !!wcsstr(x, L"<UserId>S-1-5-21-"), !wcsstr(x, L"PT72H") && !wcsstr(x, L"Priority"));
    Sleep(8000);
    printf("it ran by its trigger: result %lx, ", result(t)), wrote();

    wchar_t xml[2000];
    swprintf(xml, 2000, HEAD L"<Actions><Exec><Command>cmd</Command><Arguments>/c echo $(Arg0)&gt; out.txt &amp; exit 5</Arguments><WorkingDirectory>%ls</WorkingDirectory></Exec></Actions></Task>", dir);
    IRegisteredTask *t2;
    add(L"Two", xml, TASK_CREATE, TASK_LOGON_INTERACTIVE_TOKEN, &t2);
    IRunningTask *r = NULL;
    h = IRegisteredTask_Run(t2, text(L"by hand"), &r);
    Sleep(2000);
    printf("it ran by hand: %lx, result %lx, ", h, result(t2)), wrote();

    IRegisteredTask *t3;
    add(L"Three", HEAD RUN(L"ping -n 100 127.0.0.1"), TASK_CREATE, TASK_LOGON_INTERACTIVE_TOKEN, &t3);
    h = IRegisteredTask_Run(t3, none, &r);
    HRESULT h2 = IRegisteredTask_Run(t3, none, NULL);
    IRunningTaskCollection *rc;
    LONG n = 0;
    ITaskService_GetRunningTasks(s, TASK_ENUM_HIDDEN, &rc);
    IRunningTaskCollection_get_Count(rc, &n);
    BSTR action = NULL;
    IRunningTask_get_CurrentAction(r, &action);
    printf("two starts: %lx %lx, running %ld state %d name %d\n", h, h2, n, state(t3), action && !!wcsstr(action, L"ping"));
    h = IRegisteredTask_Stop(t3, 0);
    ITaskService_GetRunningTasks(s, TASK_ENUM_HIDDEN, &rc);
    IRunningTaskCollection_get_Count(rc, &n);
    printf("stopped: %lx, result %lx, running %ld\n", h, result(t3), n);
    IRegisteredTask_put_Enabled(t3, VARIANT_FALSE);
    printf("off: %lx, state %d\n", IRegisteredTask_Run(t3, none, NULL), state(t3));

    printf("bad xml %lx, unknown element %lx, bad value %lx, no action %lx, empty %lx\n", add(L"Bad", L"<Task", 6, 3, NULL),
        add(L"Bad", HEAD L"<Colour/>" RUN(L"rem"), 6, 3, NULL), add(L"Bad", HEAD L"<Settings><Priority>12</Priority></Settings>" RUN(L"rem"), 6, 3, NULL),
        add(L"Bad", HEAD L"</Task>", 6, 3, NULL), add(L"Bad", HEAD L"<Actions/></Task>", 6, 3, NULL));
    printf("for the system %lx, at log on %lx, unknown user %lx\n", as(L"SYSTEM", TASK_LOGON_SERVICE_ACCOUNT),
        add(L"Bad", HEAD L"<Triggers><LogonTrigger/></Triggers>" RUN(L"rem"), 6, 3, NULL), as(L"nobody_here", TASK_LOGON_INTERACTIVE_TOKEN));

    times("times", L"<CalendarTrigger><StartBoundary>2030-01-01T10:00:00</StartBoundary><Repetition><Interval>PT30M</Interval><Duration>PT1H</Duration></Repetition><ScheduleByDay><DaysInterval>2</DaysInterval></ScheduleByDay></CalendarTrigger>");
    times("a month", L"<CalendarTrigger><StartBoundary>2030-01-01T08:15:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>Last</Day></DaysOfMonth><Months><February/><March/></Months></ScheduleByMonth></CalendarTrigger>");

    IRegisteredTask *t4;
    VARIANT sd = text(L"D:P(A;;FA;;;SY)(A;CI;GR;;;WD)(A;;FA;;;IU)");
    ITaskFolder_RegisterTask(f, b(L"Rights"), b(HEAD RUN(L"rem")), 6, none, none, 3, sd, &t4);
    BSTR got = NULL;
    IRegisteredTask_GetSecurityDescriptor(t4, 4, &got);
    printf("rights %.*ls at the start %d\n", 26, got, !wcsncmp(got, L"D:(A;;FA;;;SY)(A;;FR;;;WD)(A;;FA;;;IU)(A;;FR;;;S-1-5-21-", 56));

    h = ITaskFolder_DeleteFolder(root, b(L"pdtest"), 0);
    printf("folder with tasks %lx, deleted %lx", h, ITaskFolder_DeleteTask(f, b(L"One"), 0));
    printf(" %lx %lx", ITaskFolder_DeleteTask(f, b(L"Two"), 0), ITaskFolder_DeleteTask(f, b(L"Three"), 0));
    ITaskFolder_DeleteTask(f, b(L"Times"), 0);
    printf(" %lx", ITaskFolder_DeleteTask(f, b(L"Rights"), 0));
    h = ITaskFolder_DeleteFolder(root, b(L"pdtest"), 0);
    printf(", folder %lx, gone %lx\n", h, ITaskService_GetFolder(s, b(L"\\pdtest"), &f));

    h = ITaskFolder_GetTask(root, b(L"Microsoft\\Windows\\Defrag\\ScheduledDefrag"), &t);
    printf("standard task %lx, delete it %lx, change it %lx\n", h, ITaskFolder_DeleteTask(root, b(L"Microsoft\\Windows\\Defrag\\ScheduledDefrag"), 0), IRegisteredTask_put_Enabled(t, VARIANT_FALSE));
}
