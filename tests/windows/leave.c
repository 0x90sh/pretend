// Emulator only: logs the user off.
// libs: user32 advapi32
// says: log off: 1 0
// says: restart: 0 1314
// says: with the privilege: 1 0
// says: in a job: 1, log off 0 5
// says: without the limit: 1 0
#include <windows.h>
#include <stdio.h>
static void leave(const char *what, UINT how) {
    SetLastError(0);
    BOOL ok = ExitWindowsEx(how, SHTDN_REASON_FLAG_PLANNED);
    printf("%s %d %lu\n", what, ok, ok ? 0 : GetLastError());
}
int main(void) {
    leave("log off:", EWX_LOGOFF);
    leave("restart:", EWX_REBOOT);
    HANDLE t;
    TOKEN_PRIVILEGES to = {1};
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t);
    LookupPrivilegeValueA(0, "SeShutdownPrivilege", &to.Privileges[0].Luid);
    to.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(t, 0, &to, 0, 0, 0);
    leave("with the privilege:", EWX_REBOOT);
    HANDLE j = CreateJobObjectA(0, 0);
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {JOB_OBJECT_UILIMIT_EXITWINDOWS};
    AssignProcessToJobObject(j, GetCurrentProcess());
    printf("in a job: %d, ", SetInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, sizeof ui));
    leave("log off", EWX_LOGOFF);
    ui.UIRestrictionsClass = 0;
    SetInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, sizeof ui);
    leave("without the limit:", EWX_LOGOFF);
    return 0;
}
