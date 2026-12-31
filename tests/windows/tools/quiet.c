// libs: user32
// Runs a program on a desktop of its own, so that its windows never appear or take the focus.
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    char *line = GetCommandLineA();
    line = *line == '"' ? strchr(line + 1, '"') + 1 : strchr(line, ' ');
    if (!line || !*(line += strspn(line, " "))) return 2;
    char name[32];
    sprintf(name, "pd-tests-%lu", GetCurrentProcessId());
    HDESK desk = CreateDesktopA(name, 0, 0, 0, GENERIC_ALL, 0);
    STARTUPINFOA s = {sizeof s};
    PROCESS_INFORMATION p;
    s.lpDesktop = name;
    s.dwFlags = STARTF_USESTDHANDLES;
    s.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    s.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    s.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    if (!desk || !CreateProcessA(0, line, 0, 0, TRUE, 0, 0, 0, &s, &p)) {
        fprintf(stderr, "quiet: error %lu\n", GetLastError());
        return 2;
    }
    HANDLE job = CreateJobObjectA(0, 0);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION all = {{{0}}};
    all.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &all, sizeof all);
    AssignProcessToJobObject(job, p.hProcess);
    DWORD code = 2;
    if (WaitForSingleObject(p.hProcess, 50000)) fprintf(stderr, "quiet: it does not end\n");
    GetExitCodeProcess(p.hProcess, &code);
    return code;
}
