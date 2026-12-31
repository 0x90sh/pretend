/* Starts itself again, suspended, and runs six bytes of code in a new thread of that process. */
#include <stdio.h>
#include <windows.h>

int main(int n, char **v) {
    static unsigned char code[] = {0xb8, 0x2a, 0, 0, 0, 0xc3};
    char me[260], line[300];
    STARTUPINFOA s = {sizeof s};
    PROCESS_INFORMATION i;
    DWORD result = 0;
    void *there;
    HANDLE t;
    if (n > 1) return 0;
    GetModuleFileNameA(0, me, sizeof me);
    sprintf(line, "\"%s\" again", me);
    if (!CreateProcessA(0, line, 0, 0, 0, CREATE_SUSPENDED, 0, 0, &s, &i)) return 1;
    there = VirtualAllocEx(i.hProcess, 0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(i.hProcess, there, code, sizeof code, 0);
    t = CreateRemoteThread(i.hProcess, 0, 0, (LPTHREAD_START_ROUTINE)there, 0, 0, 0);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &result);
    TerminateProcess(i.hProcess, 0);
    printf("the thread says %lu\n", result);
    return 0;
}
