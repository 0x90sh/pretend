#include <windows.h>
#include <stdio.h>
#pragma comment(lib, "advapi32")

int main(void) {
    HANDLE h = RegisterEventSourceW(NULL, L"pd test");
    printf("source %d\n", h != NULL);
    HANDLE l = OpenEventLogW(NULL, L"Application");
    printf("log %d\n", l != NULL);
    printf("closed %d %d\n", DeregisterEventSource(h), CloseEventLog(l));
    SetLastError(0);
    printf("again %d", DeregisterEventSource((HANDLE)0));
    printf(" %lu\n", GetLastError());
    return 0;
}
