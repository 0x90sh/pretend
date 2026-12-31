#include <stdio.h>
#include <windows.h>
#include <tlhelp32.h>

static DWORD WINAPI Short(void *p)
{
    Sleep(50);
    return p == NULL;
}
/* The worker threads of the Windows loader exit after 30 s without work. */
static int Alone(void)
{
    int n = 0, i;
    for (i = 0; i < 50 && n != 1; i++) {
        THREADENTRY32 e = { sizeof e };
        HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        BOOL more;
        n = 0;
        for (more = Thread32First(s, &e); more; more = Thread32Next(s, &e))
            n += e.th32OwnerProcessID == GetCurrentProcessId();
        CloseHandle(s);
        if (n != 1)
            Sleep(1000);
    }
    return n;
}
int main(void)
{
    int i;
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, L"PdWalk");
    printf("event set %d", SetEvent(event));
    for (i = 0; i < 3; i++) {
        HMODULE m = LoadLibraryW(L"version.dll");
        if (!i) {
            BOOL set = SetEvent(event);
            printf(", then %d, error %lu, reset %d\n", set, set ? 0 : GetLastError(), WaitForSingleObject(event, 0) == WAIT_OBJECT_0);
        }
        printf("loaded %d, function %d\n", m != NULL, GetProcAddress(m, "GetFileVersionInfoW") != NULL);
        FreeLibrary(m);
        Sleep(30);
    }
    Sleep(200);
    {
        HANDLE file = CreateFileW(L"C:\\Windows\\System32\\version.dll", GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), s, t;
        const char *at;
        s = CreateFileMappingW(file, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
        printf("threads left %d\n", Alone());
        t = CreateThread(NULL, 0, Short, NULL, 0, NULL);
        at = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
        printf("mapped %d, the other thread is over %d\n", at && at[0] == 'M' && at[1] == 'Z', WaitForSingleObject(t, 1000) == WAIT_OBJECT_0);
    }
    printf("still here\n");
    return 0;
}
