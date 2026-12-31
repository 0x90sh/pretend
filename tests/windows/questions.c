// libs: user32 ntdll cfgmgr32 advapi32
// quiet
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <windows.h>
#include <cfgmgr32.h>

LONG NTAPI NtPowerInformation(ULONG, void *, ULONG, void *, ULONG);
LONG NTAPI NtTraceControl(ULONG, void *, ULONG, void *, ULONG, ULONG *);

static unsigned char a[4096], b[4096];

static void say(const char *what, LONG s) {
    printf("%s: %lx\n", what, s);
}
static void power(void) {
    USHORT group = 0, none = 5;
    ULONG n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) * 24, x = 0;
    printf("cores %lx", NtPowerInformation(11, NULL, 0, a, n));
    printf(" by group %lx", NtPowerInformation(46, &group, 2, b, n));
    ULONG same = 0;
    for (ULONG i = 0; i < n; i += 24) same += !memcmp(a + i, b + i, 8) && !memcmp(a + i + 12, b + i + 12, 4);
    printf(" the same %d\n", same == n / 24);
    say("little room", NtPowerInformation(46, &group, 2, b, n - 1));
    say("no group", NtPowerInformation(46, NULL, 0, b, n));
    say("half a group", NtPowerInformation(46, &group, 1, b, n));
    say("unknown group", NtPowerInformation(46, &none, 2, b, n));
    printf("reasons %lx", NtPowerInformation(23, NULL, 0, a, sizeof a));
    ULONG all = *(ULONG *)a, at = 4;
    while (at + 16 <= all) at += 16 + *(ULONG *)(a + at + 12);
    printf(" fit %d\n", at == all);
    say("little room", NtPowerInformation(23, NULL, 0, a, 4));
    say("none", NtPowerInformation(23, NULL, 0, a, 0));
    say("with a question", NtPowerInformation(23, &x, 4, a, sizeof a));
    say("role", NtPowerInformation(75, NULL, 0, &x, 4));
    say("desktop", x);
    say("little room", NtPowerInformation(75, NULL, 0, &x, 1));
    say("none", NtPowerInformation(75, NULL, 0, &x, 0));
    a[0] = 9;
    say("fast start", NtPowerInformation(65, NULL, 0, a, 1));
    say("yes or no", a[0] < 2);
    say("none", NtPowerInformation(65, NULL, 0, a, 0));
    say("with a question", NtPowerInformation(65, &x, 4, a, 1));
}

static void interfaces(void) {
    static const GUID disk = {0x53f56307, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}};
    static const GUID sound = {0x6994ad04, 0x93ef, 0x11d0, {0xa3, 0xcc, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96}};
    static wchar_t list[50000];
    HKEY k;
    for (int i = 0; i < 2; i++) {
        *list = 0;
        CM_Get_Device_Interface_ListW((GUID *)(i ? &sound : &disk), NULL, list, 50000, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
        CONFIGRET r = CM_Open_Device_Interface_KeyW(list, KEY_READ, RegDisposition_OpenExisting, &k, 0);
        printf("interface %d: %lx", i, r);
        if (!r) {
            printf(", class %ld, name %ld", RegQueryValueExW(k, L"CLSID", NULL, NULL, NULL, NULL), RegQueryValueExW(k, L"FriendlyName", NULL, NULL, NULL, NULL));
            RegCloseKey(k);
            printf(", to write %lx", CM_Open_Device_Interface_KeyW(list, KEY_ALL_ACCESS, RegDisposition_OpenExisting, &k, 0));
        }
        puts("");
    }
    say("none", CM_Open_Device_Interface_KeyW(L"\\\\?\\none#x#y#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}", KEY_READ, RegDisposition_OpenExisting, &k, 0));
    say("no name of one", CM_Open_Device_Interface_KeyW(L"hello", KEY_READ, RegDisposition_OpenExisting, &k, 0));
}

int main(int n, char **v) {
    LONG(WINAPI * removal)(void *) = (void *)GetProcAddress(LoadLibraryA("gdi32.dll"), "D3DKMTSetProcessDeviceRemovalSupport");
    struct {
        HANDLE process;
        BOOL on;
    } s = {GetCurrentProcess(), TRUE};
    if (n > 1) {
        s.process = (HANDLE)0x1234, s.on = 7;
        printf("another one %lx\n", removal(&s));
        return 0;
    }
    power();
    interfaces();
    ULONG out[2] = {0, 5}, got = 7;
    say("traces", NtTraceControl(42, NULL, 0, out, 8, &got));
    printf("%lu %lu %lu\n", out[0], out[1], got);
    say("little room", NtTraceControl(42, NULL, 0, out, 3, &got));

    say("removal, nothing", removal(NULL));
    say("first", removal(&s));
    say("again", removal(&s));
    s.process = NULL, s.on = FALSE;
    say("off", removal(&s));
    char me[MAX_PATH], line[MAX_PATH + 10];
    GetModuleFileNameA(NULL, me, sizeof me);
    sprintf(line, "\"%s\" child", me);
    STARTUPINFOA i = {sizeof i};
    PROCESS_INFORMATION p;
    fflush(stdout);
    CreateProcessA(me, line, NULL, NULL, TRUE, 0, NULL, NULL, &i, &p);
    WaitForSingleObject(p.hProcess, INFINITE);

    HWND w = CreateWindowA("Static", "", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    for (int t = PT_POINTER; t <= PT_TOUCHPAD; t++) {
        BOOL r = RegisterPointerInputTarget(w, t);
        printf("all of kind %d: %d %lu\n", t, r, GetLastError());
    }
    BOOL r = RegisterPointerInputTarget((HWND)0x1234, PT_TOUCH);
    printf("no window: %d %lu\n", r, GetLastError());

    BOOLEAN(WINAPI * ask)(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(LoadLibraryA("winsta.dll"), "WinStationQueryInformationW");
    for (int k = 0; k < 3; k++) {
        ULONG session = k ? k - 1 : -1, kind = 0;
        if (k == 2) ProcessIdToSessionId(GetCurrentProcessId(), &session);
        printf("kind of session %d: %d", k, ask(NULL, session, 39, &kind, 4, &got));
        printf(" %lu\n", kind);
    }
    ULONG_PTR token[3] = {GetCurrentProcessId(), GetCurrentThreadId(), 0};
    printf("token %d", ask(NULL, -1, 14, token, sizeof token, &got));
    printf(" %lu %d\n", GetLastError(), token[2] != 0);
    return 0;
}
