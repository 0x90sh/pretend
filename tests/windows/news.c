// libs: powrprof user32 advapi32
#include <windows.h>
#include <powrprof.h>
#include <stdio.h>
typedef LONG(NTAPI *Told)(ULONG64 name, ULONG stamp, void *type, void *context, const void *data, ULONG size);
static LONG(NTAPI *make)(ULONG64 *, int, int, BOOLEAN, void *, ULONG, void *);
static LONG(NTAPI *publish)(ULONG64, void *, const void *, ULONG, void *);
static LONG(NTAPI *ask)(ULONG64 *, void *, void *, ULONG *, void *, ULONG *);
static LONG(NTAPI *wish)(void **, ULONG64, ULONG, Told, void *, void *, ULONG, ULONG);
static LONG(NTAPI *unwish)(void *);
static HANDLE done;
static char said[200];
static void wait(DWORD ms) {
    DWORD r = WaitForSingleObject(done, ms);
    printf("told: %lu%s\n", r, r ? "" : said);
}
static LONG NTAPI told(ULONG64 name, ULONG stamp, void *type, void *context, const void *data, ULONG size) {
    sprintf(said, ", %s, change %lu, %lu bytes, %.*s", (char *)context, stamp, size, (int)size, (const char *)data);
    SetEvent(done);
    return 0;
}
static ULONG CALLBACK power(void *context, ULONG type, void *setting) {
    POWERBROADCAST_SETTING *s = setting;
    sprintf(said, ", power %#lx, %lu bytes, %d", type, s->DataLength, s->Data[0] < 5);
    SetEvent(done);
    return 0;
}
static int windows_told;
static LRESULT CALLBACK proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_POWERBROADCAST) windows_told += w == PBT_POWERSETTINGCHANGE;
    return DefWindowProcA(h, msg, w, l);
}
int main(void) {
    HMODULE n = GetModuleHandleA("ntdll");
    *(FARPROC *)&make = GetProcAddress(n, "NtCreateWnfStateName");
    *(FARPROC *)&publish = GetProcAddress(n, "RtlPublishWnfStateData");
    *(FARPROC *)&ask = GetProcAddress(n, "NtQueryWnfStateData");
    *(FARPROC *)&wish = GetProcAddress(n, "RtlSubscribeWnfStateChangeNotification");
    *(FARPROC *)&unwish = GetProcAddress(n, "RtlUnsubscribeWnfNotificationWaitForCompletion");
    done = CreateEventA(0, 0, 0, 0);
    ULONG64 name = 0;
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, 1);
    SetSecurityDescriptorDacl(&sd, 1, 0, 0);
    printf("a name for a while: %lx %d\n", make(&name, 3, 2, 0, 0, 4096, &sd), name != 0);
    void *s = 0, *s2 = 0;
    printf("wish %lx %d\n", wish(&s, name, 0, told, "one", 0, 0, 0), s != 0);
    printf("told before anything: %lu\n", WaitForSingleObject(done, 100));
    printf("publish %lx\n", publish(name, 0, "first", 5, 0));
    wait(5000);
    printf("publish %lx\n", publish(name, 0, "second", 6, 0));
    wait(5000);
    printf("a late one %lx\n", wish(&s2, name, 0, told, "two", 0, 0, 0));
    wait(5000);
    printf("one goes %lx\n", unwish(s));
    printf("publish %lx\n", publish(name, 0, "third", 5, 0));
    wait(5000);
    printf("the other goes %lx\n", unwish(s2));
    printf("publish %lx\n", publish(name, 0, "nobody", 6, 0));
    wait(200);
    char b[32] = {0};
    ULONG stamp = 0, size = 32;
    printf("ask %lx", ask(&name, 0, 0, &stamp, b, &size));
    printf(", change %lu, %lu bytes, %s\n", stamp, size, b);

    GUID ids[] = {{0x02731015, 0x4510, 0x4526, {0x99, 0xe6, 0xe5, 0xa1, 0x7e, 0xbd, 0x1a, 0xea}}, {0x5d3e9a59, 0xe9d5, 0x4b00, {0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48}}, {1, 2, 3}};
    for (int i = 0; i < 3; i++) {
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS p = {power, 0};
        HPOWERNOTIFY h = 0;
        printf("setting %d: %lu", i, PowerSettingRegisterNotification(&ids[i], DEVICE_NOTIFY_CALLBACK, &p, &h));
        printf(" %d\n", h != 0);
        if (i < 2) wait(5000);
        if (h) printf("over: %lu\n", PowerSettingUnregisterNotification(h));
    }
    WNDCLASSA c = {0};
    c.lpfnWndProc = proc;
    c.lpszClassName = "pdnews";
    RegisterClassA(&c);
    HWND w = CreateWindowA("pdnews", "", 0, 0, 0, 0, 0, HWND_MESSAGE, 0, 0, 0);
    HPOWERNOTIFY h = RegisterPowerSettingNotification(w, &ids[1], DEVICE_NOTIFY_WINDOW_HANDLE);
    MSG msg;
    for (int i = 0; i < 100 && !windows_told; i++) {
        while (PeekMessageA(&msg, 0, 0, 0, 1)) DispatchMessageA(&msg);
        Sleep(20);
    }
    printf("window: %d, told %d, over %d\n", h != 0, windows_told, UnregisterPowerSettingNotification(h));
    return 0;
}
