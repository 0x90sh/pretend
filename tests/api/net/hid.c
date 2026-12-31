#include "../api.h"
#include <setupapi.h>
#include <hidsdi.h>
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "hid.lib")

static HANDLE find(USAGE usage) {
    GUID id;
    HidD_GetHidGuid(&id);
    HDEVINFO h = SetupDiGetClassDevsW(&id, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA i = {sizeof i};
    HANDLE found = INVALID_HANDLE_VALUE;
    for (int k = 0; found == INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(h, NULL, &id, k, &i); k++) {
        char room[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *t = (void *)room;
        t->cbSize = sizeof *t;
        SetupDiGetDeviceInterfaceDetailW(h, &i, t, sizeof room, NULL, NULL);
        HANDLE f = CreateFileW(t->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        PHIDP_PREPARSED_DATA p = NULL;
        HIDP_CAPS c = {0};
        if (f != INVALID_HANDLE_VALUE && HidD_GetPreparsedData(f, &p)) {
            HidP_GetCaps(p, &c);
            HidD_FreePreparsedData(p);
        }
        if (c.UsagePage == 1 && c.Usage == usage) found = f;
        else CloseHandle(f);
    }
    SetupDiDestroyDeviceInfoList(h);
    return found;
}

T(HidD_GetAttributes) {
    HANDLE f = find(2);
    HIDD_ATTRIBUTES a = {sizeof a};
    say("a mouse %d", f != INVALID_HANDLE_VALUE);
    say_e("get", HidD_GetAttributes(f, &a));
    say("%lu %d", a.Size, a.VendorID != 0);
    CloseHandle(f);
    say_e("bad", HidD_GetAttributes(INVALID_HANDLE_VALUE, &a));
    f = CreateFileA("C:\\Windows\\win.ini", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    say_e("a file", HidD_GetAttributes(f, &a));
    CloseHandle(f);
}
T(HidD_GetPreparsedData) {
    HANDLE f = find(6);
    PHIDP_PREPARSED_DATA p = NULL;
    say("a keyboard %d", f != INVALID_HANDLE_VALUE);
    say_e("get", HidD_GetPreparsedData(f, &p));
    say("%d", p != NULL);
    say_bytes("start", p, 8);
    HidD_FreePreparsedData(p);
    CloseHandle(f);
    say_e("bad", HidD_GetPreparsedData(INVALID_HANDLE_VALUE, &p));
}
T(HidD_FreePreparsedData) {
    HANDLE f = find(2);
    PHIDP_PREPARSED_DATA p = NULL;
    HidD_GetPreparsedData(f, &p);
    say("%d", HidD_FreePreparsedData(p));
    CloseHandle(f);
}
T(HidP_GetCaps) {
    HANDLE f = find(6);
    PHIDP_PREPARSED_DATA p = NULL;
    HIDP_CAPS c;
    HidD_GetPreparsedData(f, &p);
    say("%lx", HidP_GetCaps(p, &c));
    say("%x %x %d %d", c.UsagePage, c.Usage, c.InputReportByteLength > 0, c.NumberInputButtonCaps > 0);
    HIDP_BUTTON_CAPS b[32];
    USHORT n = 32;
    say("%lx", HidP_GetButtonCaps(HidP_Input, b, &n, p));
    int keys = 0;
    for (int i = 0; i < n; i++) keys |= b[i].UsagePage == 7;
    say("%d %d", n == c.NumberInputButtonCaps, keys);
    HidD_FreePreparsedData(p);
    CloseHandle(f);
    f = find(2);
    HidD_GetPreparsedData(f, &p);
    HidP_GetCaps(p, &c);
    say("%x %x %d", c.UsagePage, c.Usage, c.NumberInputValueCaps > 0);
    HIDP_VALUE_CAPS v[32];
    n = 1;
    say("%lx", HidP_GetSpecificValueCaps(HidP_Input, 1, 0, 0x30, v, &n, p));
    say("%d %x", n, v[0].UsagePage);
    HidD_FreePreparsedData(p);
    CloseHandle(f);
    char junk[256] = {0};
    say("%lx", HidP_GetCaps((void *)junk, &c));
}
T(HidD_GetProductString) {
    HANDLE f = find(2);
    wchar_t b[128];
    memset(b, 0xcc, sizeof b);
    say_e("get", HidD_GetProductString(f, b, sizeof b));
    say("%d", b[0] && wcsnlen(b, 128) < 128);
    CloseHandle(f);
    say_e("bad", HidD_GetProductString(INVALID_HANDLE_VALUE, b, sizeof b));
}
