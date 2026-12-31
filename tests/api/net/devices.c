#include "../api.h"
#include <initguid.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <devpkey.h>
#include <ntddkbd.h>
#include <ntddmou.h>
#include <ntddstor.h>
#include <usbiodef.h>
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "advapi32.lib")

DEFINE_GUID(NET_CARDS, 0xcac88484, 0x7515, 0x4c03, 0x82, 0xe6, 0x71, 0xa8, 0x7a, 0xba, 0xc3, 0x61);
DEFINE_GUID(HIDS, 0x4d1e55b2, 0xf16f, 0x11cf, 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30);

static int text_ok(const wchar_t *w, DWORD bytes) { return bytes >= 4 && bytes % 2 == 0 && w[bytes / 2 - 1] == 0 && w[0]; }
static HDEVINFO first_of(const GUID *class, SP_DEVINFO_DATA *d) {
    HDEVINFO h = SetupDiGetClassDevsW(class, NULL, NULL, DIGCF_PRESENT);
    d->cbSize = sizeof *d;
    SetupDiEnumDeviceInfo(h, 0, d);
    return h;
}
static int count(HDEVINFO h) {
    SP_DEVINFO_DATA d = {sizeof d};
    int n = 0;
    while (SetupDiEnumDeviceInfo(h, n, &d)) n++;
    return n;
}

T(SetupDiGetClassDevsW) {
    const struct {
        const char *name;
        const GUID *id;
    } all[] = {{"disks", &GUID_DEVCLASS_DISKDRIVE}, {"keyboards", &GUID_DEVCLASS_KEYBOARD}, {"mice", &GUID_DEVCLASS_MOUSE}, {"screens", &GUID_DEVCLASS_MONITOR},
               {"cards for a screen", &GUID_DEVCLASS_DISPLAY}, {"cards for a network", &GUID_DEVCLASS_NET}, {"processors", &GUID_DEVCLASS_PROCESSOR},
               {"usb", &GUID_DEVCLASS_USB}, {"system", &GUID_DEVCLASS_SYSTEM}, {"volumes", &GUID_DEVCLASS_VOLUME}, {"hid", &GUID_DEVCLASS_HIDCLASS}, {"computer", &GUID_DEVCLASS_COMPUTER}};
    for (int i = 0; i < _countof(all); i++) {
        HDEVINFO h = SetupDiGetClassDevsW(all[i].id, NULL, NULL, DIGCF_PRESENT);
        say("%s: %d %d", all[i].name, h != INVALID_HANDLE_VALUE, count(h) > 0);
        SetupDiDestroyDeviceInfoList(h);
    }
    HDEVINFO h = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    say("all %d", count(h) > 30);
    SetupDiDestroyDeviceInfoList(h);
    h = SetupDiGetClassDevsW(NULL, L"USB", NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    say("at USB %d", count(h) > 0);
    SetupDiDestroyDeviceInfoList(h);
    h = SetupDiGetClassDevsW(NULL, L"NOTHING", NULL, DIGCF_ALLCLASSES);
    say("at nothing %d %d", h != INVALID_HANDLE_VALUE, count(h));
    SetupDiDestroyDeviceInfoList(h);
    say_e("no class", SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_PRESENT) != INVALID_HANDLE_VALUE);
    say_e("bad place", SetupDiGetClassDevsW(NULL, L"a\\b\\c\\d", NULL, DIGCF_ALLCLASSES) != INVALID_HANDLE_VALUE);
}
T(SetupDiEnumDeviceInfo) {
    HDEVINFO h = SetupDiGetClassDevsW(&GUID_DEVCLASS_KEYBOARD, NULL, NULL, DIGCF_PRESENT);
    SP_DEVINFO_DATA d = {sizeof d};
    say_e("first", SetupDiEnumDeviceInfo(h, 0, &d));
    say("%d %d", IsEqualGUID(&d.ClassGuid, &GUID_DEVCLASS_KEYBOARD), d.DevInst != 0);
    say_e("999", SetupDiEnumDeviceInfo(h, 999, &d));
    d.cbSize = 5;
    say_e("size", SetupDiEnumDeviceInfo(h, 0, &d));
    say_e("null", SetupDiEnumDeviceInfo(h, 0, NULL));
    SetupDiDestroyDeviceInfoList(h);
    d.cbSize = sizeof d;
    say_e("bad list", SetupDiEnumDeviceInfo(INVALID_HANDLE_VALUE, 0, &d));
}
T(SetupDiDestroyDeviceInfoList) {
    HDEVINFO h = SetupDiGetClassDevsW(&GUID_DEVCLASS_KEYBOARD, NULL, NULL, 0);
    say_e("destroy", SetupDiDestroyDeviceInfoList(h));
    say_e("bad", SetupDiDestroyDeviceInfoList(INVALID_HANDLE_VALUE));
    say_e("null", SetupDiDestroyDeviceInfoList(NULL));
}
T(SetupDiCreateDeviceInfoList) {
    HDEVINFO h;
    say_e("empty", (h = SetupDiCreateDeviceInfoList(NULL, NULL)) != INVALID_HANDLE_VALUE);
    say("%d", count(h));
    SetupDiDestroyDeviceInfoList(h);
    say_e("with a class", (h = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_DISKDRIVE, NULL)) != INVALID_HANDLE_VALUE);
    GUID g = {0};
    say_e("class", SetupDiGetDeviceInfoListClass(h, &g));
    say("%d", IsEqualGUID(&g, &GUID_DEVCLASS_DISKDRIVE));
    SetupDiDestroyDeviceInfoList(h);
}
T(SetupDiOpenDeviceInfoW) {
    HDEVINFO h = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINFO_DATA d = {sizeof d}, k;
    say_e("root", SetupDiOpenDeviceInfoW(h, L"HTREE\\ROOT\\0", NULL, 0, &d));
    say("%d %d", count(h), d.DevInst != 0);
    wchar_t id[MAX_DEVICE_ID_LEN];
    HDEVINFO keys = first_of(&GUID_DEVCLASS_KEYBOARD, &k);
    SetupDiGetDeviceInstanceIdW(keys, &k, id, _countof(id), NULL);
    say_e("keyboard", SetupDiOpenDeviceInfoW(h, id, NULL, 0, &d));
    say("%d %d", IsEqualGUID(&d.ClassGuid, &GUID_DEVCLASS_KEYBOARD), count(h));
    SetupDiDestroyDeviceInfoList(keys);
    say_e("again", SetupDiOpenDeviceInfoW(h, id, NULL, 0, &d));
    say("%d", count(h));
    say_e("nothing", SetupDiOpenDeviceInfoW(h, L"USB\\VID_0000&PID_0000\\1", NULL, 0, &d));
    say_e("null", SetupDiOpenDeviceInfoW(h, NULL, NULL, 0, &d));
    SetupDiDestroyDeviceInfoList(h);
}
static void property(HDEVINFO h, SP_DEVINFO_DATA *d, DWORD p, const char *what) {
    BYTE b[2048];
    DWORD kind = 0, n = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(h, d, p, &kind, b, sizeof b, &n)) {
        say("%s: error %lx", what, GetLastError());
        return;
    }
    if (kind == REG_DWORD) say("%s: number %lu", what, n);
    else say("%s: kind %lu %d", what, kind, text_ok((wchar_t *)b, n));
}
T(SetupDiGetDeviceRegistryPropertyW) {
    SP_DEVINFO_DATA d;
    HDEVINFO h = first_of(&GUID_DEVCLASS_DISKDRIVE, &d);
#define P(x) property(h, &d, SPDRP_##x, #x)
    P(DEVICEDESC);
    P(HARDWAREID);
    P(COMPATIBLEIDS);
    P(CLASS);
    P(CLASSGUID);
    P(DRIVER);
    P(CONFIGFLAGS);
    P(MFG);
    P(FRIENDLYNAME);
    P(PHYSICAL_DEVICE_OBJECT_NAME);
    P(CAPABILITIES);
    P(ENUMERATOR_NAME);
    P(INSTALL_STATE);
    P(SECURITY_SDS);
    P(EXCLUSIVE);
    P(LOCATION_PATHS);
    P(BASE_CONTAINERID);
    P(MAXIMUM_PROPERTY);
    wchar_t b[256];
    DWORD n = 0, kind;
    SetupDiGetDeviceRegistryPropertyW(h, &d, SPDRP_CLASS, &kind, (BYTE *)b, sizeof b, &n);
    say("%ls %lu", b, n);
    SetupDiGetDeviceRegistryPropertyW(h, &d, SPDRP_SERVICE, &kind, (BYTE *)b, sizeof b, &n);
    say("%ls", b);
    say_e("size", SetupDiGetDeviceRegistryPropertyW(h, &d, SPDRP_CLASS, NULL, NULL, 0, &n));
    say("%lu", n);
    SetupDiDestroyDeviceInfoList(h);
    h = first_of(&GUID_DEVCLASS_NET, &d);
    P(DEVICEDESC);
    P(MFG);
    P(DRIVER);
    P(CLASS);
    SetupDiDestroyDeviceInfoList(h);
}
T(SetupDiGetDevicePropertyW) {
    SP_DEVINFO_DATA d;
    HDEVINFO h = first_of(&GUID_DEVCLASS_KEYBOARD, &d);
    BYTE b[2048];
    DEVPROPTYPE t = 0;
    DWORD n = 0;
#define D(x)                                                                                       \
    t = n = 0;                                                                                     \
    if (SetupDiGetDevicePropertyW(h, &d, &DEVPKEY_##x, &t, b, sizeof b, &n, 0)) say(#x " %lx %d", t, n > 0);                   \
    else say(#x " error %lx", GetLastError())
    D(Device_DeviceDesc);
    D(Device_InstanceId);
    D(Device_Parent);
    D(Device_Class);
    D(Device_ClassGuid);
    D(Device_HardwareIds);
    D(Device_Service);
    D(Device_DriverVersion);
    D(Device_DriverDate);
    D(Device_DriverInfPath);
    D(Device_ContainerId);
    D(Device_InstallDate);
    D(Device_LastArrivalDate);
    D(Device_IsPresent);
    D(Device_DevNodeStatus);
    D(Device_ProblemCode);
    D(NAME);
    say_e("size", SetupDiGetDevicePropertyW(h, &d, &DEVPKEY_Device_Class, &t, NULL, 0, &n, 0));
    say("%lu", n);
    DEVPROPKEY none = {{1}, 5};
    say_e("unknown", SetupDiGetDevicePropertyW(h, &d, &none, &t, b, sizeof b, &n, 0));
    say_e("flags", SetupDiGetDevicePropertyW(h, &d, &DEVPKEY_Device_Class, &t, b, sizeof b, &n, 1));
    SetupDiDestroyDeviceInfoList(h);
}
T(SetupDiOpenDevRegKey) {
    SP_DEVINFO_DATA d;
    HDEVINFO h = first_of(&GUID_DEVCLASS_NET, &d);
    HKEY k = SetupDiOpenDevRegKey(h, &d, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
    say("driver %d", k != INVALID_HANDLE_VALUE);
    wchar_t b[128];
    DWORD n = sizeof b, kind = 0;
    say("%ld %lu", RegQueryValueExW(k, L"NetCfgInstanceId", NULL, &kind, (BYTE *)b, &n), kind);
    say("%d %lu", b[0] == '{', n);
    RegCloseKey(k);
    SetupDiDestroyDeviceInfoList(h);
    h = first_of(&GUID_DEVCLASS_MONITOR, &d);
    k = SetupDiOpenDevRegKey(h, &d, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
    say("device %d", k != INVALID_HANDLE_VALUE);
    BYTE edid[512];
    n = sizeof edid;
    say("EDID %ld", RegQueryValueExW(k, L"EDID", NULL, &kind, edid, &n));
    say("%lu %d %02x%02x%02x", kind, n >= 128 && n % 128 == 0, edid[0], edid[1], edid[7]);
    RegCloseKey(k);
    say_e("kind", SetupDiOpenDevRegKey(h, &d, DICS_FLAG_GLOBAL, 0, 9, KEY_READ) != INVALID_HANDLE_VALUE);
    say_e("no device", SetupDiOpenDevRegKey(h, NULL, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ) != INVALID_HANDLE_VALUE);
    SetupDiDestroyDeviceInfoList(h);
}
T(SetupDiEnumDeviceInterfaces) {
    const struct {
        const char *name;
        const GUID *id;
    } all[] = {{"disks", &GUID_DEVINTERFACE_DISK}, {"keyboards", &GUID_DEVINTERFACE_KEYBOARD}, {"mice", &GUID_DEVINTERFACE_MOUSE}, {"volumes", &GUID_DEVINTERFACE_VOLUME},
               {"usb hubs", &GUID_DEVINTERFACE_USB_HUB}, {"usb controllers", &GUID_DEVINTERFACE_USB_HOST_CONTROLLER}, {"network", &NET_CARDS}, {"hid", &HIDS}};
    SP_DEVICE_INTERFACE_DATA i = {sizeof i};
    for (int k = 0; k < _countof(all); k++) {
        HDEVINFO h = SetupDiGetClassDevsW(all[k].id, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        BOOL ok = SetupDiEnumDeviceInterfaces(h, NULL, all[k].id, 0, &i);
        say("%s: %d %lx %d", all[k].name, ok, ok ? i.Flags : 0, ok && IsEqualGUID(&i.InterfaceClassGuid, all[k].id));
        SetupDiDestroyDeviceInfoList(h);
    }
    HDEVINFO h = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_DISK, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    say_e("999", SetupDiEnumDeviceInterfaces(h, NULL, &GUID_DEVINTERFACE_DISK, 999, &i));
    say_e("another class", SetupDiEnumDeviceInterfaces(h, NULL, &GUID_DEVINTERFACE_MOUSE, 0, &i));
    SP_DEVINFO_DATA d = {sizeof d};
    SetupDiEnumDeviceInfo(h, 0, &d);
    say_e("of one device", SetupDiEnumDeviceInterfaces(h, &d, &GUID_DEVINTERFACE_DISK, 0, &i));
    i.cbSize = 3;
    say_e("size", SetupDiEnumDeviceInterfaces(h, NULL, &GUID_DEVINTERFACE_DISK, 0, &i));
    SetupDiDestroyDeviceInfoList(h);
}
T(SetupDiGetDeviceInterfaceDetailW) {
    HDEVINFO h = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_DISK, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA i = {sizeof i};
    SP_DEVINFO_DATA d = {sizeof d};
    say("%d", SetupDiEnumDeviceInterfaces(h, NULL, &GUID_DEVINTERFACE_DISK, 0, &i));
    DWORD n = 0;
    say_e("size", SetupDiGetDeviceInterfaceDetailW(h, &i, NULL, 0, &n, NULL));
    char room[1024];
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *t = (void *)room;
    t->cbSize = sizeof *t;
    say_e("get", SetupDiGetDeviceInterfaceDetailW(h, &i, t, sizeof room, NULL, &d));
    say("%d %d", !wcsncmp(t->DevicePath, L"\\\\?\\", 4), wcsstr(t->DevicePath, L"{53f56307-b6bf-11d0-94f2-00a0c91efb8b}") != NULL);
    say("%d", n == (wcslen(t->DevicePath) + 1) * 2 + 4);
    say("%d %d", d.DevInst != 0, IsEqualGUID(&d.ClassGuid, &GUID_DEVCLASS_DISKDRIVE));
    HANDLE f = CreateFileW(t->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    say("open %d", f != INVALID_HANDLE_VALUE);
    STORAGE_DEVICE_NUMBER number;
    say_e("number", DeviceIoControl(f, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &number, sizeof number, &n, NULL));
    say("%lu", number.DeviceType);
    CloseHandle(f);
    t->cbSize = 4;
    say_e("wrong size", SetupDiGetDeviceInterfaceDetailW(h, &i, t, sizeof room, NULL, &d));
    SetupDiDestroyDeviceInfoList(h);
}
T(SetupDiOpenDeviceInterfaceW) {
    HDEVINFO h = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_DISK, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE), own = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVICE_INTERFACE_DATA i = {sizeof i}, k = {sizeof k};
    SetupDiEnumDeviceInterfaces(h, NULL, &GUID_DEVINTERFACE_DISK, 0, &i);
    char room[1024];
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *t = (void *)room;
    t->cbSize = sizeof *t;
    SetupDiGetDeviceInterfaceDetailW(h, &i, t, sizeof room, NULL, NULL);
    say_e("open", SetupDiOpenDeviceInterfaceW(own, t->DevicePath, 0, &k));
    say("%lx %d %d", k.Flags, IsEqualGUID(&k.InterfaceClassGuid, &GUID_DEVINTERFACE_DISK), count(own));
    say_e("nothing", SetupDiOpenDeviceInterfaceW(own, L"\\\\?\\nothing#here#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}", 0, &k));
    say_e("no path", SetupDiOpenDeviceInterfaceW(own, L"C:\\", 0, &k));
    SetupDiDestroyDeviceInfoList(h);
    SetupDiDestroyDeviceInfoList(own);
}

static DEVINST keyboard(void) {
    SP_DEVINFO_DATA d;
    SetupDiDestroyDeviceInfoList(first_of(&GUID_DEVCLASS_KEYBOARD, &d));
    return d.DevInst;
}
T(CM_Locate_DevNodeW) {
    DEVINST d = 0, k = 0;
    say("root %lu", CM_Locate_DevNodeW(&d, NULL, 0));
    say("%d", d != 0);
    wchar_t id[MAX_DEVICE_ID_LEN];
    CM_Get_Device_IDW(keyboard(), id, _countof(id), 0);
    say("keyboard %lu", CM_Locate_DevNodeW(&k, id, 0));
    say("%d", k == keyboard());
    say("nothing %lu", CM_Locate_DevNodeW(&k, L"USB\\VID_0000&PID_0000\\1", 0));
    say("phantom %lu", CM_Locate_DevNodeW(&k, L"USB\\VID_0000&PID_0000\\1", CM_LOCATE_DEVNODE_PHANTOM));
    say("bad %lu", CM_Locate_DevNodeW(&k, L"nonsense", 0));
    say("flags %lu", CM_Locate_DevNodeW(&k, NULL, 0x100));
    say("null %lu", CM_Locate_DevNodeW(NULL, NULL, 0));
}
T(CM_Get_Device_IDW) {
    DEVINST root = 0;
    CM_Locate_DevNodeW(&root, NULL, 0);
    wchar_t id[MAX_DEVICE_ID_LEN] = L"";
    ULONG n = 0;
    say("%lu %ls", CM_Get_Device_IDW(root, id, _countof(id), 0), id);
    say("size %lu", CM_Get_Device_ID_Size(&n, root, 0));
    say("%lu", n);
    say("short %lu", CM_Get_Device_IDW(root, id, 5, 0));
    say("flags %lu", CM_Get_Device_IDW(root, id, _countof(id), 1));
    say("bad %lu", CM_Get_Device_IDW(0x7fffffff, id, _countof(id), 0));
    say("null %lu", CM_Get_Device_IDW(root, NULL, _countof(id), 0));
}
T(CM_Get_Parent) {
    DEVINST d = keyboard(), up = 0, root = 0;
    int steps = 0;
    wchar_t id[MAX_DEVICE_ID_LEN];
    CM_Locate_DevNodeW(&root, NULL, 0);
    while (CM_Get_Parent(&up, d, 0) == CR_SUCCESS && steps < 50) d = up, steps++;
    CM_Get_Device_IDW(d, id, _countof(id), 0);
    say("%d %ls %d", steps > 0, id, d == root);
    say("above the root %lu", CM_Get_Parent(&up, root, 0));
    say("bad %lu", CM_Get_Parent(&up, 0x7fffffff, 0));
    say("null %lu", CM_Get_Parent(NULL, d, 0));
    say("flags %lu", CM_Get_Parent(&up, d, 1));
    DEVINST child = 0, next = 0;
    say("child %lu", CM_Get_Child(&child, root, 0));
    say("sibling %lu", CM_Get_Sibling(&next, child, 0));
    say("up again %lu", CM_Get_Parent(&up, next, 0));
    say("%d", up == root);
}
T(CM_Get_DevNode_Status) {
    ULONG s = 0, p = 9;
    say("%lu", CM_Get_DevNode_Status(&s, &p, keyboard(), 0));
    say("%d %d %d %lu", (s & DN_DRIVER_LOADED) != 0, (s & DN_STARTED) != 0, (s & DN_HAS_PROBLEM) != 0, p);
    DEVINST root = 0;
    CM_Locate_DevNodeW(&root, NULL, 0);
    say("root %lu", CM_Get_DevNode_Status(&s, &p, root, 0));
    say("%d %d %lu", (s & DN_ROOT_ENUMERATED) != 0, (s & DN_STARTED) != 0, p);
    say("bad %lu", CM_Get_DevNode_Status(&s, &p, 0x7fffffff, 0));
    say("null %lu", CM_Get_DevNode_Status(NULL, &p, root, 0));
    say("flags %lu", CM_Get_DevNode_Status(&s, &p, root, 4));
}
T(CM_Get_DevNode_PropertyW) {
    DEVPROPTYPE t = 0;
    wchar_t b[512];
    ULONG n = sizeof b;
    DEVINST k = keyboard();
    say("class %lu", CM_Get_DevNode_PropertyW(k, &DEVPKEY_Device_Class, &t, (BYTE *)b, &n, 0));
    say("%ls %lx %lu", b, t, n);
    n = 0;
    say("size %lu", CM_Get_DevNode_PropertyW(k, &DEVPKEY_Device_Class, &t, NULL, &n, 0));
    say("%lu", n);
    n = sizeof b;
    say("parent %lu", CM_Get_DevNode_PropertyW(k, &DEVPKEY_Device_Parent, &t, (BYTE *)b, &n, 0));
    say("%d", text_ok(b, n));
    DEVPROPKEY none = {{1}, 5};
    n = sizeof b;
    say("unknown %lu", CM_Get_DevNode_PropertyW(k, &none, &t, (BYTE *)b, &n, 0));
    say("bad %lu", CM_Get_DevNode_PropertyW(0x7fffffff, &DEVPKEY_Device_Class, &t, (BYTE *)b, &n, 0));
}
T(CM_Get_Device_ID_List_SizeW) {
    ULONG n = 0;
    say("all %lu", CM_Get_Device_ID_List_SizeW(&n, NULL, CM_GETIDLIST_FILTER_NONE));
    say("%d", n > 500);
    say("present %lu", CM_Get_Device_ID_List_SizeW(&n, L"{4d36e96b-e325-11ce-bfc1-08002be10318}", CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT));
    say("%d", n > 5);
    say("enumerator %lu", CM_Get_Device_ID_List_SizeW(&n, L"USB", CM_GETIDLIST_FILTER_ENUMERATOR));
    say("%d", n > 5);
    say("nothing %lu", CM_Get_Device_ID_List_SizeW(&n, L"NOTHING", CM_GETIDLIST_FILTER_ENUMERATOR));
    say("%lu", n);
    say("null %lu", CM_Get_Device_ID_List_SizeW(NULL, NULL, 0));
    say("flags %lu", CM_Get_Device_ID_List_SizeW(&n, NULL, 0x80000));
}
T(CM_Get_Device_ID_ListW) {
    ULONG n = 0;
    ULONG how = CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT;
    const wchar_t *keys = L"{4d36e96b-e325-11ce-bfc1-08002be10318}";
    CM_Get_Device_ID_List_SizeW(&n, keys, how);
    wchar_t *b = calloc(n + 2, 2);
    say("%lu", CM_Get_Device_ID_ListW(keys, b, n, how));
    int all = 0, found = 0;
    DEVINST d;
    for (wchar_t *w = b; *w; w += wcslen(w) + 1) all++, found += CM_Locate_DevNodeW(&d, w, 0) == CR_SUCCESS;
    say("%d %d", all > 0, all == found);
    say("short %lu", CM_Get_Device_ID_ListW(keys, b, 3, how));
    say("null %lu", CM_Get_Device_ID_ListW(keys, NULL, n, how));
    free(b);
}
