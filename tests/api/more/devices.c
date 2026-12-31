// libs: setupapi hid winusb bluetoothapis ole32
#include "api.h"
#include "base/wide.h"
#include <initguid.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <hidsdi.h>
#include <winusb.h>
#include <bluetoothleapis.h>

static const GUID nobody = {0x5a1c7e0b, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};

T(SetupDiSetClassInstallParamsW) {
    HDEVINFO l = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_PROPCHANGE_PARAMS p = {{sizeof(SP_CLASSINSTALL_HEADER), DIF_PROPERTYCHANGE}, DICS_ENABLE, DICS_FLAG_GLOBAL, 7}, q = {{sizeof(SP_CLASSINSTALL_HEADER)}};
    DWORD n = 0;
    say_e("none yet", SetupDiGetClassInstallParamsW(l, NULL, &q.ClassInstallHeader, sizeof q, &n));
    say_e("set", SetupDiSetClassInstallParamsW(l, NULL, &p.ClassInstallHeader, sizeof p));
    say_e("read", SetupDiGetClassInstallParamsW(l, NULL, &q.ClassInstallHeader, sizeof q, &n));
    say("%d bytes, for %x, change %lu, profile %lu", n == sizeof q, q.ClassInstallHeader.InstallFunction, q.StateChange, q.HwProfile);
    SP_DEVINSTALL_PARAMS_W i = {sizeof i};
    SetupDiGetDeviceInstallParamsW(l, NULL, &i);
    say("flag %d", (i.Flags & DI_CLASSINSTALLPARAMS) != 0);
    say_e("too short", SetupDiSetClassInstallParamsW(l, NULL, &p.ClassInstallHeader, sizeof(SP_CLASSINSTALL_HEADER)));
    p.ClassInstallHeader.cbSize = 5;
    say_e("wrong head", SetupDiSetClassInstallParamsW(l, NULL, &p.ClassInstallHeader, sizeof p));
    say_e("taken away", SetupDiSetClassInstallParamsW(l, NULL, NULL, 0));
    say_e("gone", SetupDiGetClassInstallParamsW(l, NULL, &q.ClassInstallHeader, sizeof q, &n));
    SetupDiDestroyDeviceInfoList(l);
    say_e("no list", SetupDiSetClassInstallParamsW(INVALID_HANDLE_VALUE, NULL, NULL, 0));
}
T(SetupDiGetDeviceInstallParamsW) {
    HDEVINFO l = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINSTALL_PARAMS_W i;
    memset(&i, 0xcc, sizeof i);
    i.cbSize = sizeof i;
    say_e("asked", SetupDiGetDeviceInstallParamsW(l, NULL, &i));
    say("flags %lx %lx, window %d, queue %d", i.Flags, i.FlagsEx, i.hwndParent != NULL, i.FileQueue != NULL && i.FileQueue != INVALID_HANDLE_VALUE);
    say_w("path", i.DriverPath);
    i.Flags |= DI_QUIETINSTALL;
    wcscpy(i.DriverPath, L"C:\\pd");
    say_e("changed", SetupDiSetDeviceInstallParamsW(l, NULL, &i));
    memset(&i, 0, sizeof i), i.cbSize = sizeof i;
    SetupDiGetDeviceInstallParamsW(l, NULL, &i);
    say("quiet %d", (i.Flags & DI_QUIETINSTALL) != 0), say_w("path", i.DriverPath);
    i.cbSize = 5;
    say_e("wrong size", SetupDiGetDeviceInstallParamsW(l, NULL, &i));
    SetupDiDestroyDeviceInfoList(l);
    i.cbSize = sizeof i;
    say_e("no list", SetupDiGetDeviceInstallParamsW(INVALID_HANDLE_VALUE, NULL, &i));
}
T(SetupDiGetDeviceInstanceIdA) {
    HDEVINFO l = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINFO_DATA d = {sizeof d};
    char id[MAX_DEVICE_ID_LEN] = "-";
    DWORD n = 0;
    say_e("the root", SetupDiOpenDeviceInfoW(l, L"HTREE\\ROOT\\0", NULL, 0, &d));
    say_e("its name", SetupDiGetDeviceInstanceIdA(l, &d, id, sizeof id, &n));
    say("%lu %s", n, id);
    n = 0;
    say_e("little room", SetupDiGetDeviceInstanceIdA(l, &d, id, 5, &n));
    say("needs %lu", n);
    say_e("no such device", SetupDiOpenDeviceInfoW(l, L"ROOT\\PDNOTHING\\0000", NULL, 0, &d));
    SP_DEVINFO_DATA none = {sizeof none};
    say_e("not in the list", SetupDiGetDeviceInstanceIdA(l, &none, id, sizeof id, &n));
    say_e("no list", SetupDiGetDeviceInstanceIdA(INVALID_HANDLE_VALUE, &d, id, sizeof id, &n));
    SetupDiDestroyDeviceInfoList(l);
}
static const WCHAR *inf(void) {
    static WCHAR path[MAX_PATH];
    static const char text[] = "[Version]\r\nSignature=\"$WINDOWS NT$\"\r\nClass=PdTest\r\nClassGuid={5a1c7e0c-3b4d-4c5e-9122-334455667788}\r\nProvider=%P%\r\nDriverVer=01/02/2024,1.2.3.4\r\n"
                               "[Manufacturer]\r\n%P%=Models,NTx86,NTamd64\r\n[Models.NTx86]\r\n\"Pd thing\"=Install,PDTEST\\Thing\r\n[Models.NTamd64]\r\n\"Pd thing\"=Install,PDTEST\\Thing\r\n"
                               "[Install]\r\nAddReg=One\r\nCopyFiles=Files\r\nAddReg=Two,%P%\r\nPlain\r\n[Strings]\r\nP=\"Pd maker\"\r\n";
    DWORD n;
    GetFullPathNameW(L"pd-test.inf", MAX_PATH, path, NULL);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, text, sizeof text - 1, &n, NULL);
    CloseHandle(h);
    return path;
}
T(SetupFindNextMatchLineW) {
    INFCONTEXT a, b;
    WCHAR w[40];
    HINF h = SetupOpenInfFileW(inf(), NULL, INF_STYLE_WIN4, NULL);
    say("%d", h != INVALID_HANDLE_VALUE);
    say_e("first", SetupFindFirstLineW(h, L"Install", L"AddReg", &a));
    SetupGetStringFieldW(&a, 1, w, 40, NULL), say_w("value", w);
    say_e("next", SetupFindNextMatchLineW(&a, L"AddReg", &b));
    SetupGetStringFieldW(&b, 1, w, 40, NULL), say_w("value", w);
    SetupGetStringFieldW(&b, 2, w, 40, NULL), say_w("replaced", w);
    say_e("no third", SetupFindNextMatchLineW(&b, L"AddReg", &b));
    say_e("another word", SetupFindNextMatchLineW(&a, L"copyfiles", &b));
    say_e("not there", SetupFindNextMatchLineW(&a, L"Nothing", &b));
    say_e("any line", SetupFindNextMatchLineW(&a, NULL, &b));
    SetupGetStringFieldW(&b, 0, w, 40, NULL), say_w("it is", w);
    SetupCloseInfFile(h);
    DeleteFileW(inf());
}
T(SetupDiGetDriverInstallParamsW) {
    HDEVINFO l = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINSTALL_PARAMS_W i = {sizeof i};
    SP_DRVINFO_DATA_W d = {sizeof d};
    SP_DRVINSTALL_PARAMS p = {sizeof p};
    SetupDiGetDeviceInstallParamsW(l, NULL, &i);
    i.Flags |= DI_ENUMSINGLEINF, wcscpy(i.DriverPath, inf());
    SetupDiSetDeviceInstallParamsW(l, NULL, &i);
    say_e("list", SetupDiBuildDriverInfoList(l, NULL, SPDIT_CLASSDRIVER));
    say_e("first", SetupDiEnumDriverInfoW(l, NULL, SPDIT_CLASSDRIVER, 0, &d));
    say_w("name", d.Description), say_w("maker", d.MfgName);
    say_e("asked", SetupDiGetDriverInstallParamsW(l, NULL, &d, &p));
    say("rank %lx, flags %lx, private %d", p.Rank, p.Flags & ~DNF_ALWAYSEXCLUDEFROMLIST, p.PrivateData != 0);
    p.cbSize = 5;
    say_e("wrong size", SetupDiGetDriverInstallParamsW(l, NULL, &d, &p));
    p.cbSize = sizeof p;
    say_e("none chosen", SetupDiGetDriverInstallParamsW(l, NULL, NULL, &p));
    say_e("no list", SetupDiGetDriverInstallParamsW(INVALID_HANDLE_VALUE, NULL, &d, &p));
    SetupDiDestroyDeviceInfoList(l);
    DeleteFileW(inf());
}
T(CMP_WaitNoPendingInstallEvents) {
    DWORD r = CMP_WaitNoPendingInstallEvents(0);
    say("%d", r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT);
    say("soon nothing is installed %lx", CMP_WaitNoPendingInstallEvents(10000));
}
T(SetupDiClassNameFromGuidExW) {
    WCHAR w[MAX_CLASS_NAME_LEN] = L"-";
    DWORD n = 0;
    say_e("asked", SetupDiClassNameFromGuidExW(&GUID_DEVCLASS_DISPLAY, w, MAX_CLASS_NAME_LEN, &n, NULL, NULL));
    say("%lu", n), say_w("name", w);
    SetupDiClassNameFromGuidExW(&GUID_DEVCLASS_USB, w, MAX_CLASS_NAME_LEN, &n, NULL, NULL), say_w("name", w);
    say_e("little room", SetupDiClassNameFromGuidExW(&GUID_DEVCLASS_DISPLAY, w, 3, &n, NULL, NULL));
    say("needs %lu", n);
    say_e("unknown", SetupDiClassNameFromGuidExW(&nobody, w, MAX_CLASS_NAME_LEN, &n, NULL, NULL));
    say_e("reserved", SetupDiClassNameFromGuidExW(&GUID_DEVCLASS_DISPLAY, w, MAX_CLASS_NAME_LEN, &n, NULL, w));
}
T(CM_Locate_DevNode_ExW) {
    DEVINST a = 0, b = 0;
    WCHAR id[MAX_DEVICE_ID_LEN] = L"";
    say("%lx", CM_Locate_DevNode_ExW(&a, NULL, CM_LOCATE_DEVNODE_NORMAL, NULL));
    CM_Get_Device_IDW(a, id, MAX_DEVICE_ID_LEN, 0), say_w("the root", id);
    CONFIGRET r = CM_Locate_DevNode_ExW(&b, L"htree\\root\\0", CM_LOCATE_DEVNODE_NORMAL, NULL);
    say("by name %lx %d", r, a == b);
    say("no such device %lx", CM_Locate_DevNode_ExW(&b, L"ROOT\\PDNOTHING\\0000", CM_LOCATE_DEVNODE_NORMAL, NULL));
    say("not a name %lx", CM_Locate_DevNode_ExW(&b, L"rubbish", CM_LOCATE_DEVNODE_NORMAL, NULL));
    say("no such flag %lx", CM_Locate_DevNode_ExW(&b, NULL, 0x1000, NULL));
    say("no place %lx", CM_Locate_DevNode_ExW(NULL, NULL, CM_LOCATE_DEVNODE_NORMAL, NULL));
}
T(SetupDiBuildClassInfoListExW) {
    DWORD n = 0, m = 0;
    say_e("how many", SetupDiBuildClassInfoListExW(0, NULL, 0, &n, NULL, NULL));
    GUID *all = calloc(n + 10, sizeof *all);
    BOOL ok = SetupDiBuildClassInfoListExW(0, all, n + 10, &m, NULL, NULL);
    int display = 0, usb = 0;
    for (DWORD i = 0; i < m; i++) display += IsEqualGUID(&all[i], &GUID_DEVCLASS_DISPLAY), usb += IsEqualGUID(&all[i], &GUID_DEVCLASS_USB);
    say("%d, more than ten %d, as many %d, display %d, usb %d", ok, m > 10, n == m, display, usb);
    say_e("room for two", SetupDiBuildClassInfoListExW(0, all, 2, &m, NULL, NULL));
    say("needs %d", m == n);
    say_e("no count", SetupDiBuildClassInfoListExW(0, all, n, NULL, NULL, NULL));
    say_e("without the hidden ones", SetupDiBuildClassInfoListExW(DIBCI_NOINSTALLCLASS | DIBCI_NODISPLAYCLASS, all, n, &m, NULL, NULL));
    say("fewer %d", m < n);
    free(all);
}
T(CM_Get_Device_Interface_List_SizeW) {
    ULONG n = 77;
    CONFIGRET r = CM_Get_Device_Interface_List_SizeW(&n, (GUID *)&nobody, NULL, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
    say("nobody has it %lx %lu", r, n);
    WCHAR w[4] = L"xxx";
    r = CM_Get_Device_Interface_ListW((GUID *)&nobody, NULL, w, n, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
    say("the list %lx %x %x", r, w[0], w[1]);
    say("no such flag %lx", CM_Get_Device_Interface_List_SizeW(&n, (GUID *)&nobody, NULL, 0x1000));
    say("no place %lx", CM_Get_Device_Interface_List_SizeW(NULL, (GUID *)&nobody, NULL, 0));
    say("no kind %lx", CM_Get_Device_Interface_List_SizeW(&n, NULL, NULL, 0));
}
static HANDLE plain(void) {
    return CreateFileA("pd-plain.txt", GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
}
T(HidD_GetSerialNumberString) {
    WCHAR w[20] = L"-";
    HANDLE h = plain();
    say_e("a file", HidD_GetSerialNumberString(h, w, sizeof w));
    CloseHandle(h);
    say_e("no handle", HidD_GetSerialNumberString(INVALID_HANDLE_VALUE, w, sizeof w));
    say_e("NULL", HidD_GetSerialNumberString(NULL, w, sizeof w));
    say_w("text", w);
}
T(WinUsb_Free) {
    WINUSB_INTERFACE_HANDLE u = NULL;
    HANDLE h = plain();
    say_e("a file is no device", WinUsb_Initialize(h, &u));
    say("%d", u != NULL);
    CloseHandle(h);
    say_e("no handle", WinUsb_Initialize(INVALID_HANDLE_VALUE, &u));
    say_e("nothing to free", WinUsb_Free(NULL));
}
T(BluetoothGATTGetCharacteristics) {
    BTH_LE_GATT_SERVICE s = {{TRUE, {0x180f}}, 1};
    USHORT n = 7;
    HANDLE h = plain();
    say("a file %lx", BluetoothGATTGetCharacteristics(h, &s, 0, NULL, &n, BLUETOOTH_GATT_FLAG_NONE));
    CloseHandle(h);
    say("no handle %lx", BluetoothGATTGetCharacteristics(INVALID_HANDLE_VALUE, &s, 0, NULL, &n, BLUETOOTH_GATT_FLAG_NONE));
    say("NULL %lx", BluetoothGATTGetCharacteristics(NULL, &s, 0, NULL, &n, BLUETOOTH_GATT_FLAG_NONE));
    say("no count %lx", BluetoothGATTGetCharacteristics(INVALID_HANDLE_VALUE, &s, 0, NULL, NULL, BLUETOOTH_GATT_FLAG_NONE));
    say("no such flag %lx", BluetoothGATTGetCharacteristics(INVALID_HANDLE_VALUE, &s, 0, NULL, &n, 0x80000000));
    say("%d", n);
}
