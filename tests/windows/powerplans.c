// libs: powrprof rasapi32 ole32 oleaut32 ntdll runtimeobject
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <netfw.h>
#include <powrprof.h>
#include <ras.h>
#include <raserror.h>
#include <roapi.h>
#include <stdio.h>
#include <winstring.h>
static const GUID balanced = {0x381b4222, 0xf694, 0x41f0, {0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e}};
static const GUID nothing = {0x11111111, 1, 2, {3, 4, 5, 6, 7, 8, 9, 10}};
static void power(void) {
    GUID *now = 0;
    DWORD v = 77, n, e = PowerGetActiveScheme(0, &now);
    printf("active plan: %lu %d\n", e, now != 0);
    e = PowerReadACValueIndex(0, now, &GUID_VIDEO_SUBGROUP, &GUID_VIDEO_POWERDOWN_TIMEOUT, &v);
    printf("screen off, plugged in: %lu %d\n", e, v != 77);
    v = 77, e = PowerReadDCValueIndex(0, now, &GUID_SLEEP_SUBGROUP, &GUID_STANDBY_TIMEOUT, &v);
    printf("sleep on battery: %lu %d\n", e, v != 77);
    v = 77, e = PowerReadACValueIndex(0, now, &GUID_VIDEO_SUBGROUP, &nothing, &v);
    printf("no such setting: %lu %lu\n", e, v);
    v = 77, e = PowerReadACValueIndex(0, &nothing, &GUID_VIDEO_SUBGROUP, &GUID_VIDEO_POWERDOWN_TIMEOUT, &v);
    printf("no such plan: %lu\n", e);
    v = 77, e = PowerReadACDefaultIndex(0, &balanced, &GUID_DISK_SUBGROUP, &GUID_DISK_POWERDOWN_TIMEOUT, &v);
    printf("disk off by default: %lu %lu\n", e, v);
    DWORD type = 9;
    v = 77, n = 4, e = PowerReadACValue(0, now, &GUID_VIDEO_SUBGROUP, &GUID_VIDEO_POWERDOWN_TIMEOUT, &type, (BYTE *)&v, &n);
    printf("with its kind: %lu, %lu, %lu bytes\n", e, type, n);
    BYTE b[600];
    n = 0, e = PowerReadFriendlyName(0, &balanced, 0, 0, 0, &n);
    printf("room for the name: %lu %d\n", e, n > 4);
    n = sizeof b, e = PowerReadFriendlyName(0, &balanced, 0, 0, b, &n);
    printf("name: %lu %d\n", e, n > 4 && ((WCHAR *)b)[0] > ' ' && ((WCHAR *)b)[0] != '@');
    n = sizeof b, e = PowerReadFriendlyName(0, 0, &GUID_VIDEO_SUBGROUP, 0, b, &n);
    printf("name of a group: %lu %d\n", e, n > 4);
    v = 77, e = PowerReadValueMax(0, &GUID_DISK_SUBGROUP, &GUID_DISK_POWERDOWN_TIMEOUT, &v);
    printf("most: %lu %lx\n", e, v);
    v = 77, e = PowerReadValueIncrement(0, &GUID_DISK_SUBGROUP, &GUID_DISK_POWERDOWN_TIMEOUT, &v);
    printf("step: %lu %lu\n", e, v);
    printf("attributes: %lu\n", PowerReadSettingAttributes(&GUID_DISK_SUBGROUP, &GUID_DISK_POWERDOWN_TIMEOUT));
    int plans = 0, own = 0;
    GUID g;
    for (DWORD i = 0; n = sizeof g, (e = PowerEnumerate(0, 0, 0, ACCESS_SCHEME, i, (BYTE *)&g, &n)) == 0; i++) plans++, own |= IsEqualGUID(&g, &balanced);
    printf("plans: %d %d, end %lu\n", plans > 0, own, e);
    int all = 0;
    for (DWORD i = 0; n = sizeof g, (e = PowerEnumerate(0, 0, &GUID_VIDEO_SUBGROUP, ACCESS_INDIVIDUAL_SETTING, i, (BYTE *)&g, &n)) == 0; i++) all++;
    printf("settings of the screen: %d, end %lu\n", all > 5, e);
    printf("may read: %lu\n", PowerSettingAccessCheck(ACCESS_AC_POWER_SETTING_INDEX, &GUID_VIDEO_POWERDOWN_TIMEOUT));
    LocalFree(now);
}
static void lines(void) {
    RASCONNW k[2] = {{sizeof(RASCONNW)}};
    DWORD n = sizeof k, count = 9, e = RasEnumConnectionsW(k, &n, &count);
    printf("connections: %lu, %lu bytes, %lu\n", e, n, count);
    n = 0, count = 9, e = RasEnumConnectionsW(0, &n, &count);
    printf("without a buffer: %lu, %lu bytes, %lu\n", e, n, count);
    RASCONNSTATUSW s = {sizeof s};
    printf("no such connection: %lu\n", RasGetConnectStatusW((HRASCONN)1, &s));
}
static void wall(void) {
    INetFwPolicy2 *p = 0;
    HRESULT r = CoCreateInstance(&CLSID_NetFwPolicy2, 0, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&p);
    printf("firewall: %lx\n", r);
    if (r) return;
    long kinds = 0;
    r = INetFwPolicy2_get_CurrentProfileTypes(p, &kinds);
    printf("the network is: %lx %d\n", r, kinds != 0);
    for (int k = NET_FW_PROFILE2_DOMAIN; k <= NET_FW_PROFILE2_PUBLIC; k *= 2) {
        VARIANT_BOOL b = 5;
        NET_FW_ACTION in = 9, out = 9;
        r = INetFwPolicy2_get_FirewallEnabled(p, k, &b);
        printf("%d: %lx %d", k, r, b != 5);
        r = INetFwPolicy2_get_DefaultInboundAction(p, k, &in);
        printf(", in %lx %d", r, in);
        r = INetFwPolicy2_get_DefaultOutboundAction(p, k, &out);
        printf(", out %lx %d", r, out);
        b = 5, r = INetFwPolicy2_get_BlockAllInboundTraffic(p, k, &b);
        printf(", all %lx %d\n", r, b);
    }
    INetFwRules *all = 0;
    INetFwRule *one = 0;
    r = INetFwPolicy2_get_Rules(p, &all);
    BSTR name = SysAllocString(L"pd there is no such rule");
    printf("rules: %lx, one of them: %lx\n", r, INetFwRules_Item(all, name, &one));
    INetFwMgr *old = 0;
    INetFwPolicy *policy = 0;
    INetFwProfile *profile = 0;
    INetFwAuthorizedApplications *apps = 0;
    VARIANT_BOOL b = 5;
    r = CoCreateInstance(&CLSID_NetFwMgr, 0, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&old);
    printf("the old way: %lx", r);
    printf(" %lx", INetFwMgr_get_LocalPolicy(old, &policy));
    printf(" %lx", INetFwPolicy_get_CurrentProfile(policy, &profile));
    printf(" %lx", INetFwProfile_get_FirewallEnabled(profile, &b));
    printf(" %lx\n", INetFwProfile_get_AuthorizedApplications(profile, &apps));
}
static void packages(void) {
    const WCHAR *name = L"Windows.Management.Deployment.PackageManager";
    const IID manager = {0x9A7D4B65, 0x5E8F, 0x4FC7, {0xA2, 0xE5, 0x7F, 0x69, 0x25, 0xCB, 0x8B, 0x53}};
    HSTRING s = 0;
    IInspectable *o = 0;
    void *m = 0, *all = 0;
    WindowsCreateString(name, (UINT32)wcslen(name), &s);
    HRESULT r = RoActivateInstance(s, &o);
    printf("packages: %lx", r);
    if (r) return;
    printf(" %lx", IInspectable_QueryInterface(o, &manager, &m));
    // FindPackagesByUserSecurityId, for the current user
    HRESULT(STDMETHODCALLTYPE * find)(void *, HSTRING, void **) = (*(void ***)m)[12];
    r = find(m, 0, &all);
    printf(" %lx %d\n", r, all != 0);
    HSTRING who = 0, family = 0;
    WindowsCreateString(L"PdNobody", 8, &who);
    WindowsCreateString(L"PdNobody_8wekyb3d8bbwe", 22, &family);
    HRESULT(STDMETHODCALLTYPE * by_name)(void *, HSTRING, HSTRING, HSTRING, void **) = (*(void ***)m)[14];
    HRESULT(STDMETHODCALLTYPE * by_family)(void *, HSTRING, HSTRING, void **) = (*(void ***)m)[20];
    for (int i = 0; i < 2; i++) {
        void *list = 0, *one = 0;
        BYTE more = 9;
        r = i ? by_family(m, 0, family, &list) : by_name(m, 0, who, who, &list);
        printf("packages of nobody: %lx", r);
        if (r || !list) {
            printf("\n");
            continue;
        }
        r = ((HRESULT(STDMETHODCALLTYPE *)(void *, void **))(*(void ***)list)[6])(list, &one);
        printf(" %lx", r);
        if (one) r = ((HRESULT(STDMETHODCALLTYPE *)(void *, BYTE *))(*(void ***)one)[7])(one, &more);
        printf(" %lx %d\n", r, more);
    }
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    CoInitializeEx(0, COINIT_MULTITHREADED);
    power();
    lines();
    wall();
    packages();
    ULONG(WINAPI * block)(const GUID *, ULONG, HANDLE *) = (void *)GetProcAddress(LoadLibraryA("wmiclnt.dll"), "WmiOpenBlock");
    HANDLE h = 0;
    printf("a block of WMI: %lu\n", block(&nothing, 1, &h));
    return 0;
}
