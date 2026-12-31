// Emulator only: changes the firewall rules.
// elevated
// libs: ole32 oleaut32 advapi32
// says: a new list has the rule: 0 1
// says: app C:\Windows\notepad.exe
// says: ports 80,8000-8010, protocol 6, direction 1, action 1, on -1, profiles 2
// says: in the registry: 1
// says: changed: 0 0 block 0
// says: no such rule: 80070002
// says: taken away: 0 0, in the registry: 0
// says: the older way: 0, there 0 -1, away 0, there 80070002
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <netfw.h>
#include <stdio.h>
static BSTR s(const WCHAR *t) { return SysAllocString(t); }
static int kept(void) {
    HKEY k;
    int found = 0;
    WCHAR name[300], data[1000];
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", 0, KEY_READ, &k)) return 0;
    for (DWORD i = 0;; i++) {
        DWORD n = 300, m = sizeof data - 2;
        memset(data, 0, sizeof data);
        if (RegEnumValueW(k, i, name, &n, 0, 0, (BYTE *)data, &m)) break;
        found += wcsstr(data, L"|Name=pd test|") && wcsstr(data, L"|LPort=8000-8010|") && wcsstr(data, L"|App=C:\\Windows\\notepad.exe|");
    }
    RegCloseKey(k);
    return found;
}
int main(void) {
    CoInitializeEx(0, 0);
    INetFwPolicy2 *p = 0;
    INetFwRules *all = 0;
    INetFwRule *o = 0, *b = 0;
    CoCreateInstance(&CLSID_NetFwPolicy2, 0, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&p);
    INetFwPolicy2_get_Rules(p, &all);
    CoCreateInstance(&CLSID_NetFwRule, 0, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&o);
    INetFwRule_put_Name(o, s(L"pd test"));
    INetFwRule_put_ApplicationName(o, s(L"C:\\Windows\\notepad.exe"));
    INetFwRule_put_Protocol(o, NET_FW_IP_PROTOCOL_TCP);
    INetFwRule_put_LocalPorts(o, s(L"80,8000-8010"));
    INetFwRule_put_Profiles(o, NET_FW_PROFILE2_PRIVATE);
    INetFwRule_put_Action(o, NET_FW_ACTION_ALLOW);
    INetFwRule_put_Enabled(o, VARIANT_TRUE);
    HRESULT r = INetFwRules_Add(all, o);
    printf("a new list has the rule: %lx %d\n", r, INetFwRules_Item(all, s(L"pd test"), &b) == 0);
    if (!b) return 1;
    BSTR app = 0, ports = 0;
    long protocol = 0, profiles = 0;
    NET_FW_RULE_DIRECTION way = 0;
    NET_FW_ACTION action = 9;
    VARIANT_BOOL on = 5;
    INetFwRule_get_ApplicationName(b, &app);
    INetFwRule_get_LocalPorts(b, &ports);
    INetFwRule_get_Protocol(b, &protocol);
    INetFwRule_get_Direction(b, &way);
    INetFwRule_get_Action(b, &action);
    INetFwRule_get_Enabled(b, &on);
    INetFwRule_get_Profiles(b, &profiles);
    printf("app %ls\nports %ls, protocol %ld, direction %d, action %d, on %d, profiles %lx\n", app, ports, protocol, way, action, on, profiles);
    printf("in the registry: %d\n", kept());
    r = INetFwRule_put_Action(b, NET_FW_ACTION_BLOCK);
    INetFwRule *again = 0;
    HRESULT q = INetFwRules_Item(all, s(L"pd test"), &again);
    if (again) INetFwRule_get_Action(again, &action);
    printf("changed: %lx %lx block %d\n", r, q, action);
    printf("no such rule: %lx\n", INetFwRules_Item(all, s(L"pd other"), &again));
    r = INetFwRules_Remove(all, s(L"pd test"));
    long left = -1;
    INetFwRules_get_Count(all, &left);
    printf("taken away: %lx %ld, in the registry: %d\n", r, left, kept());

    INetFwMgr *old = 0;
    INetFwPolicy *policy = 0;
    INetFwProfile *profile = 0;
    INetFwAuthorizedApplications *apps = 0;
    INetFwAuthorizedApplication *a = 0, *back = 0;
    CoCreateInstance(&CLSID_NetFwMgr, 0, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&old);
    INetFwMgr_get_LocalPolicy(old, &policy);
    INetFwPolicy_get_CurrentProfile(policy, &profile);
    INetFwProfile_get_AuthorizedApplications(profile, &apps);
    CoCreateInstance(&CLSID_NetFwAuthorizedApplication, 0, CLSCTX_INPROC_SERVER, &IID_INetFwAuthorizedApplication, (void **)&a);
    INetFwAuthorizedApplication_put_ProcessImageFileName(a, s(L"C:\\Windows\\notepad.exe"));
    INetFwAuthorizedApplication_put_Name(a, s(L"pd old"));
    r = INetFwAuthorizedApplications_Add(apps, a);
    q = INetFwAuthorizedApplications_Item(apps, s(L"C:\\Windows\\notepad.exe"), &back);
    on = 5;
    if (back) INetFwAuthorizedApplication_get_Enabled(back, &on);
    printf("the older way: %lx, there %lx %d", r, q, on);
    r = INetFwAuthorizedApplications_Remove(apps, s(L"C:\\Windows\\notepad.exe"));
    printf(", away %lx, there %lx\n", r, INetFwAuthorizedApplications_Item(apps, s(L"C:\\Windows\\notepad.exe"), &back));
    return 0;
}
