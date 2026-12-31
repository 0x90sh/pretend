// libs: advapi32 iphlpapi netapi32 rpcrt4 secur32 shell32 user32 userenv ws2_32
// seeds: 1 7 4711
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <lm.h>
#include <sddl.h>
#include <shlobj.h>
#include <stdio.h>
#include <userenv.h>

static int show;
static void same(const char *kind, const char *from, const char *a, const char *b) {
    if (show)
        printf("%s from %s: %s\n", kind, from, b);
    if (_stricmp(a, b))
        printf("%s from %s is ANOTHER ONE%s%s\n", kind, from, show ? ", not " : "", show ? a : "");
}
static char *key(HKEY root, const char *path, const char *name) {
    static char out[4][300];
    static int turn;
    char *b = out[turn++ & 3];
    DWORD n = 300, r = RegGetValueA(root, path, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_MULTI_SZ | RRF_SUBKEY_WOW6464KEY, NULL, b, &n);
    if (r)
        sprintf(b, "error %lu for %s", r, name);
    return b;
}
static char *env(const char *n) {
    static char b[300];
    return GetEnvironmentVariableA(n, b, 300) ? b : "nothing";
}

int main(int c, char **v) {
    show = c > 1;
    char user[300], host[300], t[600], sid[200];
    DWORD n = 300;
    GetUserNameA(user, &n);
    n = 300;
    GetComputerNameA(host, &n);

    same("user", "the environment", user, env("USERNAME"));
    same("user", "the session's keys", user, key(HKEY_CURRENT_USER, "Volatile Environment", "USERNAME"));
    BYTE info[600];
    HANDLE token;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
    GetTokenInformation(token, TokenUser, info, sizeof info, &n);
    PSID me = ((TOKEN_USER *)info)->User.Sid;
    char *text;
    ConvertSidToStringSidA(me, &text);
    strcpy(sid, text);
    char name[300], domain[300];
    DWORD a = 300, b = 300;
    SID_NAME_USE use;
    LookupAccountSidA(NULL, me, name, &a, domain, &b, &use);
    same("user", "the number of the user", user, name);
    same("computer", "the domain of the user", host, domain);
    BYTE back[100];
    a = sizeof back, b = 300;
    strcpy(t, "S-0");
    if (LookupAccountNameA(NULL, user, back, &a, domain, &b, &use) && ConvertSidToStringSidA(back, &text))
        strcpy(t, text);
    same("number of the user", "the name", sid, t);
    WCHAR wide[300];
    MultiByteToWideChar(CP_ACP, 0, user, -1, wide, 300);
    USER_INFO_4 *u = NULL;
    strcpy(t, "S-0");
    if (!NetUserGetInfo(NULL, wide, 4, (BYTE **)&u) && ConvertSidToStringSidA(u->usri4_user_sid, &text))
        strcpy(t, text);
    same("number of the user", "the account database", sid, t);

    char home[MAX_PATH];
    n = MAX_PATH;
    GetUserProfileDirectoryA(token, home, &n);
    same("folder", "the environment", home, env("USERPROFILE"));
    sprintf(t, "%s%s", key(HKEY_CURRENT_USER, "Volatile Environment", "HOMEDRIVE"), key(HKEY_CURRENT_USER, "Volatile Environment", "HOMEPATH"));
    same("folder", "the session's keys", home, t);
    sprintf(t, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", sid);
    same("folder", "the list of profiles", home, key(HKEY_LOCAL_MACHINE, t, "ProfileImagePath"));
    SHGetFolderPathA(NULL, CSIDL_PROFILE, NULL, 0, t);
    same("folder", "the shell", home, t);
    sprintf(t, "%s\\AppData\\Roaming", home);
    same("folder of programs", "the environment", t, env("APPDATA"));
    sprintf(t, "%s\\AppData\\Local", home);
    same("local folder of programs", "the environment", t, env("LOCALAPPDATA"));
    printf("the folder is there: %d\n", (GetFileAttributesA(home) & FILE_ATTRIBUTE_DIRECTORY) != 0);

    same("computer", "the environment", host, env("COMPUTERNAME"));
    same("computer", "the server for logging on", host, env("LOGONSERVER") + 2);
    same("computer", "the active name", host, key(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", "ComputerName"));
    same("computer", "the settings of TCP", host, key(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname"));
    WSADATA wsa;
    WSAStartup(0x202, &wsa);
    gethostname(t, 300);
    same("computer", "sockets", host, t);
    WKSTA_INFO_100 *w = NULL;
    NetWkstaGetInfo(NULL, 100, (BYTE **)&w);
    sprintf(t, "%ls", w ? w->wki100_computername : L"nothing");
    same("computer", "the workstation service", host, t);

    static BYTE cards[100000];
    n = sizeof cards;
    GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, NULL, (void *)cards, &n);
    IP_ADAPTER_ADDRESSES *card = (void *)cards;
    while (card && (!card->FirstGatewayAddress || !card->FirstUnicastAddress))
        card = card->Next;
    if (!card) {
        printf("no network\n");
        return 0;
    }
    char ip[100], mac[40], other[40] = "none";
    getnameinfo(card->FirstUnicastAddress->Address.lpSockaddr, sizeof(SOCKADDR_IN), ip, 100, NULL, 0, NI_NUMERICHOST);
    BYTE *p = card->PhysicalAddress;
    sprintf(mac, "%02x%02x%02x%02x%02x%02x", p[0], p[1], p[2], p[3], p[4], p[5]);
    static BYTE old[60000];
    n = sizeof old;
    GetAdaptersInfo((void *)old, &n);
    for (IP_ADAPTER_INFO *i = (void *)old; i; i = i->Next)
        if (!strcmp(i->AdapterName, card->AdapterName)) {
            p = i->Address;
            sprintf(other, "%02x%02x%02x%02x%02x%02x", p[0], p[1], p[2], p[3], p[4], p[5]);
            same("address", "the old list of cards", ip, i->IpAddressList.IpAddress.String);
        }
    same("number of the card", "the old list of cards", mac, other);
    sprintf(t, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\%s", card->AdapterName);
    char *lent = key(HKEY_LOCAL_MACHINE, t, "DhcpIPAddress");
    same("address", "the registry", ip, strncmp(lent, "error", 5) ? lent : key(HKEY_LOCAL_MACHINE, t, "IPAddress"));
    static BYTE table[60000];
    n = sizeof table;
    int found = 0;
    if (!GetIpAddrTable((void *)table, &n, FALSE))
        for (DWORD i = 0; i < ((MIB_IPADDRTABLE *)table)->dwNumEntries; i++)
            found |= ((MIB_IPADDRTABLE *)table)->table[i].dwAddr == ((SOCKADDR_IN *)card->FirstUnicastAddress->Address.lpSockaddr)->sin_addr.s_addr;
    printf("the table of addresses has it: %d\n", found);
    ADDRINFOA *list = NULL;
    getaddrinfo(host, NULL, NULL, &list);
    for (found = 0; list; list = list->ai_next)
        if (list->ai_family == AF_INET)
            found |= !memcmp(list->ai_addr->sa_data + 2, card->FirstUnicastAddress->Address.lpSockaddr->sa_data + 2, 4);
    printf("the own name leads to it: %d\n", found);

    DWORD serial, second;
    GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);
    HANDLE f = CreateFileA("C:\\Windows\\System32\\ntdll.dll", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    BY_HANDLE_FILE_INFORMATION h;
    GetFileInformationByHandle(f, &h);
    second = h.dwVolumeSerialNumber;
    printf("serial number of C: %s\n", serial == second ? "the same" : "ANOTHER ONE");
    char *guid = key(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid");
    printf("the number of the installation has %d letters\n", (int)strlen(guid));
    if (show) {
        printf("mac %s, volume %08lx, machine %s, product %s\n", mac, serial, guid, key(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId"));
        printf("card %s, stack %p, heap %p, ntdll %p\n", card->AdapterName, (void *)&n, (void *)GetProcessHeap(), (void *)GetModuleHandleA("ntdll"));
    }
    return 0;
}
