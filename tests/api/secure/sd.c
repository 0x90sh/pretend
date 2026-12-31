// libs: advapi32
#include "api.h"
#include <aclapi.h>
#include <sddl.h>

static PSID known(WELL_KNOWN_SID_TYPE k) {
    static BYTE all[4][SECURITY_MAX_SID_SIZE];
    static int i;
    DWORD n = SECURITY_MAX_SID_SIZE;
    PSID s = all[++i & 3];
    CreateWellKnownSid(k, NULL, s, &n);
    return s;
}
static void show(const char *what, PSECURITY_DESCRIPTOR sd, SECURITY_INFORMATION info) {
    char *t = NULL, out[1000], *o = out;
    if (!sd || !ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, 1, info, &t, NULL)) {
        say("%s: none", what);
        return;
    }
    for (char *p = t; *p && o < out + 900;) {
        int account = !strncmp(p, "S-1-5-21-", 9), logon = !strncmp(p, "S-1-5-5-", 8);
        if (!account && !logon) {
            *o++ = *p++;
            continue;
        }
        o += sprintf(o, "%s", account ? "<account>" : "<logon>");
        p += 2;
        while (*p == '-' || (*p >= '0' && *p <= '9')) p++;
    }
    *o = 0;
    say("%s: %s", what, out);
    LocalFree(t);
}
static PSECURITY_DESCRIPTOR from(const char *t) {
    PSECURITY_DESCRIPTOR sd = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorA(t, 1, &sd, NULL);
    return sd;
}
#define ALL (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)

T(InitializeSecurityDescriptor) {
    SECURITY_DESCRIPTOR d;
    memset(&d, 0xcc, sizeof d);
    say_e("make", InitializeSecurityDescriptor(&d, SECURITY_DESCRIPTOR_REVISION));
    say("%d %d %x %d %d", d.Revision, d.Sbz1, d.Control, d.Owner == NULL, d.Dacl == NULL);
    say_e("revision", InitializeSecurityDescriptor(&d, 2));
}
T(SetSecurityDescriptorDacl) {
    SECURITY_DESCRIPTOR d;
    ACL a;
    InitializeAcl(&a, sizeof a, ACL_REVISION);
    InitializeSecurityDescriptor(&d, 1);
    say_e("everybody may do everything", SetSecurityDescriptorDacl(&d, TRUE, NULL, FALSE));
    say("%x", d.Control);
    say_e("a list", SetSecurityDescriptorDacl(&d, TRUE, &a, TRUE));
    say("%x %d", d.Control, d.Dacl == &a);
    say_e("none", SetSecurityDescriptorDacl(&d, FALSE, &a, FALSE));
    say("%x %d", d.Control, d.Dacl == NULL);
    PSECURITY_DESCRIPTOR r = from("D:(A;;GA;;;WD)");
    say_e("one in a piece", SetSecurityDescriptorDacl(r, TRUE, NULL, FALSE));
    LocalFree(r);
    HANDLE e;
    SetSecurityDescriptorDacl(&d, TRUE, NULL, FALSE);
    SECURITY_ATTRIBUTES sa = {sizeof sa, &d, FALSE};
    say_e("an event with it", (e = CreateEventW(&sa, TRUE, FALSE, NULL)) != NULL);
    CloseHandle(e);
}
T(SetSecurityDescriptorOwner) {
    SECURITY_DESCRIPTOR d;
    InitializeSecurityDescriptor(&d, 1);
    PSID s = known(WinWorldSid);
    say_e("set", SetSecurityDescriptorOwner(&d, s, FALSE));
    say("%d %x", d.Owner == s, d.Control);
    say_e("usual", SetSecurityDescriptorOwner(&d, s, TRUE));
    say("%x", d.Control);
    say_e("away", SetSecurityDescriptorOwner(&d, NULL, FALSE));
    say("%d %x", d.Owner == NULL, d.Control);
}
T(SetSecurityDescriptorGroup) {
    SECURITY_DESCRIPTOR d;
    InitializeSecurityDescriptor(&d, 1);
    PSID s = known(WinWorldSid);
    say_e("set", SetSecurityDescriptorGroup(&d, s, TRUE));
    say("%d %x", d.Group == s, d.Control);
}
T(GetSecurityDescriptorDacl) {
    BOOL there = 9, usual = 9;
    ACL *a = (ACL *)1;
    PSECURITY_DESCRIPTOR r = from("O:SYD:(A;;GR;;;WD)(A;;GA;;;SY)");
    say_e("ask", GetSecurityDescriptorDacl(r, &there, &a, &usual));
    say("%d %d %d", there, usual, a->AceCount);
    LocalFree(r);
    r = from("O:SY");
    a = (ACL *)1, usual = 9;
    say_e("none", GetSecurityDescriptorDacl(r, &there, &a, &usual));
    say("%d %d %d", there, usual, a == (ACL *)1);
    LocalFree(r);
}
T(GetSecurityDescriptorSacl) {
    BOOL there = 9, usual = 9;
    ACL *a = NULL;
    PSECURITY_DESCRIPTOR r = from("S:(ML;;NW;;;LW)");
    say_e("ask", GetSecurityDescriptorSacl(r, &there, &a, &usual));
    say("%d %d %d", there, usual, a ? a->AceCount : -1);
    LocalFree(r);
}
T(GetSecurityDescriptorOwner) {
    BOOL usual = 9;
    PSID s = NULL;
    PSECURITY_DESCRIPTOR r = from("O:SYG:BA");
    say_e("ask", GetSecurityDescriptorOwner(r, &s, &usual));
    say("%d %d", EqualSid(s, known(WinLocalSystemSid)), usual);
    LocalFree(r);
    r = from("D:");
    say_e("none", GetSecurityDescriptorOwner(r, &s, &usual));
    say("%d", s == NULL);
    LocalFree(r);
}
T(GetSecurityDescriptorGroup) {
    BOOL usual = 9;
    PSID s = NULL;
    PSECURITY_DESCRIPTOR r = from("O:SYG:BA");
    say_e("ask", GetSecurityDescriptorGroup(r, &s, &usual));
    say("%d %d", EqualSid(s, known(WinBuiltinAdministratorsSid)), usual);
    LocalFree(r);
}
T(GetSecurityDescriptorControl) {
    SECURITY_DESCRIPTOR_CONTROL c = 0;
    DWORD v = 0;
    PSECURITY_DESCRIPTOR r = from("O:SYG:BAD:PAI(A;;GR;;;WD)");
    say_e("ask", GetSecurityDescriptorControl(r, &c, &v));
    say("%x %lu", c, v);
    LocalFree(r);
    SECURITY_DESCRIPTOR d;
    InitializeSecurityDescriptor(&d, 1);
    say_e("set", SetSecurityDescriptorControl(&d, SE_DACL_PROTECTED, SE_DACL_PROTECTED));
    say_e("ask", GetSecurityDescriptorControl(&d, &c, &v));
    say("%x %lu", c, v);
}
T(IsValidSecurityDescriptor) {
    PSECURITY_DESCRIPTOR r = from("O:SYG:BAD:(A;;GR;;;WD)");
    say("%d %lu", IsValidSecurityDescriptor(r), GetSecurityDescriptorLength(r));
    ((BYTE *)r)[0] = 7;
    say_e("other revision", IsValidSecurityDescriptor(r));
    LocalFree(r);
}
T(ConvertStringSecurityDescriptorToSecurityDescriptorW) {
    PSECURITY_DESCRIPTOR r = NULL;
    ULONG n = 0;
    say_e("make", ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;GA;;;SY)(A;;0x1200a9;;;BU)S:(ML;;NW;;;ME)", SDDL_REVISION_1, &r, &n));
    say("%lu", n);
    say_bytes("sd", r, n);
    show("back", r, DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION);
    LocalFree(r);
    const WCHAR *bad[] = {L"D:(A;;GA;;;XX)", L"hello", L"D:(A;;GA;;SY)", L"D:(A;;ZZ;;;SY)", L"", L"D:(Q;;GA;;;SY)"};
    for (int i = 0; i < 6; i++) {
        r = NULL;
        say_e("bad", ConvertStringSecurityDescriptorToSecurityDescriptorW(bad[i], SDDL_REVISION_1, &r, &n));
        LocalFree(r);
    }
    say_e("revision", ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:", 2, &r, &n));
}
T(BuildSecurityDescriptorW) {
    PSECURITY_DESCRIPTOR r = NULL;
    ULONG n = 0;
    TRUSTEEW o;
    EXPLICIT_ACCESSW e = {GENERIC_ALL, GRANT_ACCESS, NO_INHERITANCE};
    BYTE s[SECURITY_MAX_SID_SIZE];
    CopySid(sizeof s, s, known(WinLocalSystemSid));
    BuildTrusteeWithSidW(&o, s);
    BuildTrusteeWithSidW(&e.Trustee, s);
    say("%lu", BuildSecurityDescriptorW(&o, NULL, 1, &e, 0, NULL, NULL, &n, &r));
    say("%lu", n);
    show("made", r, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
    LocalFree(r);
}
T(GetFileSecurityW) {
    PSECURITY_DESCRIPTOR sd = from("D:P(A;;FA;;;WD)");
    SECURITY_ATTRIBUTES a = {sizeof a, sd, FALSE};
    CloseHandle(CreateFileA("secure-file.txt", GENERIC_WRITE, 0, &a, CREATE_ALWAYS, 0, NULL));
    LocalFree(sd);
    BYTE b[1000];
    DWORD n = 0;
    say_e("size", GetFileSecurityW(L"secure-file.txt", DACL_SECURITY_INFORMATION, NULL, 0, &n));
    say("%lu", n);
    say_e("list", GetFileSecurityW(L"secure-file.txt", DACL_SECURITY_INFORMATION, b, sizeof b, &n));
    show("list", b, DACL_SECURITY_INFORMATION);
    say_e("owner", GetFileSecurityW(L"secure-file.txt", OWNER_SECURITY_INFORMATION, b, sizeof b, &n));
    show("owner", b, OWNER_SECURITY_INFORMATION);
    say_e("audit", GetFileSecurityW(L"secure-file.txt", SACL_SECURITY_INFORMATION, b, sizeof b, &n));
    say_e("none", GetFileSecurityW(L"secure-none.txt", DACL_SECURITY_INFORMATION, b, sizeof b, &n));
    say_e("a system file", GetFileSecurityW(L"C:\\Windows\\System32\\ntdll.dll", ALL, b, sizeof b, &n));
    show("a system file", b, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
    DeleteFileA("secure-file.txt");
}
T(SetFileSecurityW) {
    CloseHandle(CreateFileA("secure-set.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    PSECURITY_DESCRIPTOR sd = from("D:P(D;;FW;;;WD)(A;;FA;;;WD)");
    BYTE b[1000];
    DWORD n;
    say_e("set", SetFileSecurityW(L"secure-set.txt", DACL_SECURITY_INFORMATION, sd));
    LocalFree(sd);
    GetFileSecurityW(L"secure-set.txt", DACL_SECURITY_INFORMATION, b, sizeof b, &n);
    show("now", b, DACL_SECURITY_INFORMATION);
    HANDLE h;
    say_e("write", (h = CreateFileA("secure-set.txt", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE);
    say_e("read", (h = CreateFileA("secure-set.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE);
    CloseHandle(h);
    sd = from("O:SY");
    say_e("give away", SetFileSecurityW(L"secure-set.txt", OWNER_SECURITY_INFORMATION, sd));
    LocalFree(sd);
    sd = from("D:P(A;;FA;;;WD)");
    say_e("not there", SetFileSecurityW(L"secure-none.txt", DACL_SECURITY_INFORMATION, sd));
    say_e("open again", SetFileSecurityW(L"secure-set.txt", DACL_SECURITY_INFORMATION, sd));
    LocalFree(sd);
    say_e("delete", DeleteFileA("secure-set.txt"));
}
T(GetNamedSecurityInfoW) {
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID o = NULL;
    ACL *a = NULL;
    say("%lu", GetNamedSecurityInfoW(L"C:\\Windows", SE_FILE_OBJECT, ALL, &o, NULL, &a, NULL, &sd));
    say("%d %d", o && IsValidSid(o), a && a->AceCount > 3);
    show("windows", sd, ALL);
    LocalFree(sd), sd = NULL;
    say("none %lu", GetNamedSecurityInfoW(L"C:\\pdtest nothing", SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &a, NULL, &sd));
    say("key %lu", GetNamedSecurityInfoW(L"MACHINE\\SOFTWARE\\Microsoft", SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION, &o, NULL, NULL, NULL, &sd));
    LocalFree(sd), sd = NULL;
    say("service %lu", GetNamedSecurityInfoW(L"EventLog", SE_SERVICE, DACL_SECURITY_INFORMATION, NULL, NULL, &a, NULL, &sd));
    LocalFree(sd), sd = NULL;
    say("audit %lu", GetNamedSecurityInfoW(L"C:\\Windows", SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, &a, &sd));
    say("type %lu", GetNamedSecurityInfoW(L"C:\\Windows", SE_UNKNOWN_OBJECT_TYPE, OWNER_SECURITY_INFORMATION, &o, NULL, NULL, NULL, &sd));
}
T(SetNamedSecurityInfoW) {
    CreateDirectoryA("secure-dir", NULL);
    CloseHandle(CreateFileA("secure-dir\\below.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    PSECURITY_DESCRIPTOR sd = from("D:(A;OICI;FA;;;WD)(A;OICI;FR;;;BG)"), got = NULL;
    ACL *a;
    BOOL y, z;
    GetSecurityDescriptorDacl(sd, &y, &a, &z);
    WCHAR dir[] = L"secure-dir", below[] = L"secure-dir\\below.txt", fresh[] = L"secure-dir\\new.txt", none[] = L"secure-none";
    say("%lu", SetNamedSecurityInfoW(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, a, NULL));
    say("%lu", GetNamedSecurityInfoW(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &got));
    show("folder", got, DACL_SECURITY_INFORMATION);
    LocalFree(got), got = NULL;
    say("%lu", GetNamedSecurityInfoW(below, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &got));
    show("the file in it", got, DACL_SECURITY_INFORMATION);
    LocalFree(got), got = NULL;
    say("none %lu", SetNamedSecurityInfoW(none, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, a, NULL));
    LocalFree(sd);
    CloseHandle(CreateFileA("secure-dir\\new.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    say("%lu", GetNamedSecurityInfoW(fresh, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &got));
    show("a new file in it", got, DACL_SECURITY_INFORMATION);
    LocalFree(got);
    DeleteFileA("secure-dir\\new.txt"), DeleteFileA("secure-dir\\below.txt");
    say_e("remove", RemoveDirectoryA("secure-dir"));
}
T(GetSecurityInfo) {
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID o = NULL, g = NULL;
    ACL *a = NULL;
    HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
    say("%lu", GetSecurityInfo(e, SE_KERNEL_OBJECT, ALL, &o, &g, &a, NULL, &sd));
    show("event without a name", sd, ALL);
    LocalFree(sd), sd = NULL;
    CloseHandle(e);
    char name[60];
    sprintf(name, "pdtest-secure-%lu", GetCurrentProcessId());
    e = CreateEventA(NULL, TRUE, FALSE, name);
    say("%lu", GetSecurityInfo(e, SE_KERNEL_OBJECT, ALL, &o, &g, &a, NULL, &sd));
    show("event with a name", sd, ALL);
    LocalFree(sd), sd = NULL;
    CloseHandle(e);
    say("process %lu", GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, ALL, &o, &g, &a, NULL, &sd));
    ACCESS_ALLOWED_ACE *one = NULL;
    say("%d %d", a && a->AceCount >= 3, a && GetAce(a, 0, (void **)&one) && one->Mask == 0x1fffff && EqualSid(&one->SidStart, o));
    LocalFree(sd), sd = NULL;
    HKEY k;
    RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, READ_CONTROL, &k);
    say("key %lu", GetSecurityInfo(k, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION, &o, NULL, NULL, NULL, &sd));
    LocalFree(sd), sd = NULL;
    RegCloseKey(k);
    say("no handle %lu", GetSecurityInfo((HANDLE)0x4444, SE_KERNEL_OBJECT, ALL, &o, &g, &a, NULL, &sd));
}
T(SetSecurityInfo) {
    PSECURITY_DESCRIPTOR sd = from("D:(A;;0x1f0003;;;WD)"), got = NULL;
    ACL *a;
    BOOL y, z;
    GetSecurityDescriptorDacl(sd, &y, &a, &z);
    HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
    say("%lu", SetSecurityInfo(e, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, a, NULL));
    say("%lu", GetSecurityInfo(e, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &got));
    show("event", got, DACL_SECURITY_INFORMATION);
    LocalFree(got), got = NULL;
    HANDLE r = NULL;
    DuplicateHandle(GetCurrentProcess(), e, GetCurrentProcess(), &r, EVENT_MODIFY_STATE, FALSE, 0);
    say("no right %lu", SetSecurityInfo(r, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, a, NULL));
    CloseHandle(r), CloseHandle(e);
    LocalFree(sd);
}
