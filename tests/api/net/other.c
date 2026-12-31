#include "net.h"
#include <iphlpapi.h>
#include <netioapi.h>
#include <mfapi.h>
#include <mferror.h>
#include <shlwapi.h>
#include <winnetwk.h>
#include <wtsapi32.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "mpr.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "wtsapi32.lib")

T(GetAdaptersAddresses) {
    ULONG n = 0;
    say("size %lu", GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &n));
    say("%d", n > 1000);
    IP_ADAPTER_ADDRESSES *all = malloc(n + 4096), *a;
    n += 4096;
    say("get %lu", GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX, NULL, all, &n));
    int up = 0, ether = 0;
    for (a = all; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            say("loopback: %d %lu %lu %lu", a->OperStatus, a->PhysicalAddressLength, a->IfIndex, a->Mtu);
            for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next)
                say("  family %d /%d", u->Address.lpSockaddr->sa_family, u->OnLinkPrefixLength);
        } else if (a->OperStatus == IfOperStatusUp && a->PhysicalAddressLength == 6) up++;
        if (a->IfType == IF_TYPE_ETHERNET_CSMACD) ether += a->AdapterName[0] == '{' && a->FriendlyName[0] && a->Description[0];
    }
    say("%d %d", up > 0, ether > 0);
    say("family %lu", GetAdaptersAddresses(99, 0, NULL, all, &n));
    say("null %lu", GetAdaptersAddresses(AF_INET, 0, NULL, NULL, NULL));
    free(all);
}
T(ConvertInterfaceIndexToLuid) {
    NET_LUID l;
    say("%lu", ConvertInterfaceIndexToLuid(1, &l));
    say("%llx", l.Value);
    say("0: %lu", ConvertInterfaceIndexToLuid(0, &l));
    say("9999: %lu", ConvertInterfaceIndexToLuid(9999, &l));
    say("null: %lu", ConvertInterfaceIndexToLuid(1, NULL));
    NET_IFINDEX i = 0;
    ConvertInterfaceIndexToLuid(1, &l);
    say("back %lu", ConvertInterfaceLuidToIndex(&l, &i));
    say("%lu", i);
}
T(ConvertInterfaceLuidToNameW) {
    NET_LUID l;
    wchar_t b[NDIS_IF_MAX_STRING_SIZE + 1] = L"";
    ConvertInterfaceIndexToLuid(1, &l);
    say("%lu", ConvertInterfaceLuidToNameW(&l, b, _countof(b)));
    say("%ls", b);
    say("short %lu", ConvertInterfaceLuidToNameW(&l, b, 3));
    say("null %lu", ConvertInterfaceLuidToNameW(NULL, b, _countof(b)));
    l.Value = 0x6123400000000ull << 8;
    say("other %lu", ConvertInterfaceLuidToNameW(&l, b, _countof(b)));
    say("%ls", b);
}
T(NotifyAddrChange) {
    OVERLAPPED o = {0};
    HANDLE h = NULL;
    o.hEvent = CreateEventA(NULL, 1, 0, NULL);
    say("%lu", NotifyAddrChange(&h, &o));
    say("%d %lu", h != NULL, WaitForSingleObject(o.hEvent, 30));
    say("cancel %d", CancelIPChangeNotify(&o));
    say("%lu", WaitForSingleObject(o.hEvent, 1000));
    DWORD n;
    say_e("result", GetOverlappedResult(h, &o, &n, FALSE));
    CloseHandle(o.hEvent);
}

T(WTSRegisterSessionNotification) {
    HWND w = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    say_e("register", WTSRegisterSessionNotification(w, NOTIFY_FOR_THIS_SESSION));
    WTSUnRegisterSessionNotification(w);
    say_e("all", WTSRegisterSessionNotification(w, NOTIFY_FOR_ALL_SESSIONS));
    WTSUnRegisterSessionNotification(w);
    say_e("flags", WTSRegisterSessionNotification(w, 7));
    DestroyWindow(w);
    say_e("no window", WTSRegisterSessionNotification((HWND)1234, NOTIFY_FOR_THIS_SESSION));
}
T(WTSUnRegisterSessionNotification) {
    HWND w = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    WTSRegisterSessionNotification(w, NOTIFY_FOR_THIS_SESSION);
    say_e("back", WTSUnRegisterSessionNotification(w));
    say_e("again", WTSUnRegisterSessionNotification(w));
    DestroyWindow(w);
    say_e("no window", WTSUnRegisterSessionNotification((HWND)1234));
}
T(WTSQuerySessionInformationW) {
    wchar_t *t = NULL;
    DWORD n = 0, session = 0, m = 256;
    wchar_t me[256];
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    say_e("user", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSUserName, &t, &n));
    GetUserNameW(me, &m);
    say("%d %d", t && !_wcsicmp(t, me), t && n == (wcslen(t) + 1) * 2);
    WTSFreeMemory(t);
    say_e("state", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSConnectState, &t, &n));
    say("%lu %d", *(DWORD *)t, n);
    WTSFreeMemory(t);
    say_e("number", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionId, &t, &n));
    say("%d %lu", *(DWORD *)t == session, n);
    WTSFreeMemory(t);
    say_e("protocol", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSClientProtocolType, &t, &n));
    say("%u %lu", *(USHORT *)t, n);
    WTSFreeMemory(t);
    const struct {
        const char *name;
        WTS_INFO_CLASS c;
    } all[] = {{"domain", WTSDomainName}, {"station", WTSWinStationName}, {"directory", WTSWorkingDirectory}, {"program", WTSInitialProgram}, {"client name", WTSClientName}};
    for (int i = 0; i < _countof(all); i++) {
        BOOL ok = WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, all[i].c, &t, &n);
        say("%s %d %d", all[i].name, ok, ok && n == (wcslen(t) + 1) * 2);
        if (ok) WTSFreeMemory(t);
    }
    say_e("info", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, &t, &n));
    say("%lu %lu", ((WTSINFOEXW *)t)->Level, n);
    say("%d %ld", ((WTSINFOEXW *)t)->Data.WTSInfoExLevel1.SessionState, ((WTSINFOEXW *)t)->Data.WTSInfoExLevel1.SessionFlags);
    WTSFreeMemory(t);
    say_e("no session", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, 7777, WTSUserName, &t, &n));
    say_e("kind", WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, 999, &t, &n));
}
T(WTSFreeMemory) {
    wchar_t *t = NULL;
    DWORD n = 0;
    WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSUserName, &t, &n);
    WTSFreeMemory(t);
    WTSFreeMemory(NULL);
    WTS_SESSION_INFOW *all = NULL;
    n = 0;
    say_e("sessions", WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &all, &n));
    say("%d", n >= 2);
    WTSFreeMemory(all);
}

T(WNetGetUniversalNameW) {
    char b[1024];
    DWORD n = sizeof b;
    say("local %lu", WNetGetUniversalNameW(L"C:\\Windows", UNIVERSAL_NAME_INFO_LEVEL, b, &n));
    say("no drive %lu", WNetGetUniversalNameW(L"nothing", UNIVERSAL_NAME_INFO_LEVEL, b, &n));
    say("level %lu", WNetGetUniversalNameW(L"C:\\Windows", 77, b, &n));
    say("empty %lu", WNetGetUniversalNameW(L"", REMOTE_NAME_INFO_LEVEL, b, &n));
    say("null %lu", WNetGetUniversalNameW(NULL, UNIVERSAL_NAME_INFO_LEVEL, b, &n));
}
T(WNetCloseEnum) {
    HANDLE h = NULL;
    say("open %lu", WNetOpenEnumW(RESOURCE_REMEMBERED, RESOURCETYPE_PRINT, 0, NULL, &h));
    say("close %lu", WNetCloseEnum(h));
    say("null %lu", WNetCloseEnum(NULL));
    say("scope %lu", WNetOpenEnumW(77, RESOURCETYPE_DISK, 0, NULL, &h));
}

T(MFStartup) {
    say("%lx", MFStartup(MF_VERSION, MFSTARTUP_FULL));
    say("again %lx", MFStartup(MF_VERSION, MFSTARTUP_LITE));
    MFShutdown();
    MFShutdown();
    say("version %lx", MFStartup(0x00020077, MFSTARTUP_FULL));
}
T(MFShutdown) {
    MFStartup(MF_VERSION, MFSTARTUP_LITE);
    say("%lx", MFShutdown());
    say("again %lx", MFShutdown());
}
T(MFCreateMediaType) {
    IMFMediaType *t = NULL;
    GUID g;
    UINT64 size = 0;
    UINT32 n = 9;
    BOOL b = 9;
    CoInitialize(NULL);
    MFStartup(MF_VERSION, MFSTARTUP_LITE);
    say("%lx", MFCreateMediaType(&t));
    say("empty %lx", t->lpVtbl->GetMajorType(t, &g));
    say("set %lx", t->lpVtbl->SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video));
    t->lpVtbl->SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    t->lpVtbl->SetUINT64(t, &MF_MT_FRAME_SIZE, 640ull << 32 | 480);
    say("%lx %d", t->lpVtbl->GetMajorType(t, &g), IsEqualGUID(&g, &MFMediaType_Video));
    say("%lx %llx", t->lpVtbl->GetUINT64(t, &MF_MT_FRAME_SIZE, &size), size);
    say("%lx %d", t->lpVtbl->IsCompressedFormat(t, &b), b);
    say("%lx %u", t->lpVtbl->GetCount(t, &n), n);
    say("wrong kind %lx", t->lpVtbl->GetUINT32(t, &MF_MT_FRAME_SIZE, &n));
    say("%lu", t->lpVtbl->Release(t));
    MFShutdown();
    CoUninitialize();
}

T(PathFindFileNameW) {
    const wchar_t *all[] = {L"C:\\a\\b.txt", L"b.txt", L"C:\\a\\", L"C:\\a/b", L"C:", L"\\\\s\\t", L"", L"http://h/x"};
    for (int i = 0; i < _countof(all); i++) say("%ls: %ls", all[i], PathFindFileNameW(all[i]));
    say("%d", PathFindFileNameW(NULL) == NULL);
}
T(PathFindExtensionW) {
    const wchar_t *all[] = {L"C:\\a\\b.txt", L"b.tar.gz", L"C:\\a.b\\c", L".x", L"a. b", L"a.", L""};
    for (int i = 0; i < _countof(all); i++) say("%ls: '%ls'", all[i], PathFindExtensionW(all[i]));
    say("%d", PathFindExtensionW(NULL) == NULL);
}
T(PathFileExistsW) {
    FILE *f = fopen("there.txt", "w");
    fclose(f);
    say_e("file", PathFileExistsW(L"there.txt"));
    say_e("folder", PathFileExistsW(L"C:\\Windows\\"));
    say_e("nothing", PathFileExistsW(L"not-there.txt"));
    say_e("no folder", PathFileExistsW(L"C:\\not-there\\x"));
    say_e("empty", PathFileExistsW(L""));
    say_e("null", PathFileExistsW(NULL));
    say_e("star", PathFileExistsW(L"there.*"));
    remove("there.txt");
}
T(PathRemoveFileSpecW) {
    const wchar_t *all[] = {L"C:\\a\\b.txt", L"C:\\a", L"C:\\", L"C:", L"a\\b\\", L"a", L"\\\\s\\t\\u", L"\\\\s\\t", L"\\a", L"", L"C:\\a\\\\b"};
    for (int i = 0; i < _countof(all); i++) {
        wchar_t b[64];
        wcscpy(b, all[i]);
        BOOL r = PathRemoveFileSpecW(b);
        say("%ls: %d '%ls'", all[i], r, b);
    }
    say("%d", PathRemoveFileSpecW(NULL));
}
T(PathMatchSpecW) {
    const wchar_t *all[][2] = {{L"a.txt", L"*.txt"}, {L"A.TXT", L"*.txt"}, {L"a.txt", L"*.c;*.txt"}, {L"a.txt", L"*.c; *.txt"}, {L"a.txt", L"?.t?t"}, {L"a", L"*.*"}, {L"C:\\x\\a.txt", L"*.txt"}, {L"a.txt", L""}, {L"", L"*"}, {L"abc", L"a*c*"}};
    for (int i = 0; i < _countof(all); i++) say("%ls %ls: %d", all[i][0], all[i][1], PathMatchSpecW(all[i][0], all[i][1]));
    say("%d", PathMatchSpecW(NULL, L"*"));
    say("%lx", PathMatchSpecExW(L"a.txt", L"*.c;*.txt", PMSF_MULTIPLE));
}
T(PathRemoveExtensionW) {
    const wchar_t *all[] = {L"C:\\a\\b.txt", L"b.tar.gz", L"C:\\a.b\\c", L".x", L""};
    for (int i = 0; i < _countof(all); i++) {
        wchar_t b[64];
        wcscpy(b, all[i]);
        PathRemoveExtensionW(b);
        say("%ls: '%ls'", all[i], b);
    }
    PathRemoveExtensionW(NULL);
}
T(SHCreateMemStream) {
    IStream *s = SHCreateMemStream((BYTE *)"hello world", 11);
    char b[32] = "";
    ULONG n = 0;
    LARGE_INTEGER z = {0};
    ULARGE_INTEGER at;
    STATSTG st;
    say("%lx", s->lpVtbl->Read(s, b, 5, &n));
    say("%lu %s", n, b);
    say("%lx", s->lpVtbl->Seek(s, z, STREAM_SEEK_CUR, &at));
    say("%llu", at.QuadPart);
    z.QuadPart = -3;
    s->lpVtbl->Seek(s, z, STREAM_SEEK_END, &at);
    say("%lx", s->lpVtbl->Write(s, "XYZ and more", 12, &n));
    say("%lu", n);
    say("%lx", s->lpVtbl->Stat(s, &st, STATFLAG_NONAME));
    say("%llu %lu", st.cbSize.QuadPart, st.type);
    z.QuadPart = 0;
    s->lpVtbl->Seek(s, z, STREAM_SEEK_SET, NULL);
    memset(b, 0, sizeof b);
    say("%lx", s->lpVtbl->Read(s, b, 31, &n));
    say("%lu %s", n, b);
    say("%lx", s->lpVtbl->Read(s, b, 31, &n));
    say("%lu", n);
    say("%lu", s->lpVtbl->Release(s));
    s = SHCreateMemStream(NULL, 0);
    say("empty %d", s != NULL);
    s->lpVtbl->Release(s);
}
T(AssocQueryStringW) {
    wchar_t b[512];
    DWORD n = _countof(b);
#define A(f, s, a, v)                                                                              \
    n = _countof(b);                                                                               \
    say(#s " %ls %lx", a, AssocQueryStringW(f, s, a, v, b, &n));
    HKEY k;
    say("exe %lx", AssocQueryStringW(0, ASSOCSTR_COMMAND, L".exe", L"open", b, &n));
    say("%ls %lu", b, n);
    n = 3;
    say("short %lx", AssocQueryStringW(0, ASSOCSTR_COMMAND, L".exe", L"open", b, &n));
    say("%lu", n);
    n = 3;
    say("only asked %lx", AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_COMMAND, L".exe", L"open", b, &n));
    n = 0;
    say("size %lx", AssocQueryStringW(0, ASSOCSTR_COMMAND, L".exe", NULL, NULL, &n));
    say("%lu", n);
    A(0, ASSOCSTR_COMMAND, L".nothing-like-this", L"open");
    A(0, ASSOCSTR_COMMAND, L"nothinglikethis", NULL);
    A(ASSOCF_INIT_IGNOREUNKNOWN, ASSOCSTR_EXECUTABLE, L".nothing-like-this", NULL);
    n = _countof(b);
    say("batch %lx", AssocQueryStringW(0, ASSOCSTR_COMMAND, L".cmd", L"open", b, &n));
    say("%ls", b);
    n = _countof(b);
    say("kind %lx", AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".dll", NULL, b, &n));
    say("%d", n > 3);
    n = _countof(b);
    say("type %lx", AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".txt", NULL, b, &n));
    say("%ls", b);
    say("null %lx", AssocQueryStringW(0, ASSOCSTR_COMMAND, NULL, NULL, b, &n));
    RegOpenKeyExW(HKEY_CLASSES_ROOT, L"regfile", 0, KEY_READ, &k);
    n = _countof(b);
    say("by key %lx", AssocQueryStringByKeyW(0, ASSOCSTR_COMMAND, k, L"open", b, &n));
    say("%ls", b);
    RegCloseKey(k);
}
