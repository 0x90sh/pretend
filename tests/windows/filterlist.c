// Emulator only: detaches a file system filter.
// elevated
// libs: advapi32 fltlib
// says: UCPD 385250.5 3, WdFilter 328010 3, luafv 135000 1, FileInfo 40500 3
// says: end of the list: 80070103, 12 filters in order: yes
// says: the older kind: bindflt 1
// says: volumes: \Device\Mup 13, \Device\HarddiskVolume3 2, \Device\HarddiskVolume1 3, \Device\NamedPipe 25, \Device\Mailslot 26, end 80070103
// says: at C: bindflt, UCPD, WdFilter, CldFlt, bfs, luafv, Wof, FileInfo, end 80070103
// says: luafv is at \Device\HarddiskVolume3 as luafv, end 80070103
// says: one of them: 0 WdFilter Instance 328010
// says: not there: 801f0013 801f0015 801f0014
// says: too small: 8007007a, needs 52, then 0
// says: another kind of question: 80070057 80070057
// says: without the privilege: 80070522
// says: Defender stays: 801f0010
// says: unload luafv: 0, again 801f0013, 11 filters
// says: load luafv: 0, again 80070420, 12 filters
// says: load what is not there: 80070002
// says: a port: 80070002
#include <windows.h>
#include <fltuser.h>
#include <stdio.h>
static BYTE b[4096];
static DWORD n;
static HANDLE f;
static void part(WCHAR *to, USHORT at, USHORT len) {
    memcpy(to, b + at, len);
    to[len / 2] = 0;
}
static int count(BOOL tell) {
    WCHAR name[64], height[64];
    double before = 1e9;
    int all = 0, order = 1;
    HRESULT r = FilterFindFirst(FilterAggregateStandardInformation, b, sizeof b, &n, &f);
    for (; r == S_OK; r = FilterFindNext(f, FilterAggregateStandardInformation, b, sizeof b, &n), all++) {
        FILTER_AGGREGATE_STANDARD_INFORMATION *i = (void *)b;
        part(name, i->Type.MiniFilter.FilterNameBufferOffset, i->Type.MiniFilter.FilterNameLength);
        part(height, i->Type.MiniFilter.FilterAltitudeBufferOffset, i->Type.MiniFilter.FilterAltitudeLength);
        order &= i->Flags == FLTFL_ASI_IS_MINIFILTER && _wtof(height) < before && !i->NextEntryOffset;
        before = _wtof(height);
        if (tell && wcsstr(L"UCPD WdFilter luafv FileInfo", name)) printf("%ls %ls %lu%s", name, height, i->Type.MiniFilter.NumberOfInstances, wcscmp(name, L"FileInfo") ? ", " : "\n");
    }
    FilterFindClose(f);
    if (tell) printf("end of the list: %lx, %d filters in order: %s\n", r, all, order ? "yes" : "no");
    return all;
}
int main(void) {
    WCHAR name[64], other[64];
    HFILTER x = 0;
    HFILTER_INSTANCE y = 0;
    count(TRUE);
    HRESULT r = FilterFindFirst(FilterFullInformation, b, sizeof b, &n, &f);
    FILTER_FULL_INFORMATION *full = (void *)b;
    part(name, offsetof(FILTER_FULL_INFORMATION, FilterNameBuffer), full->FilterNameLength);
    printf("the older kind: %ls %lu\n", name, full->NumberOfInstances);
    FilterFindClose(f);

    printf("volumes: ");
    for (r = FilterVolumeFindFirst(FilterVolumeStandardInformation, b, sizeof b, &n, &f); r == S_OK; r = FilterVolumeFindNext(f, FilterVolumeStandardInformation, b, sizeof b, &n)) {
        FILTER_VOLUME_STANDARD_INFORMATION *v = (void *)b;
        part(name, offsetof(FILTER_VOLUME_STANDARD_INFORMATION, FilterVolumeName), v->FilterVolumeNameLength);
        printf("%ls %d, ", name, v->FileSystemType);
    }
    printf("end %lx\nat C: ", r);
    FilterVolumeFindClose(f);
    for (r = FilterVolumeInstanceFindFirst(L"C:\\", InstanceFullInformation, b, sizeof b, &n, &f); r == S_OK; r = FilterVolumeInstanceFindNext(f, InstanceFullInformation, b, sizeof b, &n)) {
        INSTANCE_FULL_INFORMATION *i = (void *)b;
        part(name, i->FilterNameBufferOffset, i->FilterNameLength);
        printf("%ls, ", name);
    }
    printf("end %lx\n", r);
    FilterVolumeInstanceFindClose(f);
    r = FilterInstanceFindFirst(L"LUAFV", InstanceAggregateStandardInformation, b, sizeof b, &n, &f);
    INSTANCE_AGGREGATE_STANDARD_INFORMATION *a = (void *)b;
    part(name, a->Type.MiniFilter.VolumeNameBufferOffset, a->Type.MiniFilter.VolumeNameLength);
    part(other, a->Type.MiniFilter.InstanceNameBufferOffset, a->Type.MiniFilter.InstanceNameLength);
    r = FilterInstanceFindNext(f, InstanceAggregateStandardInformation, b, sizeof b, &n);
    printf("luafv is at %ls as %ls, end %lx\n", name, other, r);
    FilterInstanceFindClose(f);
    r = FilterInstanceCreate(L"WdFilter", L"C:", L"WdFilter Instance", &y);
    FilterInstanceGetInformation(y, InstancePartialInformation, b, sizeof b, &n);
    INSTANCE_PARTIAL_INFORMATION *p = (void *)b;
    part(name, p->InstanceNameBufferOffset, p->InstanceNameLength);
    part(other, p->AltitudeBufferOffset, p->AltitudeLength);
    printf("one of them: %lx %ls %ls\n", r, name, other);
    FilterInstanceClose(y);
    printf("not there: %lx ", FilterCreate(L"pdnone", &x));
    printf("%lx ", FilterInstanceCreate(L"luafv", L"\\Device\\Mup", 0, &y));
    printf("%lx\n", FilterVolumeInstanceFindFirst(L"\\Device\\pdnone", InstanceBasicInformation, b, sizeof b, &n, &f));

    FilterCreate(L"WdFilter", &x);
    r = FilterGetInformation(x, FilterAggregateBasicInformation, b, 24, &n);
    printf("too small: %lx, needs %lu, then ", r, n);
    printf("%lx\n", FilterGetInformation(x, FilterAggregateBasicInformation, b, n, &n));
    printf("another kind of question: %lx ", FilterGetInformation(x, 9, b, sizeof b, &n));
    printf("%lx\n", FilterFindFirst(9, b, sizeof b, &n, &f));
    FilterClose(x);

    printf("without the privilege: %lx\n", FilterUnload(L"luafv"));
    HANDLE t;
    TOKEN_PRIVILEGES to = {1};
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t);
    LookupPrivilegeValueA(0, "SeLoadDriverPrivilege", &to.Privileges[0].Luid);
    to.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(t, 0, &to, 0, 0, 0);
    printf("Defender stays: %lx\n", FilterUnload(L"WdFilter"));
    r = FilterUnload(L"luafv");
    printf("unload luafv: %lx, again %lx, ", r, FilterUnload(L"luafv"));
    printf("%d filters\n", count(FALSE));
    r = FilterLoad(L"luafv");
    printf("load luafv: %lx, again %lx, ", r, FilterLoad(L"luafv"));
    printf("%d filters\n", count(FALSE));
    printf("load what is not there: %lx\n", FilterLoad(L"pdnone"));
    printf("a port: %lx\n", FilterConnectCommunicationPort(L"\\pdNoSuchPort", 0, 0, 0, 0, &f));
    return 0;
}
