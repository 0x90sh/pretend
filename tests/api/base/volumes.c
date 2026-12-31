#include "base/files.h"
#include <winioctl.h>

static WCHAR w[600], w2[600];

T(GetDriveTypeW) {
    say("%u %u %u", GetDriveTypeW(L"C:\\"), GetDriveTypeW(L"C:"), GetDriveTypeW(NULL));
    say("not there %u, a folder %u, nothing %u", GetDriveTypeW(L"B:\\"), GetDriveTypeW(L"C:\\Windows"), GetDriveTypeW(L"C:\\nowhere\\"));
    say("empty %u, wrong %u", GetDriveTypeW(L""), GetDriveTypeW(L"hello"));
}
T(GetDriveTypeA) {
    say("%u %u", GetDriveTypeA("C:\\"), GetDriveTypeA("B:\\"));
}
T(GetDiskFreeSpaceW) {
    DWORD sectors, bytes, left, all;
    say("%d", GetDiskFreeSpaceW(L"C:\\", &sectors, &bytes, &left, &all));
    say("%lu %lu %d", sectors, bytes, left && left < all);
    say("this disk %d", GetDiskFreeSpaceW(NULL, &sectors, &bytes, &left, &all));
    say_e("not there", GetDiskFreeSpaceW(L"B:\\", &sectors, &bytes, &left, &all));
    say_e("a file", GetDiskFreeSpaceW(L"C:\\Windows\\notepad.exe", &sectors, &bytes, &left, &all));
}
T(GetDiskFreeSpaceA) {
    DWORD sectors, bytes, left, all;
    say("%d", GetDiskFreeSpaceA("C:\\", &sectors, &bytes, &left, &all));
    say("%lu %lu", sectors, bytes);
}
T(GetDiskFreeSpaceExW) {
    ULARGE_INTEGER mine, all, left;
    say("%d", GetDiskFreeSpaceExW(L"C:\\Windows", &mine, &all, &left));
    say("%d %d", mine.QuadPart <= left.QuadPart, left.QuadPart < all.QuadPart);
    say("this folder %d", GetDiskFreeSpaceExW(NULL, &mine, NULL, NULL));
    say_e("not there", GetDiskFreeSpaceExW(L"C:\\nowhere", &mine, &all, &left));
    say_e("no disk", GetDiskFreeSpaceExW(L"B:\\", &mine, &all, &left));
}
T(GetVolumeInformationW) {
    DWORD serial, most, flags;
    say("%d", GetVolumeInformationW(L"C:\\", w, 600, &serial, &most, &flags, w2, 600));
    say("%ls, names up to %lu, %d, case %d", w2, most, serial != 0, flags & 3);
    say("streams %d, links %d, sparse %d, rights %d", !!(flags & FILE_NAMED_STREAMS), !!(flags & FILE_SUPPORTS_HARD_LINKS), !!(flags & FILE_SUPPORTS_SPARSE_FILES), !!(flags & FILE_PERSISTENT_ACLS));
    say("%lx", flags & 0x01df0fdf);
    say("nothing wanted %d", GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, NULL, 0));
    say_e("too small", GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, w2, 3));
    GetCurrentDirectoryW(600, w);
    SetCurrentDirectoryW(L"C:\\Windows");
    say_e("no line at the end", GetVolumeInformationW(L"C:", NULL, 0, &serial, NULL, NULL, NULL, 0));
    SetCurrentDirectoryW(L"C:\\");
    say_e("in the first folder", GetVolumeInformationW(L"C:", NULL, 0, &serial, NULL, NULL, NULL, 0));
    SetCurrentDirectoryW(w);
    say_e("a folder", GetVolumeInformationW(L"C:\\Windows\\", NULL, 0, &serial, NULL, NULL, NULL, 0));
    say_e("not there", GetVolumeInformationW(L"B:\\", NULL, 0, &serial, NULL, NULL, NULL, 0));
}
T(GetVolumeInformationA) {
    char fs[50];
    DWORD serial = 0, same;
    say("%d", GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, fs, 50));
    GetVolumeInformationW(L"C:\\", NULL, 0, &same, NULL, NULL, NULL, 0);
    say("%s %d", fs, serial == same);
    say_e("not there", GetVolumeInformationA("B:\\", NULL, 0, &serial, NULL, NULL, fs, 50));
}
T(GetLogicalDrives) {
    DWORD d = GetLogicalDrives();
    say("C %d, B %d", !!(d & 4), !!(d & 2));
}
T(GetLogicalDriveStringsW) {
    DWORD n = GetLogicalDriveStringsW(600, w), k = 0, bits = 0;
    for (WCHAR *p = w; *p; p += 4) k += 4, bits |= 1 << (*p - 'A');
    say("%d %d, %.3ls", n == k, bits == GetLogicalDrives(), wcsstr(w, L"C") ? L"C:\\" : L"");
    say("too small: %d", GetLogicalDriveStringsW(2, w) == n + 1);
}
T(GetVolumePathNameW) {
    say("%d", GetVolumePathNameW(L"C:\\Windows\\System32", w, 600));
    say("%ls", w);
    say("not there %d", GetVolumePathNameW(L"c:\\nowhere\\x.txt", w, 600));
    say("%ls", w);
    say("here %d %d", GetVolumePathNameW(L"x", w, 600), (int)wcslen(w));
    say_e("too small", GetVolumePathNameW(L"C:\\Windows", w, 2));
    say_e("empty", GetVolumePathNameW(L"", w, 600));
}
static int is_volume(const WCHAR *p) {
    return !wcsncmp(p, L"\\\\?\\Volume{", 11) && wcslen(p) == 49 && !wcscmp(p + 47, L"}\\");
}
T(GetVolumeNameForVolumeMountPointW) {
    say("%d", GetVolumeNameForVolumeMountPointW(L"C:\\", w, 600));
    say("%d", is_volume(w));
    say_e("no line at the end", GetVolumeNameForVolumeMountPointW(L"C:", w, 600));
    say_e("a folder", GetVolumeNameForVolumeMountPointW(L"C:\\Windows\\", w, 600));
    say_e("not there", GetVolumeNameForVolumeMountPointW(L"B:\\", w, 600));
    say_e("too small", GetVolumeNameForVolumeMountPointW(L"C:\\", w, 20));
}
T(GetVolumePathNamesForVolumeNameW) {
    DWORD n = 0;
    GetVolumeNameForVolumeMountPointW(L"C:\\", w, 600);
    say("%d", GetVolumePathNamesForVolumeNameW(w, w2, 600, &n));
    say("%lu %ls", n, w2);
    say_e("too small", GetVolumePathNamesForVolumeNameW(w, w2, 2, &n));
    say("%lu", n);
    say_e("wrong", GetVolumePathNamesForVolumeNameW(L"C:\\", w2, 600, &n));
}
T(FindFirstVolumeW) {
    HANDLE h = FindFirstVolumeW(w, 600);
    say("%d %d", h != INVALID_HANDLE_VALUE, is_volume(w));
    FindVolumeClose(h);
    say_e("too small", FindFirstVolumeW(w, 5) != INVALID_HANDLE_VALUE);
}
T(FindNextVolumeW) {
    GetVolumeNameForVolumeMountPointW(L"C:\\", w2, 600);
    HANDLE h = FindFirstVolumeW(w, 600);
    int found = !wcscmp(w, w2), good = 1;
    while (FindNextVolumeW(h, w, 600)) found += !wcscmp(w, w2), good &= is_volume(w);
    say("error %lu, C: is there %d, all right %d", GetLastError(), found, good);
    FindVolumeClose(h);
}
T(FindVolumeClose) {
    HANDLE h = FindFirstVolumeW(w, 600);
    say_e("open", FindVolumeClose(h));
}
T(DeviceIoControl) {
    static __declspec(align(8)) char b[2000];
    DWORD n = 0;
    HANDLE h = CreateFileA("\\\\.\\C:", 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    say("%d", h != INVALID_HANDLE_VALUE);
    STORAGE_DEVICE_NUMBER *d = (void *)b;
    say("%d", DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, b, sizeof b, &n, NULL));
    say("%lu bytes, type %lu", n, d->DeviceType);
    say("%d", DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, b, sizeof b, &n, NULL));
    say("%lu bytes, %lu", n, *(DWORD *)b);
    STORAGE_PROPERTY_QUERY q = {StorageDeviceProperty, PropertyStandardQuery};
    say("%d", DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, b, sizeof b, &n, NULL));
    say("%d", n > sizeof(STORAGE_DEVICE_DESCRIPTOR));
    q.PropertyId = StorageDeviceSeekPenaltyProperty;
    say("%d", DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, b, sizeof b, &n, NULL));
    say("%lu", n);
    say_e("no right to read", DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, b, sizeof b, &n, NULL));
    say_e("unknown", DeviceIoControl(h, 0x12345678, NULL, 0, b, sizeof b, &n, NULL));
    CloseHandle(h);
    drop("a.txt");
    h = open("a.txt", CREATE_ALWAYS);
    say_e("sparse", DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL));
    say("%lx", GetFileAttributesA("a.txt") & ~0x2000);
    LARGE_INTEGER to = {1 << 20};
    SetFilePointerEx(h, to, NULL, FILE_BEGIN);
    SetEndOfFile(h);
    FILE_ZERO_DATA_INFORMATION z = {{0}, {1 << 19}};
    say_e("zeros", DeviceIoControl(h, FSCTL_SET_ZERO_DATA, &z, sizeof z, NULL, 0, &n, NULL));
    FILE_ALLOCATED_RANGE_BUFFER r = {{0}, {1 << 20}}, out[4];
    say_e("used parts", DeviceIoControl(h, FSCTL_QUERY_ALLOCATED_RANGES, &r, sizeof r, out, sizeof out, &n, NULL));
    say("%lu", n);
    USHORT packed = 9;
    say("%d", DeviceIoControl(h, FSCTL_GET_COMPRESSION, NULL, 0, &packed, 2, &n, NULL));
    say("%d %lu", packed, n);
    say_e("not a link", DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, b, sizeof b, &n, NULL));
    say_e("not a disk", DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, b, sizeof b, &n, NULL));
    CloseHandle(h);
    drop("a.txt");
    say_e("none", DeviceIoControl(NULL, FSCTL_GET_COMPRESSION, NULL, 0, b, sizeof b, &n, NULL));
}

static HANDLE no_port(void) {
    return CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
}
T(GetCommState) {
    DCB d = {sizeof d};
    HANDLE h = no_port();
    say_e("NUL", GetCommState(h, &d));
    CloseHandle(h);
    h = open("a.txt", CREATE_ALWAYS);
    say_e("file", GetCommState(h, &d));
    CloseHandle(h);
    drop("a.txt");
    say_e("none", GetCommState(INVALID_HANDLE_VALUE, &d));
    say_e("no such port", CreateFileA("\\\\.\\COM213", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE);
}
T(SetCommState) {
    DCB d = {sizeof d};
    d.BaudRate = 9600;
    d.ByteSize = 8;
    HANDLE h = no_port();
    say_e("NUL", SetCommState(h, &d));
    CloseHandle(h);
    say_e("none", SetCommState(NULL, &d));
}
T(PurgeComm) {
    HANDLE h = no_port();
    say_e("NUL", PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR));
    CloseHandle(h);
    say_e("none", PurgeComm(NULL, PURGE_RXCLEAR));
}
T(GetCommModemStatus) {
    DWORD s;
    HANDLE h = no_port();
    say_e("NUL", GetCommModemStatus(h, &s));
    CloseHandle(h);
    say_e("none", GetCommModemStatus(NULL, &s));
}
T(EscapeCommFunction) {
    HANDLE h = no_port();
    say_e("NUL", EscapeCommFunction(h, SETDTR));
    say_e("wrong function", EscapeCommFunction(h, 77));
    CloseHandle(h);
    say_e("none", EscapeCommFunction(NULL, CLRRTS));
}
