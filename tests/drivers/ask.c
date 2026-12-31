/* User-mode client of hello.sys: opens its device and sends requests. */
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>

#define TURN CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

int main(void)
{
    HANDLE h = CreateFileW(L"\\\\.\\PdHello", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    char in[] = "abc", out[16] = { 0 };
    DWORD n = 0;
    BOOL ok;

    printf("open %d error %lu\n", h != INVALID_HANDLE_VALUE, h == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    if (h == INVALID_HANDLE_VALUE)
        return 1;
    ok = DeviceIoControl(h, TURN, in, 3, out, sizeof(out), &n, NULL);
    printf("turn %d, %lu bytes %02x %02x %02x\n", ok, n, (unsigned char)out[0], (unsigned char)out[1], (unsigned char)out[2]);
    ok = DeviceIoControl(h, TURN, in, 3, out, 2, &n, NULL);
    printf("too small %d error %lu\n", ok, GetLastError());
    ok = DeviceIoControl(h, 0x222000, in, 3, out, sizeof(out), &n, NULL);
    printf("unknown %d error %lu\n", ok, GetLastError());
    ok = ReadFile(h, out, 1, &n, NULL);
    printf("read %d error %lu\n", ok, GetLastError());
    printf("close %d\n", CloseHandle(h));
    h = CreateFileW(L"\\\\.\\PdNobody", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    printf("nobody %d error %lu\n", h != INVALID_HANDLE_VALUE, GetLastError());
    return 0;
}
