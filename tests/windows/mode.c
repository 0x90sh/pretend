// libs: ntdll
#include <windows.h>
#include <stdio.h>
#include <winternl.h>
NTSTATUS NTAPI NtQueryInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, FILE_INFORMATION_CLASS);
NTSTATUS NTAPI NtSetInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, ULONG);

int main(void) {
    DWORD opens[] = {0, FILE_FLAG_OVERLAPPED, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_SEQUENTIAL_SCAN};
    for (int o = 0; o < 4; o++) {
        HANDLE h = CreateFileA("mode.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, opens[o] | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        IO_STATUS_BLOCK io;
        ULONG m = 0;
        NtQueryInformationFile(h, &io, &m, 4, 16);
        printf("open %lx: %lx\n", opens[o], m);
        ULONG start = m;
        ULONG set[] = {0, 2, 4, 6, 8, 0x10, 0x20, 0x30, 0x24, 0x14, 0x22, 0x28, 0x1000, 0x40, 0x800, 0x2c, 0x26, 0x100000};
        for (int i = 0; i < 18; i++) {
            NTSTATUS s = NtSetInformationFile(h, &io, &set[i], 4, 16);
            m = 0;
            NtQueryInformationFile(h, &io, &m, 4, 16);
            printf(" %lx:%lx>%lx", set[i], s, m);
            NtSetInformationFile(h, &io, &start, 4, 16);
        }
        printf("\n");
        ULONG v = 4;
        printf("short %lx\n", NtSetInformationFile(h, &io, &v, 3, 16));
        CloseHandle(h);
    }
}
