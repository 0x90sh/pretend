// NtQueryObject with a buffer that is too small: files answer differently from all other objects
// when only the name does not fit.
// libs: ntdll advapi32
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
NTSTATUS NTAPI NtQueryObject(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
static void look(const char *what, HANDLE h) {
    BYTE b[1200];
    ULONG full = 0, n, head = sizeof(UNICODE_STRING);
    LONG r = NtQueryObject(h, 1, b, sizeof b, &full);
    UNICODE_STRING *name = (UNICODE_STRING *)b;
    printf("%s: %lx, length %d, room %d more\n ", what, r, full - head - name->Length, name->MaximumLength - name->Length);
    if (!strcmp(what, "key")) printf(" %.17ls", name->Buffer);
    ULONG sizes[] = {0, 1, head - 1, head, head + 1, head + 8, full - 1, full};
    for (int i = 0; i < 8; i++) {
        n = 77;
        r = NtQueryObject(h, 1, b, sizes[i], &n);
        printf(" %lx %d", r, n == full);
    }
    printf("\n");
}
int main(void) {
    look("file", CreateFileA("C:\\Windows\\notepad.exe", GENERIC_READ, 7, 0, OPEN_EXISTING, 0, 0));
    look("folder", CreateFileA("C:\\Windows", GENERIC_READ, 7, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0));
    look("device", CreateFileA("NUL", GENERIC_READ, 7, 0, OPEN_EXISTING, 0, 0));
    look("event", CreateEventA(0, 0, 0, "Local\\pd-short-name"));
    HKEY k = 0;
    RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft", 0, KEY_READ, &k);
    look("key", k);
    return 0;
}
