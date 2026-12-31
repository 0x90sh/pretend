#define WIN32_LEAN_AND_MEAN
#include "api.h"

typedef LONG(NTAPI *Ask)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG(NTAPI *Set)(HANDLE, ULONG, void *, ULONG);
typedef LONG(NTAPI *System)(ULONG, void *, ULONG, ULONG *);
typedef LONG(NTAPI *Close)(HANDLE);
#define NT(type, name) type name = (type)GetProcAddress(GetModuleHandleA("ntdll"), #name)
#define ME GetCurrentProcess()

static __declspec(align(16)) DWORD room[0x8000];

T(NtQueryInformationProcess) {
    NT(Ask, NtQueryInformationProcess);
    ULONG n = 0, count = 0;
    NtQueryInformationProcess(ME, 20, &count, 4, NULL);
    say("%lx", NtQueryInformationProcess(ME, 58, room, 4096, &n));
    say("%d", n == count * 4);
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    NtQueryInformationProcess(ME, 58, room, 4096, &n);
    int found = 0;
    for (ULONG i = 0; i < n / 4; i++) found |= room[i] == (DWORD)(ULONG_PTR)e;
    say("%d", found);
    STARTUPINFOW s;
    GetStartupInfoW(&s);
    say("%lx", NtQueryInformationProcess(ME, 50, room, 4096, &n));
    size_t len = wcslen(s.lpTitle) * 2;
    say("%d %d", ((WORD *)room)[2] == len, !memcmp((char *)room + 6, s.lpTitle, len));
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    HANDLE self = CreateFileA(path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE of[] = {self, e, NULL, ME};
    for (int i = 0; i < 4; i++) {
        *(HANDLE *)room = of[i];
        say("%d: %lx", i, NtQueryInformationProcess(ME, 44, room, sizeof(HANDLE), &n));
    }
    for (DWORD i = 0; i < 20; i++) {
        room[0] = i, room[1] = 0xcccccccc;
        LONG r = NtQueryInformationProcess(ME, 52, room, 8, &n);
        if (i != 1 && i != 7 && i != 15) say("%lu: %lx %lx", i, r, room[1]);
    }
    CloseHandle(self), CloseHandle(e);
}

typedef struct {
    HANDLE handle, process, thread;
    ULONG type;
    void *stack[16];
} Entry;
static void traced(const char *what, HANDLE only, HANDLE mine, ULONG size) {
    NT(Ask, NtQueryInformationProcess);
    struct { HANDLE handle; ULONG count; Entry e[1]; } *l = (void *)room;
    ULONG n = 0;
    memset(room, 0, 4096);
    l->handle = only;
    LONG r = NtQueryInformationProcess(ME, 32, room, size, &n);
    ULONG shown = !n ? 0 : (n - FIELD_OFFSET(struct { HANDLE handle; ULONG count; Entry e[1]; }, e)) / sizeof(Entry);
    say("%s: %lx, %lu of %lu", what, r, shown, l->count);
    for (ULONG i = 0; i < shown; i++)
        say("  %lu %d %d %d", l->e[i].type, l->e[i].handle == mine, (ULONG_PTR)l->e[i].process == GetCurrentProcessId(), (ULONG_PTR)l->e[i].thread == GetCurrentThreadId());
}
static void wrong(const char *when, HANDLE h) {
    NT(Close, NtClose);
    LONG r = 0, code = 0;
    __try { r = NtClose(h); } __except (code = GetExceptionCode(), 1) {}
    say("%s: closed %lx, raised %lx", when, r, code);
    code = r = 0;
    __try { r = SetEvent(h); } __except (code = GetExceptionCode(), 1) {}
    say("%s: used %lx, raised %lx", when, r, code);
}
T(NtSetInformationProcess) {
    NT(Set, NtSetInformationProcess);
    DWORD none[4] = {0};
    HANDLE bad = (HANDLE)0x5550;
    traced("before", NULL, NULL, sizeof room);
    wrong("before", bad);
    for (ULONG i = 1; i <= 16; i *= 2) say("%lu: %lx", i, NtSetInformationProcess(ME, 32, none, i));
    traced("on", NULL, NULL, sizeof room);
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL), d;
    DuplicateHandle(ME, e, ME, &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CloseHandle(d);
    wrong("on", bad);
    wrong("on, no handle", NULL);
    traced("all", NULL, e, sizeof room);
    traced("one", e, e, sizeof room);
    traced("little room", NULL, e, 2 * sizeof(void *) + 2 * sizeof(Entry));
    say("off: %lx", NtSetInformationProcess(ME, 32, NULL, 0));
    wrong("off", bad);
    traced("off", NULL, NULL, sizeof room);
    CloseHandle(e);
}

T(NtQuerySystemInformation) {
    NT(System, NtQuerySystemInformation);
    static const ULONG kinds[] = {16, 64};
    for (int i = 0; i < 2; i++) {
        memset(room, 0, 4096);
        ULONG n = 0;
        LONG r = NtQuerySystemInformation(kinds[i], room, 0x100, &n);
        say("%lu: %lx, more %d, count %d, first %d", kinds[i], r, n > 0x100, room[0] > 20, room[4] != 0);
    }
    static const DWORD asks[][4] = {{0}, {'ACPI', 1, 'XXXX', 64}, {'ACPI', 2}, {'RSMB', 2}, {'ACPI', 0}, {'RSMB', 1}, {'RSMB', 0}};
    for (int i = 0; i < 7; i++) {
        ULONG n = 1;
        memcpy(room, asks[i], 16);
        LONG r = NtQuerySystemInformation(76, room, 16, &n);
        say("%d: %lx %s", i, r, n == 0 ? "0" : n == 16 ? "16" : n == 1 ? "nothing" : "more");
    }
}
