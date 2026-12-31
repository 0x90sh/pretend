#include "api.h"
#include <appmodel.h>

T(PrefetchVirtualMemory) {
    BYTE *p = VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WIN32_MEMORY_RANGE_ENTRY r[2] = {{p, 0x2000}, {GetModuleHandleA(NULL), 0x1000}};
    p[5] = 7;
    BOOL ok = PrefetchVirtualMemory(GetCurrentProcess(), 2, r, 0);
    say("%d, still %d", ok, p[5]);
    say_e("nothing", PrefetchVirtualMemory(GetCurrentProcess(), 0, r, 0));
    say_e("a flag", PrefetchVirtualMemory(GetCurrentProcess(), 1, r, 1));
    say_e("no list", PrefetchVirtualMemory(GetCurrentProcess(), 1, NULL, 0));
    say_e("no process", PrefetchVirtualMemory(NULL, 1, r, 0));
    r[0].NumberOfBytes = 0;
    say_e("no bytes", PrefetchVirtualMemory(GetCurrentProcess(), 1, r, 0));
    VirtualFree(p, 0, MEM_RELEASE);
}
T(VirtualUnlock) {
    BYTE *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE, PAGE_READWRITE);
    VirtualAlloc(p, 0x2000, MEM_COMMIT, PAGE_READWRITE);
    say_e("not locked", VirtualUnlock(p, 0x1000));
    say_e("lock", VirtualLock(p, 0x2000));
    say_e("one page", VirtualUnlock(p + 10, 1));
    say_e("both", VirtualUnlock(p, 0x2000));
    say_e("the other one", VirtualUnlock(p + 0x1000, 0x1000));
    say_e("only reserved", VirtualUnlock(p + 0x2000, 0x1000));
    say_e("no bytes", VirtualUnlock(p, 0));
    VirtualFree(p, 0, MEM_RELEASE);
    say_e("nowhere", VirtualUnlock(NULL, 0x1000));
}
T(LocalLock) {
    HLOCAL h = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 100);
    char *p = LocalLock(h);
    say("%d, another address %d, locks %u", p != NULL, (HLOCAL)p != h, LocalFlags(h) & LMEM_LOCKCOUNT);
    strcpy(p, "text");
    BOOL same = LocalLock(h) == p;
    say("twice the same %d, locks %u", same, LocalFlags(h) & LMEM_LOCKCOUNT);
    say("handle of it %d", LocalHandle(p) == h);
    LocalUnlock(h), LocalUnlock(h);
    say("locks %u", LocalFlags(h) & LMEM_LOCKCOUNT);
    say("still there %s", (char *)LocalLock(h));
    LocalUnlock(h);
    LocalFree(h);
    h = LocalAlloc(LMEM_FIXED, 10);
    same = LocalLock(h) == h;
    say("fixed: itself %d, locks %u", same, LocalFlags(h) & LMEM_LOCKCOUNT);
    LocalFree(h);
    h = LocalAlloc(LMEM_MOVEABLE, 0);
    say_e("thrown away", LocalLock(h));
    LocalFree(h);
    say_e("NULL", LocalLock(NULL));
}
static WORD machine_of(const char *path) {
    IMAGE_DOS_HEADER d = {0};
    IMAGE_NT_HEADERS32 h = {0};
    DWORD n;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, &d, sizeof d, &n, NULL);
    SetFilePointer(f, d.e_lfanew, NULL, FILE_BEGIN);
    ReadFile(f, &h, sizeof h, &n, NULL);
    CloseHandle(f);
    return h.FileHeader.Machine;
}
T(Wow64RevertWow64FsRedirection) {
    char path[MAX_PATH];
    PVOID old = (PVOID)0x55;
    GetSystemDirectoryA(path, MAX_PATH);
    strcat(path, "\\kernel32.dll");
    say("kernel32 there is for %x", machine_of(path));
    say_e("off", Wow64DisableWow64FsRedirection(&old));
    say("before %d, now for %x", (int)(INT_PTR)old, machine_of(path));
    say_e("on again", Wow64RevertWow64FsRedirection(old));
    say("for %x", machine_of(path));
    say_e("a second time", Wow64RevertWow64FsRedirection(NULL));
}
T(GetPackagePathByFullName) {
    WCHAR w[MAX_PATH] = L"-";
    UINT32 n = MAX_PATH;
    LONG r = GetPackagePathByFullName(L"Pd.Nothing_1.0.0.0_x64__8wekyb3d8bbwe", &n, w);
    say("not there: %ld %u", r, n);
    n = 0;
    r = GetPackagePathByFullName(L"Pd.Nothing_1.0.0.0_x64__8wekyb3d8bbwe", &n, NULL);
    say("how long: %ld %u", r, n);
    n = MAX_PATH;
    say("not a name: %ld", GetPackagePathByFullName(L"hello world", &n, w));
    say("NULL: %ld", GetPackagePathByFullName(NULL, &n, w));
    say("no size: %ld", GetPackagePathByFullName(L"Pd.Nothing_1.0.0.0_x64__8wekyb3d8bbwe", NULL, w));
}
T(RemoveDllDirectory) {
    WCHAR me[MAX_PATH], dir[MAX_PATH], file[MAX_PATH + 20];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    GetFullPathNameW(L"pd-libs", MAX_PATH, dir, NULL);
    CreateDirectoryW(dir, NULL);
    swprintf(file, _countof(file), L"%s\\pd-own.dll", dir);
    CopyFileW(me, file, FALSE);
    HMODULE m = NULL;
    say_e("before", m = LoadLibraryExW(L"pd-own.dll", NULL, LOAD_LIBRARY_SEARCH_USER_DIRS));
    DLL_DIRECTORY_COOKIE c = AddDllDirectory(dir);
    say("added %d", c != NULL);
    say_e("with it", m = LoadLibraryExW(L"pd-own.dll", NULL, LOAD_LIBRARY_SEARCH_USER_DIRS));
    if (m) FreeLibrary(m);
    say_e("removed", RemoveDllDirectory(c));
    say_e("after", m = LoadLibraryExW(L"pd-own.dll", NULL, LOAD_LIBRARY_SEARCH_USER_DIRS));
    say_e("a short name", AddDllDirectory(L"pd-libs"));
    DeleteFileW(file), RemoveDirectoryW(dir);
}
T(GetSystemWindowsDirectoryA) {
    char a[MAX_PATH], b[MAX_PATH];
    UINT n = GetSystemWindowsDirectoryA(a, MAX_PATH);
    GetWindowsDirectoryA(b, MAX_PATH);
    say("%d, as the other one %d", n == strlen(a) && n > 3, !strcmp(a, b));
    say("how long %d", GetSystemWindowsDirectoryA(NULL, 0) == n + 1);
    b[0] = '-';
    BOOL more = GetSystemWindowsDirectoryA(b, n) == n + 1;
    say("too small %d %c", more, b[0]);
    say("just enough %d", GetSystemWindowsDirectoryA(b, n + 1) == n);
}
#ifdef _WIN64
#include <setjmp.h>
static volatile int came;
static void __declspec(noinline) there(int with) {
    say("in another function, given %d", with);
    ExitThread(5);
}
static DWORD WINAPI jumps(void *p) {
    CONTEXT c;
    RtlCaptureContext(&c);
    // a function is entered with RSP 8 off a multiple of 16
    c.Rsp = (c.Rsp - 0x200 & ~15ull) - 8;
    c.Rip = (DWORD64)there, c.Rcx = 42;
    RtlRestoreContext(&c, NULL);
    return 1;
}
static __declspec(align(16)) jmp_buf place;
#endif
T(RtlRestoreContext) {
    say("there %d", GetProcAddress(GetModuleHandleA("kernel32"), "RtlRestoreContext") != NULL);
#ifdef _WIN64
    CONTEXT c;
    came = 0;
    RtlCaptureContext(&c);
    if (came++ < 3) RtlRestoreContext(&c, NULL);
    say("came by %d times", came);
    HANDLE t = CreateThread(NULL, 0, jumps, NULL, 0, NULL);
    DWORD code = 99;
    WaitForSingleObject(t, 5000);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    say("the thread ended with %lu", code);
    came = 0;
    if (!setjmp(place)) {
        EXCEPTION_RECORD r = {STATUS_LONGJUMP, 0, NULL, NULL, 1, {(ULONG_PTR)place}};
        RtlCaptureContext(&c);
        if (came++) say("came by too often");
        else c.Rax = 7, RtlRestoreContext(&c, &r);
    } else say("back at the mark, %d", came);
#endif
}
