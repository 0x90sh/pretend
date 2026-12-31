#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <windows.h>

#pragma section(".shr", read, write, shared)
__declspec(allocate(".shr")) __declspec(dllexport) volatile LONG common[4] = {1, 2, 3, 4};
#pragma section(".shro", read, shared)
__declspec(allocate(".shro")) __declspec(dllexport) extern const volatile LONG fixed_[2] = {7, 8};
#pragma bss_seg(".shz")
__declspec(dllexport) volatile LONG zeros[3000];
#pragma bss_seg()
#pragma comment(linker, "/SECTION:.shz,RWS")
__declspec(dllexport) volatile LONG own[4] = {5, 6, 7, 8};

static char me[MAX_PATH];

static void part(const char *name, const volatile void *at) {
    MEMORY_BASIC_INFORMATION b;
    VirtualQuery((void *)at, &b, sizeof b);
    printf("%s: allocated %#lx now %#lx state %#lx type %#lx", name, b.AllocationProtect, b.Protect, b.State, b.Type);
    if (strcmp(name, ".data")) printf(" size %#zx", b.RegionSize);
    puts("");
}
static HANDLE start(const char *exe, const char *what) {
    char line[600];
    sprintf(line, "\"%s\" %s", exe, what);
    STARTUPINFOA s = {sizeof s};
    PROCESS_INFORMATION p = {0};
    fflush(stdout);
    if (!CreateProcessA(exe, line, NULL, NULL, TRUE, 0, NULL, NULL, &s, &p)) {
        printf("no process: %lu\n", GetLastError());
        return NULL;
    }
    CloseHandle(p.hThread);
    return p.hProcess;
}
static DWORD end(HANDLE p) {
    DWORD code = 99;
    WaitForSingleObject(p, INFINITE);
    GetExitCodeProcess(p, &code);
    CloseHandle(p);
    return code;
}
static void show(const char *who) {
    printf("%s: common %ld %ld, fixed %ld, zeros %ld %ld, own %ld\n", who, common[0], common[1], fixed_[0], zeros[0], zeros[2999], own[0]);
    fflush(stdout);
}
static void protect(const char *name, volatile void *at, DWORD to) {
    DWORD old = 0;
    BOOL r = VirtualProtect((void *)at, 4, to, &old);
    printf("%s to %#lx: %d, was %#lx\n", name, to, r, old);
    part(name, at);
}

static int child(int n, char **a) {
    if (!strcmp(a[1], "look")) {
        show("child");
        common[1] = 200;
        zeros[2999] = 300;
        own[0] = 9;
        return 1;
    }
    if (!strcmp(a[1], "count")) {
        for (int i = 0; i < 20000; i++) InterlockedIncrement(&common[2]);
        return 2;
    }
    if (!strcmp(a[1], "wait")) {
        HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "pd-together-ready"), go = OpenEventA(SYNCHRONIZE, FALSE, "pd-together-go");
        common[0] = 500;
        SetEvent(ready);
        WaitForSingleObject(go, INFINITE);
        show("waited");
        return 3;
    }
    return 0;
}

int main(int n, char **a) {
    if (n > 1) return child(n, a);
    GetModuleFileNameA(NULL, me, sizeof me);
    part(".shr", common);
    part(".shro", fixed_);
    part(".shz", zeros);
    part(".data", own);

    show("first");
    common[0] = 100;
    zeros[0] = 7;
    own[0] = 55;
    printf("child ended with %lu\n", end(start(me, "look")));
    show("after the child");

    HANDLE h[3];
    for (int i = 0; i < 3; i++) h[i] = start(me, "count");
    for (int i = 0; i < 3; i++) printf("counted %lu\n", end(h[i]));
    printf("together %ld\n", common[2]);

    CopyFileA(me, "twin.exe", FALSE);
    end(start("twin.exe", "look"));
    show("after the twin");
    end(start("twin.exe", "look"));

    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "pd-together-ready"), go = CreateEventA(NULL, TRUE, FALSE, "pd-together-go");
    HANDLE w = start("twin.exe", "wait");
    WaitForSingleObject(ready, INFINITE);
    end(start("twin.exe", "look"));
    HMODULE l = LoadLibraryA("twin.exe");
    volatile LONG *there = (void *)GetProcAddress(l, "common"), *data = (void *)GetProcAddress(l, "own");
    printf("library: common %ld %ld, own %ld\n", there[0], there[1], data[0]);
    there[0] = 600;
    HMODULE v = LoadLibraryExA("twin.exe", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    volatile LONG *again = (void *)(((ULONG_PTR)v & ~(ULONG_PTR)3) + ((ULONG_PTR)there - (ULONG_PTR)l));
    printf("view %d: common %ld\n", again != there, again[0]);
    if (again != there) part("view", again);
    FreeLibrary(v);
    SIZE_T done;
    LONG x = 700;
    if (!WriteProcessMemory(w, (void *)(there + 1), &x, 4, &done)) there[1] = x;
    printf("seen %ld\n", there[1]);
    SetEvent(go);
    end(w);
    printf("library: common %ld\n", there[0]);
    FreeLibrary(l);
    l = LoadLibraryA("twin.exe");
    there = (void *)GetProcAddress(l, "common");
    printf("loaded again: common %ld %ld\n", there[0], there[1]);
    there[0] = 800;
    end(start("twin.exe", "look"));
    FreeLibrary(l);
    HANDLE f = CreateFileA("twin.exe", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE s = CreateFileMappingA(f, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    l = LoadLibraryA("twin.exe");
    there = (void *)GetProcAddress(l, "common");
    there[0] = 900;
    FreeLibrary(l);
    end(start("twin.exe", "look"));
    CloseHandle(s);
    end(start("twin.exe", "look"));
    CloseHandle(f);

    protect(".shr", common, PAGE_READONLY);
    protect(".shr", common, PAGE_READWRITE);
    protect(".shr", common, PAGE_WRITECOPY);
    common[3] = 40;
    part(".shr", common);
    protect(".shr", common, PAGE_READWRITE);
    protect(".shro", fixed_, PAGE_READWRITE);
    *(volatile LONG *)&fixed_[0] = 70;
    part(".shro", fixed_);
    protect(".data", own, PAGE_READWRITE);
    end(start(me, "look"));
    protect(".shz", zeros, PAGE_EXECUTE_READWRITE);
    DeleteFileA("twin.exe");
    return 0;
}
