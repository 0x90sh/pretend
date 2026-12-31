#include "api.h"
#include <psapi.h>
#include <tlhelp32.h>

static char here[MAX_PATH];

T(GetProcAddress) {
    HMODULE k = GetModuleHandleA("kernel32.dll"), n = GetModuleHandleA("ntdll.dll");
    say("%d", GetProcAddress(k, "GetTickCount") != NULL);
    say("forwarded %d", GetProcAddress(k, "HeapAlloc") == GetProcAddress(n, "RtlAllocateHeap"));
    say_e("unknown name", GetProcAddress(k, "NoSuchThing"));
    say_e("other case", GetProcAddress(k, "gettickcount"));
    say_e("empty name", GetProcAddress(k, ""));
    say_e("number too big", GetProcAddress(k, (LPCSTR)0xffff));
    say_e("number 0", GetProcAddress(k, (LPCSTR)0));
    say_e("this program", GetProcAddress(NULL, "GetTickCount"));
    say_e("no module there", GetProcAddress((HMODULE)here, "GetTickCount"));
    HMODULE s = LoadLibraryA("ws2_32.dll");
    say("by number %d", GetProcAddress(s, (LPCSTR)115) == GetProcAddress(s, "WSAStartup"));
    FreeLibrary(s);
    HMODULE set = GetModuleHandleA("api-ms-win-core-synch-l1-2-0.dll");
    say("api set %d %d", set != NULL, set && GetProcAddress(set, "InitializeConditionVariable") != NULL);
    int (WINAPI *f)(int, int, int) = (void *)GetProcAddress(k, "MulDiv");
    say("called %d", f(6, 7, 2));
}
T(GetModuleHandleW) {
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    say("%d %d", k == GetModuleHandleW(L"KERNEL32"), k == GetModuleHandleW(L"Kernel32.DLL"));
    say("me %d", *(WORD *)GetModuleHandleW(NULL) == IMAGE_DOS_SIGNATURE);
    say_e("not loaded", GetModuleHandleW(L"winmm.dll"));
    say_e("empty", GetModuleHandleW(L""));
    say_e("dot at the end", GetModuleHandleW(L"kernel32."));
    WCHAR p[MAX_PATH];
    GetSystemDirectoryW(p, MAX_PATH);
    wcscat(p, L"\\kernel32.dll");
    say("with path %d", GetModuleHandleW(p) == k);
    say_e("wrong path", GetModuleHandleW(L"C:\\nowhere\\kernel32.dll"));
}
T(GetModuleHandleA) {
    HMODULE k = GetModuleHandleA("kernel32.dll");
    say("%d %d", k != NULL, k == GetModuleHandleW(L"kernel32.dll"));
    say("me %d", GetModuleHandleA(NULL) == GetModuleHandleW(NULL));
    say_e("not loaded", GetModuleHandleA("nosuch.dll"));
    say_e("empty", GetModuleHandleA(""));
    say("ntdll %d", GetModuleHandleA("NTDLL") != NULL);
}
T(LoadLibraryW) {
    say("before %d", GetModuleHandleW(L"winmm.dll") != NULL);
    HMODULE m = LoadLibraryW(L"winmm.dll"), again = LoadLibraryW(L"WINMM");
    say("%d same %d there %d", m != NULL, m == again, GetModuleHandleW(L"winmm.dll") == m);
    say("%d", FreeLibrary(m));
    say("there %d", GetModuleHandleW(L"winmm.dll") != NULL);
    say("%d", FreeLibrary(m));
    say("there %d", GetModuleHandleW(L"winmm.dll") != NULL);
    say_e("unknown", LoadLibraryW(L"nosuch.dll"));
    say_e("unknown path", LoadLibraryW(L"C:\\nowhere\\nosuch.dll"));
    say_e("empty", LoadLibraryW(L""));
    say_e("NULL", LoadLibraryW(NULL));
    HANDLE f = CreateFileW(L"text.dll", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(f, "this is not a program, only some text that is long enough to hold a header", 74, &n, NULL);
    CloseHandle(f);
    say_e("not a library", LoadLibraryW(L"text.dll"));
    DeleteFileW(L"text.dll");
}
T(LoadLibraryA) {
    HMODULE m = LoadLibraryA("version.dll");
    say("%d %d", m != NULL, m == GetModuleHandleA("version"));
    say("%d", FreeLibrary(m));
    say_e("unknown", LoadLibraryA("nosuch.dll"));
    say_e("empty", LoadLibraryA(""));
    say_e("NULL", LoadLibraryA(NULL));
    m = LoadLibraryA("kernel32");
    say("%d", m == GetModuleHandleA("kernel32"));
    FreeLibrary(m);
}
T(LoadLibraryExW) {
    HMODULE m = LoadLibraryExW(L"winmm.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    say("system32 %d", m != NULL);
    FreeLibrary(m);
    m = LoadLibraryExW(L"winmm.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    say("as data: low bits %d listed %d functions %d", (int)((ULONG_PTR)m & 3), GetModuleHandleW(L"winmm.dll") != NULL, GetProcAddress(m, "timeGetTime") != NULL);
    say("freed %d", FreeLibrary(m));
    m = LoadLibraryExW(L"winmm.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    say("as image: low bits %d", (int)((ULONG_PTR)m & 3));
    say("freed %d", FreeLibrary(m));
    m = LoadLibraryExW(L"winmm.dll", NULL, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE);
    say("alone: %d", (int)((ULONG_PTR)m & 3));
    FreeLibrary(m);
    m = LoadLibraryExW(L"winmm.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    say("unresolved %d listed %d", m != NULL, GetModuleHandleW(L"winmm.dll") == m);
    FreeLibrary(m);
    say_e("not in system32", LoadLibraryExW(L"nosuch.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32));
    say_e("data not there", LoadLibraryExW(L"nosuch.dll", NULL, LOAD_LIBRARY_AS_DATAFILE));
    say_e("reserved", LoadLibraryExW(L"winmm.dll", (HANDLE)1, 0));
    say_e("wrong flags", LoadLibraryExW(L"winmm.dll", NULL, 0x80000000));
    say_e("folder of a short name", LoadLibraryExW(L"winmm.dll", NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR));
    m = LoadLibraryExW(L"api-ms-win-core-synch-l1-2-0", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    say("api set %d", m != NULL);
}
T(LoadLibraryExA) {
    HMODULE m = LoadLibraryExA("winmm.dll", NULL, 0);
    say("%d %d", m != NULL, m == GetModuleHandleA("winmm.dll"));
    FreeLibrary(m);
    say("gone %d", GetModuleHandleA("winmm.dll") == NULL);
    char p[MAX_PATH];
    GetSystemDirectoryA(p, MAX_PATH);
    strcat(p, "\\winmm.dll");
    m = LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    say("with path %d", m != NULL);
    FreeLibrary(m);
    say_e("unknown", LoadLibraryExA("nosuch.dll", NULL, 0));
}
T(FreeLibrary) {
    HMODULE m = LoadLibraryA("winmm.dll");
    say("%d", FreeLibrary(m));
    say_e("again", FreeLibrary(m));
    say_e("NULL", FreeLibrary(NULL));
    say_e("not a module", FreeLibrary((HMODULE)0x12340000));
    say("this program %d", FreeLibrary(GetModuleHandleA(NULL)));
    say("still there %d", GetModuleHandleA(NULL) != NULL);
}
T(GetModuleHandleExW) {
    HMODULE m = NULL, k = GetModuleHandleW(L"kernel32.dll");
    BOOL ok = GetModuleHandleExW(0, L"kernel32.dll", &m);
    say("%d %d", ok, m == k);
    ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &m);
    say("%d %d", ok, m == GetModuleHandleW(NULL));
    m = NULL;
    ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)here, &m);
    say("by address %d %d", ok, m == GetModuleHandleW(NULL));
    m = (HMODULE)1;
    say_e("not loaded", GetModuleHandleExW(0, L"nosuch.dll", &m));
    say("set to %d", (int)(INT_PTR)m);
    m = (HMODULE)1;
    say_e("wrong address", GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)16, &m));
    say("set to %d", (int)(INT_PTR)m);
    say_e("both flags", GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, L"kernel32.dll", &m));
    say_e("unknown flag", GetModuleHandleExW(0x100, L"kernel32.dll", &m));
    say_e("nowhere to put it", GetModuleHandleExW(0, L"kernel32.dll", NULL));
    HMODULE w = LoadLibraryW(L"cryptbase.dll");
    say("pinned %d", GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"cryptbase.dll", &m));
    FreeLibrary(w), FreeLibrary(w), FreeLibrary(w);
    say("stays %d", GetModuleHandleW(L"cryptbase.dll") == w);
}
T(GetModuleHandleExA) {
    HMODULE m = NULL;
    BOOL ok = GetModuleHandleExA(0, "ntdll.dll", &m);
    say("%d %d", ok, m == GetModuleHandleA("ntdll"));
    LPCSTR inside = (LPCSTR)GetProcAddress(m, "NtClose");
    m = NULL;
    ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, inside, &m);
    say("by address %d %d", ok, m == GetModuleHandleA("ntdll"));
    say_e("not loaded", GetModuleHandleExA(0, "nosuch.dll", &m));
    say("%d", m == NULL);
}
T(DisableThreadLibraryCalls) {
    HMODULE m = LoadLibraryA("version.dll");
    say("%d", DisableThreadLibraryCalls(m));
    say_e("this program", DisableThreadLibraryCalls(GetModuleHandleA(NULL)));
    say_e("not a module", DisableThreadLibraryCalls((HMODULE)0x12340000));
    FreeLibrary(m);
}
static DWORD WINAPI leaves(void *m) {
    FreeLibraryAndExitThread(m, 42);
}
T(FreeLibraryAndExitThread) {
    HMODULE m = LoadLibraryA("cabinet.dll");
    HANDLE t = CreateThread(NULL, 0, leaves, m, 0, NULL);
    DWORD code = 0;
    say("%lu", WaitForSingleObject(t, 10000));
    GetExitCodeThread(t, &code);
    say("code %lu, module there %d", code, GetModuleHandleA("cabinet.dll") != NULL);
    CloseHandle(t);
}
static HANDLE went;
static BOOL inside;
static void CALLBACK work(PTP_CALLBACK_INSTANCE i, void *m) {
    FreeLibraryWhenCallbackReturns(i, m);
    inside = GetModuleHandleA("cabinet.dll") != NULL;
    SetEventWhenCallbackReturns(i, went);
}
T(FreeLibraryWhenCallbackReturns) {
    HMODULE m = LoadLibraryA("cabinet.dll");
    went = CreateEventA(NULL, TRUE, FALSE, NULL);
    say("%d", TrySubmitThreadpoolCallback(work, m, NULL));
    say("%lu", WaitForSingleObject(went, 10000));
    say("in the callback: there %d", inside);
    for (int i = 0; i < 100 && GetModuleHandleA("cabinet.dll"); i++) Sleep(10);
    say("there %d", GetModuleHandleA("cabinet.dll") != NULL);
}
T(K32EnumProcessModules) {
    HMODULE all[512];
    DWORD need = 0, less = 0;
    say("%d", K32EnumProcessModules(GetCurrentProcess(), all, sizeof all, &need));
    say("first is me %d, more than two %d, whole %d", all[0] == GetModuleHandleA(NULL), need / sizeof(HMODULE) > 2, need % sizeof(HMODULE) == 0);
    int k = 0;
    for (DWORD i = 0; i < need / sizeof(HMODULE); i++) k += all[i] == GetModuleHandleA("kernel32.dll");
    say("kernel32 %d", k);
    BOOL ok = K32EnumProcessModules(GetCurrentProcess(), all, sizeof(HMODULE), &less);
    say("small %d %d", ok, less == need);
    ok = K32EnumProcessModules(GetCurrentProcess(), NULL, 0, &less);
    say("nothing %d %d", ok, less == need);
    say_e("no process", K32EnumProcessModules((HANDLE)0x4444, all, sizeof all, &need));
}
T(K32GetModuleInformation) {
    MODULEINFO i = {0};
    HMODULE me = GetModuleHandleA(NULL);
    IMAGE_NT_HEADERS *h = (void *)((char *)me + ((IMAGE_DOS_HEADER *)me)->e_lfanew);
    say("%d", K32GetModuleInformation(GetCurrentProcess(), me, &i, sizeof i));
    say("%d %d %d", i.lpBaseOfDll == me, i.SizeOfImage == h->OptionalHeader.SizeOfImage, (char *)i.EntryPoint == (char *)me + h->OptionalHeader.AddressOfEntryPoint);
    say_e("too small", K32GetModuleInformation(GetCurrentProcess(), me, &i, sizeof i - 1));
    say_e("not a module", K32GetModuleInformation(GetCurrentProcess(), (HMODULE)0x12340000, &i, sizeof i));
    say_e("NULL", K32GetModuleInformation(GetCurrentProcess(), NULL, &i, sizeof i));
}
T(Module32FirstW) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0);
    MODULEENTRY32W e = {sizeof e};
    say("%d", Module32FirstW(s, &e));
    WCHAR me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    say("me %d path %d name %d process %d size %d", e.hModule == GetModuleHandleW(NULL), !wcscmp(e.szExePath, me), !_wcsicmp(wcsrchr(me, '\\') + 1, e.szModule), e.th32ProcessID == GetCurrentProcessId(), e.modBaseSize > 0x1000);
    say("id %lu, base %d", e.th32ModuleID, e.modBaseAddr == (BYTE *)e.hModule);
    int more = 0, ntdll = 0;
    while (Module32NextW(s, &e)) more++, ntdll += !_wcsicmp(e.szModule, L"ntdll.dll");
    say("more %d ntdll %d error %lu", more > 2, ntdll, GetLastError());
    e.dwSize = 100;
    say_e("wrong size", Module32FirstW(s, &e));
    CloseHandle(s);
    s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    e.dwSize = sizeof e;
    say_e("a list without modules", Module32FirstW(s, &e));
    CloseHandle(s);
    say_e("no list", Module32FirstW((HANDLE)0x4444, &e));
}
T(_CorDllMain) {
    BOOL(WINAPI *begin)(HINSTANCE, DWORD, void *) = (void *)GetProcAddress(LoadLibraryA("mscoree.dll"), "_CorDllMain");
    char p[MAX_PATH];
    GetWindowsDirectoryA(p, MAX_PATH);
    strcat(p, sizeof(void *) == 8 ? "\\Microsoft.NET\\Framework64" : "\\Microsoft.NET\\Framework");
    HMODULE m = LoadLibraryA(strcat(p, "\\v4.0.30319\\Accessibility.dll"));
    say("%d", m != NULL);
    say("%d", begin(m, DLL_PROCESS_ATTACH, NULL));
    say("%d", begin(m, DLL_THREAD_ATTACH, NULL));
    say("%d", begin(m, DLL_THREAD_DETACH, NULL));
    say("%d", begin(m, DLL_PROCESS_DETACH, NULL));
    say("runtime there %d", GetModuleHandleA("clr.dll") != NULL);
    say("without .NET %d", begin(GetModuleHandleA(NULL), DLL_PROCESS_ATTACH, NULL));
}
