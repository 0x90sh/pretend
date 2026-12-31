// libs: dbghelp
#include "api.h"
#include <dbghelp.h>
#include "wide.h"
#pragma optimize("y", off)

#define ME GetCurrentProcess()
struct symbol {
    SYMBOL_INFO s;
    char more[256];
};
static struct symbol *empty(void) {
    static struct symbol s;
    memset(&s, 0, sizeof s);
    s.s.SizeOfStruct = sizeof(SYMBOL_INFO), s.s.MaxNameLen = 256;
    return &s;
}
static BOOL begun;
static void begin(void) {
    if (!begun) begun = SymInitialize(ME, ".", TRUE);
}
static void *known(const char *lib, const char *name) {
    return (void *)GetProcAddress(GetModuleHandleA(lib), name);
}
T(SymSetOptions) {
    DWORD was = SymGetOptions();
    say("%lx", was);
    say("%lx", SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES));
    say("%lx", SymGetOptions());
}
T(SymInitialize) {
    begin();
    say("%d", begun);
    say_e("again", SymInitialize(ME, ".", TRUE));
    IMAGEHLP_MODULE64 m = {sizeof m};
    say("%d", SymGetModuleInfo64(ME, (DWORD64)known("ntdll.dll", "NtClose"), &m));
    say("ntdll %d %d", !_stricmp(m.ModuleName, "ntdll"), m.BaseOfImage == (DWORD64)(ULONG_PTR)GetModuleHandleA("ntdll.dll"));
    say_e("NULL", SymInitialize(NULL, NULL, FALSE));
}
T(SymSetSearchPathW) {
    begin();
    WCHAR w[MAX_PATH] = L"";
    say("%d", SymSetSearchPathW(ME, L".;C:\\nowhere"));
    say("%d", SymGetSearchPathW(ME, w, MAX_PATH));
    say_w("path", w);
    say_e("not begun", SymSetSearchPathW((HANDLE)0x4444, L"."));
    SymSetSearchPathW(ME, L".");
}
T(SymFromAddr) {
    begin();
    struct symbol *s = empty();
    DWORD64 away = 99, at = (DWORD64)(ULONG_PTR)known("kernel32.dll", "GetTickCount");
    BOOL ok = SymFromAddr(ME, at, &away, &s->s);
    say("%d %s+%d", ok, s->s.Name, (int)away);
    say("%d length %lu", s->s.Address == at, s->s.NameLen);
    say("module %d", s->s.ModBase == (DWORD64)(ULONG_PTR)GetModuleHandleA("kernel32.dll"));
    s = empty();
    ok = SymFromAddr(ME, (DWORD64)(ULONG_PTR)known("ntdll.dll", "NtClose") + 3, &away, &s->s);
    say("%d %s+%d", ok, s->s.Name[2] == 'C' ? "Close" : s->s.Name, (int)away);
    s = empty();
    s->s.MaxNameLen = 5;
    ok = SymFromAddr(ME, at, &away, &s->s);
    say("short %d %s %lu", ok, s->s.Name, s->s.NameLen);
    s = empty();
    say("by name %d", SymFromName(ME, "kernel32!GetTickCount", &s->s));
    say("  %d", s->s.Address == at);
    s = empty();
    say_e("no module there", SymFromAddr(ME, 0x1000, &away, &s->s));
    s->s.SizeOfStruct = 5;
    say_e("wrong size", SymFromAddr(ME, at, &away, &s->s));
    char plain[256] = "";
    say("%lu", UnDecorateSymbolName("?name@space@@YAHPEBD@Z", plain, sizeof plain, UNDNAME_COMPLETE));
    say_a("undecorated", plain);
}
T(SymGetModuleBase64) {
    begin();
    say("%d", SymGetModuleBase64(ME, (DWORD64)(ULONG_PTR)main) == (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL));
    say("%d", SymGetModuleBase64(ME, (DWORD64)(ULONG_PTR)known("ntdll.dll", "NtClose")) == (DWORD64)(ULONG_PTR)GetModuleHandleA("ntdll.dll"));
    say_e("none", SymGetModuleBase64(ME, 0x1000));
}
T(SymGetLineFromAddr64) {
    begin();
    IMAGEHLP_LINE64 l = {sizeof l};
    DWORD away = 0;
    say_e("a library without lines", SymGetLineFromAddr64(ME, (DWORD64)(ULONG_PTR)known("kernel32.dll", "GetTickCount"), &away, &l));
    say_e("no module there", SymGetLineFromAddr64(ME, 0x1000, &away, &l));
    l.SizeOfStruct = 4;
    say_e("wrong size", SymGetLineFromAddr64(ME, (DWORD64)(ULONG_PTR)main, &away, &l));
}
T(SymFunctionTableAccess64) {
    begin();
#ifdef _WIN64
    DWORD64 base = 0, at = (DWORD64)main;
    RUNTIME_FUNCTION *a = SymFunctionTableAccess64(ME, at), *b = RtlLookupFunctionEntry(at, &base, NULL);
    say("%d %d", a != NULL, a && a->BeginAddress == b->BeginAddress && a->EndAddress == b->EndAddress);
#else
    say("%d", SymFunctionTableAccess64(ME, 0x1000) == NULL);
#endif
    say("outside %d", SymFunctionTableAccess64(ME, 0x1000) == NULL);
}
static __declspec(noinline) int walk(int deep) {
    if (deep) return walk(deep - 1) + 1;
    CONTEXT c;
    STACKFRAME64 f;
    memset(&f, 0, sizeof f);
    RtlCaptureContext(&c);
#ifdef _WIN64
    DWORD kind = IMAGE_FILE_MACHINE_AMD64;
    f.AddrPC.Offset = c.Rip, f.AddrFrame.Offset = c.Rbp, f.AddrStack.Offset = c.Rsp;
#else
    DWORD kind = IMAGE_FILE_MACHINE_I386;
    f.AddrPC.Offset = c.Eip, f.AddrFrame.Offset = c.Ebp, f.AddrStack.Offset = c.Esp;
#endif
    f.AddrPC.Mode = f.AddrFrame.Mode = f.AddrStack.Mode = AddrModeFlat;
    int n = 0, me = 0, start = 0;
    while (n < 100 && StackWalk64(kind, ME, GetCurrentThread(), &f, &c, NULL, SymFunctionTableAccess64, SymGetModuleBase64, NULL)) {
        if (!f.AddrPC.Offset) break;
        me += SymGetModuleBase64(ME, f.AddrPC.Offset) == (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL);
        struct symbol *s = empty();
        DWORD64 away;
        if (SymFromAddr(ME, f.AddrPC.Offset, &away, &s->s)) start |= !strcmp(s->s.Name, "BaseThreadInitThunk");
        n++;
    }
    say("ended %d, here %d, the start found %d", n < 100, me >= 6, start);
    return 0;
}
T(StackWalk64) {
    begin();
    say("%d", walk(4));
}
static int filter(EXCEPTION_POINTERS *x, HANDLE f, MINIDUMP_TYPE kind) {
    MINIDUMP_EXCEPTION_INFORMATION e = {GetCurrentThreadId(), x, FALSE};
    BOOL ok = MiniDumpWriteDump(ME, GetCurrentProcessId(), f, kind, &e, NULL, NULL);
    say("%d %lx", ok, ok ? 0 : GetLastError());
    return EXCEPTION_EXECUTE_HANDLER;
}
static BOOL CALLBACK chooses(void *p, const MINIDUMP_CALLBACK_INPUT *i, MINIDUMP_CALLBACK_OUTPUT *o) {
    if (i->CallbackType < 32) *(DWORD *)p |= 1 << i->CallbackType;
    return i->CallbackType != ModuleCallback || (o->ModuleWriteFlags |= ModuleWriteModule);
}
T(MiniDumpWriteDump) {
    static const MINIDUMP_TYPE all[] = {MiniDumpNormal, MiniDumpWithDataSegs | MiniDumpWithHandleData | MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules, MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo};
    for (int k = 0; k < _countof(all); k++) {
        HANDLE f = CreateFileA("dump.dmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        __try {
            RaiseException(0xe0001234, 0, 0, NULL);
        } __except (filter(GetExceptionInformation(), f, all[k])) {
        }
        HANDLE m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
        MINIDUMP_HEADER *h = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
        say("size %d, begins with %.4s, streams %d", GetFileSize(f, NULL) > 10000, (char *)&h->Signature, h->NumberOfStreams > 5);
        static const ULONG streams[] = {ThreadListStream, ModuleListStream, ExceptionStream, SystemInfoStream, MiscInfoStream, HandleDataStream, UnloadedModuleListStream, ThreadInfoListStream, MemoryListStream, Memory64ListStream, MemoryInfoListStream};
        for (int i = 0; i < _countof(streams); i++) {
            MINIDUMP_DIRECTORY *d = NULL;
            void *p = NULL;
            ULONG n = 0;
            BOOL ok = MiniDumpReadDumpStream(h, streams[i], &d, &p, &n);
            say("  stream %lu: %d", streams[i], ok && n > 0);
            if (!ok) continue;
            if (streams[i] == ExceptionStream) say("    code %lx, own thread %d", ((MINIDUMP_EXCEPTION_STREAM *)p)->ExceptionRecord.ExceptionCode, ((MINIDUMP_EXCEPTION_STREAM *)p)->ThreadId == GetCurrentThreadId());
            if (streams[i] == ModuleListStream) {
                MINIDUMP_MODULE_LIST *l = p;
                MINIDUMP_STRING *s = (void *)((char *)h + l->Modules[0].ModuleNameRva);
                say("    modules %d, the first is me %d %d", l->NumberOfModules > 3, l->Modules[0].BaseOfImage == (ULONG64)(ULONG_PTR)GetModuleHandleA(NULL), wcsstr(s->Buffer, L"dbghelp.exe") != NULL);
            }
            if (streams[i] == ThreadListStream) say("    threads %d, a stack %d", ((MINIDUMP_THREAD_LIST *)p)->NumberOfThreads > 0, ((MINIDUMP_THREAD_LIST *)p)->Threads[0].Stack.Memory.DataSize > 0);
            if (streams[i] == SystemInfoStream) say("    processor %u, windows %lu", ((MINIDUMP_SYSTEM_INFO *)p)->ProcessorArchitecture, ((MINIDUMP_SYSTEM_INFO *)p)->MajorVersion);
        }
        UnmapViewOfFile(h), CloseHandle(m), CloseHandle(f);
    }
    HANDLE f = CreateFileA("dump.dmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD seen = 0;
    MINIDUMP_CALLBACK_INFORMATION c = {chooses, &seen};
    BOOL ok = MiniDumpWriteDump(ME, GetCurrentProcessId(), f, MiniDumpNormal, NULL, NULL, &c);
    say("with a callback %d %lx", ok, seen);
    CloseHandle(f);
    say("no file %d", MiniDumpWriteDump(ME, GetCurrentProcessId(), NULL, MiniDumpNormal, NULL, NULL, NULL));
}
T(SymCleanup) {
    begin();
    say("%d", SymCleanup(ME));
    say_e("again", SymCleanup(ME));
}
