// libs: ntdll
#include "api.h"
#include <intrin.h>
#include <setjmp.h>
#include <winternl.h>
#include "wide.h"
#pragma optimize("y", off)

T(GetLastError) {
    SetLastError(1234);
    say("%lu", GetLastError());
    CloseHandle((HANDLE)0x4444);
    say("%lu", GetLastError());
}
static DWORD WINAPI own_error(void *p) {
    SetLastError(99);
    return GetLastError();
}
T(SetLastError) {
    SetLastError(0x20000005);
    say("%lx", GetLastError());
    HANDLE t = CreateThread(NULL, 0, own_error, NULL, 0, NULL);
    DWORD code = 5;
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    say("another thread has %lu, here %lx", code, GetLastError());
    CloseHandle(t);
}
#define ENGLISH MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)
static DWORD form(DWORD flags, const void *from, DWORD id, WCHAR *to, DWORD n, ...) {
    va_list a;
    va_start(a, n);
    DWORD r = FormatMessageW(flags, from, id, ENGLISH, to, n, &a);
    va_end(a);
    return r;
}
T(FormatMessageW) {
    static const DWORD all[] = {0, 2, 5, 87, 1784, 10060, 0x80070005, 0x80004005, 0xc0000005, 0x80040154, 12345678};
    WCHAR w[512], *p = NULL;
    for (int i = 0; i < _countof(all); i++) {
        w[0] = 0;
        SetLastError(0);
        DWORD n = form(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, all[i], w, 512);
        say("%lx: %lu, error %lu", all[i], n, GetLastError());
        say_w("  text", w);
    }
    DWORD n = form(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_MAX_WIDTH_MASK, NULL, 2, (WCHAR *)&p, 0);
    say("%lu", n);
    say_w("own memory, one line", p);
    LocalFree(p);
    n = form(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, GetModuleHandleW(L"ntdll.dll"), 0xc0000022, w, 512);
    say("%lu", n);
    say_w("from ntdll", w);
    n = form(FORMAT_MESSAGE_FROM_STRING, L"%1 and %2!d! %3!08x! %4!S! %%%n.%r|%0rest", 0, w, 512, L"one", 2, 0xabc, "four");
    say("%lu", n);
    say_w("own text", w);
    DWORD_PTR list[] = {(DWORD_PTR)L"first", 77};
    n = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, L"%2!5u! %1!10s! %1!-8.3s!|", 0, 0, w, 512, (va_list *)list);
    say("%lu", n);
    say_w("list", w);
    say_e("too small", form(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 2, w, 5));
    say_e("no source", form(FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 2, w, 512));
    say_e("no table", form(FORMAT_MESSAGE_FROM_HMODULE, GetModuleHandleW(NULL), 2, w, 512));
    say_e("no such language", FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM, NULL, 2, 0x7bc7, w, 512, NULL));
    say_e("own memory and NULL", form(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER, L"a", 0, NULL, 0));
}
T(FormatMessageA) {
    char b[256] = "", *p = NULL;
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 3, ENGLISH, b, sizeof b, NULL);
    say("%lu", n);
    say_a("text", b);
    n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 1722, ENGLISH, (char *)&p, 0, NULL);
    say("%lu", n);
    say_a("own memory", p);
    LocalFree(p);
    DWORD_PTR list[] = {(DWORD_PTR) "first", 77};
    n = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%2!u! %1", 0, 0, b, sizeof b, (va_list *)list);
    say("%lu", n);
    say_a("list", b);
    say_e("too small", FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, 2, ENGLISH, b, 5, NULL));
    say_e("no such message", FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, 0x12345678, ENGLISH, b, sizeof b, NULL));
}
static EXCEPTION_RECORD seen;
static int keep(EXCEPTION_POINTERS *p, int answer) {
    seen = *p->ExceptionRecord;
    return answer;
}
T(RaiseException) {
    ULONG_PTR more[20] = {11, 22, 33};
    __try {
        RaiseException(0xe0001234, 0, 3, more);
    } __except (keep(GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)) {
        say("%lx flags %lx with %lu: %d %d", seen.ExceptionCode, seen.ExceptionFlags, seen.NumberParameters, (int)seen.ExceptionInformation[0], (int)seen.ExceptionInformation[2]);
    }
    __try {
        RaiseException(0xe0001235, 0, 0, NULL);
        say("goes on");
    } __except (keep(GetExceptionInformation(), EXCEPTION_CONTINUE_EXECUTION)) {
    }
    __try {
        RaiseException(0xf0001236, EXCEPTION_NONCONTINUABLE, 20, more);
    } __except (keep(GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)) {
        say("%lx flags %lx with %lu", seen.ExceptionCode, seen.ExceptionFlags, seen.NumberParameters);
    }
}
static int calls;
static LONG WINAPI top(EXCEPTION_POINTERS *p) {
    calls++, seen = *p->ExceptionRecord;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG WINAPI other(EXCEPTION_POINTERS *p) {
    return EXCEPTION_EXECUTE_HANDLER;
}
static DWORD WINAPI unhandled(void *p) {
    RaiseException(0xe0004321, 0, 0, NULL);
    return 5;
}
T(SetUnhandledExceptionFilter) {
    LPTOP_LEVEL_EXCEPTION_FILTER was = SetUnhandledExceptionFilter(top);
    say("%d", SetUnhandledExceptionFilter(top) == top);
    calls = 0;
    HANDLE t = CreateThread(NULL, 0, unhandled, NULL, 0, NULL);
    DWORD code = 0;
    say("%lu", WaitForSingleObject(t, 10000));
    GetExitCodeThread(t, &code);
    say("called %d with %lx, the thread goes on to %lu", calls, seen.ExceptionCode, code);
    CloseHandle(t);
    say("%d", SetUnhandledExceptionFilter(NULL) == top);
    say("%d", SetUnhandledExceptionFilter(was) == NULL);
}
T(UnhandledExceptionFilter) {
    LPTOP_LEVEL_EXCEPTION_FILTER was = SetUnhandledExceptionFilter(other);
    LONG r = 7;
    __try {
        RaiseException(0xe0000001, 0, 0, NULL);
    } __except (r = UnhandledExceptionFilter(GetExceptionInformation()), EXCEPTION_EXECUTE_HANDLER) {
        say("own filter %ld", r);
    }
    SetUnhandledExceptionFilter(NULL);
    __try {
        RaiseException(0xe0000001, 0, 0, NULL);
    } __except (r = UnhandledExceptionFilter(GetExceptionInformation()), EXCEPTION_EXECUTE_HANDLER) {
        say("no filter, no box %ld", r);
    }
    SetUnhandledExceptionFilter(was);
}
static char order[16];
static LONG WINAPI one(EXCEPTION_POINTERS *p) {
    strcat(order, "1");
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI two(EXCEPTION_POINTERS *p) {
    strcat(order, "2");
    return p->ExceptionRecord->ExceptionCode == 0xe0000002 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
T(AddVectoredExceptionHandler) {
    order[0] = 0;
    void *a = AddVectoredExceptionHandler(0, one), *b = AddVectoredExceptionHandler(1, two);
    __try {
        RaiseException(0xe0000001, 0, 0, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("%d %d order %s", a != NULL, b != NULL, order);
    }
    order[0] = 0;
    RaiseException(0xe0000002, 0, 0, NULL);
    say("goes on, order %s", order);
    void *c = AddVectoredContinueHandler(1, one);
    order[0] = 0;
    RaiseException(0xe0000002, 0, 0, NULL);
    say("continue handler as well %s", order);
    RemoveVectoredContinueHandler(c), RemoveVectoredExceptionHandler(a), RemoveVectoredExceptionHandler(b);
}
T(RemoveVectoredExceptionHandler) {
    void *a = AddVectoredExceptionHandler(0, one);
    say("%lu", RemoveVectoredExceptionHandler(a));
    order[0] = 0;
    __try {
        RaiseException(0xe0000001, 0, 0, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("not called: %s", order);
    }
    say("again %lu", RemoveVectoredExceptionHandler(a));
}
T(DebugBreak) {
    __try {
        DebugBreak();
        say("goes on");
    } __except (keep(GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)) {
        say("%lx with %lu: %d", seen.ExceptionCode, seen.NumberParameters, (int)seen.ExceptionInformation[0]);
    }
}
T(IsDebuggerPresent) {
    say("%d", IsDebuggerPresent());
    BYTE *flag = &NtCurrentTeb()->ProcessEnvironmentBlock->BeingDebugged;
    *flag = 1;
    say("the flag counts %d", IsDebuggerPresent());
    *flag = 0;
}
T(CheckRemoteDebuggerPresent) {
    BOOL yes = 5;
    BOOL ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &yes);
    say("%d %d", ok, yes);
    say_e("nowhere to put it", CheckRemoteDebuggerPresent(GetCurrentProcess(), NULL));
    say_e("no process", CheckRemoteDebuggerPresent(NULL, &yes));
}
static LONG WINAPI hears(EXCEPTION_POINTERS *p) {
    EXCEPTION_RECORD *r = p->ExceptionRecord;
    say("%lx with %lu, %d long", r->ExceptionCode, r->NumberParameters, (int)r->ExceptionInformation[0]);
    return EXCEPTION_CONTINUE_SEARCH;
}
T(OutputDebugStringW) {
    void *h = AddVectoredExceptionHandler(1, hears);
    SetLastError(55);
    OutputDebugStringW(L"hello\n");
    say("error stays %lu", GetLastError());
    OutputDebugStringW(NULL);
    RemoveVectoredExceptionHandler(h);
}
T(OutputDebugStringA) {
    void *h = AddVectoredExceptionHandler(1, hears);
    OutputDebugStringA("hello world\n");
    OutputDebugStringA(NULL);
    RemoveVectoredExceptionHandler(h);
}
T(SetErrorMode) {
    UINT was = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    say("%x", was);
    say("%x", SetErrorMode(0));
    say("%x", SetErrorMode(was));
}
T(GetErrorMode) {
    UINT was = GetErrorMode();
    say("%x", was);
    SetErrorMode(SEM_NOGPFAULTERRORBOX | 0x8000);
    say("%x", GetErrorMode());
    DWORD old = 0;
    say("%d", SetThreadErrorMode(SEM_FAILCRITICALERRORS, &old));
    say("old %lx, of the thread %lx, of the process %x", old, GetThreadErrorMode(), GetErrorMode());
    SetThreadErrorMode(old, NULL), SetErrorMode(was);
}
T(RtlNtStatusToDosError) {
    static const NTSTATUS all[] = {0, 0x103, 0xc0000005, 0xc0000022, 0xc0000034, 0xc000000d, 0xc0000008, 0x80000005, 0xc0000135, 0xc0000017, 0xc000003a, 0xc0070005, 0x80070002, 0xc0001234, 0xc000009a, 0xc0000043, 0x102, 0xc0000120, 0xc00000bb, 0xc0000225, 0xc0000011};
    for (int i = 0; i < _countof(all); i++) say("%lx: %lu", all[i], RtlNtStatusToDosError(all[i]));
}
T(RtlInitUnicodeString) {
    UNICODE_STRING u = {1, 2, NULL};
    RtlInitUnicodeString(&u, L"hello");
    say("%u %u %d", u.Length, u.MaximumLength, u.Buffer[0]);
    RtlInitUnicodeString(&u, L"");
    say("%u %u", u.Length, u.MaximumLength);
    RtlInitUnicodeString(&u, NULL);
    say("%u %u %d", u.Length, u.MaximumLength, u.Buffer == NULL);
}
NTSYSAPI NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
T(NtWriteFile) {
    HANDLE f = CreateFileA("nt.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    IO_STATUS_BLOCK s = {0};
    LARGE_INTEGER at = {0};
    NTSTATUS r = NtWriteFile(f, NULL, NULL, NULL, &s, "hello world", 11, NULL, NULL);
    say("%lx %lx %d", r, s.Status, (int)s.Information);
    at.QuadPart = 6;
    r = NtWriteFile(f, NULL, NULL, NULL, &s, "WORLD", 5, &at, NULL);
    say("%lx %d", r, (int)s.Information);
    at.LowPart = 0xffffffff, at.HighPart = -1;
    r = NtWriteFile(f, NULL, NULL, NULL, &s, "!", 1, &at, NULL);
    say("at the end %lx", r);
    char b[32] = {0};
    DWORD n = 0;
    say("place %lu", SetFilePointer(f, 0, NULL, FILE_CURRENT));
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    ReadFile(f, b, 31, &n, NULL);
    say("%lu %s", n, b);
    say("bad memory %lx", NtWriteFile(f, NULL, NULL, NULL, &s, (void *)16, 5, NULL, NULL));
    say("no file %lx", NtWriteFile((HANDLE)0x4444, NULL, NULL, NULL, &s, b, 5, NULL, NULL));
    CloseHandle(f);
}
T(RtlCaptureContext) {
    CONTEXT c;
    memset(&c, 0, sizeof c);
    RtlCaptureContext(&c);
#ifdef _WIN64
    say("%d %d", c.Rsp != 0 && (char *)c.Rsp <= (char *)&c + 0x1000, c.Rip != 0);
    HMODULE m = NULL;
    GetModuleHandleExA(6, (char *)c.Rip, &m);
    say("here %d flags %lx, cs %x", m == GetModuleHandleA(NULL), c.ContextFlags & ~CONTEXT_XSTATE & 0xfffff, c.SegCs);
#else
    say("%d %d", c.Esp != 0, c.Eip != 0);
    HMODULE m = NULL;
    GetModuleHandleExA(6, (char *)c.Eip, &m);
    say("here %d flags %lx, cs %x", m == GetModuleHandleA(NULL), c.ContextFlags & 0xfffff, (WORD)c.SegCs);
#endif
}
T(RtlCaptureStackBackTrace) {
    void *all[32];
    DWORD hash = 0;
    WORD n = RtlCaptureStackBackTrace(0, 32, all, &hash);
    HMODULE m = NULL;
    GetModuleHandleExA(6, all[0], &m);
    say("%d here %d hash %d", n >= 3, m == GetModuleHandleA(NULL), hash != 0);
    void *less[32];
    WORD k = RtlCaptureStackBackTrace(1, 32, less, NULL);
    say("one skipped %d %d", n - k, less[0] == all[1]);
    say("at most two %d, all skipped %d", RtlCaptureStackBackTrace(0, 2, less, NULL), RtlCaptureStackBackTrace(1000, 2, less, NULL));
}
static int finals;
#ifdef _WIN64
T(RtlLookupFunctionEntry) {
    DWORD64 base = 0;
    RUNTIME_FUNCTION *f = RtlLookupFunctionEntry((DWORD64)main, &base, NULL);
    say("%d %d", f != NULL, base == (DWORD64)GetModuleHandleA(NULL));
    say("begins there %d", base + f->BeginAddress == (DWORD64)main);
    say("in ntdll %d", RtlLookupFunctionEntry((DWORD64)GetProcAddress(GetModuleHandleA("ntdll"), "RtlUnwindEx") + 20, &base, NULL) != NULL);
    say("outside %d", RtlLookupFunctionEntry(0x1000, &base, NULL) == NULL);
    UNWIND_HISTORY_TABLE h = {0};
    say("with memory %d", RtlLookupFunctionEntry((DWORD64)main, &base, &h) == f);
    char *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    RUNTIME_FUNCTION *t = (void *)(p + 0x100);
    t->BeginAddress = 0, t->EndAddress = 0x80, t->UnwindData = 0x200;
    say("added %d", RtlAddFunctionTable(t, 1, (DWORD64)p));
    say("found %d %d", RtlLookupFunctionEntry((DWORD64)p + 5, &base, NULL) == t, base == (DWORD64)p);
    say("taken away %d", RtlDeleteFunctionTable(t));
    say("not found %d", RtlLookupFunctionEntry((DWORD64)p + 5, &base, NULL) == NULL);
    VirtualFree(p, 0, MEM_RELEASE);
}
static __declspec(noinline) int walk(void) {
    CONTEXT c;
    RtlCaptureContext(&c);
    int n = 0, me = 0;
    while (c.Rip && n < 64) {
        DWORD64 base, frame;
        void *data;
        RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        me += base == (DWORD64)GetModuleHandleA(NULL);
        if (f) RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, f, &c, &data, &frame, NULL);
        else c.Rip = *(DWORD64 *)c.Rsp, c.Rsp += 8;
        n++;
    }
    say("to the end %d, some of them here %d", n < 64 && c.Rip == 0, me >= 3);
    return n;
}
T(RtlVirtualUnwind) {
    void *all[64];
    int n = walk(), k = RtlCaptureStackBackTrace(0, 64, all, NULL);
    say("%d", n - k);
}
static __declspec(noinline) void leave(_JUMP_BUFFER *b, int ex) {
    CONTEXT c;
    __try {
        if (ex) RtlUnwindEx((void *)b->Frame, (void *)b->Rip, NULL, (void *)43, &c, NULL);
        else RtlUnwind((void *)b->Frame, (void *)b->Rip, NULL, (void *)42);
    } __finally {
        finals += 1 + AbnormalTermination();
    }
}
T(RtlUnwind) {
    jmp_buf b;
    finals = 0;
    int r = setjmp(b);
    if (!r) leave((_JUMP_BUFFER *)b, 0);
    say("%d, blocks at the end %d", r, finals);
}
T(RtlUnwindEx) {
    jmp_buf b;
    finals = 0;
    int r = setjmp(b);
    if (!r) leave((_JUMP_BUFFER *)b, 1);
    say("%d, blocks at the end %d", r, finals);
}
#else
T(RtlLookupFunctionEntry) {
    say("%d", GetProcAddress(GetModuleHandleA("kernel32"), "RtlLookupFunctionEntry") != NULL);
}
T(RtlVirtualUnwind) {
    say("%d", GetProcAddress(GetModuleHandleA("kernel32"), "RtlVirtualUnwind") != NULL);
}
T(RtlUnwind) {
    finals = 0;
    __try {
        __try {
            RaiseException(0xe0000001, 0, 0, NULL);
        } __finally {
            finals += 1 + AbnormalTermination();
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        say("blocks at the end %d", finals);
    }
}
T(RtlUnwindEx) {
    say("%d", GetProcAddress(GetModuleHandleA("kernel32"), "RtlUnwindEx") != NULL);
}
#endif
