#include <windows.h>
#include <malloc.h>
#include <stdio.h>

static int depth;
static DWORD filter(const char *who, EXCEPTION_POINTERS *p, DWORD r) {
    printf("%s sees %lx with %lu\n", who, p->ExceptionRecord->ExceptionCode, p->ExceptionRecord->NumberParameters);
    return r;
}
static void inner(int x) {
    __try {
        __try {
            printf("raise\n");
            ULONG_PTR a[2] = {x, 2};
            RaiseException(0xe0001234, x == 9 ? EXCEPTION_NONCONTINUABLE : 0, 2, a);
            printf("continued\n");
        } __finally {
            printf("finally, abnormal %d\n", AbnormalTermination());
        }
    } __except (filter("inner", GetExceptionInformation(), x == 1 ? EXCEPTION_EXECUTE_HANDLER : x == 2 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH)) {
        printf("handled inside %lx\n", GetExceptionCode());
    }
}
static int leave(void) {
    __try {
        __try {
            return 5;
        } __finally {
            printf("left by return\n");
        }
    } __finally {
        printf("outer finally\n");
    }
    return 0;
}

static LONG CALLBACK first(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != 0xe0001234 && p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    printf("vectored %lx\n", p->ExceptionRecord->ExceptionCode);
    if (p->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && p->ExceptionRecord->ExceptionInformation[0] == 1) {
        DWORD old;
        VirtualProtect((void *)p->ExceptionRecord->ExceptionInformation[1], 1, PAGE_READWRITE, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK after(EXCEPTION_POINTERS *p) {
    printf("continue handler\n");
    return EXCEPTION_CONTINUE_SEARCH;
}

#pragma warning(disable : 4717)
static int deep(int x) {
    volatile char room[2000];
    room[x % 2000] = 1;
    depth++;
    return deep(x + 1) + room[0];
}
static LONG WINAPI last(EXCEPTION_POINTERS *p) {
    printf("unhandled %lx\n", p->ExceptionRecord->ExceptionCode);
    fflush(stdout);
    return EXCEPTION_EXECUTE_HANDLER;
}
static DWORD WINAPI guarded(void *x) {
    __try {
        *(volatile int *)16 = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("caught in a thread\n");
    }
    return 0;
}

int main(void) {
    __try {
        inner(1);
        inner(2);
        inner(3);
    } __except (filter("outer", GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)) {
        printf("handled outside\n");
    }
    __try {
        inner(9);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("not continuable %lx\n", GetExceptionCode());
    }
    printf("%d\n", leave());

    void *v = AddVectoredExceptionHandler(1, first), *w = AddVectoredContinueHandler(1, after);
    char *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    page[5] = 3;
    printf("written %d\n", page[5]);
    inner(1);
    printf("remove %lu %lu\n", RemoveVectoredExceptionHandler(v), RemoveVectoredContinueHandler(w));

    __try {
        deep(0);
    } __except (filter("overflow", GetExceptionInformation(), EXCEPTION_EXECUTE_HANDLER)) {
        printf("deep %d reset %d\n", depth > 300, _resetstkoflw());
    }
    __try {
        deep(0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("again %lx\n", GetExceptionCode());
    }
    WaitForSingleObject(CreateThread(NULL, 0, guarded, NULL, 0, NULL), INFINITE);
    CONTEXT c;
    RtlCaptureContext(&c);
    printf("capture %lx\n", c.ContextFlags);
    void *frames[8];
    printf("frames %d\n", CaptureStackBackTrace(0, 8, frames, NULL) >= 2);
    __try {
        CloseHandle((HANDLE)0x12345678);
        printf("no exception for a bad handle\n");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("debugged\n");
    }
    SetUnhandledExceptionFilter(last);
    volatile int zero = 0;
    printf("%d\n", 5 / zero);
    return 0;
}
