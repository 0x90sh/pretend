typedef signed char int8_t, INT8, s8, int8;
typedef unsigned char uint8_t, uint8, u8, uchar, byte, BYTE, UCHAR, UINT8, BOOLEAN, KIRQL;
typedef short int16_t, int16, s16, INT16, SHORT;
typedef unsigned short uint16_t, uint16, u16, ushort, WORD, USHORT, UINT16, ATOM, LANGID;
typedef int int32_t, int32, s32, INT, INT32, BOOL, LONG32;
typedef unsigned int uint32_t, uint32, u32, uint, UINT, UINT32, ULONG32, DWORD32;
typedef int LONG, HRESULT, NTSTATUS, LSTATUS, KPRIORITY;
typedef unsigned int DWORD, ULONG, COLORREF, LCID, ACCESS_MASK, DEVICE_TYPE, REGSAM;
typedef long long int64_t, int64, s64, INT64, LONG64, LONGLONG;
typedef unsigned long long uint64_t, uint64, u64, UINT64, ULONG64, DWORD64, QWORD, ULONGLONG, DWORDLONG;
typedef BYTE *PBYTE, *LPBYTE;
typedef UCHAR *PUCHAR;
typedef UINT8 *PUINT8;
typedef BOOLEAN *PBOOLEAN;
typedef KIRQL *PKIRQL;
typedef SHORT *PSHORT;
typedef WORD *PWORD, *LPWORD;
typedef USHORT *PUSHORT;
typedef INT *PINT, *LPINT;
typedef BOOL *PBOOL, *LPBOOL;
typedef UINT *PUINT, *LPUINT;
typedef UINT32 *PUINT32;
typedef LONG *PLONG, *LPLONG;
typedef NTSTATUS *PNTSTATUS;
typedef DWORD *PDWORD, *LPDWORD;
typedef ULONG *PULONG;
typedef LONG64 *PLONG64;
typedef LONGLONG *PLONGLONG;
typedef UINT64 *PUINT64;
typedef ULONG64 *PULONG64;
typedef DWORD64 *PDWORD64;
typedef ULONGLONG *PULONGLONG;
typedef float FLOAT;
typedef double DOUBLE;
typedef void VOID, *PVOID, *LPVOID, *HANDLE;
typedef PVOID *PPVOID;
typedef HANDLE *PHANDLE, *LPHANDLE;
typedef const void *LPCVOID, *PCVOID;
typedef void *HINTERNET, *PSECURITY_DESCRIPTOR, *PSID, *SC_HANDLE, *HGDIOBJ;
typedef void *HINSTANCE, *HMODULE, *HWND, *HDC, *HKEY, *HMENU, *HICON, *HCURSOR, *HBRUSH, *HBITMAP, *HFONT;
typedef HKEY *PHKEY;
typedef void *HGLOBAL, *HLOCAL, *HRSRC, *HHOOK, *HDESK, *HWINSTA, *HMONITOR, *HACCEL, *HPEN, *HRGN, *HPALETTE;
typedef char CHAR, CCHAR;
typedef CHAR *PCHAR, *LPCH, *PCH, *PSTR, *LPSTR, *PSZ;
typedef const CHAR *LPCSTR, *PCSTR, *LPCCH, *PCSZ;
typedef wchar_t WCHAR;
typedef WCHAR *PWCHAR, *LPWCH, *PWCH, *PWSTR, *LPWSTR, *BSTR, *LPOLESTR;
typedef const WCHAR *LPCWSTR, *PCWSTR, *LPCWCH, *LPCOLESTR;
typedef WCHAR TCHAR;
typedef TCHAR *PTCHAR, *PTSTR, *LPTSTR;
typedef const TCHAR *LPCTSTR, *PCTSTR;
#ifdef _WIN64
typedef long long INT_PTR, LONG_PTR, SSIZE_T, LPARAM, LRESULT, ptrdiff_t, intptr_t, ssize_t;
typedef unsigned long long UINT_PTR, ULONG_PTR, DWORD_PTR, SIZE_T, WPARAM, SOCKET, KAFFINITY, size_t, uintptr_t;
typedef unsigned long long HCRYPTPROV, HCRYPTKEY, HCRYPTHASH;
#else
typedef int INT_PTR, LONG_PTR, SSIZE_T, LPARAM, LRESULT, ptrdiff_t, intptr_t, ssize_t;
typedef unsigned int UINT_PTR, ULONG_PTR, DWORD_PTR, SIZE_T, WPARAM, SOCKET, KAFFINITY, size_t, uintptr_t;
typedef unsigned int HCRYPTPROV, HCRYPTKEY, HCRYPTHASH;
#endif
typedef ULONG_PTR *PULONG_PTR;
typedef DWORD_PTR *PDWORD_PTR;
typedef SIZE_T *PSIZE_T;
#ifndef _WIN32
typedef int pid_t, key_t, clockid_t;
typedef unsigned int uid_t, gid_t, mode_t, socklen_t;
typedef long time_t, off_t, clock_t, suseconds_t;
typedef unsigned long ino_t, dev_t, nlink_t;
#else
typedef long long time_t, __time64_t;
typedef int errno_t, __time32_t;
#endif
typedef struct _IO_FILE FILE;
typedef INT_PTR (WINAPI *FARPROC)(), (WINAPI *PROC)();
typedef INT_PTR (WINAPI *DLGPROC)(HWND window, UINT message, WPARAM w, LPARAM l);
typedef LRESULT (WINAPI *WNDPROC)(HWND window, UINT message, WPARAM w, LPARAM l);
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID parameter), (WINAPI *PTHREAD_START_ROUTINE)(LPVOID parameter);
typedef union _LARGE_INTEGER {
    struct { DWORD LowPart; LONG HighPart; } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;
typedef union _ULARGE_INTEGER {
    struct { DWORD LowPart; DWORD HighPart; } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER, *PULARGE_INTEGER;
typedef LARGE_INTEGER PHYSICAL_ADDRESS, *PPHYSICAL_ADDRESS;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink; struct _LIST_ENTRY *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef struct _SINGLE_LIST_ENTRY { struct _SINGLE_LIST_ENTRY *Next; } SINGLE_LIST_ENTRY, *PSINGLE_LIST_ENTRY;
typedef struct _GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID, IID, CLSID, UUID, *LPGUID, *PGUID;
typedef const GUID *REFGUID, *REFIID, *REFCLSID, *LPCGUID;
typedef struct _FILETIME { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME, *PFILETIME, *LPFILETIME;
typedef struct _SYSTEMTIME {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
} SYSTEMTIME, *PSYSTEMTIME, *LPSYSTEMTIME;
typedef struct tagPOINT { LONG x; LONG y; } POINT, *PPOINT, *LPPOINT;
typedef struct tagSIZE { LONG cx; LONG cy; } SIZE, *PSIZE, *LPSIZE;
typedef struct tagRECT { LONG left; LONG top; LONG right; LONG bottom; } RECT, *PRECT, *LPRECT;
typedef struct tagMSG { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; } MSG, *PMSG, *LPMSG;
typedef struct _SECURITY_ATTRIBUTES {
    DWORD nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES, *PSECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;
typedef struct _OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    union { struct { DWORD Offset; DWORD OffsetHigh; } s; PVOID Pointer; } u;
    HANDLE hEvent;
} OVERLAPPED, *POVERLAPPED, *LPOVERLAPPED;
typedef struct _RTL_CRITICAL_SECTION {
    PVOID DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} CRITICAL_SECTION, RTL_CRITICAL_SECTION, *PCRITICAL_SECTION, *LPCRITICAL_SECTION, *PRTL_CRITICAL_SECTION;
typedef struct _PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
} PROCESS_INFORMATION, *PPROCESS_INFORMATION, *LPPROCESS_INFORMATION;
typedef struct _UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;
typedef struct _STRING { USHORT Length; USHORT MaximumLength; PCHAR Buffer; } STRING, ANSI_STRING, *PSTRING, *PANSI_STRING;
typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;
typedef struct _IO_STATUS_BLOCK {
    union { NTSTATUS Status; PVOID Pointer; } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
typedef struct _CLIENT_ID { HANDLE UniqueProcess; HANDLE UniqueThread; } CLIENT_ID, *PCLIENT_ID;
typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _FILE_OBJECT FILE_OBJECT, *PFILE_OBJECT;
typedef struct _IRP IRP, *PIRP;
typedef struct _IO_STACK_LOCATION IO_STACK_LOCATION, *PIO_STACK_LOCATION;
typedef struct _MDL MDL, *PMDL;
typedef struct _KTHREAD KTHREAD, *PKTHREAD, *PETHREAD;
typedef struct _KPROCESS KPROCESS, *PKPROCESS, *PEPROCESS;
typedef struct _KEVENT KEVENT, *PKEVENT, *PRKEVENT;
typedef struct _KDPC KDPC, *PKDPC;
typedef struct _PEB PEB, *PPEB;
typedef struct _TEB TEB, *PTEB;
typedef struct _CONTEXT CONTEXT, *PCONTEXT, *LPCONTEXT;
typedef struct _EXCEPTION_RECORD EXCEPTION_RECORD, *PEXCEPTION_RECORD;
typedef struct _EXCEPTION_POINTERS {
    PEXCEPTION_RECORD ExceptionRecord;
    PCONTEXT ContextRecord;
} EXCEPTION_POINTERS, *PEXCEPTION_POINTERS, *LPEXCEPTION_POINTERS;
