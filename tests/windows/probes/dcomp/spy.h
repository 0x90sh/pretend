// Logs every call of dcomp.dll and its neighbors into the kernel, with the DirectComposition
// commands. Only runs on a real Windows, to find the numbers of commands, objects and properties of
// another version, see visuals.rs.
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <intrin.h>
typedef uint64_t u64; typedef uint32_t u32;
typedef u64 (*Fn)(u64,u64,u64,u64,u64,u64,u64,u64,u64,u64,u64,u64);
#define SPY 256
static Fn g_real[SPY]; static const char *g_name[SPY]; static int g_n;
static int g_on = 1;
static CRITICAL_SECTION g_cs; static FILE *g_log;
static u64 g_chan_mem[64]; static u32 g_chan[64]; static int g_chans;
static int okp(u64 p) {
    MEMORY_BASIC_INFORMATION b;
    if (p < 0x10000 || p >> 47) return 0;
    if (!VirtualQuery((void*)p,&b,sizeof b)) return 0;
    return b.State==MEM_COMMIT && !(b.Protect&(PAGE_NOACCESS|PAGE_GUARD));
}
static void hex(const char *t, u64 p, int n) {
    if (!okp(p)) return;
    fprintf(g_log, "      %s:", t);
    for (int i = 0; i < n; i += 4) { if (i && i%32==0) fprintf(g_log,"\n         "); fprintf(g_log, " %08x", *(u32*)(p+i)); }
    fprintf(g_log, "\n");
}
static u32 g_was[8][8];
static u64 spied(int i, u64 *a) {
    const char *n = g_name[i];
    int quiet = !g_on;
    EnterCriticalSection(&g_cs);
    if (!quiet) {
        fprintf(g_log, "[%lu] %s(", GetCurrentThreadId(), n);
        for (int k = 0; k < 8; k++) fprintf(g_log, "%s%llx", k ? "," : "", a[k]);
        fprintf(g_log, ")\n");
        if (strstr(n, "ProcessChannelBatch")) for (int c = 0; c < g_chans; c++) if (g_chan[c] == (u32)a[0]) hex("batch", g_chan_mem[c], (int)(a[1] < 4096 ? a[1] : 4096));
        for (int k = 0; k < 8; k++) if (okp(a[k]) && !strstr(n,"NtUser")) memcpy(g_was[k], (void*)a[k], 32);
        fflush(g_log);
    }
    LeaveCriticalSection(&g_cs);
    u64 r = g_real[i](a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11]);
    DWORD e = GetLastError();
    EnterCriticalSection(&g_cs);
    if (!quiet) {
        fprintf(g_log, "[%lu]   %s = %llx (last error %lu)\n", GetCurrentThreadId(), n, r, e);
        for (int k = 0; k < 8; k++) if (okp(a[k]) && !strstr(n,"NtUser")) if (memcmp(g_was[k], (void*)a[k], 32)) { char t[16]; sprintf(t, "was%d", k); hex(t, (u64)g_was[k], 32); sprintf(t, "now%d", k); hex(t, a[k], 32); }
        fflush(g_log);
    }
    if (strstr(n, "CreateChannel") && (int)r >= 0) { g_chan[g_chans] = *(u32*)a[0]; g_chan_mem[g_chans] = *(u64*)a[2]; g_chans++; }
    LeaveCriticalSection(&g_cs);
    SetLastError(e);
    return r;
}
template<int I> static u64 T(u64 a,u64 b,u64 c,u64 d,u64 e,u64 f,u64 g,u64 h,u64 i,u64 j,u64 k,u64 l) { u64 x[12]={a,b,c,d,e,f,g,h,i,j,k,l}; return spied(I,x); }
template<int I> struct Fill { static void go(void **t) { t[I]=(void*)&T<I>; Fill<I-1>::go(t); } };
template<> struct Fill<-1> { static void go(void **) {} };
static void *g_t[SPY];
static void spy_init(FILE *f) { g_log = f; InitializeCriticalSection(&g_cs); Fill<SPY-1>::go(g_t); }
static void spy_on(const wchar_t *lib, const char *only) {
    BYTE *b = (BYTE*)LoadLibraryW(lib); if (!b) { fprintf(g_log, "no %ls\n", lib); return; }
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS*)(b + ((IMAGE_DOS_HEADER*)b)->e_lfanew);
    DWORD va = nt->OptionalHeader.DataDirectory[1].VirtualAddress;
    for (IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR*)(b + va); d->Name; d++) {
        const char *dll = (const char*)(b + d->Name);
        if (_stricmp(dll, "win32u.dll")) continue;
        IMAGE_THUNK_DATA *names = (IMAGE_THUNK_DATA*)(b + d->OriginalFirstThunk), *iat = (IMAGE_THUNK_DATA*)(b + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, iat++) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
            const char *n = (const char*)((IMAGE_IMPORT_BY_NAME*)(b + names->u1.AddressOfData))->Name;
            bool want = false; char list[1024]; strcpy(list, only);
            for (char *p = strtok(list, " "); p; p = strtok(0, " ")) if (strstr(n, p)) want = true;
            if (!want || g_n >= SPY) continue;
            DWORD old; VirtualProtect(&iat->u1.Function, 8, PAGE_READWRITE, &old);
            g_name[g_n] = n; g_real[g_n] = (Fn)iat->u1.Function;
            iat->u1.Function = (u64)g_t[g_n]; g_n++;
            VirtualProtect(&iat->u1.Function, 8, old, &old);
        }
    }
}
