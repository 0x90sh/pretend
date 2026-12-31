#include <windows.h>
#include <stdio.h>

static unsigned char *room;
static ULONG_PTR back;
static LONG CALLBACK veh(EXCEPTION_POINTERS *x) {
    EXCEPTION_RECORD *r = x->ExceptionRecord;
    if (!back) return EXCEPTION_CONTINUE_SEARCH;
    printf(" %lx at %d, %lu values", r->ExceptionCode, (int)((ULONG_PTR)r->ExceptionAddress - (ULONG_PTR)room), r->NumberParameters);
    if (r->NumberParameters == 2) printf(" %Id %Id", (INT_PTR)r->ExceptionInformation[0], (INT_PTR)r->ExceptionInformation[1]);
#ifdef _WIN64
    x->ContextRecord->Rip = back;
#else
    x->ContextRecord->Eip = back;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void go(int prefixes, const char *hex) {
    int n = prefixes;
    memset(room, 0x90, 64);
    memset(room, 0x66, prefixes);
    for (const char *p = hex; *p; p += 2) {
        unsigned v;
        sscanf(p, "%2x", &v);
        room[n++] = (unsigned char)v;
    }
    room[60] = 0xc3;
    back = (ULONG_PTR)room + 60;
    printf("%d %s:", prefixes, hex);
    ((void (*)(void))room)();
    back = 0;
    printf("\n");
}
int main(void) {
    room = VirtualAlloc(0, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    AddVectoredExceptionHandler(1, veh);
    // nop, ud2, mov eax, [esp], hlt: more than 15 bytes are too long, whatever they are
    static const char *longs[] = {"90", "0f0b", "8b0424", "f4"};
    for (int i = 0; i < 4; i++)
        for (int n = 0; n < 17; n++) go(n, longs[i]);
    static const char *all[] = {
        "0f33", "0f32", "0f30", "0f08", "0f09", "f30f09", "0f06", "0f0110", "0f0118", "0f01f0", "0f00d8", "0f00d0", "0f0138", "0f20c0", "0f22c0", "0f21c0", "0f23c0", "ec", "e440", "ee", "6c", "6e",
        "fa", "fb", "0f01f8", "0f01d1", "0f07", "0f35", "cf",
        "66f3f4", "f2f3f4", "f0f4", "f0f3f4", "2ef4", "2e3ef4", "642ef4", "66f366f4", "6667f32ef4", "f00f01f8", "660f01f8",
        "0f01e0", "0f00c0", "0f00c8", "0f014424f0", "0f014c24f0",
        "0f01c1", "0f01c4", "0f01d9", "0f78c0", "0fc730", "f30fc730", "0f01de", "0f01dd", "0f01cb", "0f01ca", "0faa", "0f37", "0f01cf", "0f01d7", "0f01c5", "0f01c8", "0f01c9", "0f01fa", "0f01fc", "0f3f070b",
        "0fb9c0", "0fffc0", "0f04", "31c90f01ee", "31c931d231c00f01ef", "b9090000000f01d0",
        "cd00", "cd04", "cd20", "cd2c", "cd80", "cdff", "ce", "d6", "63c8"};
    for (int i = 0; i < sizeof all / sizeof *all; i++) go(0, all[i]);
    return 0;
}
