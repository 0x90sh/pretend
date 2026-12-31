// WNF state names that a program creates itself: access, wrong types, sizes and change stamps.
// libs: ntdll advapi32
#include <windows.h>
#include <stdio.h>

// State names are XORed with this value.
#define KEY 0x41c64e6da3bc0074ull
#define NT(name, ...) LONG(NTAPI *name)(__VA_ARGS__) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "Nt" #name)

int main(void) {
    NT(CreateWnfStateName, ULONG64 *, int, int, BOOLEAN, const void *, ULONG, void *);
    NT(DeleteWnfStateName, const ULONG64 *);
    NT(DeleteWnfStateData, const ULONG64 *, const void *);
    NT(QueryWnfStateData, const ULONG64 *, const void *, const void *, ULONG *, void *, ULONG *);
    NT(UpdateWnfStateData, const ULONG64 *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    NT(QueryWnfStateNameInformation, const ULONG64 *, int, const void *, void *, ULONG);
    NT(SubscribeWnfStateChange, const ULONG64 *, ULONG, ULONG, ULONG64 *);
    NT(UnsubscribeWnfStateChange, const ULONG64 *);
    SECURITY_DESCRIPTOR all, none;
    ACL empty;
    InitializeSecurityDescriptor(&all, 1), SetSecurityDescriptorDacl(&all, TRUE, NULL, FALSE);
    InitializeAcl(&empty, sizeof empty, ACL_REVISION);
    InitializeSecurityDescriptor(&none, 1), SetSecurityDescriptorDacl(&none, TRUE, &empty, FALSE);
    ULONG64 n = 0, id;
    ULONG stamp = 77, size = 16, v;
    char b[5000] = "";
    GUID kind = {1, 2, 3}, other = {5};
    LONG s;

    printf("wrong lifetime %lx, scope %lx, size %lx, no rights %lx\n", CreateWnfStateName(&n, 9, 4, 0, NULL, 16, &all), CreateWnfStateName(&n, 3, 9, 0, NULL, 16, &all), CreateWnfStateName(&n, 3, 4, 0, NULL, 4097, &all), CreateWnfStateName(&n, 3, 4, 0, NULL, 16, NULL));
    printf("for longer than the process %lx %lx\n", CreateWnfStateName(&n, 1, 4, 0, NULL, 16, &all), CreateWnfStateName(&n, 2, 4, 0, NULL, 16, &all));

    printf("made %lx\n", CreateWnfStateName(&n, 3, 4, FALSE, &kind, 16, &all));
    printf("version, lifetime and scope %llx\n", (n ^ KEY) & 0x7ff);
    s = QueryWnfStateData(&n, &kind, NULL, &stamp, b, &size);
    printf("empty %lx, stamp %lu, %lu bytes\n", s, stamp, size);
    printf("published %lx, without its type %lx, with another %lx\n", UpdateWnfStateData(&n, "abc", 3, &kind, NULL, 0, 0), UpdateWnfStateData(&n, "a", 1, NULL, NULL, 0, 0), UpdateWnfStateData(&n, "a", 1, &other, NULL, 0, 0));
    size = 16, s = QueryWnfStateData(&n, &kind, NULL, &stamp, b, &size);
    printf("read %lx, stamp %lu, %.*s\n", s, stamp, (int)size, b);
    size = 1, s = QueryWnfStateData(&n, &kind, NULL, &stamp, b, &size);
    printf("little room %lx, needs %lu\n", s, size);
    size = 16, printf("read as another type %lx\n", QueryWnfStateData(&n, &other, NULL, &stamp, b, &size));
    printf("too much %lx, wrong stamp %lx, right one %lx\n", UpdateWnfStateData(&n, b, 17, &kind, NULL, 0, 0), UpdateWnfStateData(&n, "a", 1, &kind, NULL, 55, 1), UpdateWnfStateData(&n, "a", 1, &kind, NULL, 1, 1));
    for (int i = 0; i < 4; i++) v = 9, s = QueryWnfStateNameInformation(&n, i, NULL, &v, 4), printf("question %d: %lx %lu\n", i, s, v);
    printf("somebody waits %lx\n", SubscribeWnfStateChange(&n, 0, 1, &id));
    v = 9, s = QueryWnfStateNameInformation(&n, 1, NULL, &v, 4), printf("question 1: %lx %lu\n", s, v);
    s = UnsubscribeWnfStateChange(&n), printf("no longer %lx, again %lx\n", s, UnsubscribeWnfStateChange(&n));
    s = DeleteWnfStateName(&n), printf("gone %lx, again %lx\n", s, DeleteWnfStateName(&n));
    printf("afterwards: write %lx, wait %lx, delete %lx\n", UpdateWnfStateData(&n, "a", 1, &kind, NULL, 0, 0), SubscribeWnfStateChange(&n, 0, 1, &id), DeleteWnfStateData(&n, NULL));

    n = 5, size = 16, printf("no name at all %lx\n", QueryWnfStateData(&n, NULL, NULL, &stamp, b, &size));
    n = KEY ^ (1 | 3 << 4 | 0x7777ull << 11), size = 16, printf("one that nobody made %lx\n", QueryWnfStateData(&n, NULL, NULL, &stamp, b, &size));
    CreateWnfStateName(&n, 3, 4, FALSE, NULL, 16, &none);
    size = 16, printf("without rights: read %lx, write %lx, delete %lx\n", QueryWnfStateData(&n, NULL, NULL, &stamp, b, &size), UpdateWnfStateData(&n, "a", 1, NULL, NULL, 0, 0), DeleteWnfStateName(&n));
    return 0;
}
