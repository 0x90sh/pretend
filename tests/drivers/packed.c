/* A packed driver: decrypts another one (packed.h, made by run.py from hello.sys), maps and relocates
   it, resolves its imports and calls its entry. */
#include <ntifs.h>
#include <ntimage.h>
#include "packed.h"

extern PLIST_ENTRY PsLoadedModuleList;
typedef struct { LIST_ENTRY Links; PVOID x[4]; PVOID Base, Entry; ULONG Size; UNICODE_STRING Full, Name; } LDR;
static PUCHAR Image;
static PDRIVER_UNLOAD Inner;

static PVOID Module(PCSTR name)
{
    PLIST_ENTRY l;
    UNICODE_STRING u;
    ANSI_STRING a;
    PVOID base = NULL;
    RtlInitAnsiString(&a, name);
    if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&u, &a, TRUE)))
        return NULL;
    for (l = PsLoadedModuleList->Flink; l != PsLoadedModuleList && !base; l = l->Flink)
        if (RtlEqualUnicodeString(&((LDR *)l)->Name, &u, TRUE))
            base = ((LDR *)l)->Base;
    RtlFreeUnicodeString(&u);
    return base;
}
static PVOID Export(PUCHAR base, PCSTR name)
{
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)base)->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY e = (PIMAGE_EXPORT_DIRECTORY)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    PULONG names = (PULONG)(base + e->AddressOfNames), f = (PULONG)(base + e->AddressOfFunctions);
    PUSHORT o = (PUSHORT)(base + e->AddressOfNameOrdinals);
    LONG low = 0, high = (LONG)e->NumberOfNames - 1;
    while (low <= high) {
        LONG k = (low + high) / 2, c = strcmp(name, (PCSTR)(base + names[k]));
        if (!c)
            return base + f[o[k]];
        if (c < 0)
            high = k - 1;
        else
            low = k + 1;
    }
    return NULL;
}
static VOID Unload(PDRIVER_OBJECT o)
{
    if (Inner)
        Inner(o);
    DbgPrint("the stub goes\n");
    ExFreePoolWithTag(Image, 'kcaP');
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    PIMAGE_NT_HEADERS nt;
    PIMAGE_SECTION_HEADER s;
    PIMAGE_IMPORT_DESCRIPTOR d;
    PUCHAR file;
    ULONG i, k, key = PACKED_KEY;
    LONG_PTR move;
    NTSTATUS r;

    file = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(Packed), 'kcaP');
    if (!file)
        return STATUS_INSUFFICIENT_RESOURCES;
    for (i = 0; i < sizeof(Packed); i++) {
        key = key * 1664525 + 1013904223;
        file[i] = Packed[i] ^ (UCHAR)(key >> 24);
    }
    nt = (PIMAGE_NT_HEADERS)(file + ((PIMAGE_DOS_HEADER)file)->e_lfanew);
#pragma warning(suppress : 4996)
    Image = ExAllocatePoolWithTag(NonPagedPoolExecute, nt->OptionalHeader.SizeOfImage, 'kcaP');
    if (!Image) {
        ExFreePoolWithTag(file, 'kcaP');
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(Image, nt->OptionalHeader.SizeOfImage);
    RtlCopyMemory(Image, file, nt->OptionalHeader.SizeOfHeaders);
    s = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
        RtlCopyMemory(Image + s[i].VirtualAddress, file + s[i].PointerToRawData, s[i].SizeOfRawData);
    ExFreePoolWithTag(file, 'kcaP');
    nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    move = (LONG_PTR)Image - (LONG_PTR)nt->OptionalHeader.ImageBase;
    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        PIMAGE_BASE_RELOCATION b = (PIMAGE_BASE_RELOCATION)(Image + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
        for (; b->SizeOfBlock; b = (PIMAGE_BASE_RELOCATION)((PUCHAR)b + b->SizeOfBlock)) {
            PUSHORT e = (PUSHORT)(b + 1);
            for (k = 0; k < (b->SizeOfBlock - sizeof(*b)) / 2; k++)
                if (e[k] >> 12 == IMAGE_REL_BASED_DIR64)
                    *(PLONG_PTR)(Image + b->VirtualAddress + (e[k] & 0xfff)) += move;
        }
    }
    for (d = (PIMAGE_IMPORT_DESCRIPTOR)(Image + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress); d->Name; d++) {
        PVOID m = Module((PCSTR)(Image + d->Name));
        PIMAGE_THUNK_DATA t = (PIMAGE_THUNK_DATA)(Image + d->OriginalFirstThunk), to = (PIMAGE_THUNK_DATA)(Image + d->FirstThunk);
        DbgPrint("module %s %d\n", Image + d->Name, m != NULL);
        for (; m && t->u1.AddressOfData; t++, to++) {
            to->u1.Function = (ULONG_PTR)Export(m, (PCSTR)((PIMAGE_IMPORT_BY_NAME)(Image + t->u1.AddressOfData))->Name);
            if (!to->u1.Function)
                DbgPrint("missing %s\n", ((PIMAGE_IMPORT_BY_NAME)(Image + t->u1.AddressOfData))->Name);
        }
    }
    // the Windows loader sets the stack cookie of every driver, so a packer has to do it as well
    {
        PIMAGE_DATA_DIRECTORY c = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        PIMAGE_LOAD_CONFIG_DIRECTORY64 l = (PIMAGE_LOAD_CONFIG_DIRECTORY64)(Image + c->VirtualAddress);
        if (c->VirtualAddress && l->SecurityCookie)
            *(PULONG64)l->SecurityCookie = (__rdtsc() ^ (ULONG64)Image) & 0xffffffffffff;
    }
    DbgPrint("goes into what was packed\n");
    r = ((PDRIVER_INITIALIZE)(Image + nt->OptionalHeader.AddressOfEntryPoint))(o, path);
    Inner = o->DriverUnload;
    o->DriverUnload = Unload;
    return r;
}
