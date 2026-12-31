// libs: ole32 oleaut32 uuid user32
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

#define XMLNS "xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'"
#define CLSID1 "{11111111-2222-3333-4444-555555555501}"
#define CLSID2 "{11111111-2222-3333-4444-555555555502}"
#define IID1 "{11111111-2222-3333-4444-555555555503}"
#define TLB1 "{11111111-2222-3333-4444-555555555504}"
#define IID2 "{11111111-2222-3333-4444-555555555505}"
#define CLR1 "{11111111-2222-3333-4444-555555555506}"
#define CLR2 "{11111111-2222-3333-4444-555555555507}"
#define PROXY "{11111111-2222-3333-4444-555555555508}"

static void *kept;

static HRESULT STDMETHODCALLTYPE thing_ask(IClassFactory *me, REFIID iid, void **out) {
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) {
        *out = NULL;
        return E_NOINTERFACE;
    }
    *out = me;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE thing_count(IClassFactory *me) { return 1; }
static HRESULT STDMETHODCALLTYPE thing_make(IClassFactory *me, IUnknown *outer, REFIID iid, void **out) {
    return thing_ask(me, iid, out);
}
static HRESULT STDMETHODCALLTYPE thing_lock(IClassFactory *me, BOOL on) { return S_OK; }
static IClassFactoryVtbl table = {thing_ask, thing_count, thing_count, thing_make, thing_lock};
static IClassFactory factory = {&table};

#ifdef _WIN64
#pragma comment(linker, "/export:DllGetClassObject,PRIVATE")
#else
#pragma comment(linker, "/export:DllGetClassObject=_DllGetClassObject@12,PRIVATE")
#endif
HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID id, REFIID iid, void **out) {
    WCHAR t[64];
    StringFromGUID2(id, t, 64);
    printf("  asked for %ls\n", t);
    return thing_ask(&factory, iid, out);
}

static char place[MAX_PATH];

static HANDLE make(const char *text) {
    FILE *f = fopen(place, "wb");
    fwrite(text, 1, strlen(text), f);
    fclose(f);
    ACTCTXA a = {sizeof a};
    a.lpSource = place;
    HANDLE h = CreateActCtxA(&a);
    if (h == INVALID_HANDLE_VALUE)
        printf("refused %lu\n", GetLastError());
    remove(place);
    return h;
}
static int made_up(const ULONG *g) { return g[0] != 0x11111111 && g[0] != 0x00020424; }
static void word(ULONG section, ULONG i, const ULONG *all) {
    if (section == 4 && i >= 7 && i < 11 && made_up(all + 7))
        printf("made up ");
    else
        printf("%08lx", all[i]);
}
static void dump(ULONG section, int rows, const char *what, BOOL r, ACTCTX_SECTION_KEYED_DATA *d, DWORD e) {
    printf("%s: %d %lu", what, r, r ? 0 : e);
    if (!r) {
        puts("");
        return;
    }
    printf(" format %lu length %lu, of all %lu, assembly %lu\n", d->ulDataFormatVersion, d->ulLength, d->ulSectionGlobalDataLength, d->ulAssemblyRosterIndex);
    ULONG data[100] = {0};
    memcpy(data, d->lpData, d->ulLength);
    for (ULONG i = 0; i * 4 < d->ulLength; i++) {
        printf(i % 8 ? " " : i ? "\n   " : "   ");
        word(section, i, data);
    }
    puts("");
    ULONG total = d->ulSectionTotalLength;
    const unsigned char *s = d->lpSectionBase, *g = d->lpSectionGlobalData;
    printf("  section %lu, starts", total);
    for (int i = 0; i < 44; i += 4)
        printf(" %lx", *(ULONG *)(s + i));
    puts("");
    if (rows) {
        ULONG n = *(ULONG *)(s + 20), at = *(ULONG *)(s + 24), others = 0;
        for (ULONG i = 0; i < n; i++) {
            const ULONG *r = (ULONG *)(s + at + i * (section == 7 ? 24 : 28));
            if (section == 7)
                printf("  row %lx %lx %lx %lx %lx %lx\n", r[0], r[1], r[2], r[3], r[4], r[5]);
            else if (made_up(r))
                others++;
            else
                printf("  row %08lx %08lx: %lx %lx\n", r[0], r[3], r[5], r[6]);
        }
        printf("  and %lu made up ones\n", others);
    }
    if (section == 7) {
        ACTCTX_SECTION_KEYED_DATA c = {sizeof c};
        const ULONG *own = (ULONG *)(s + data[2]);
        printf("  its class is found by the number: %d\n", FindActCtxSectionGuid(0, NULL, 4, (GUID *)own, &c));
        printf("  and is %08lx\n", ((ULONG *)c.lpData)[14]);
    } else if (g) {
        printf("  for all at %d:", (int)(g - s));
        for (ULONG i = 0; i < d->ulSectionGlobalDataLength; i += 4)
            printf(" %lx", *(ULONG *)(g + i));
        puts("");
    }
}
static void by_id(ULONG section, const wchar_t *id) {
    CLSID c;
    char what[80];
    CLSIDFromString(id, &c);
    ACTCTX_SECTION_KEYED_DATA d = {sizeof d};
    BOOL r = FindActCtxSectionGuid(0, NULL, section, &c, &d);
    DWORD e = GetLastError();
    sprintf(what, "%lu %.38ls", section, id);
    dump(section, 1, what, r, &d, e);
}
static void by_name(ULONG section, const wchar_t *n) {
    char what[80];
    ACTCTX_SECTION_KEYED_DATA d = {sizeof d};
    BOOL r = FindActCtxSectionStringW(0, NULL, section, n, &d);
    DWORD e = GetLastError();
    sprintf(what, "%lu %ls", section, n);
    dump(section, 1, what, r, &d, e);
}

int main(void) {
    static char text[8000];
    char own[MAX_PATH];
    GetModuleFileNameA(NULL, own, MAX_PATH);
    char *file = strrchr(own, '\\') + 1;
    sprintf(place, "%.*sside.manifest", (int)(file - own), own);
    ULONG_PTR cookie;
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    sprintf(text,
            "<assembly " XMLNS "><assemblyIdentity name='Pd.Side' version='1.2.3.4' type='win32' processorArchitecture='*'/>"
            "<file name='%s'>"
            "<comClass clsid='" CLSID1 "' threadingModel='Both' progid='Pd.Thing.1' description='a thing' tlbid='" TLB1 "' "
            "miscStatus='recomposeonresize' miscStatusContent='insideout,activatewhenvisible'><progid>Pd.Thing</progid></comClass>"
            "<comClass clsid='" CLSID2 "'/>"
            "<typelib tlbid='" TLB1 "' version='1.7' helpdir='help' resourceid='3' flags='hidden,control'/>"
            "<comInterfaceProxyStub name='IOne' iid='" IID1 "' numMethods='5' baseInterface='{00000000-0000-0000-C000-000000000046}' "
            "tlbid='" TLB1 "' proxyStubClsid32='" PROXY "' threadingModel='Free'/></file>"
            "<comInterfaceExternalProxyStub name='ITwo' iid='" IID2 "' tlbid='" TLB1 "' proxyStubClsid32='{00020424-0000-0000-C000-000000000046}'/>"
            "<clrClass clsid='" CLR1 "' name='Some.Klass' progid='Some.Klass.1' description='text' threadingModel='Both' runtimeVersion='v4.0.30319'/>"
            "<clrSurrogate clsid='" CLR2 "' name='Some.Value' runtimeVersion='v2.0.50727'/>"
            "</assembly>",
            file);
    HANDLE h = make(text);
    ActivateActCtx(h, &cookie);
    static const wchar_t *ids[] = {L"" CLSID1, L"" CLSID2, L"" IID1, L"" TLB1, L"" IID2, L"" CLR1, L"" CLR2, L"" PROXY};
    for (int i = 0; i < 8; i++)
        for (int s = 4; s < 7; s++)
            by_id(s, ids[i]);
    for (int i = 5; i < 7; i++)
        by_id(9, ids[i]);
    by_name(7, L"Pd.Thing.1");
    by_name(7, L"Pd.Thing");
    by_name(7, L"Some.Klass.1");
    by_name(2, L"some.dll");

    CLSID c = {0}, back = {0};
    CLSIDFromString(L"" CLSID1, &c);
    LPOLESTR t = NULL;
    HRESULT r = ProgIDFromCLSID(&c, &t);
    printf("name of the class: %08lx %ls\n", r, t ? t : L"");
    r = CLSIDFromProgID(L"Pd.Thing", &back);
    printf("class of the name: %08lx, made up %d\n", r, made_up((ULONG *)&back));
    CLSID stub = {0};
    IIDFromString(L"" IID2, &back);
    r = CoGetPSClsid(&back, &stub);
    printf("stub: %08lx %08lx\n", r, stub.Data1);
    IIDFromString(L"" IID1, &back);
    r = CoGetPSClsid(&back, &stub);
    printf("stub: %08lx %08lx\n", r, stub.Data1);
    IUnknown *u = NULL;
    r = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    printf("made: %08lx\n", r);
    DeactivateActCtx(0, cookie);
    r = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    printf("made without the context: %08lx\n", r);

    static const char *parts[] = {
        "<comClass clsid='%s' threadingModel='Apartment'/>",
        "<comClass clsid='%s' threadingModel='Free' miscStatusIcon='onlyiconic,insertnotreplace'/>",
        "<comClass clsid='%s' threadingModel='Neutral' miscStatusDocPrint='static' miscStatusThumbnail='alignable'/>",
        "<comClass clsid='%s' threadingModel='both' description='x'/>",
        "<comClass clsid='%s' threadingModel='Other'/>",
        "<comClass clsid='%s' miscStatus='nothing'/>",
        "<comClass clsid='%s'/><comClass clsid='" CLSID1 "'/>",
        "<comClass/>",
        "<comClass clsid='11111111-2222-3333-4444-555555555501'/>",
        "<comClass clsid='%s' other='1'/>",
        "<comClass clsid='%s'><other/></comClass>",
        "<typelib tlbid='%s' version='1.0'/>",
        "<typelib tlbid='%s' version='1.0' helpdir='' flags='restricted'/>",
        "<typelib tlbid='%s' version='1.0' flags='nothing'/>",
        "<typelib tlbid='%s' version='1'/>",
        "<typelib tlbid='%s'/>",
        "<typelib version='1.0'/>",
        "<comInterfaceProxyStub iid='%s' name='IOne'/>",
        "<comInterfaceProxyStub iid='%s'/>",
        "<comInterfaceProxyStub name='IOne'/>",
    };
    static const char *outer[] = {
        "<description>%s</description>",
        "<comInterfaceExternalProxyStub iid='%s' name='IOne' numMethods='3'/>",
        "<comInterfaceExternalProxyStub iid='%s'/>",
        "<clrClass clsid='%s' name='Some.Klass' threadingModel='Both'/>",
        "<clrClass clsid='%s' name='Some.Klass'><progid>Other.Klass</progid></clrClass>",
        "<clrClass clsid='%s'/>",
        "<clrSurrogate clsid='%s' name='Some.Value'/>",
        "<clrSurrogate clsid='%s'/>",
        "<clrClass clsid='%s' name='Some.Klass'/><clrClass clsid='" CLSID2 "' name='Other.Klass'/>",
        "<clrClass clsid='%s' name='Some.Klass' threadingModel='Free' tlbid='" TLB1 "'/>",
        "<clrClass clsid='%s' name='Some.Klass' miscStatus='static'/>",
        "<comInterfaceExternalProxyStub iid='%s' name='IOne' threadingModel='Both'/>",
        "<comInterfaceExternalProxyStub iid='%s' name='IOne' other='1'/>",
    };
    int inside = sizeof parts / sizeof *parts, all = inside + sizeof outer / sizeof *outer;
    for (int i = 0; i < all; i++) {
        const char *form = i < inside ? parts[i] : outer[i - inside];
        char part[600];
        sprintf(part, form, CLSID1);
        printf("\n%s\n", form);
        sprintf(text, "<assembly " XMLNS "><assemblyIdentity name='Pd.Side' version='1.2.3.4' type='win32' processorArchitecture='*'/>");
        sprintf(text + strlen(text), i < inside ? "<file name='some.dll'>%s</file></assembly>" : "%s</assembly>", part);
        h = make(text);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        ActivateActCtx(h, &cookie);
        for (int s = 4; s < 10; s++)
            if (s != 7 && s != 8)
                by_id(s, L"" CLSID1);
        by_name(7, L"Other.Klass");
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(h);
    }
    return 0;
}
