// rpcrt4: the functions called by proxies that MIDL generates, here for an interface without
// methods, and UUIDs.
// libs: ole32 uuid rpcrt4 advapi32
#define COBJMACROS
#include "api.h"
#include <objbase.h>
#include <rpcproxy.h>

static const IID IID_IPdThing = {0x5a1c7e04, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static const CLSID maker = {0x5a1c7e05, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
#define KEYS "Software\\PdTest"
#define INTERFACE_KEY "Interface\\{5A1C7E04-3B4D-4C5E-9122-334455667788}"
#define CLASS_KEY "CLSID\\{5A1C7E05-3B4D-4C5E-9122-334455667788}"

static CStdPSFactoryBuffer factory;
ULONG STDMETHODCALLTYPE CStdStubBuffer_Release(IRpcStubBuffer *t) {
    return NdrCStdStubBuffer_Release(t, (IPSFactoryBuffer *)&factory);
}
static CINTERFACE_PROXY_VTABLE(3) proxy = {{&IID_IPdThing}, {IUnknown_QueryInterface_Proxy, IUnknown_AddRef_Proxy, IUnknown_Release_Proxy}};
static const CInterfaceStubVtbl stub = {{&IID_IPdThing, 0, 3, 0}, {CStdStubBuffer_METHODS}};
static const CInterfaceProxyVtbl *const proxies[] = {(const CInterfaceProxyVtbl *)&proxy, 0};
static const CInterfaceStubVtbl *const stubs[] = {&stub, 0};
static PCInterfaceName const names[] = {"IPdThing", 0};
static int STDMETHODCALLTYPE find(const IID *id, int *index) {
    *index = 0;
    return IsEqualIID(id, &IID_IPdThing);
}
static const ExtendedProxyFileInfo file = {(const PCInterfaceProxyVtblList *)proxies, (const PCInterfaceStubVtblList *)stubs, names, 0, find, 1, 2, 0, 0, 0, 0};
static const ProxyFileInfo *list[] = {&file, 0};

static LONG held;
static HRESULT STDMETHODCALLTYPE query(IUnknown *t, REFIID id, void **out) {
    BOOL ok = IsEqualIID(id, &IID_IUnknown) || IsEqualIID(id, &IID_IPdThing);
    *out = ok ? t : NULL;
    if (ok) held++;
    return ok ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE add(IUnknown *t) { return ++held; }
static ULONG STDMETHODCALLTYPE drop(IUnknown *t) { return --held; }
static IUnknownVtbl table = {query, add, drop};
static IUnknown thing = {&table};

T(NdrCStdStubBuffer_Release) {
    IPSFactoryBuffer *f = NULL;
    IRpcStubBuffer *s = NULL, *t = NULL;
    say("%lx", CoInitializeEx(NULL, COINIT_MULTITHREADED));
    say("factory %lx", NdrDllGetClassObject(&maker, &IID_IPSFactoryBuffer, (void **)&f, list, &maker, &factory));
    LONG before = factory.RefCount;
    held = 1;
    say("stub %lx", IPSFactoryBuffer_CreateStub(f, &IID_IPdThing, &thing, &s));
    say("factory held once more %ld, thing %ld", factory.RefCount - before, held);
    say("a second one of it %lu", IRpcStubBuffer_AddRef(s));
    say("released %lu", NdrCStdStubBuffer_Release(s, (IPSFactoryBuffer *)&factory));
    IRpcStubBuffer_Disconnect(s);
    say("thing given back %ld", held);
    say("released %lu", NdrCStdStubBuffer_Release(s, (IPSFactoryBuffer *)&factory));
    say("factory as before %d", factory.RefCount == before);
    IPSFactoryBuffer_CreateStub(f, &IID_IPdThing, NULL, &t);
    say("%lu", IRpcStubBuffer_Release(t));
    say("other interface %lx", IPSFactoryBuffer_CreateStub(f, &IID_IPersist, &thing, &t));
    IPSFactoryBuffer_Release(f);
    CoUninitialize();
}
static BOOL there(HKEY k, const char *name) {
    HKEY h;
    if (RegOpenKeyExA(k, name, 0, KEY_READ, &h)) return FALSE;
    RegCloseKey(h);
    return TRUE;
}
T(NdrDllUnregisterProxy) {
    HKEY own;
    RegCreateKeyExA(HKEY_CURRENT_USER, KEYS "\\classes", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &own, NULL);
    char me[MAX_PATH];
    GetModuleFileNameA(NULL, me, MAX_PATH);
    RegSetKeyValueA(own, INTERFACE_KEY, NULL, REG_SZ, "IPdThing", 9);
    RegSetKeyValueA(own, INTERFACE_KEY "\\ProxyStubClsid32", NULL, REG_SZ, strchr(CLASS_KEY, '{'), 39);
    RegSetKeyValueA(own, INTERFACE_KEY "\\NumMethods", NULL, REG_SZ, "3", 2);
    RegSetKeyValueA(own, CLASS_KEY "\\InProcServer32", NULL, REG_SZ, me, (DWORD)strlen(me) + 1);
    LONG r = RegOverridePredefKey(HKEY_CLASSES_ROOT, own);
    say("%ld, interface %d, class %d", r, there(HKEY_CLASSES_ROOT, INTERFACE_KEY), there(HKEY_CLASSES_ROOT, CLASS_KEY));
    if (!r) {
        say("%lx", NdrDllUnregisterProxy(GetModuleHandleA(NULL), list, &maker));
        say("interface %d, class %d", there(own, INTERFACE_KEY), there(own, CLASS_KEY));
        say("nothing left to do %lx", NdrDllUnregisterProxy(GetModuleHandleA(NULL), list, &maker));
        say("no module %lx", NdrDllUnregisterProxy(NULL, list, &maker));

        RegOverridePredefKey(HKEY_CLASSES_ROOT, NULL);
    }
    RegCloseKey(own);
    say("cleaned %ld", RegDeleteTreeA(HKEY_CURRENT_USER, KEYS));
}
T(UuidCreateSequential) {
    UUID a, b;
    memset(&a, 0xcc, sizeof a);
    RPC_STATUS r = UuidCreateSequential(&a);
    say("%d", r == RPC_S_OK || r == RPC_S_UUID_LOCAL_ONLY);
    say("the same answer %d", UuidCreateSequential(&b) == r);
    say("kind %x, %x", a.Data3 >> 12, a.Data4[0] >> 6);
    say("not the same %d, from the same place %d", memcmp(&a, &b, sizeof a) != 0, !memcmp(a.Data4 + 2, b.Data4 + 2, 6));
    ULONG64 x = (ULONG64)(a.Data3 & 0xfff) << 48 | (ULONG64)a.Data2 << 32 | a.Data1, y = (ULONG64)(b.Data3 & 0xfff) << 48 | (ULONG64)b.Data2 << 32 | b.Data1;
    say("the second is later %d", y > x);
}
