#define COBJMACROS
#include <initguid.h>
#include "net.h"
#include <netlistmgr.h>
#include <ocidl.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

static INetworkListManager *list(void) {
    static INetworkListManager *l;
    if (l) return l;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL, &IID_INetworkListManager, (void **)&l);
    return l;
}
static INetwork *network(void) {
    IEnumNetworks *e = NULL;
    INetwork *n = NULL;
    ULONG k;
    INetworkListManager_GetNetworks(list(), NLM_ENUM_NETWORK_CONNECTED, &e);
    if (e) IEnumNetworks_Next(e, 1, &n, &k), IEnumNetworks_Release(e);
    return n;
}
static INetworkConnection *connection(void) {
    IEnumNetworkConnections *e = NULL;
    INetworkConnection *n = NULL;
    INetwork *w = network();
    ULONG k;
    if (w) INetwork_GetNetworkConnections(w, &e);
    if (e) IEnumNetworkConnections_Next(e, 1, &n, &k), IEnumNetworkConnections_Release(e);
    return n;
}

T(NetworkListManager) {
    INetworkListManager *l = NULL;
    IUnknown *u;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    say("%lx", CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL, &IID_INetworkListManager, (void **)&l));
    say("dispatch %lx", INetworkListManager_QueryInterface(l, &IID_IDispatch, (void **)&u));
    VARIANT_BOOL b = 9;
    HRESULT r = INetworkListManager_get_IsConnected(l, &b);
    say("connected %lx %d", r, b);
    b = 9;
    r = INetworkListManager_get_IsConnectedToInternet(l, &b);
    say("internet %lx %d", r, b == VARIANT_TRUE || b == VARIANT_FALSE);
    NLM_CONNECTIVITY c = 0;
    r = INetworkListManager_GetConnectivity(l, &c);
    say("connectivity %lx, version 4 %d, internet the same %d", r, (c & (NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV4_LOCALNETWORK)) != 0, (b != 0) == ((c & (NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET)) != 0));
    IDispatch *d = (IDispatch *)u;
    OLECHAR *name = L"IsConnected";
    DISPID id = 0;
    DISPPARAMS none = {0};
    VARIANT v;
    GUID zero = {0};
    VariantInit(&v);
    say("name %lx", IDispatch_GetIDsOfNames(d, &zero, &name, 1, 0, &id));
    r = IDispatch_Invoke(d, id, &zero, 0, DISPATCH_PROPERTYGET, &none, &v, NULL, NULL);
    say("%ld: %lx %d %d", id, r, v.vt, v.boolVal);
}
T(IEnumNetworks) {
    IEnumNetworks *e = NULL, *o = NULL;
    INetwork *n[9] = {0};
    IEnumVARIANT *v = NULL;
    ULONG k = 0;
    say("%lx", INetworkListManager_GetNetworks(list(), NLM_ENUM_NETWORK_CONNECTED, &e));
    HRESULT r = IEnumNetworks_Next(e, 9, n, &k);
    say("all %lx %d", r, k > 0 && n[0] && !n[k]);
    r = IEnumNetworks_Next(e, 1, n + 8, &k);
    say("one more %lx %lu", r, k);
    say("skip %lx", IEnumNetworks_Skip(e, 1));
    say("again %lx", IEnumNetworks_Reset(e));
    say("skip %lx", IEnumNetworks_Skip(e, 1));
    say("skip many %lx", IEnumNetworks_Skip(e, 99));
    say("copy %lx", IEnumNetworks_Clone(e, &o));
    r = IEnumNetworks_Next(o, 1, n + 8, &k);
    say("its next %lx %lu", r, k);
    say("for scripts %lx", IEnumNetworks_get__NewEnum(e, &v));
    say("odd kind %lx", INetworkListManager_GetNetworks(list(), 99, &e));
}
T(INetwork) {
    INetwork *n = network(), *o = NULL;
    BSTR s = NULL;
    GUID id = {0}, odd = {1, 2, 3, {4}};
    DWORD t[4] = {0};
    NLM_DOMAIN_TYPE d = 9;
    NLM_NETWORK_CATEGORY c = 9;
    VARIANT_BOOL b = 9;
    HRESULT r = INetwork_GetName(n, &s);
    say("name %lx %d", r, s && *s);
    r = INetwork_GetDescription(n, &s);
    say("description %lx %d", r, s && *s);
    r = INetwork_GetNetworkId(n, &id);
    say("id %lx %d", r, id.Data1 != 0);
    r = INetwork_GetDomainType(n, &d);
    say("domain %lx %d", r, d <= 2);
    r = INetwork_GetCategory(n, &c);
    say("category %lx %d", r, c <= 2);
    r = INetwork_get_IsConnected(n, &b);
    say("connected %lx %d", r, b);
    r = INetwork_GetTimeCreatedAndConnected(n, t, t + 1, t + 2, t + 3);
    say("times %lx, first made %d", r, CompareFileTime((FILETIME *)t, (FILETIME *)(t + 2)) <= 0);
    say("another category %lx", INetwork_SetCategory(n, 7));
    r = INetworkListManager_GetNetwork(list(), id, &o);
    say("by id %lx %d", r, o != NULL);
    say("by an odd id %lx", INetworkListManager_GetNetwork(list(), odd, &o));
}
T(INetworkConnection) {
    INetworkConnection *n = connection(), *o = NULL;
    IEnumNetworkConnections *e = NULL;
    INetwork *w = NULL;
    GUID card = {0}, id = {0}, net = {0}, same = {0}, odd = {1, 2, 3, {4}};
    VARIANT_BOOL b = 9;
    NLM_DOMAIN_TYPE d = 9;
    HRESULT r = INetworkConnection_GetAdapterId(n, &card);
    say("card %lx %d", r, card.Data1 != 0);
    r = INetworkConnection_GetConnectionId(n, &id);
    say("id %lx %d", r, id.Data1 != 0);
    r = INetworkConnection_GetNetwork(n, &w);
    say("network %lx %d", r, w != NULL);
    INetwork_GetNetworkId(w, &net);
    INetwork_GetNetworkId(network(), &same);
    say("the same one %d, id of its own %d", IsEqualGUID(&net, &same), !IsEqualGUID(&id, &card) && !IsEqualGUID(&id, &net));
    r = INetworkConnection_get_IsConnected(n, &b);
    say("connected %lx %d", r, b);
    r = INetworkConnection_GetDomainType(n, &d);
    say("domain %lx %d", r, d <= 2);
    r = INetworkListManager_GetNetworkConnection(list(), id, &o);
    say("by id %lx %d", r, o != NULL);
    say("by an odd id %lx", INetworkListManager_GetNetworkConnection(list(), odd, &o));
    say("all %lx", INetworkListManager_GetNetworkConnections(list(), &e));
    typedef DWORD(WINAPI * ToGuid)(const void *, GUID *);
    typedef DWORD(WINAPI * ToLuid)(const GUID *, void *);
    ULONG64 luid = 0;
    GUID back = {0};
    HMODULE m = LoadLibraryW(L"iphlpapi.dll");
    ((ToLuid)GetProcAddress(m, "ConvertInterfaceGuidToLuid"))(&card, &luid);
    ((ToGuid)GetProcAddress(m, "ConvertInterfaceLuidToGuid"))(&luid, &back);
    say("known card %d", luid && IsEqualGUID(&card, &back));
}

static HRESULT STDMETHODCALLTYPE ask(INetworkListManagerEvents *t, REFIID id, void **p) {
    *p = IsEqualGUID(id, &IID_IUnknown) || IsEqualGUID(id, &IID_INetworkListManagerEvents) ? t : NULL;
    return *p ? S_OK : E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE refs(INetworkListManagerEvents *t) { return 2; }
static HRESULT STDMETHODCALLTYPE changed(INetworkListManagerEvents *t, NLM_CONNECTIVITY c) { return S_OK; }
T(INetworkListManagerEvents) {
    static INetworkListManagerEventsVtbl table = {ask, refs, refs, changed};
    static INetworkListManagerEvents mine = {&table};
    IConnectionPointContainer *c = NULL;
    IConnectionPoint *p = NULL;
    IEnumConnectionPoints *e = NULL;
    ULONG k;
    DWORD cookie = 0;
    say("%lx", INetworkListManager_QueryInterface(list(), &IID_IConnectionPointContainer, (void **)&c));
    say("all %lx", IConnectionPointContainer_EnumConnectionPoints(c, &e));
    while (IEnumConnectionPoints_Next(e, 1, &p, &k) == S_OK) {
        IID id;
        IConnectionPoint_GetConnectionInterface(p, &id);
        say("%08lx", id.Data1);
    }
    say("connectivity %lx", IConnectionPointContainer_FindConnectionPoint(c, &IID_INetworkListManagerEvents, &p));
    HRESULT r = IConnectionPoint_Advise(p, (IUnknown *)&mine, &cookie);
    say("tell me %lx %d", r, cookie != 0);
    say("enough %lx", IConnectionPoint_Unadvise(p, cookie));
    say("enough again %lx", IConnectionPoint_Unadvise(p, cookie));
    say("another %lx", IConnectionPointContainer_FindConnectionPoint(c, &IID_IDispatch, &p));
}
