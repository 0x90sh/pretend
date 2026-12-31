/* A WFP callout that sees connections and blocks port 4444. A blocked connection fails with WSAEACCES (10013). */
#define NDIS_SUPPORT_NDIS6 1
#define NDIS61 1
#pragma warning(disable : 4201)
#include <ndis.h>
#include <initguid.h>
#include <fwpsk.h>
#include <fwpmk.h>

DEFINE_GUID(Callout, 0x3b1c8a01, 0x2d3e, 0x4f50, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x08);
DEFINE_GUID(Group, 0x3b1c8a02, 0x2d3e, 0x4f50, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x08);

static HANDLE Engine;
static UINT32 Id;
static UINT64 FilterId;

static VOID NTAPI Classify(const FWPS_INCOMING_VALUES0 *v, const FWPS_INCOMING_METADATA_VALUES0 *meta, VOID *data, const VOID *context, const FWPS_FILTER1 *filter,
                           UINT64 flow, FWPS_CLASSIFY_OUT0 *out)
{
    UINT32 ip = v->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 port = v->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
    FWP_BYTE_BLOB *app = v->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID].value.byteBlob;
    UNREFERENCED_PARAMETER(data);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(flow);
    DbgPrint("layer %d of %d values, filter right %d\n", v->layerId, v->valueCount, filter->filterId == FilterId);
    DbgPrint("connect to %d.%d.%d.%d port %d, protocol %d\n", ip >> 24, ip >> 16 & 255, ip >> 8 & 255, ip & 255, port,
             v->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8);
    DbgPrint("by %ws, process %d right %d\n", (PWSTR)app->data, (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) != 0, meta->processId == (UINT64)PsGetCurrentProcessId());
    if (out->rights & FWPS_RIGHT_ACTION_WRITE) {
        out->actionType = port == 4444 ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;
        if (port == 4444)
            out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}
static NTSTATUS NTAPI Notify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    DbgPrint("told of a filter, %d\n", type);
    return STATUS_SUCCESS;
}
static VOID Unload(PDRIVER_OBJECT o)
{
    DbgPrint("filter goes %x\n", FwpmFilterDeleteById0(Engine, FilterId));
    DbgPrint("callout goes %x %x\n", FwpmCalloutDeleteById0(Engine, Id), FwpsCalloutUnregisterById0(Id));
    FwpmSubLayerDeleteByKey0(Engine, &Group);
    FwpmEngineClose0(Engine);
    IoDeleteDevice(o->DeviceObject);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING path)
{
    FWPS_CALLOUT1 c = { 0 };
    FWPM_CALLOUT0 m = { 0 };
    FWPM_SUBLAYER0 g = { 0 };
    FWPM_FILTER0 f = { 0 };
    FWPM_FILTER_CONDITION0 when = { 0 };
    PDEVICE_OBJECT d;
    NTSTATUS s;
    UNREFERENCED_PARAMETER(path);
    s = IoCreateDevice(o, 0, NULL, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN, FALSE, &d);
    if (!NT_SUCCESS(s))
        return s;
    o->DriverUnload = Unload;
    c.calloutKey = Callout;
    c.classifyFn = Classify;
    c.notifyFn = Notify;
    DbgPrint("register %x\n", FwpsCalloutRegister1(d, &c, &Id));
    DbgPrint("engine %x\n", FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &Engine));
    DbgPrint("begin %x\n", FwpmTransactionBegin0(Engine, 0));
    g.subLayerKey = Group;
    g.displayData.name = L"group";
    g.weight = 0x100;
    DbgPrint("group %x\n", FwpmSubLayerAdd0(Engine, &g, NULL));
    m.calloutKey = Callout;
    m.displayData.name = L"callout";
    m.applicableLayer = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    DbgPrint("callout %x\n", FwpmCalloutAdd0(Engine, &m, NULL, NULL));
    when.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    when.matchType = FWP_MATCH_EQUAL;
    when.conditionValue.type = FWP_UINT8;
    when.conditionValue.uint8 = 6;
    f.displayData.name = L"filter";
    f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    f.subLayerKey = Group;
    f.weight.type = FWP_EMPTY;
    f.numFilterConditions = 1;
    f.filterCondition = &when;
    f.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    f.action.calloutKey = Callout;
    DbgPrint("filter %x\n", FwpmFilterAdd0(Engine, &f, NULL, &FilterId));
    DbgPrint("commit %x\n", FwpmTransactionCommit0(Engine));
    return STATUS_SUCCESS;
}
