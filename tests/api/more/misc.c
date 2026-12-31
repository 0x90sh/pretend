// libs: pdh powrprof winspool winmm tdh advapi32
#include "api.h"
#include "base/wide.h"
#include <pdh.h>
#include <pdhmsg.h>
#include <powrprof.h>
#include <winspool.h>
#include <mmsystem.h>
#include <evntcons.h>
#include <tdh.h>

T(PdhCollectQueryData) {
    PDH_HQUERY q = NULL;
    PDH_HCOUNTER c = NULL;
    PDH_FMT_COUNTERVALUE v = {0};
    say("%lx", PdhOpenQueryW(NULL, 7, &q));
    say("nothing in it %lx", PdhCollectQueryData(q));
    say("%lx", PdhAddEnglishCounterW(q, L"\\System\\Processes", 0, &c));
    say("not yet %lx", PdhGetFormattedCounterValue(c, PDH_FMT_LONG, NULL, &v));
    say("%lx", PdhCollectQueryData(q));
    PDH_STATUS r = PdhGetFormattedCounterValue(c, PDH_FMT_LONG, NULL, &v);
    say("%lx, state %lx, some %d", r, v.CStatus, v.longValue > 1);
    PdhRemoveCounter(c);
    say("%lx", PdhAddEnglishCounterW(q, L"\\Processor(_Total)\\% Processor Time", 0, &c));
    say("first %lx", PdhCollectQueryData(q));
    say("one look is too few %lx", PdhGetFormattedCounterValue(c, PDH_FMT_DOUBLE, NULL, &v));
    Sleep(200);
    say("second %lx", PdhCollectQueryData(q));
    r = PdhGetFormattedCounterValue(c, PDH_FMT_DOUBLE, NULL, &v);
    say("a part of a hundred %d", r == PDH_CALC_NEGATIVE_DENOMINATOR || !r && v.doubleValue >= 0 && v.doubleValue <= 100);
    say("closed %lx", PdhCloseQuery(q));
    say("no query %lx", PdhCollectQueryData(NULL));
}
T(PowerGetActiveScheme) {
    GUID *g = NULL, *again = NULL, none = {0};
    DWORD r = PowerGetActiveScheme(NULL, &g);
    say("%lu, one %d", r, g && memcmp(g, &none, sizeof none));
    BYTE name[1024] = {0};
    DWORD n = sizeof name;
    r = PowerReadFriendlyName(NULL, g, NULL, NULL, name, &n);
    say("%lu, it has a name %d", r, n >= 2 && ((WCHAR *)name)[n / 2 - 1] == 0);
    PowerGetActiveScheme(NULL, &again);
    say("still the same %d, another memory %d", IsEqualGUID(g, again), g != again);
    LocalFree(g), LocalFree(again);
    GUID wrong = {0x52765465};
    n = sizeof name;
    say("a plan that is not there %lu", PowerReadFriendlyName(NULL, &wrong, NULL, NULL, name, &n));
}
T(GetJobW) {
    static __declspec(align(8)) BYTE b[2000];
    DWORD n = 0;
    HANDLE h = NULL;
    say_e("no printer", GetJobW(NULL, 1, 1, b, sizeof b, &n));
    say_e("a printer that is not there", OpenPrinterW(L"Pd no such printer", &h, NULL));
    BOOL ok = OpenPrinterW(NULL, &h, NULL);
    if (!ok) say("the service sleeps %d", GetLastError() == RPC_S_SERVER_UNAVAILABLE);
    SetLastError(0);
    BOOL got = GetJobW(ok ? h : NULL, 1, 1, b, sizeof b, &n);
    say("a job without a printer %d, error %lu", got, GetLastError());
    if (ok) ClosePrinter(h);
    say_e("closed", GetJobW(h, 1, 1, b, sizeof b, &n));
}
T(EndDocPrinter) {
    HANDLE h = NULL;
    say_e("no printer", EndDocPrinter(NULL));
    BOOL ok = OpenPrinterW(NULL, &h, NULL);
    SetLastError(0);
    BOOL ended = EndDocPrinter(ok ? h : NULL);
    say("nothing was begun %d, error %lu", ended, GetLastError());
    if (ok) ClosePrinter(h);
    say_e("closed", EndDocPrinter(h));
}
T(mixerGetID) {
    UINT all = mixerGetNumDevs(), id = 7777;
    MMRESULT r = all ? mixerGetID((HMIXEROBJ)0, &id, MIXER_OBJECTF_MIXER) : 0;
    say("the first one %d", !all || !r && id == 0);
    r = mixerGetID((HMIXEROBJ)(UINT_PTR)all, &id, MIXER_OBJECTF_MIXER);
    say("one too many %u", r);
    say("no flag that is known %u", mixerGetID((HMIXEROBJ)0, &id, 0x70000000));
    say("no place %d", !all || mixerGetID((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER) == MMSYSERR_INVALPARAM);
    r = waveOutGetNumDevs() ? mixerGetID((HMIXEROBJ)0, &id, MIXER_OBJECTF_WAVEOUT) : 0;
    say("the one behind the first way out %d", !waveOutGetNumDevs() || !r && id < all);
    say("no sound opened %u", mixerGetID((HMIXEROBJ)(UINT_PTR)0x1234, &id, MIXER_OBJECTF_HWAVEOUT));
}
T(waveOutGetDevCapsA) {
    UINT all = waveOutGetNumDevs(), right = 0;
    WAVEOUTCAPSA c;
    WAVEOUTCAPSW w;
    for (UINT i = 0; i < all; i++) {
        memset(&c, 0, sizeof c);
        MMRESULT r = waveOutGetDevCapsA(i, &c, sizeof c);
        waveOutGetDevCapsW(i, &w, sizeof w);
        right += !r && c.szPname[0] && c.wChannels && c.wChannels == w.wChannels && c.dwFormats == w.dwFormats && strlen(c.szPname) < MAXPNAMELEN;
    }
    say("each says what it is %d", right == all);
    MMRESULT r = waveOutGetDevCapsA(WAVE_MAPPER, &c, sizeof c);
    say("the one that is chosen %d", !all || !r && c.szPname[0]);
    say("one too many %u", waveOutGetDevCapsA(all, &c, sizeof c));
    say("no place %d", !all || waveOutGetDevCapsA(0, NULL, sizeof c) == MMSYSERR_INVALPARAM);
    memset(&c, 5, sizeof c);
    r = all ? waveOutGetDevCapsA(0, &c, 4) : 0;
    say("only the first bytes %d", !all || !r && ((BYTE *)&c)[4] == 5);
}

static BYTE about[] = "\0\0\0" "Hello\0" "number\0\x08" "text\0\x02" "flag\0\x04";
static BYTE sender[] = "\x05\0Rv";
static struct { int number; char text[6]; BYTE flag; } data = {77, "words", 3};
static ULONG size_of(EVENT_RECORD *e, const WCHAR *name, ULONG *n) {
    PROPERTY_DATA_DESCRIPTOR d = {(ULONGLONG)(ULONG_PTR)name, ULONG_MAX};
    *n = 999;
    return TdhGetPropertySize(e, 0, NULL, 1, &d, n);
}
T(TdhGetPropertySize) {
    EVENT_RECORD e = {0};
    EVENT_HEADER_EXTENDED_DATA_ITEM x[2] = {0};
    ULONG n, r;
    about[0] = sizeof about - 1;
    x[0].ExtType = EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL, x[0].DataSize = sizeof about - 1, x[0].DataPtr = (ULONG_PTR)about;
    x[1].ExtType = EVENT_HEADER_EXT_TYPE_PROV_TRAITS, x[1].DataSize = sizeof sender, x[1].DataPtr = (ULONG_PTR)sender;
    e.EventHeader.Size = sizeof e.EventHeader, e.EventHeader.Flags = EVENT_HEADER_FLAG_EXTENDED_INFO | (sizeof(void *) == 8 ? EVENT_HEADER_FLAG_64_BIT_HEADER : EVENT_HEADER_FLAG_32_BIT_HEADER);
    e.EventHeader.EventDescriptor.Channel = 11;
    e.EventHeader.ProviderId.Data1 = 0x52765465;
    e.UserData = &data, e.UserDataLength = 11, e.ExtendedDataCount = 2, e.ExtendedData = x;

    r = size_of(&e, L"number", &n), say("number %lu %lu", r, n);
    r = size_of(&e, L"text", &n), say("text %lu %lu", r, n);
    r = size_of(&e, L"flag", &n), say("flag %lu %lu", r, n);
    r = size_of(&e, L"none", &n), say("no such one %lu %lu", r, n);
    e.UserDataLength = 6;
    r = size_of(&e, L"text", &n), say("cut off %lu %lu", r, n);
    e.UserDataLength = 11, e.ExtendedDataCount = 0;
    r = size_of(&e, L"number", &n), say("without a description %lu %lu", r, n);
    say("NULL %lu", size_of(NULL, L"number", &n));
    say("nothing asked %lu", TdhGetPropertySize(&e, 0, NULL, 0, NULL, &n));
}
