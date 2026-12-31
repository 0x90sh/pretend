// libs: advapi32 bcrypt ncrypt
#include "api.h"
#include <bcrypt.h>
#include <evntprov.h>
#include <ncrypt.h>

T(BCryptGenRandom) {
    BYTE a[16] = {0}, b[16] = {0};
    say("%lx", BCryptGenRandom(NULL, a, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    say("%lx", BCryptGenRandom(NULL, b, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    say("%d", memcmp(a, b, 16) != 0);
    say("no provider %lx", BCryptGenRandom(NULL, a, 16, 0));
    say("nothing %lx", BCryptGenRandom(NULL, NULL, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    say("empty %lx", BCryptGenRandom(NULL, a, 0, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}
T(BCryptOpenAlgorithmProvider) {
    const WCHAR *all[] = {L"SHA256", L"MD5", L"AES", L"RSA", L"ECDSA_P256", L"ECDH_P384", L"RNG", L"DSA", L"DH", L"RC4", L"PBKDF2", L"ECDSA", L"CHACHA20_POLY1305", L"SHA3-256", L"sha256", L"NOTHING"};
    for (int i = 0; i < 16; i++) {
        BCRYPT_ALG_HANDLE h = NULL;
        NTSTATUS s = BCryptOpenAlgorithmProvider(&h, all[i], NULL, 0);
        DWORD v = 0;
        ULONG n = 0;
        if (!s) BCryptGetProperty(h, BCRYPT_OBJECT_LENGTH, (BYTE *)&v, 4, &n, 0);
        say("%ls %lx %d", all[i], s, v != 0);
        if (h) BCryptCloseAlgorithmProvider(h, 0);
    }
    BCRYPT_ALG_HANDLE h = NULL;
    say("provider %lx", BCryptOpenAlgorithmProvider(&h, L"AES", MS_PRIMITIVE_PROVIDER, 0));
    BCryptCloseAlgorithmProvider(h, 0);
    say("other provider %lx", BCryptOpenAlgorithmProvider(&h, L"AES", L"pdtest", 0));
    say("no name %lx", BCryptOpenAlgorithmProvider(&h, NULL, NULL, 0));
    say("no place %lx", BCryptOpenAlgorithmProvider(NULL, L"AES", NULL, 0));
    say("flags %lx", BCryptOpenAlgorithmProvider(&h, L"AES", NULL, 0x10000));
}
T(BCryptCloseAlgorithmProvider) {
    BCRYPT_ALG_HANDLE h = NULL;
    BCryptOpenAlgorithmProvider(&h, L"SHA1", NULL, 0);
    say("%lx", BCryptCloseAlgorithmProvider(h, 0));
    say("%lx", BCryptCloseAlgorithmProvider(NULL, 0));
}
static NCRYPT_KEY_HANDLE pair(NCRYPT_PROV_HANDLE p, const WCHAR *kind) {
    // without a name the key is not persisted
    NCRYPT_KEY_HANDLE k = 0;
    say("create %lx", NCryptCreatePersistedKey(p, &k, kind, NULL, 0, 0));
    say("finish %lx", NCryptFinalizeKey(k, NCRYPT_SILENT_FLAG));
    return k;
}
T(NCryptFreeObject) {
    NCRYPT_PROV_HANDLE p = 0;
    say("%lx", NCryptOpenStorageProvider(&p, MS_KEY_STORAGE_PROVIDER, 0));
    say("%lx", NCryptFreeObject(p));
    say("%lx", NCryptFreeObject(0));
    say("other %lx", NCryptOpenStorageProvider(&p, L"pdtest", 0));
}
T(NCryptGetProperty) {
    NCRYPT_PROV_HANDLE p = 0;
    NCryptOpenStorageProvider(&p, NULL, 0);
    WCHAR w[100] = {0};
    DWORD n = 0, v = 0;
    say("name %lx", NCryptGetProperty(p, NCRYPT_NAME_PROPERTY, (BYTE *)w, sizeof w, &n, 0));
    say("%ls %lu", w, n);
    say("kind %lx", NCryptGetProperty(p, NCRYPT_IMPL_TYPE_PROPERTY, (BYTE *)&v, 4, &n, 0));
    say("%lx", v);
    NCRYPT_KEY_HANDLE k = pair(p, BCRYPT_ECDSA_P256_ALGORITHM);
    say("length %lx", NCryptGetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, &n, 0));
    say("%lu", v);
    say("size %lx", NCryptGetProperty(k, NCRYPT_ALGORITHM_PROPERTY, NULL, 0, &n, 0));
    say("%lu", n);
    say("algorithm %lx", NCryptGetProperty(k, NCRYPT_ALGORITHM_PROPERTY, (BYTE *)w, sizeof w, &n, 0));
    say("%ls", w);
    say("too small %lx", NCryptGetProperty(k, NCRYPT_ALGORITHM_PROPERTY, (BYTE *)w, 2, &n, 0));
    say("none %lx", NCryptGetProperty(k, L"pdtest", (BYTE *)w, sizeof w, &n, 0));
    say("export %lx", NCryptGetProperty(k, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&v, 4, &n, 0));
    say("%lx", v);
    NCryptFreeObject(k), NCryptFreeObject(p);
}
T(NCryptSignHash) {
    NCRYPT_PROV_HANDLE p = 0;
    NCryptOpenStorageProvider(&p, NULL, 0);
    BYTE sum[32] = {1, 2, 3}, s[256];
    DWORD n = 0;
    NCRYPT_KEY_HANDLE k = pair(p, BCRYPT_ECDSA_P256_ALGORITHM);
    say("size %lx", NCryptSignHash(k, NULL, sum, 32, NULL, 0, &n, 0));
    say("%lu", n);
    say("sign %lx", NCryptSignHash(k, NULL, sum, 32, s, sizeof s, &n, 0));
    say("right %lx", NCryptVerifySignature(k, NULL, sum, 32, s, n, 0));
    sum[0] = 9;
    say("wrong %lx", NCryptVerifySignature(k, NULL, sum, 32, s, n, 0));
    NCryptFreeObject(k);
    k = pair(p, BCRYPT_RSA_ALGORITHM);
    BCRYPT_PKCS1_PADDING_INFO i = {BCRYPT_SHA256_ALGORITHM};
    say("rsa %lx", NCryptSignHash(k, &i, sum, 32, s, sizeof s, &n, BCRYPT_PAD_PKCS1));
    say("%lu", n);
    say("right %lx", NCryptVerifySignature(k, &i, sum, 32, s, n, BCRYPT_PAD_PKCS1));
    NCryptFreeObject(k), NCryptFreeObject(p);
}

static const GUID own = {0x5a1c7e02, 0x3b4d, 0x4c5e, {0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x01}};
static const EVENT_DESCRIPTOR one = {1, 0, 0, 4, 0, 0, 1};
static void NTAPI asked(LPCGUID g, ULONG on, UCHAR level, ULONGLONG any, ULONGLONG all, PEVENT_FILTER_DESCRIPTOR f, void *x) { ++*(int *)x; }
T(EventRegister) {
    REGHANDLE h = 0;
    int n = 0;
    say("%lu", EventRegister(&own, asked, &n, &h));
    say("%d, asked %d, wanted %d", h != 0, n, EventProviderEnabled(h, 0, 0));
    REGHANDLE again = 0;
    say("twice %lu", EventRegister(&own, NULL, NULL, &again));
    say("%d", again != h);
    EventUnregister(again), EventUnregister(h);
    say("no place %lu", EventRegister(&own, NULL, NULL, NULL));
}
T(EventUnregister) {
    REGHANDLE h = 0;
    EventRegister(&own, NULL, NULL, &h);
    say("%lu", EventUnregister(h));
    say("again %lu", EventUnregister(h));
    say("none %lu", EventUnregister(0));
}
T(EventWrite) {
    REGHANDLE h = 0;
    EVENT_DATA_DESCRIPTOR d;
    int v = 5;
    EventDataDescCreate(&d, &v, sizeof v);
    EventRegister(&own, NULL, NULL, &h);
    say("nobody listens %lu", EventWrite(h, &one, 1, &d));
    EventUnregister(h);
    say("none %lu", EventWrite(0, &one, 0, NULL));
}
T(EventWriteTransfer) {
    REGHANDLE h = 0;
    EventRegister(&own, NULL, NULL, &h);
    GUID a = own;
    say("nobody listens %lu", EventWriteTransfer(h, &one, &a, NULL, 0, NULL));
    EventUnregister(h);
    say("none %lu", EventWriteTransfer(0, &one, NULL, NULL, 0, NULL));
}
T(EventSetInformation) {
    REGHANDLE h = 0;
    EventRegister(&own, NULL, NULL, &h);
    BYTE traits[10] = {10, 0, 'p', 'd', 't', 'e', 's', 't', 0, 0};
    traits[0] = 9;
    say("traits %lu", EventSetInformation(h, EventProviderSetTraits, traits, 9));
    say("descriptors %lu", EventSetInformation(h, EventProviderUseDescriptorType, "\1", 1));
    say("other %lu", EventSetInformation(h, (EVENT_INFO_CLASS)77, traits, 9));
    EventUnregister(h);
    say("none %lu", EventSetInformation(0, EventProviderSetTraits, traits, 9));
}
