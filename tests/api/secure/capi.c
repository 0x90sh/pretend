// libs: advapi32
// The legacy CryptoAPI. Contexts are opened with CRYPT_VERIFYCONTEXT, so no key is stored.
#include "api.h"
#include <wincrypt.h>
#include <ntsecapi.h>

static HCRYPTPROV open(void) {
    HCRYPTPROV p = 0;
    CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    return p;
}

T(CryptAcquireContextW) {
    HCRYPTPROV p = 0;
    say_e("usual", CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CryptReleaseContext(p, 0);
    say_e("aes", CryptAcquireContextW(&p, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT | CRYPT_SILENT));
    CryptReleaseContext(p, 0);
    say_e("strong", CryptAcquireContextW(&p, NULL, MS_STRONG_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CryptReleaseContext(p, 0);
    say_e("other type", CryptAcquireContextW(&p, NULL, MS_STRONG_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    say_e("other name", CryptAcquireContextW(&p, NULL, L"pdtest", PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    say_e("type 77", CryptAcquireContextW(&p, NULL, NULL, 77, CRYPT_VERIFYCONTEXT));
    say_e("type 0", CryptAcquireContextW(&p, NULL, NULL, 0, CRYPT_VERIFYCONTEXT));
    say_e("flags", CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_FULL, 0x12345));
    say_e("not there", CryptAcquireContextW(&p, L"pdtest-none", NULL, PROV_RSA_FULL, 0));
    say_e("delete", CryptAcquireContextW(&p, L"pdtest-none", NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET));
    say_e("name for verification", CryptAcquireContextW(&p, L"pdtest-none", NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CryptReleaseContext(p, 0);
    say_e("dss", CryptAcquireContextW(&p, NULL, NULL, PROV_DSS_DH, CRYPT_VERIFYCONTEXT));
    CryptReleaseContext(p, 0);
}
T(CryptAcquireContextA) {
    HCRYPTPROV p = 0;
    say_e("usual", CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CryptReleaseContext(p, 0);
    say_e("aes", CryptAcquireContextA(&p, NULL, "Microsoft Enhanced RSA and AES Cryptographic Provider", PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CryptReleaseContext(p, 0);
    say_e("not there", CryptAcquireContextA(&p, "pdtest-none", NULL, PROV_RSA_FULL, 0));
    say_e("no place", CryptAcquireContextA(NULL, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
}
T(CryptReleaseContext) {
    HCRYPTPROV p = open();
    say_e("flags", CryptReleaseContext(p, 5));
    p = open();
    say_e("usual", CryptReleaseContext(p, 0));
    say_e("none", CryptReleaseContext(0, 0));
}
T(CryptGenRandom) {
    HCRYPTPROV p = open();
    BYTE a[16] = {0}, b[16] = {0};
    say_e("one", CryptGenRandom(p, 16, a));
    say_e("two", CryptGenRandom(p, 16, b));
    say("%d", memcmp(a, b, 16) != 0);
    say_e("nothing", CryptGenRandom(p, 0, a));
    CryptReleaseContext(p, 0);
    say_e("no context", CryptGenRandom(0, 16, a));
}
T(SystemFunction036) {
    BYTE a[32] = {0}, b[32] = {0};
    say("%d", RtlGenRandom(a, 32));
    say("%d", RtlGenRandom(b, 32));
    say("%d", memcmp(a, b, 32) != 0);
    say("%d", RtlGenRandom(a, 0));
}
T(CryptCreateHash) {
    HCRYPTPROV p = open();
    ALG_ID all[] = {CALG_MD5, CALG_SHA1, CALG_SHA_256, CALG_SHA_384, CALG_SHA_512, CALG_MD2, CALG_MD4, CALG_HMAC, CALG_AES_128, 0x1234};
    for (int i = 0; i < 10; i++) {
        HCRYPTHASH h = 0;
        DWORD n = 0, m = 4;
        say("%x", all[i]);
        say_e("make", CryptCreateHash(p, all[i], 0, 0, &h));
        if (h && CryptGetHashParam(h, HP_HASHSIZE, (BYTE *)&n, &m, 0)) say("%lu", n);
        CryptDestroyHash(h);
    }
    CryptReleaseContext(p, 0);
}
T(CryptHashData) {
    HCRYPTPROV p = open();
    HCRYPTHASH h;
    CryptCreateHash(p, CALG_SHA1, 0, 0, &h);
    say_e("part", CryptHashData(h, (BYTE *)"ab", 2, 0));
    say_e("part", CryptHashData(h, (BYTE *)"c", 1, 0));
    say_e("nothing", CryptHashData(h, NULL, 0, 0));
    BYTE b[20];
    DWORD n = 20;
    CryptGetHashParam(h, HP_HASHVAL, b, &n, 0);
    say_bytes("sha1", b, n);
    say_e("too late", CryptHashData(h, (BYTE *)"d", 1, 0));
    CryptDestroyHash(h);
    say_e("no hash", CryptHashData(0, (BYTE *)"d", 1, 0));
    CryptReleaseContext(p, 0);
}
T(CryptGetHashParam) {
    HCRYPTPROV p = open();
    HCRYPTHASH h;
    BYTE b[64];
    DWORD n = 0, a = 0;
    CryptCreateHash(p, CALG_MD5, 0, 0, &h);
    CryptHashData(h, (BYTE *)"hello", 5, 0);
    say_e("size", CryptGetHashParam(h, HP_HASHVAL, NULL, &n, 0));
    say("%lu", n);
    n = 4;
    say_e("kind", CryptGetHashParam(h, HP_ALGID, (BYTE *)&a, &n, 0));
    say("%lx %lu", a, n);
    n = 5;
    say_e("too small", CryptGetHashParam(h, HP_HASHVAL, b, &n, 0));
    say("%lu", n);
    n = 64;
    say_e("value", CryptGetHashParam(h, HP_HASHVAL, b, &n, 0));
    say_bytes("md5", b, n);
    n = 64;
    say_e("again", CryptGetHashParam(h, HP_HASHVAL, b, &n, 0));
    say_e("other", CryptGetHashParam(h, 99, b, &n, 0));
    CryptDestroyHash(h);
    CryptReleaseContext(p, 0);
}
T(CryptDestroyHash) {
    HCRYPTPROV p = open();
    HCRYPTHASH h, d;
    CryptCreateHash(p, CALG_SHA_256, 0, 0, &h);
    CryptHashData(h, (BYTE *)"abc", 3, 0);
    say_e("copy", CryptDuplicateHash(h, NULL, 0, &d));
    say_e("destroy", CryptDestroyHash(h));
    BYTE b[32];
    DWORD n = 32;
    say_e("the copy lives", CryptGetHashParam(d, HP_HASHVAL, b, &n, 0));
    say_bytes("sha256", b, n);
    CryptDestroyHash(d);
    say_e("none", CryptDestroyHash(0));
    CryptReleaseContext(p, 0);
}
static HCRYPTKEY aes(HCRYPTPROV p) {
    struct {
        BLOBHEADER h;
        DWORD n;
        BYTE key[16];
    } b = {{PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_AES_128}, 16, {1, 2, 3, 4, 5, 6, 7, 8, 9}};
    HCRYPTKEY k = 0;
    CryptImportKey(p, (BYTE *)&b, sizeof b, 0, CRYPT_EXPORTABLE, &k);
    return k;
}
T(CryptSetHashParam) {
    HCRYPTPROV p = open();
    HCRYPTHASH h;
    struct {
        BLOBHEADER h;
        DWORD n;
        BYTE key[6];
    } b = {{PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_RC2}, 6, "secre"};
    b.key[5] = 't';
    HCRYPTKEY k = 0;
    say_e("key", CryptImportKey(p, (BYTE *)&b, sizeof(BLOBHEADER) + 4 + 6, 0, CRYPT_IPSEC_HMAC_KEY, &k));
    say_e("hmac", CryptCreateHash(p, CALG_HMAC, k, 0, &h));
    HMAC_INFO i = {CALG_SHA_256};
    say_e("inner", CryptSetHashParam(h, HP_HMAC_INFO, (BYTE *)&i, 0));
    CryptHashData(h, (BYTE *)"The quick brown fox jumps over the lazy dog", 43, 0);
    BYTE v[32];
    DWORD n = 32;
    say_e("value", CryptGetHashParam(h, HP_HASHVAL, v, &n, 0));
    say_bytes("hmac", v, n);
    CryptDestroyHash(h), CryptDestroyKey(k);
    CryptCreateHash(p, CALG_SHA1, 0, 0, &h);
    memset(v, 7, 20);
    say_e("set", CryptSetHashParam(h, HP_HASHVAL, v, 0));
    n = 32, memset(v, 0, 20);
    CryptGetHashParam(h, HP_HASHVAL, v, &n, 0);
    say_bytes("it", v, n);
    CryptDestroyHash(h);
    CryptReleaseContext(p, 0);
}
T(CryptGetProvParam) {
    HCRYPTPROV p = open();
    char b[1000];
    DWORD n = sizeof b, v = 0;
    say_e("name", CryptGetProvParam(p, PP_NAME, (BYTE *)b, &n, 0));
    say("%s %lu", b, n);
    n = 4;
    say_e("version", CryptGetProvParam(p, PP_VERSION, (BYTE *)&v, &n, 0));
    say("%lx", v);
    say_e("kind", CryptGetProvParam(p, PP_PROVTYPE, (BYTE *)&v, &n, 0));
    say("%lu", v);
    say_e("implementation", CryptGetProvParam(p, PP_IMPTYPE, (BYTE *)&v, &n, 0));
    say("%lx", v);
    n = sizeof b;
    DWORD first = CRYPT_FIRST;
    PROV_ENUMALGS_EX *a = (PROV_ENUMALGS_EX *)b;
    while (CryptGetProvParam(p, PP_ENUMALGS_EX, (BYTE *)b, &n, first)) {
        say("%x %s %lu %lu %lu", a->aiAlgid, a->szName, a->dwDefaultLen, a->dwMinLen, a->dwMaxLen);
        first = 0, n = sizeof b;
    }
    say("end %lu", GetLastError());
    n = 3;
    say_e("too small", CryptGetProvParam(p, PP_NAME, (BYTE *)b, &n, 0));
    say("%lu", n);
    say_e("other", CryptGetProvParam(p, 999, (BYTE *)b, &n, 0));
    CryptReleaseContext(p, 0);
}
T(CryptImportKey) {
    HCRYPTPROV p = open();
    HCRYPTKEY k = aes(p);
    DWORD v = 0, n = 4;
    say("%d", k != 0);
    say_e("length", CryptGetKeyParam(k, KP_KEYLEN, (BYTE *)&v, &n, 0));
    say("%lu", v);
    say_e("block", CryptGetKeyParam(k, KP_BLOCKLEN, (BYTE *)&v, &n, 0));
    say("%lu", v);
    CryptDestroyKey(k);
    BYTE bad[28] = {PLAINTEXTKEYBLOB, 2, 0, 0, 0x0e, 0x66, 0, 0, 5};
    say_e("wrong length", CryptImportKey(p, bad, 28, 0, 0, &k));
    bad[0] = 0x77;
    say_e("wrong type", CryptImportKey(p, bad, 28, 0, 0, &k));
    say_e("too short", CryptImportKey(p, bad, 4, 0, 0, &k));
    CryptReleaseContext(p, 0);
}
T(CryptExportKey) {
    HCRYPTPROV p = open();
    HCRYPTKEY k = aes(p);
    BYTE b[600];
    DWORD n = 0;
    say_e("size", CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, NULL, &n));
    say("%lu", n);
    say_e("plain", CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, b, &n));
    say_bytes("key", b, n);
    CryptDestroyKey(k);
    say_e("made", CryptGenKey(p, CALG_AES_256, 0, &k));
    n = sizeof b;
    say_e("not to be shown", CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, b, &n));
    CryptDestroyKey(k);
    say_e("pair", CryptGenKey(p, AT_KEYEXCHANGE, 1024 << 16 | CRYPT_EXPORTABLE, &k));
    n = sizeof b;
    say_e("public", CryptExportKey(k, 0, PUBLICKEYBLOB, 0, b, &n));
    say("%lu", n);
    say_bytes("head", b, 20);
    n = 0;
    say_e("private", CryptExportKey(k, 0, PRIVATEKEYBLOB, 0, NULL, &n));
    say("%lu", n);
    CryptDestroyKey(k);
    CryptReleaseContext(p, 0);
}
T(CryptDecrypt) {
    HCRYPTPROV p = open();
    HCRYPTKEY k = aes(p);
    BYTE b[64] = "a text of twenty two b";
    DWORD n = 22;
    say_e("encrypt", CryptEncrypt(k, 0, TRUE, 0, b, &n, 64));
    say_bytes("hidden", b, n);
    say_e("decrypt", CryptDecrypt(k, 0, TRUE, 0, b, &n));
    say("%lu %.22s", n, b);
    n = 15;
    say_e("not a block", CryptDecrypt(k, 0, TRUE, 0, b, &n));
    memset(b, 5, 16), n = 16;
    say_e("wrong end", CryptDecrypt(k, 0, TRUE, 0, b, &n));
    CryptDestroyKey(k);
    HCRYPTHASH h;
    CryptCreateHash(p, CALG_MD5, 0, 0, &h);
    CryptHashData(h, (BYTE *)"password", 8, 0);
    say_e("from a password", CryptDeriveKey(p, CALG_RC4, h, 128 << 16, &k));
    strcpy((char *)b, "hello"), n = 5;
    CryptEncrypt(k, 0, TRUE, 0, b, &n, 64);
    say_bytes("rc4", b, n);
    say_e("back", CryptDecrypt(k, 0, TRUE, 0, b, &n));
    say("%.5s", b);
    CryptDestroyHash(h), CryptDestroyKey(k);
    CryptReleaseContext(p, 0);
}
T(CryptDestroyKey) {
    HCRYPTPROV p = open();
    HCRYPTKEY k = aes(p);
    say_e("destroy", CryptDestroyKey(k));
    say_e("none", CryptDestroyKey(0));
    CryptReleaseContext(p, 0);
}
T(CryptGetUserKey) {
    HCRYPTPROV p = open();
    HCRYPTKEY k = 0;
    say_e("none yet", CryptGetUserKey(p, AT_SIGNATURE, &k));
    HCRYPTKEY made;
    say_e("make", CryptGenKey(p, AT_SIGNATURE, 1024 << 16, &made));
    say_e("there", CryptGetUserKey(p, AT_SIGNATURE, &k));
    DWORD v = 0, n = 4;
    say_e("kind", CryptGetKeyParam(k, KP_ALGID, (BYTE *)&v, &n, 0));
    say("%lx", v);
    say_e("the other one", CryptGetUserKey(p, AT_KEYEXCHANGE, &k));
    CryptDestroyKey(k), CryptDestroyKey(made);
    CryptReleaseContext(p, 0);
}
T(CryptEnumProvidersW) {
    WCHAR w[200];
    for (DWORD i = 0; i < 20; i++) {
        DWORD kind = 0, n = sizeof w;
        SetLastError(0);
        if (!CryptEnumProvidersW(i, NULL, 0, &kind, w, &n)) {
            say("end %lu", GetLastError());
            break;
        }
        if (!wcsncmp(w, L"Microsoft", 9)) say("%ls %lu %lu", w, kind, n);
    }
    DWORD kind, n = 0;
    say_e("size", CryptEnumProvidersW(0, NULL, 0, &kind, NULL, &n));
    say("%d", n > 10);
}
