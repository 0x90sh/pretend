// libs: ncrypt bcrypt crypt32 wintrust
#include "api.h"
#include "base/wide.h"
#include "certs.h"
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>
#include <mscat.h>

T(ProcessPrng) {
    BOOL(WINAPI *random)(BYTE *, SIZE_T) = (void *)GetProcAddress(LoadLibraryA("bcryptprimitives"), "ProcessPrng");
    BYTE a[40] = {0}, b[32] = {0};
    say("%d", random(a, 32));
    random(b, 32);
    int none = 0;
    for (int i = 0; i < 32; i++) none += !a[i];
    say("filled %d, not the same twice %d, not further %d", none < 10, memcmp(a, b, 32) != 0, !a[32] && !a[39]);
    a[0] = 77;
    BOOL ok = random(a, 0);
    say("no bytes %d %d", ok, a[0]);
}
static const BYTE key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static BCRYPT_KEY_HANDLE keyed(BCRYPT_ALG_HANDLE *a, const WCHAR *mode, const BYTE *k) {
    BCRYPT_KEY_HANDLE h = NULL;
    BCryptOpenAlgorithmProvider(a, BCRYPT_AES_ALGORITHM, NULL, 0);
    BCryptSetProperty(*a, BCRYPT_CHAINING_MODE, (BYTE *)mode, (ULONG)(wcslen(mode) + 1) * 2, 0);
    BCryptGenerateSymmetricKey(*a, &h, NULL, 0, (BYTE *)k, 16, 0);
    return h;
}
T(BCryptDecrypt) {
    // test vector of NIST SP 800-38A
    static const BYTE packed[16] = {0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d};
    BCRYPT_ALG_HANDLE a;
    BYTE in[16], iv[16], out[32] = {0};
    ULONG n = 0, m = 0;
    BCRYPT_KEY_HANDLE k = keyed(&a, BCRYPT_CHAIN_MODE_CBC, key);
    memcpy(in, packed, 16);
    for (int i = 0; i < 16; i++) iv[i] = (BYTE)i;
    LONG r = BCryptDecrypt(k, in, 16, NULL, iv, 16, out, 32, &n, 0);
    say("%lx %lu", r, n), say_bytes("plain", out, 16), say_bytes("vector then", iv, 4);
    memset(iv, 0, 16);
    BCryptEncrypt(k, (BYTE *)"hello", 5, NULL, iv, 16, out, 32, &n, BCRYPT_BLOCK_PADDING);
    memset(iv, 0, 16);
    r = BCryptDecrypt(k, out, n, NULL, iv, 16, NULL, 0, &m, BCRYPT_BLOCK_PADDING);
    say("how long %lx %lu", r, m);
    r = BCryptDecrypt(k, out, n, NULL, iv, 16, out, 32, &m, BCRYPT_BLOCK_PADDING);
    say("%lx %lu %.5s", r, m, (char *)out);
    memcpy(in, packed, 16);
    say("wrong padding %lx", BCryptDecrypt(k, in, 16, NULL, iv, 16, out, 32, &m, BCRYPT_BLOCK_PADDING));
    say("half a block %lx", BCryptDecrypt(k, in, 7, NULL, iv, 16, out, 32, &m, 0));
    say("little room %lx", BCryptDecrypt(k, in, 16, NULL, iv, 16, out, 5, &m, 0));
    say("no key %lx", BCryptDecrypt(NULL, in, 16, NULL, iv, 16, out, 32, &m, 0));
    BCryptDestroyKey(k), BCryptCloseAlgorithmProvider(a, 0);
    BYTE zero[16] = {0}, sealed[16] = {0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78}, tag[16] = {0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO i;
    BCRYPT_INIT_AUTH_MODE_INFO(i);
    i.pbNonce = zero, i.cbNonce = 12, i.pbTag = tag, i.cbTag = 16;
    k = keyed(&a, BCRYPT_CHAIN_MODE_GCM, zero);
    memset(out, 1, 32);
    r = BCryptDecrypt(k, sealed, 16, &i, NULL, 0, out, 32, &n, 0);
    say("sealed %lx %lu %d", r, n, !memcmp(out, zero, 16));
    tag[0] ^= 1;
    say("broken seal %lx", BCryptDecrypt(k, sealed, 16, &i, NULL, 0, out, 32, &n, 0));
    BCryptDestroyKey(k), BCryptCloseAlgorithmProvider(a, 0);
}
T(BCryptImportKey) {
    struct { BCRYPT_KEY_DATA_BLOB_HEADER h; BYTE k[16]; } b = {{BCRYPT_KEY_DATA_BLOB_MAGIC, BCRYPT_KEY_DATA_BLOB_VERSION1, 16}};
    BCRYPT_ALG_HANDLE a;
    BCRYPT_KEY_HANDLE k = NULL;
    BYTE out[16], in[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
    ULONG n = 0;
    memcpy(b.k, key, 16);
    BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, NULL, 0);
    BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (BYTE *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0);
    say("%lx", BCryptImportKey(a, NULL, BCRYPT_KEY_DATA_BLOB, &k, NULL, 0, (BYTE *)&b, sizeof b, 0));
    say("%lx", BCryptEncrypt(k, in, 16, NULL, NULL, 0, out, 16, &n, 0)), say_bytes("packed", out, 16);
    ULONG bits = 0;
    BCryptGetProperty(k, BCRYPT_KEY_LENGTH, (BYTE *)&bits, 4, &n, 0);
    say("%lu bits, destroyed %lx", bits, BCryptDestroyKey(k));
    say("too short %lx", BCryptImportKey(a, NULL, BCRYPT_KEY_DATA_BLOB, &k, NULL, 0, (BYTE *)&b, sizeof b - 1, 0));
    b.h.cbKeyData = 15;
    say("a length that no key has %lx", BCryptImportKey(a, NULL, BCRYPT_KEY_DATA_BLOB, &k, NULL, 0, (BYTE *)&b, sizeof b, 0));
    b.h.cbKeyData = 16, b.h.dwMagic = 1;
    say("wrong head %lx", BCryptImportKey(a, NULL, BCRYPT_KEY_DATA_BLOB, &k, NULL, 0, (BYTE *)&b, sizeof b, 0));
    say("unknown form %lx", BCryptImportKey(a, NULL, L"PdBlob", &k, NULL, 0, (BYTE *)&b, sizeof b, 0));
    say("no algorithm %lx", BCryptImportKey(NULL, NULL, BCRYPT_KEY_DATA_BLOB, &k, NULL, 0, (BYTE *)&b, sizeof b, 0));
    BCryptCloseAlgorithmProvider(a, 0);
}
T(NCryptExportKey) {
    NCRYPT_PROV_HANDLE p;
    NCRYPT_KEY_HANDLE k;
    BYTE b[200] = {0};
    DWORD n = 0;
    NCryptOpenStorageProvider(&p, MS_KEY_STORAGE_PROVIDER, 0);
    say("%lx", NCryptCreatePersistedKey(p, &k, NCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0));
    say("not finished %lx", NCryptExportKey(k, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, b, sizeof b, &n, 0));
    say("finished %lx", NCryptFinalizeKey(k, NCRYPT_SILENT_FLAG));
    SECURITY_STATUS r = NCryptExportKey(k, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, NULL, 0, &n, 0);
    say("how long %lx %lu", r, n);
    r = NCryptExportKey(k, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, b, sizeof b, &n, 0);
    say("%lx %lu, %.4s, %lu bytes", r, n, (char *)b, *(ULONG *)(b + 4));
    say("little room %lx", NCryptExportKey(k, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, b, 10, &n, 0));
    say("the secret half %lx", NCryptExportKey(k, 0, BCRYPT_ECCPRIVATE_BLOB, NULL, b, sizeof b, &n, 0));
    say("unknown form %lx", NCryptExportKey(k, 0, L"PdBlob", NULL, b, sizeof b, &n, 0));
    NCryptFreeObject(k);
    say("no key %lx", NCryptExportKey(0, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, b, sizeof b, &n, 0));
    NCryptFreeObject(p);
}
T(NCryptSetProperty) {
    NCRYPT_PROV_HANDLE p;
    NCRYPT_KEY_HANDLE k;
    DWORD v = 1024, n = 0, may = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    BYTE b[600];
    NCryptOpenStorageProvider(&p, MS_KEY_STORAGE_PROVIDER, 0);
    NCryptCreatePersistedKey(p, &k, NCRYPT_RSA_ALGORITHM, NULL, 0, 0);
    say("length %lx", NCryptSetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0));
    say("may be given away %lx", NCryptSetProperty(k, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&may, 4, 0));
    v = 77;
    say("no such length %lx", NCryptSetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0));
    say("wrong size %lx", NCryptSetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 2, 0));
    say("unknown one %lx", NCryptSetProperty(k, L"Pd Property", (BYTE *)&v, 4, 0));
    say("finished %lx", NCryptFinalizeKey(k, NCRYPT_SILENT_FLAG));
    SECURITY_STATUS r = NCryptGetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, &n, 0);
    say("%lx, %lu bits", r, v);
    say("the secret half %lx", NCryptExportKey(k, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, b, sizeof b, &n, 0));
    v = 2048;
    say("too late %lx", NCryptSetProperty(k, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0));
    NCryptFreeObject(k);
    say("no key %lx", NCryptSetProperty(0, NCRYPT_LENGTH_PROPERTY, (BYTE *)&v, 4, 0));
    NCryptFreeObject(p);
}
T(CryptEncodeObjectEx) {
    BYTE b[100], *made = NULL;
    DWORD n = sizeof b;
    CRYPT_DATA_BLOB d = {5, (BYTE *)"hello"};
    int number = -300;
    BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &d, 0, NULL, b, &n);
    say("%d", ok), say_bytes("bytes", b, n);
    n = sizeof b, ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &number, 0, NULL, b, &n);
    say("%d", ok), say_bytes("number", b, n);
    CERT_BASIC_CONSTRAINTS2_INFO c = {TRUE, TRUE, 3};
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, szOID_BASIC_CONSTRAINTS2, &c, CRYPT_ENCODE_ALLOC_FLAG, NULL, &made, &n);
    say("room made for it %d", ok), say_bytes("limits", made, n);
    LocalFree(made);
    ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &d, 0, NULL, NULL, &n);
    say("how long %d %lu", ok, n);
    n = 3;
    say_e("little room", CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &d, 0, NULL, b, &n));
    say("needs %lu", n);
    n = sizeof b;
    say_e("unknown kind", CryptEncodeObjectEx(X509_ASN_ENCODING, "1.2.3.4.5", &d, 0, NULL, b, &n));
    say_e("other coding", CryptEncodeObjectEx(0x7000, X509_OCTET_STRING, &d, 0, NULL, b, &n));
}
static const CERT_CONTEXT *put(HCERTSTORE s, const char *hex) {
    BYTE b[600];
    DWORD n = (DWORD)strlen(hex) / 2;
    const CERT_CONTEXT *c = NULL;
    for (DWORD i = 0, x; i < n; i++) sscanf(hex + 2 * i, "%2lx", &x), b[i] = (BYTE)x;
    if (!CertAddEncodedCertificateToStore(s, X509_ASN_ENCODING, b, n, CERT_STORE_ADD_ALWAYS, &c)) say("not taken, error %lx", GetLastError());
    return c;
}
T(CertGetIssuerCertificateFromStore) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL), t = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    const CERT_CONTEXT *leaf = put(s, leaf_hex), *root = put(s, root_hex), *twin = put(t, twin_hex);
    DWORD f = CERT_STORE_SIGNATURE_FLAG | CERT_STORE_TIME_VALIDITY_FLAG;
    const CERT_CONTEXT *i = CertGetIssuerCertificateFromStore(s, leaf, NULL, &f);
    WCHAR w[40] = L"";
    if (i) CertGetNameStringW(i, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, w, 40);
    say("%d, left to complain about %lx", i != NULL, f), say_w("name", w);
    say("it is the root %d", i && i->cbCertEncoded == root->cbCertEncoded && !memcmp(i->pbCertEncoded, root->pbCertEncoded, i->cbCertEncoded));
    f = 0;
    say_e("there is no other", CertGetIssuerCertificateFromStore(s, leaf, i, &f));
    f = CERT_STORE_SIGNATURE_FLAG;
    say_e("the root itself", CertGetIssuerCertificateFromStore(s, root, NULL, &f));
    say("%lx", f);
    f = CERT_STORE_SIGNATURE_FLAG;
    i = CertGetIssuerCertificateFromStore(t, leaf, NULL, &f);
    say("one of the same name %d, but %lx", i != NULL, f);
    if (i) CertFreeCertificateContext(i);
    f = 0x8000;
    say_e("unknown flag", CertGetIssuerCertificateFromStore(s, leaf, NULL, &f));
    CertFreeCertificateContext(leaf), CertFreeCertificateContext(root), CertFreeCertificateContext(twin);
    CertCloseStore(s, 0), CertCloseStore(t, 0);
}
T(CryptCATAdminReleaseCatalogContext) {
    HCATADMIN a = NULL;
    BYTE hash[64];
    DWORD n = sizeof hash;
    WCHAR path[MAX_PATH];
    CATALOG_INFO i = {sizeof i};
    say("%d", CryptCATAdminAcquireContext2(&a, NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0));
    GetSystemDirectoryW(path, MAX_PATH), wcscat(path, L"\\ntdll.dll");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    BOOL ok = CryptCATAdminCalcHashFromFileHandle2(a, f, &n, hash, 0);
    say("sum %d %lu", ok, n);
    CloseHandle(f);
    HCATINFO c = CryptCATAdminEnumCatalogFromHash(a, hash, n, 0, NULL);
    say("catalog %d", c != NULL);
    if (c) {
        ok = CryptCATCatalogInfoFromContext(c, &i, 0);
        say("%d, a .cat %d", ok, wcslen(i.wszCatalogFile) > 4 && !_wcsicmp(i.wszCatalogFile + wcslen(i.wszCatalogFile) - 4, L".cat"));
        say("released %d", CryptCATAdminReleaseCatalogContext(a, c, 0));
    }
    hash[0] ^= 1;
    say_e("a sum of nothing", CryptCATAdminEnumCatalogFromHash(a, hash, n, 0, NULL));
    say_e("no catalog", CryptCATAdminReleaseCatalogContext(a, NULL, 0));
    say_e("nothing", CryptCATAdminReleaseCatalogContext(NULL, NULL, 0));
    say("%d", CryptCATAdminReleaseContext(a, 0));
}
