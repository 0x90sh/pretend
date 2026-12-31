// libs: bcrypt advapi32
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

static void hex(const char *what, const unsigned char *p, unsigned n) {
    printf("%s ", what);
    for (unsigned i = 0; i < n; i++)
        printf("%02x", p[i]);
    puts("");
}

static void digest(const wchar_t *name, int key) {
    BCRYPT_ALG_HANDLE a;
    NTSTATUS s = BCryptOpenAlgorithmProvider(&a, name, NULL, key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0);
    printf("%ls%s %lx ", name, key ? " hmac" : "", s);
    if (s) {
        puts("");
        return;
    }
    ULONG size = 0, got;
    BCryptGetProperty(a, BCRYPT_HASH_LENGTH, (BYTE *)&size, 4, &got, 0);
    BYTE out[64];
    BCRYPT_HASH_HANDLE h;
    s = BCryptCreateHash(a, &h, NULL, 0, key ? (BYTE *)"secret" : NULL, key ? 6 : 0, 0);
    s |= BCryptHashData(h, (BYTE *)"The quick brown fox", 19, 0);
    s |= BCryptHashData(h, (BYTE *)" jumps over the lazy dog", 24, 0);
    s |= BCryptFinishHash(h, out, size, 0);
    printf("%lx %lu", s, size);
    hex("", out, size);
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(a, 0);
}

static void cipher(const wchar_t *name, const wchar_t *mode, unsigned bytes) {
    BCRYPT_ALG_HANDLE a;
    BCRYPT_KEY_HANDLE k;
    BYTE key[32], iv[16], data[80], out[96], back[96];
    ULONG n = 0, block = 0;
    for (int i = 0; i < 32; i++)
        key[i] = (BYTE)(i * 7 + 1);
    for (int i = 0; i < 80; i++)
        data[i] = (BYTE)(i ^ 0x55);
    NTSTATUS s = BCryptOpenAlgorithmProvider(&a, name, NULL, 0);
    s |= BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (BYTE *)mode, (ULONG)(wcslen(mode) * 2 + 2), 0);
    s |= BCryptGetProperty(a, BCRYPT_BLOCK_LENGTH, (BYTE *)&block, 4, &n, 0);
    s |= BCryptGenerateSymmetricKey(a, &k, NULL, 0, key, bytes, 0);
    memset(iv, 9, 16);
    BOOL ecb = !wcscmp(mode, BCRYPT_CHAIN_MODE_ECB);
    s |= BCryptEncrypt(k, data, 77, NULL, ecb ? NULL : iv, ecb ? 0 : block, out, 96, &n, BCRYPT_BLOCK_PADDING);
    printf("%ls %ls %u: %lx %lu block %lu", name, mode, bytes * 8, s, n, block);
    hex("", out, n);
    memset(iv, 9, 16);
    ULONG m = 0;
    s = BCryptDecrypt(k, out, n, NULL, ecb ? NULL : iv, ecb ? 0 : block, back, 96, &m, BCRYPT_BLOCK_PADDING);
    printf("back %lx %lu %d\n", s, m, memcmp(back, data, 77));
    BCryptDestroyKey(k);
    BCryptCloseAlgorithmProvider(a, 0);
}

static void gcm(void) {
    BCRYPT_ALG_HANDLE a;
    BCRYPT_KEY_HANDLE k;
    BYTE key[16] = {1, 2, 3}, nonce[12] = {4, 5}, tag[16], out[32];
    ULONG n;
    NTSTATUS s = BCryptOpenAlgorithmProvider(&a, L"AES", NULL, 0);
    s |= BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (BYTE *)BCRYPT_CHAIN_MODE_GCM, sizeof BCRYPT_CHAIN_MODE_GCM, 0);
    s |= BCryptGenerateSymmetricKey(a, &k, NULL, 0, key, 16, 0);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO i;
    BCRYPT_INIT_AUTH_MODE_INFO(i);
    i.pbNonce = nonce, i.cbNonce = 12, i.pbTag = tag, i.cbTag = 16, i.pbAuthData = (BYTE *)"head", i.cbAuthData = 4;
    s |= BCryptEncrypt(k, (BYTE *)"some text to hide", 17, &i, NULL, 0, out, 32, &n, 0);
    printf("gcm %lx %lu\n", s, n);
    hex("text", out, n);
    hex("tag", tag, 16);
    tag[3] ^= 1;
    printf("wrong tag %lx\n", BCryptDecrypt(k, out, 17, &i, NULL, 0, out, 32, &n, 0));
}

static void keys(void) {
    BCRYPT_ALG_HANDLE a, h;
    BCRYPT_KEY_HANDLE k;
    BYTE sign[512], out[40];
    ULONG n = 0;
    BYTE sum[32] = {1, 2, 3, 4};
    NTSTATUS s = BCryptOpenAlgorithmProvider(&a, L"ECDSA_P256", NULL, 0);
    s |= BCryptGenerateKeyPair(a, &k, 256, 0);
    s |= BCryptFinalizeKeyPair(k, 0);
    s |= BCryptSignHash(k, NULL, sum, 32, sign, 512, &n, 0);
    printf("ecdsa %lx %lu\n", s, n);
    printf("right %lx\n", BCryptVerifySignature(k, NULL, sum, 32, sign, n, 0));
    sum[0]++;
    printf("wrong %lx\n", BCryptVerifySignature(k, NULL, sum, 32, sign, n, 0));
    s = BCryptOpenAlgorithmProvider(&h, L"SHA256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    s |= BCryptDeriveKeyPBKDF2(h, (BYTE *)"password", 8, (BYTE *)"salt", 4, 100, out, 40, 0);
    printf("pbkdf2 %lx", s);
    hex("", out, 40);
}

static void old(void) {
    HCRYPTPROV p = 0;
    HCRYPTHASH h = 0;
    HCRYPTKEY k = 0;
    BYTE out[64];
    DWORD n = 64;
    printf("context %d\n", CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    printf("hash %d", CryptCreateHash(p, CALG_SHA_256, 0, 0, &h));
    printf(" %d", CryptHashData(h, (BYTE *)"abc", 3, 0));
    printf(" %d", CryptGetHashParam(h, HP_HASHVAL, out, &n, 0));
    hex("", out, n);
    printf("key %d", CryptDeriveKey(p, CALG_AES_256, h, 0, &k));
    memcpy(out, "sixteen bytes ok", 16);
    n = 16;
    printf(" %d", CryptEncrypt(k, 0, TRUE, 0, out, &n, 64));
    hex("", out, n);
    printf("back %d", CryptDecrypt(k, 0, TRUE, 0, out, &n));
    printf(" %lu %.*s\n", n, (int)n, out);
    printf("random %d\n", CryptGenRandom(p, 8, out));
    CryptDestroyKey(k);
    CryptDestroyHash(h);
    CryptReleaseContext(p, 0);
}

int main(void) {
    BYTE a[32] = {0}, b[32] = {0};
    printf("random %lx", BCryptGenRandom(NULL, a, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    BCRYPT_ALG_HANDLE r;
    printf(" %lx", BCryptOpenAlgorithmProvider(&r, BCRYPT_RNG_ALGORITHM, NULL, 0));
    printf(" %lx %d\n", BCryptGenRandom(r, b, 32, 0), memcmp(a, b, 32) != 0);
    const wchar_t *names[] = {L"MD2", L"MD4", L"MD5", L"SHA1", L"SHA256", L"SHA384", L"SHA512", L"NONE"};
    for (int i = 0; i < 8; i++)
        digest(names[i], 0);
    digest(L"SHA1", 1);
    digest(L"SHA256", 1);
    cipher(L"AES", BCRYPT_CHAIN_MODE_CBC, 16);
    cipher(L"AES", BCRYPT_CHAIN_MODE_ECB, 32);
    cipher(L"3DES", BCRYPT_CHAIN_MODE_CBC, 24);
    cipher(L"DES", BCRYPT_CHAIN_MODE_CBC, 8);
    gcm();
    keys();
    ULONG count = 0;
    BCRYPT_ALGORITHM_IDENTIFIER *list = NULL;
    NTSTATUS s = BCryptEnumAlgorithms(BCRYPT_HASH_OPERATION, &count, &list, 0);
    printf("list %lx %lu\n", s, count);
    for (ULONG i = 0; i < count; i++)
        printf("  %ls %lu %lx\n", list[i].pszName, list[i].dwClass, list[i].dwFlags);
    BCryptFreeBuffer(list);
    count = 0;
    BCRYPT_PROVIDER_NAME *of = NULL;
    s = BCryptEnumProviders(L"AES", &count, &of, 0);
    printf("providers %lx %lu", s, count);
    for (ULONG i = 0; i < count; i++)
        printf(" %ls", of[i].pszProviderName);
    BOOLEAN fips = 9;
    s = BCryptGetFipsAlgorithmMode(&fips);
    printf("\nfips %lx %d\n", s, fips);
    old();
    return 0;
}
