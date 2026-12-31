// libs: advapi32
#include "api.h"
#include <wincrypt.h>

static HCRYPTPROV open(void) {
    HCRYPTPROV p = 0;
    CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    return p;
}

T(CryptSignHashW) {
    HCRYPTPROV p = open();
    HCRYPTKEY k;
    HCRYPTHASH h;
    BYTE s[256];
    DWORD n = 0;
    CryptCreateHash(p, CALG_SHA1, 0, 0, &h);
    CryptHashData(h, (BYTE *)"abc", 3, 0);
    say_e("without a key", CryptSignHashW(h, AT_SIGNATURE, NULL, 0, NULL, &n));
    CryptGenKey(p, AT_SIGNATURE, 1024 << 16, &k);
    say_e("size", CryptSignHashW(h, AT_SIGNATURE, NULL, 0, NULL, &n));
    say("%lu", n);
    say_e("sign", CryptSignHashW(h, AT_SIGNATURE, NULL, 0, s, &n));
    say_e("right", CryptVerifySignatureW(h, s, n, k, NULL, 0));
    s[5] ^= 1;
    say_e("wrong", CryptVerifySignatureW(h, s, n, k, NULL, 0));
    CryptDestroyHash(h), CryptDestroyKey(k);
    CryptReleaseContext(p, 0);
}
