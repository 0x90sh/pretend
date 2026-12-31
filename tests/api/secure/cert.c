// libs: crypt32 advapi32 ncrypt
#include "api.h"
#include <wincrypt.h>
#include <ncrypt.h>
#include "certs.h"

#define KIND (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)
static PCCERT_CONTEXT leaf(void) { return CertCreateCertificateContext(KIND, leaf_cert, sizeof leaf_cert); }
static HCERTSTORE store(void) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddEncodedCertificateToStore(s, KIND, root_cert, sizeof root_cert, CERT_STORE_ADD_ALWAYS, NULL);
    CertAddEncodedCertificateToStore(s, KIND, leaf_cert, sizeof leaf_cert, CERT_STORE_ADD_ALWAYS, NULL);
    return s;
}
static HCERTSTORE pfx(void) {
    CRYPT_DATA_BLOB b = {sizeof leaf_pfx, (BYTE *)leaf_pfx};
    return PFXImportCertStore(&b, L"secret", PKCS12_NO_PERSIST_KEY | CRYPT_EXPORTABLE);
}
static void name(PCCERT_CONTEXT c) {
    char b[100] = "none";
    if (c) CertGetNameStringA(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, b, 100);
    say("%s", b);
}

T(CertCreateCertificateContext) {
    PCCERT_CONTEXT c = leaf();
    say("%d", c != NULL);
    say("%lu %lu %d", c->dwCertEncodingType, c->cbCertEncoded, memcmp(c->pbCertEncoded, leaf_cert, sizeof leaf_cert));
    say("version %lu, parts %lu, serial %lu bytes", c->pCertInfo->dwVersion, c->pCertInfo->cExtension, c->pCertInfo->SerialNumber.cbData);
    say("%s", c->pCertInfo->SignatureAlgorithm.pszObjId);
    say("%lx %lx", c->pCertInfo->NotBefore.dwHighDateTime, c->pCertInfo->NotAfter.dwHighDateTime);
    CertFreeCertificateContext(c);
    BYTE bad[] = {0x30, 0x82, 1, 2, 3, 4};
    say_e("no certificate", CertCreateCertificateContext(KIND, bad, sizeof bad) != NULL);
    say_e("cut", CertCreateCertificateContext(KIND, leaf_cert, 300) != NULL);
    say_e("kind", CertCreateCertificateContext(0, leaf_cert, sizeof leaf_cert) != NULL);
}
T(CertFreeCertificateContext) {
    say_e("one", CertFreeCertificateContext(leaf()));
    say_e("none", CertFreeCertificateContext(NULL));
}
T(CertDuplicateCertificateContext) {
    PCCERT_CONTEXT c = leaf(), d = CertDuplicateCertificateContext(c);
    say("same %d", c == d);
    CertFreeCertificateContext(c);
    name(d);
    CertFreeCertificateContext(d);
    say("%d", CertDuplicateCertificateContext(NULL) == NULL);
}
T(CertOpenStore) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    say("memory %d", s != NULL);
    CertCloseStore(s, 0);
    say_e("root", (s = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"ROOT")) != NULL);
    say("%d", CertEnumCertificatesInStore(s, NULL) != NULL);
    CertCloseStore(s, 0);
    say_e("machine", (s = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, "CA")) != NULL);
    CertCloseStore(s, 0);
    say_e("not there", (s = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG, L"pdtest-none")) != NULL);
    say_e("writing for all", (s = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG, L"pdtest-none")) != NULL);
    say_e("provider", (s = CertOpenStore("pdtest", 0, 0, 0, NULL)) != NULL);
    CRYPT_DATA_BLOB b = {sizeof signed_text, (BYTE *)signed_text};
    say_e("signed message", (s = CertOpenStore(CERT_STORE_PROV_PKCS7, KIND, 0, 0, &b)) != NULL);
    int n = 0;
    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(s, c));) n++;
    say("%d in it", n);
    CertCloseStore(s, 0);
}
T(CertOpenSystemStoreW) {
    HCERTSTORE s;
    say_e("my", (s = CertOpenSystemStoreW(0, L"MY")) != NULL);
    CertCloseStore(s, 0);
    say_e("root", (s = CertOpenSystemStoreW(0, L"ROOT")) != NULL);
    int n = 0;
    for (PCCERT_CONTEXT c = NULL; n < 5 && (c = CertEnumCertificatesInStore(s, c));) n++;
    say("%d", n >= 5);
    CertCloseStore(s, 0);
}
T(CertCloseStore) {
    HCERTSTORE s = store();
    PCCERT_CONTEXT c = CertEnumCertificatesInStore(s, NULL);
    say_e("still used", CertCloseStore(s, CERT_CLOSE_STORE_CHECK_FLAG));
    name(c);
    CertFreeCertificateContext(c);
    say_e("none", CertCloseStore(NULL, 0));
    s = store();
    say_e("by force", CertCloseStore(s, CERT_CLOSE_STORE_FORCE_FLAG));
}
T(CertAddEncodedCertificateToStore) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT c = NULL;
    say_e("add", CertAddEncodedCertificateToStore(s, KIND, leaf_cert, sizeof leaf_cert, CERT_STORE_ADD_NEW, &c));
    name(c);
    CertFreeCertificateContext(c);
    say_e("again", CertAddEncodedCertificateToStore(s, KIND, leaf_cert, sizeof leaf_cert, CERT_STORE_ADD_NEW, NULL));
    say_e("instead", CertAddEncodedCertificateToStore(s, KIND, leaf_cert, sizeof leaf_cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL));
    say_e("cut", CertAddEncodedCertificateToStore(s, KIND, leaf_cert, 100, CERT_STORE_ADD_ALWAYS, NULL));
    say_e("how", CertAddEncodedCertificateToStore(s, KIND, leaf_cert, sizeof leaf_cert, 99, NULL));
    CertCloseStore(s, 0);
}
T(CertAddCertificateContextToStore) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    PCCERT_CONTEXT c = leaf(), in = NULL;
    say_e("add", CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_ALWAYS, &in));
    say("another one %d, its store %d", in != c, in->hCertStore == s);
    CertFreeCertificateContext(in);
    say_e("new", CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_NEW, NULL));
    say_e("use the old", CertAddCertificateContextToStore(s, c, CERT_STORE_ADD_USE_EXISTING, NULL));
    in = CertEnumCertificatesInStore(s, NULL);
    say_e("delete", CertDeleteCertificateFromStore(in));
    say("%d", CertEnumCertificatesInStore(s, NULL) == NULL);
    CertFreeCertificateContext(c);
    CertCloseStore(s, 0);
}
T(CertEnumCertificatesInStore) {
    HCERTSTORE s = store();
    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(s, c));) name(c);
    say("end %lx", GetLastError());
    CertCloseStore(s, 0);
}
T(CertFindCertificateInStore) {
    HCERTSTORE s = store();
    PCCERT_CONTEXT c, l = leaf();
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_SUBJECT_STR_W, L"PDTEST.example", NULL));
    CertFreeCertificateContext(c);
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_ISSUER_STR_A, "pdtest root", NULL));
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_ISSUER_STR_A, "pdtest root", c));
    CertFreeCertificateContext(c);
    BYTE sum[20];
    DWORD n = 20;
    CertGetCertificateContextProperty(l, CERT_SHA1_HASH_PROP_ID, sum, &n);
    CRYPT_HASH_BLOB h = {20, sum};
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_SHA1_HASH, &h, NULL));
    CertFreeCertificateContext(c);
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_EXISTING, l, NULL));
    CertFreeCertificateContext(c);
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_SUBJECT_CERT, l->pCertInfo, NULL));
    CertFreeCertificateContext(c);
    name(c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_ANY, NULL, NULL));
    CertFreeCertificateContext(c);
    say_e("none", CertFindCertificateInStore(s, KIND, 0, CERT_FIND_SUBJECT_STR_W, L"somebody else", NULL) != NULL);
    CertFreeCertificateContext(l);
    CertCloseStore(s, 0);
}
T(CertGetCertificateContextProperty) {
    PCCERT_CONTEXT c = leaf();
    BYTE b[64];
    DWORD n = 0;
    say_e("size", CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, NULL, &n));
    say("%lu", n);
    say_e("sha1", CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, b, &n));
    say("%d", b[0] + b[19] != 0);
    n = 64;
    say_e("sha256", CertGetCertificateContextProperty(c, CERT_SHA256_HASH_PROP_ID, b, &n));
    say("%lu", n);
    n = 64;
    say_e("key", CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, b, &n));
    CRYPT_DATA_BLOB d = {12, (BYTE *)L"named"};
    say_e("name it", CertSetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, 0, &d));
    n = 64;
    say_e("name", CertGetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, b, &n));
    say("%ls %lu", (WCHAR *)b, n);
    n = 2;
    say_e("too small", CertGetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, b, &n));
    say("%lu", n);
    CertFreeCertificateContext(c);
}
T(CertGetNameStringW) {
    PCCERT_CONTEXT c = leaf();
    WCHAR w[200];
    DWORD x500 = CERT_X500_NAME_STR;
    DWORD n = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, w, 200);
    say("%lu %ls", n, w);
    n = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, w, 200);
    say("%lu %ls", n, w);
    n = CertGetNameStringW(c, CERT_NAME_RDN_TYPE, 0, &x500, w, 200);
    say("%lu %ls", n, w);
    n = CertGetNameStringW(c, CERT_NAME_ATTR_TYPE, 0, szOID_ORGANIZATION_NAME, w, 200);
    say("%lu %ls", n, w);
    n = CertGetNameStringW(c, CERT_NAME_DNS_TYPE, 0, NULL, w, 200);
    say("%lu %ls", n, w);
    n = CertGetNameStringW(c, CERT_NAME_EMAIL_TYPE, 0, NULL, w, 200);
    say("none %lu [%ls]", n, w);
    say("size %lu", CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, NULL, 0));
    n = CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, w, 5);
    say("too small %lu [%ls]", n, w);
    CertFreeCertificateContext(c);
}
T(CertFindExtension) {
    PCCERT_CONTEXT c = leaf();
    CERT_EXTENSION *e = CertFindExtension(szOID_SUBJECT_ALT_NAME2, c->pCertInfo->cExtension, c->pCertInfo->rgExtension);
    say("%d", e != NULL);
    say("%s %d %lu", e->pszObjId, e->fCritical, e->Value.cbData);
    say("none %d", CertFindExtension("1.2.3", c->pCertInfo->cExtension, c->pCertInfo->rgExtension) == NULL);
    CertFreeCertificateContext(c);
}
T(CryptDecodeObjectEx) {
    PCCERT_CONTEXT c = leaf();
    CERT_EXTENSION *e = CertFindExtension(szOID_SUBJECT_ALT_NAME2, c->pCertInfo->cExtension, c->pCertInfo->rgExtension);
    CERT_ALT_NAME_INFO *a = NULL;
    DWORD n = 0;
    say_e("names", CryptDecodeObjectEx(KIND, X509_ALTERNATE_NAME, e->Value.pbData, e->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &a, &n));
    for (DWORD i = 0; i < a->cAltEntry; i++) say("%lu %ls", a->rgAltEntry[i].dwAltNameChoice, a->rgAltEntry[i].pwszDNSName);
    LocalFree(a);
    BYTE b[600];
    n = sizeof b;
    CERT_PUBLIC_KEY_INFO *k = &c->pCertInfo->SubjectPublicKeyInfo;
    say_e("key", CryptDecodeObjectEx(KIND, RSA_CSP_PUBLICKEYBLOB, k->PublicKey.pbData, k->PublicKey.cbData, 0, NULL, b, &n));
    say("%lu", n);
    say_bytes("head", b, 20);
    n = 4;
    say_e("too small", CryptDecodeObjectEx(KIND, RSA_CSP_PUBLICKEYBLOB, k->PublicKey.pbData, k->PublicKey.cbData, 0, NULL, b, &n));
    say("%lu", n);
    n = sizeof b;
    say_e("garbage", CryptDecodeObjectEx(KIND, X509_NAME, (BYTE *)"hello", 5, 0, NULL, b, &n));
    say_e("unknown", CryptDecodeObjectEx(KIND, "1.2.3.4", (BYTE *)"hello", 5, 0, NULL, b, &n));
    CertFreeCertificateContext(c);
}
T(CertVerifyTimeValidity) {
    PCCERT_CONTEXT c = leaf();
    FILETIME early = {0, 0x01c00000}, late = {0, 0x02800000};
    say("now %ld", CertVerifyTimeValidity(NULL, c->pCertInfo));
    say("early %ld", CertVerifyTimeValidity(&early, c->pCertInfo));
    say("late %ld", CertVerifyTimeValidity(&late, c->pCertInfo));
    CertFreeCertificateContext(c);
}
T(CertGetIntendedKeyUsage) {
    PCCERT_CONTEXT c = leaf(), r = CertCreateCertificateContext(KIND, root_cert, sizeof root_cert);
    BYTE b[2] = {0};
    say_e("leaf", CertGetIntendedKeyUsage(KIND, c->pCertInfo, b, 2));
    say("%x %x", b[0], b[1]);
    say_e("root", CertGetIntendedKeyUsage(KIND, r->pCertInfo, b, 1));
    say("%x", b[0]);
    CertFreeCertificateContext(c), CertFreeCertificateContext(r);
}
T(CertGetEnhancedKeyUsage) {
    PCCERT_CONTEXT c = leaf(), r = CertCreateCertificateContext(KIND, root_cert, sizeof root_cert);
    BYTE b[200];
    CERT_ENHKEY_USAGE *u = (CERT_ENHKEY_USAGE *)b;
    DWORD n = 0;
    say_e("size", CertGetEnhancedKeyUsage(c, 0, NULL, &n));
    say("%d", n > 0);
    say_e("leaf", CertGetEnhancedKeyUsage(c, 0, u, &n));
    say("%lu %s", u->cUsageIdentifier, u->rgpszUsageIdentifier[0]);
    n = sizeof b;
    say("root %d", CertGetEnhancedKeyUsage(r, 0, u, &n));
    say("%lx %lu", GetLastError(), u->cUsageIdentifier);
    CertFreeCertificateContext(c), CertFreeCertificateContext(r);
}
#define QUIET (CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE)
T(CertGetCertificateChain) {
    HCERTSTORE s = store();
    PCCERT_CONTEXT c = leaf();
    CERT_CHAIN_PARA p = {sizeof p};
    PCCERT_CHAIN_CONTEXT x = NULL;
    say_e("ask", CertGetCertificateChain(NULL, c, NULL, s, &p, QUIET, NULL, &x));
    say("%lx %lx, chains %lu, %lu long", x->TrustStatus.dwErrorStatus, x->TrustStatus.dwInfoStatus, x->cChain, x->rgpChain[0]->cElement);
    for (DWORD i = 0; i < x->rgpChain[0]->cElement; i++) {
        CERT_CHAIN_ELEMENT *e = x->rgpChain[0]->rgpElement[i];
        name(e->pCertContext);
        say("%lx %lx", e->TrustStatus.dwErrorStatus, e->TrustStatus.dwInfoStatus);
    }
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl = {sizeof ssl, AUTHTYPE_SERVER, 0, L"www.pdtest.example"};
    CERT_CHAIN_POLICY_PARA pol = {sizeof pol, 0, &ssl};
    CERT_CHAIN_POLICY_STATUS st = {sizeof st};
    say_e("policy", CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, x, &pol, &st));
    say("%lx", st.dwError);
    pol.dwFlags = CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG;
    say_e("unknown root is fine", CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, x, &pol, &st));
    say("%lx", st.dwError);
    ssl.pwszServerName = L"other.example";
    say_e("other name", CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, x, &pol, &st));
    say("%lx", st.dwError);
    CertFreeCertificateChain(x);
    say_e("without the root", CertGetCertificateChain(NULL, c, NULL, NULL, &p, QUIET, NULL, &x));
    say("%lx, %lu long", x->TrustStatus.dwErrorStatus, x->rgpChain[0]->cElement);
    CertFreeCertificateChain(x);
    CertFreeCertificateContext(c);
    CertCloseStore(s, 0);
}
T(CertFreeCertificateChain) {
    PCCERT_CONTEXT c = leaf();
    CERT_CHAIN_PARA p = {sizeof p};
    PCCERT_CHAIN_CONTEXT x = NULL;
    CertGetCertificateChain(NULL, c, NULL, NULL, &p, QUIET, NULL, &x);
    PCCERT_CHAIN_CONTEXT y = CertDuplicateCertificateChain(x);
    say("%d", x == y);
    CertFreeCertificateChain(x), CertFreeCertificateChain(y);
    CertFreeCertificateContext(c);
}
T(CertCreateCertificateChainEngine) {
    HCERTSTORE s = store();
    CERT_CHAIN_ENGINE_CONFIG g = {sizeof g};
    HCERTCHAINENGINE e = NULL;
    g.hExclusiveRoot = s;
    g.dwFlags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
    say_e("own roots", CertCreateCertificateChainEngine(&g, &e));
    PCCERT_CONTEXT c = leaf();
    CERT_CHAIN_PARA p = {sizeof p};
    PCCERT_CHAIN_CONTEXT x = NULL;
    say_e("ask", CertGetCertificateChain(e, c, NULL, s, &p, QUIET, NULL, &x));
    say("%lx %lx", x->TrustStatus.dwErrorStatus, x->TrustStatus.dwInfoStatus);
    CertFreeCertificateChain(x);
    CertFreeCertificateChainEngine(e);
    CertFreeCertificateContext(c);
    CertCloseStore(s, 0);
    g.cbSize = 3;
    say_e("size", CertCreateCertificateChainEngine(&g, &e));
}
T(CertFreeCertificateChainEngine) {
    CERT_CHAIN_ENGINE_CONFIG g = {sizeof g};
    HCERTCHAINENGINE e = NULL;
    say_e("usual", CertCreateCertificateChainEngine(&g, &e));
    CertFreeCertificateChainEngine(e);
    CertFreeCertificateChainEngine(NULL);
}
T(CryptQueryObject) {
    CERT_BLOB b = {sizeof leaf_cert, (BYTE *)leaf_cert};
    DWORD enc = 0, what = 0, form = 0;
    HCERTSTORE s = NULL;
    HCRYPTMSG m = NULL;
    const void *c = NULL;
    say_e("certificate", CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &b, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &what, &form, &s, &m, &c));
    say("%lx %lu %lu %d %d", enc, what, form, s != NULL, m != NULL);
    name(c);
    CertFreeCertificateContext(c), CertCloseStore(s, 0), s = NULL;
    b.pbData = (BYTE *)signed_text, b.cbData = sizeof signed_text;
    say_e("message", CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &b, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &what, &form, &s, &m, NULL));
    say("%lx %lu %lu %d %d", enc, what, form, s != NULL, m != NULL);
    CertCloseStore(s, 0), CryptMsgClose(m);
    b.pbData = (BYTE *)leaf_pfx, b.cbData = sizeof leaf_pfx;
    say_e("pfx", CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &b, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &what, &form, NULL, NULL, NULL));
    say("%lu", what);
    b.pbData = (BYTE *)"hello", b.cbData = 5;
    say_e("text", CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &b, CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &what, &form, NULL, NULL, NULL));
    say_e("a signed program", CryptQueryObject(CERT_QUERY_OBJECT_FILE, L"C:\\Windows\\System32\\ntdll.dll", CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &what, &form, &s, &m, NULL));
    say("%lu", what);
    CertCloseStore(s, 0), CryptMsgClose(m);
    say_e("no file", CryptQueryObject(CERT_QUERY_OBJECT_FILE, L"pdtest-none", CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &what, &form, NULL, NULL, NULL));
}
static HCRYPTMSG message(void) {
    HCRYPTMSG m = CryptMsgOpenToDecode(KIND, 0, 0, 0, NULL, NULL);
    CryptMsgUpdate(m, signed_text, sizeof signed_text, TRUE);
    return m;
}
T(CryptMsgGetParam) {
    HCRYPTMSG m = message();
    BYTE b[3000];
    DWORD v = 0, n = 4;
    say_e("kind", CryptMsgGetParam(m, CMSG_TYPE_PARAM, 0, &v, &n));
    say("%lu", v);
    n = sizeof b;
    say_e("text", CryptMsgGetParam(m, CMSG_CONTENT_PARAM, 0, b, &n));
    say("%lu %.*s", n, (int)n, b);
    n = 4;
    say_e("signers", CryptMsgGetParam(m, CMSG_SIGNER_COUNT_PARAM, 0, &v, &n));
    say("%lu", v);
    say_e("certificates", CryptMsgGetParam(m, CMSG_CERT_COUNT_PARAM, 0, &v, &n));
    say("%lu", v);
    n = 0;
    say_e("size", CryptMsgGetParam(m, CMSG_SIGNER_INFO_PARAM, 0, NULL, &n));
    say_e("signer", CryptMsgGetParam(m, CMSG_SIGNER_INFO_PARAM, 0, b, &n));
    CMSG_SIGNER_INFO *i = (CMSG_SIGNER_INFO *)b;
    say("%lu %s %lu", i->dwVersion, i->HashAlgorithm.pszObjId, i->AuthAttrs.cAttr);
    PCCERT_CONTEXT c = leaf();
    say_e("check", CryptMsgControl(m, 0, CMSG_CTRL_VERIFY_SIGNATURE, c->pCertInfo));
    CertFreeCertificateContext(c);
    n = 2;
    say_e("too small", CryptMsgGetParam(m, CMSG_CONTENT_PARAM, 0, b, &n));
    say_e("no second", CryptMsgGetParam(m, CMSG_SIGNER_INFO_PARAM, 1, NULL, &n));
    CryptMsgClose(m);
}
T(CryptMsgClose) {
    say_e("close", CryptMsgClose(message()));
    say_e("none", CryptMsgClose(NULL));
    HCRYPTMSG m = CryptMsgOpenToDecode(KIND, 0, 0, 0, NULL, NULL);
    say_e("garbage", CryptMsgUpdate(m, (BYTE *)"hello", 5, TRUE));
    CryptMsgClose(m);
}
T(PFXImportCertStore) {
    HCERTSTORE s;
    say_e("open", (s = pfx()) != NULL);
    for (PCCERT_CONTEXT c = NULL; (c = CertEnumCertificatesInStore(s, c));) {
        name(c);
        BYTE b[2000];
        DWORD n = sizeof b;
        say_e("key", CertGetCertificateContextProperty(c, CERT_KEY_CONTEXT_PROP_ID, b, &n));
        n = sizeof b;
        say_e("name", CertGetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, b, &n));
        say("%ls", n < sizeof b ? (WCHAR *)b : L"");
    }
    CertCloseStore(s, 0);
    CRYPT_DATA_BLOB b = {sizeof leaf_pfx, (BYTE *)leaf_pfx};
    say("is it one %d", PFXIsPFXBlob(&b));
    say_e("wrong password", PFXImportCertStore(&b, L"wrong", PKCS12_NO_PERSIST_KEY) != NULL);
    say("%d %d", PFXVerifyPassword(&b, L"secret", 0), PFXVerifyPassword(&b, L"wrong", 0));
    b.cbData = 100;
    say_e("cut", PFXImportCertStore(&b, L"secret", PKCS12_NO_PERSIST_KEY) != NULL);
}
T(CryptAcquireCertificatePrivateKey) {
    HCERTSTORE s = pfx();
    PCCERT_CONTEXT c = CertFindCertificateInStore(s, KIND, 0, CERT_FIND_SUBJECT_STR_W, L"www.pdtest.example", NULL), l = leaf();
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE k = 0;
    DWORD kind = 0, n = 0;
    BOOL mine = 9;
    say_e("key", CryptAcquireCertificatePrivateKey(c, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &k, &kind, &mine));
    say("%d %lx %d", k != 0, kind, mine);
    BYTE sum[32] = {5}, sign[256];
    BCRYPT_PKCS1_PADDING_INFO i = {BCRYPT_SHA256_ALGORITHM};
    if (kind == CERT_NCRYPT_KEY_SPEC) say("sign %lx", NCryptSignHash(k, &i, sum, 32, sign, sizeof sign, &n, BCRYPT_PAD_PKCS1));
    say("%lu", n);
    if (mine && k) NCryptFreeObject(k);
    say_e("only the certificate", CryptAcquireCertificatePrivateKey(l, CRYPT_ACQUIRE_SILENT_FLAG, NULL, &k, &kind, &mine));
    CertFreeCertificateContext(c), CertFreeCertificateContext(l);
    CertCloseStore(s, 0);
}
T(CertFindChainInStore) {
    HCERTSTORE s = pfx();
    CERT_CHAIN_FIND_BY_ISSUER_PARA p = {sizeof p};
    p.pszUsageIdentifier = szOID_PKIX_KP_SERVER_AUTH;
    PCCERT_CHAIN_CONTEXT x = NULL;
    say_e("for a server", (x = CertFindChainInStore(s, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_URL_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &p, NULL)) != NULL);
    if (x) name(x->rgpChain[0]->rgpElement[0]->pCertContext);
    if (x) CertFreeCertificateChain(x);
    p.pszUsageIdentifier = szOID_PKIX_KP_CLIENT_AUTH;
    say_e("for a client", CertFindChainInStore(s, X509_ASN_ENCODING, CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_URL_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &p, NULL) != NULL);
    CertCloseStore(s, 0);
}
T(CryptProtectData) {
    DATA_BLOB in = {5, (BYTE *)"hello"}, salt = {3, (BYTE *)"abc"}, out = {0}, back = {0};
    WCHAR *what = NULL;
    say_e("hide", CryptProtectData(&in, L"a note", &salt, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out));
    say("%d", out.cbData > 100);
    say_bytes("head", out.pbData, 20);
    say_e("show", CryptUnprotectData(&out, &what, &salt, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back));
    say("%lu %.5s %ls", back.cbData, back.pbData, what);
    LocalFree(back.pbData), LocalFree(what), LocalFree(out.pbData);
    in.cbData = 0;
    say_e("nothing", CryptProtectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out));
    LocalFree(out.pbData);
    in.cbData = 5;
    say_e("for all of this PC", CryptProtectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE, &out));
    say_e("show", CryptUnprotectData(&out, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back));
    say("%.5s", back.pbData);
    LocalFree(back.pbData), LocalFree(out.pbData);
}
T(CryptUnprotectData) {
    DATA_BLOB in = {5, (BYTE *)"hello"}, salt = {3, (BYTE *)"abc"}, out = {0}, back = {0};
    CryptProtectData(&in, NULL, &salt, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out);
    say_e("without the salt", CryptUnprotectData(&out, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back));
    out.pbData[out.cbData - 3] ^= 1;
    say_e("changed", CryptUnprotectData(&out, NULL, &salt, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back));
    LocalFree(out.pbData);
    BYTE bad[200] = {1};
    out.pbData = bad, out.cbData = 200;
    say_e("garbage", CryptUnprotectData(&out, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back));
}
