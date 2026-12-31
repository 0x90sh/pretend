// libs: wintrust crypt32 secur32 advapi32
#include "api.h"
#define SECURITY_WIN32
#include <mscat.h>
#include <schannel.h>
#include <softpub.h>
#include <sspi.h>
#include <wintrust.h>

static GUID any = WINTRUST_ACTION_GENERIC_VERIFY_V2;
static LONG verify(WINTRUST_FILE_INFO *f, WINTRUST_DATA *d, DWORD state) {
    memset(d, 0, sizeof *d);
    d->cbStruct = sizeof *d;
    d->dwUIChoice = WTD_UI_NONE;
    d->dwUnionChoice = WTD_CHOICE_FILE;
    d->pFile = f;
    d->dwStateAction = state;
    d->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    return WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &any, d);
}
static void after(WINTRUST_DATA *d) {
    d->dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &any, d);
}
T(WinVerifyTrust) {
    WINTRUST_FILE_INFO f = {sizeof f, L"C:\\Windows\\System32\\ntdll.dll"};
    WINTRUST_DATA d;
    say("signed %lx", verify(&f, &d, WTD_STATEACTION_IGNORE));
    WCHAR me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    f.pcwszFilePath = me;
    say("not signed %lx", verify(&f, &d, WTD_STATEACTION_IGNORE));
    f.pcwszFilePath = L"pdtest-none";
    say("no file %lx", verify(&f, &d, WTD_STATEACTION_IGNORE));
    CopyFileA("C:\\Windows\\System32\\ntdll.dll", "trust-copy.dll", FALSE);
    f.pcwszFilePath = L"trust-copy.dll";
    say("copy %lx", verify(&f, &d, WTD_STATEACTION_IGNORE));
    HANDLE h = CreateFileA("trust-copy.dll", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n;
    SetFilePointer(h, 0x3000, NULL, FILE_BEGIN);
    WriteFile(h, "changed", 7, &n, NULL);
    CloseHandle(h);
    say("changed %lx", verify(&f, &d, WTD_STATEACTION_IGNORE));
    DeleteFileA("trust-copy.dll");
    GUID other = {1};
    say("other action %lx", WinVerifyTrust(NULL, &other, &d));
}
T(WTHelperProvDataFromStateData) {
    WINTRUST_FILE_INFO f = {sizeof f, L"C:\\Windows\\System32\\ntdll.dll"};
    WINTRUST_DATA d;
    say("%lx", verify(&f, &d, WTD_STATEACTION_VERIFY));
    CRYPT_PROVIDER_DATA *p = WTHelperProvDataFromStateData(d.hWVTStateData);
    say("%d", p != NULL);
    say("signers %lu, %d, result %lx", p->csSigners, p->hMsg != NULL, p->dwFinalError);
    after(&d);
}
T(WTHelperGetProvSignerFromChain) {
    WINTRUST_FILE_INFO f = {sizeof f, L"C:\\Windows\\System32\\ntdll.dll"};
    WINTRUST_DATA d;
    verify(&f, &d, WTD_STATEACTION_VERIFY);
    CRYPT_PROVIDER_DATA *p = WTHelperProvDataFromStateData(d.hWVTStateData);
    CRYPT_PROVIDER_SGNR *s = WTHelperGetProvSignerFromChain(p, 0, FALSE, 0);
    say("%d", s != NULL);
    say("chain of %lu, time %d, countersigned %lu", s->csCertChain, s->sftVerifyAsOf.dwHighDateTime != 0, s->csCounterSigners);
    CRYPT_PROVIDER_CERT *c = WTHelperGetProvCertFromChain(s, 0);
    char b[200];
    CertGetNameStringA(c->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, b, 200);
    say("%s", b);
    say("no other %d", WTHelperGetProvSignerFromChain(p, 1, FALSE, 0) == NULL);
    after(&d);
}
T(CryptCATAdminCalcHashFromFileHandle) {
    HANDLE h = CreateFileA("trust-text.txt", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    BYTE b[64];
    WriteFile(h, "abc", 3, &n, NULL);
    n = 0;
    say_e("size", CryptCATAdminCalcHashFromFileHandle(h, &n, NULL, 0));
    say("%lu", n);
    n = sizeof b;
    say_e("text", CryptCATAdminCalcHashFromFileHandle(h, &n, b, 0));
    say_bytes("sha1", b, n);
    CloseHandle(h);
    DeleteFileA("trust-text.txt");
    say_e("no file", CryptCATAdminCalcHashFromFileHandle(INVALID_HANDLE_VALUE, &n, b, 0));
}

static SECURITY_STATUS ask(const WCHAR *package, ULONG use, void *how, CredHandle *c) {
    TimeStamp t;
    return AcquireCredentialsHandleW(NULL, (WCHAR *)package, use, NULL, how, NULL, NULL, c, &t);
}
T(AcquireCredentialsHandleW) {
    CredHandle c;
    const WCHAR *all[] = {L"NTLM", L"Negotiate", L"Kerberos", UNISP_NAME_W, L"pdtest"};
    for (int i = 0; i < 5; i++) {
        SCHANNEL_CRED s = {SCHANNEL_CRED_VERSION};
        s.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;
        SECURITY_STATUS r = ask(all[i], SECPKG_CRED_OUTBOUND, i == 3 ? &s : NULL, &c);
        say("%ls %lx", all[i], r);
        if (!r) say("%lx", FreeCredentialsHandle(&c));
    }
    SCHANNEL_CRED s = {77};
    say("version %lx", ask(UNISP_NAME_W, SECPKG_CRED_OUTBOUND, &s, &c));
    say("use %lx", ask(L"NTLM", 0, NULL, &c));
    SEC_WINNT_AUTH_IDENTITY_W who = {(unsigned short *)L"user", 4, NULL, 0, (unsigned short *)L"password", 8, SEC_WINNT_AUTH_IDENTITY_UNICODE};
    say("another user %lx", ask(L"NTLM", SECPKG_CRED_OUTBOUND, &who, &c));
    FreeCredentialsHandle(&c);
    say("no name %lx", ask(NULL, SECPKG_CRED_OUTBOUND, NULL, &c));
}
T(AcquireCredentialsHandleA) {
    CredHandle c;
    TimeStamp t;
    SCHANNEL_CRED s = {SCHANNEL_CRED_VERSION};
    s.dwFlags = SCH_CRED_NO_DEFAULT_CREDS;
    say("%lx", AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &s, NULL, NULL, &c, &t));
    FreeCredentialsHandle(&c);
    say("%lx", AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_BOTH, NULL, NULL, NULL, NULL, &c, &t));
    FreeCredentialsHandle(&c);
    say("%lx", AcquireCredentialsHandleA(NULL, "none", SECPKG_CRED_BOTH, NULL, NULL, NULL, NULL, &c, &t));
}
T(FreeCredentialsHandle) {
    CredHandle c;
    ask(L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &c);
    say("%lx", FreeCredentialsHandle(&c));
    SecInvalidateHandle(&c);
    say("none %lx", FreeCredentialsHandle(&c));
}
static SECURITY_STATUS hello(CredHandle *c, CtxtHandle *x, SecBuffer *b, ULONG *attr) {
    SecBufferDesc d = {SECBUFFER_VERSION, 1, b};
    TimeStamp t;
    b->BufferType = SECBUFFER_TOKEN, b->cbBuffer = 0, b->pvBuffer = NULL;
    return InitializeSecurityContextW(c, NULL, L"www.pdtest.example", ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY, 0, 0, NULL, 0, x, &d, attr, &t);
}
static CredHandle tls(void) {
    CredHandle c = {0};
    SCHANNEL_CRED s = {SCHANNEL_CRED_VERSION};
    s.dwFlags = SCH_CRED_NO_DEFAULT_CREDS;
    s.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    ask(UNISP_NAME_W, SECPKG_CRED_OUTBOUND, &s, &c);
    return c;
}
T(InitializeSecurityContextW) {
    CredHandle c = tls();
    CtxtHandle x;
    SecBuffer b;
    ULONG a = 0;
    say("%lx", hello(&c, &x, &b, &a));
    say("%d %lx", b.cbBuffer > 80, a);
    say_bytes("head", b.pvBuffer, 3);
    BYTE alert[] = {21, 3, 3, 0, 2, 2, 40};
    SecBuffer in[2] = {{sizeof alert, SECBUFFER_TOKEN, alert}}, out = {0, SECBUFFER_TOKEN};
    SecBufferDesc di = {SECBUFFER_VERSION, 2, in}, od = {SECBUFFER_VERSION, 1, &out};
    TimeStamp t;
    say("refused %lx", InitializeSecurityContextW(&c, &x, NULL, ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM, 0, 0, &di, 0, NULL, &od, &a, &t));
    FreeContextBuffer(b.pvBuffer);
    DeleteSecurityContext(&x), FreeCredentialsHandle(&c);
    ask(L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &c);
    BYTE buf[2000];
    out.cbBuffer = sizeof buf, out.pvBuffer = buf;
    say("ntlm %lx", InitializeSecurityContextW(&c, NULL, NULL, 0, 0, SECURITY_NATIVE_DREP, NULL, 0, &x, &od, &a, &t));
    say("%d %s", out.cbBuffer > 40, (char *)buf);
    out.cbBuffer = 4;
    DeleteSecurityContext(&x);
    say("no room %lx", InitializeSecurityContextW(&c, NULL, NULL, 0, 0, SECURITY_NATIVE_DREP, NULL, 0, &x, &od, &a, &t));
    FreeCredentialsHandle(&c);
}
T(DeleteSecurityContext) {
    CredHandle c = tls();
    CtxtHandle x;
    SecBuffer b;
    ULONG a;
    hello(&c, &x, &b, &a);
    FreeContextBuffer(b.pvBuffer);
    say("%lx", DeleteSecurityContext(&x));
    FreeCredentialsHandle(&c);
    SecInvalidateHandle(&x);
    say("none %lx", DeleteSecurityContext(&x));
}
T(QueryContextAttributesW) {
    CredHandle c = tls();
    CtxtHandle x;
    SecBuffer b;
    ULONG a;
    hello(&c, &x, &b, &a);
    FreeContextBuffer(b.pvBuffer);
    SecPkgContext_StreamSizes s;
    say("sizes too early %lx", QueryContextAttributesW(&x, SECPKG_ATTR_STREAM_SIZES, &s));
    PCCERT_CONTEXT cert = NULL;
    say("certificate too early %lx", QueryContextAttributesW(&x, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert));
    DeleteSecurityContext(&x), FreeCredentialsHandle(&c);
    SecPkgCredentials_NamesW n = {0};
    ask(L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &c);
    say("name %lx", QueryCredentialsAttributesW(&c, SECPKG_CRED_ATTR_NAMES, &n));
    say("%d", n.sUserName && wcschr(n.sUserName, '\\') != NULL);
    FreeContextBuffer(n.sUserName);
    FreeCredentialsHandle(&c);
}
T(FreeContextBuffer) {
    SecPkgInfoW *p = NULL;
    ULONG n = 0;
    say("%lx", QuerySecurityPackageInfoW(L"NTLM", &p));
    say("%ls %x %d %lu %lx", p->Name, p->wVersion, p->wRPCID, p->cbMaxToken, p->fCapabilities);
    say("%lx", FreeContextBuffer(p));
    say("%lx", EnumerateSecurityPackagesW(&n, &p));
    for (ULONG i = 0; i < n; i++)
        if (!wcscmp(p[i].Name, L"Schannel") || !wcscmp(p[i].Name, L"Negotiate")) say("%ls %lu %lx", p[i].Name, p[i].cbMaxToken, p[i].fCapabilities);
    FreeContextBuffer(p);
}
