// libs: secur32 winscard
#define SECURITY_WIN32
#include "api.h"
#include <sspi.h>
#include <winscard.h>

static CredHandle us, them;
static CtxtHandle one, two;
static BOOL agreed(void) {
    static BYTE a[4096], b[4096];
    TimeStamp t;
    ULONG f, want = ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT;
    SECURITY_STATUS r = AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &us, &t);
    SECURITY_STATUS s = AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &them, &t);
    say("credentials %lx %lx", r, s);
    SecBuffer from = {0, SECBUFFER_TOKEN, b}, to = {sizeof a, SECBUFFER_TOKEN, a};
    SecBufferDesc in = {SECBUFFER_VERSION, 1, &from}, out = {SECBUFFER_VERSION, 1, &to};
    s = SEC_I_CONTINUE_NEEDED;
    for (int i = 0; i < 3 && s == SEC_I_CONTINUE_NEEDED; i++) {
        to.cbBuffer = sizeof a, to.pvBuffer = a;
        r = InitializeSecurityContextA(&us, i ? &one : NULL, NULL, want, 0, SECURITY_NATIVE_DREP, i ? &in : NULL, 0, &one, &out, &f, &t);
        if (r < 0) break;
        from.pvBuffer = a, from.cbBuffer = to.cbBuffer, to.pvBuffer = b, to.cbBuffer = sizeof b;
        s = AcceptSecurityContext(&them, i ? &two : NULL, &in, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT, SECURITY_NATIVE_DREP, &two, &out, &f, &t);
        from.pvBuffer = b, from.cbBuffer = to.cbBuffer;
        say("round %d: %lx %lx", i + 1, r, s);
    }
    return s == SEC_E_OK;
}
static void apart(void) {
    DeleteSecurityContext(&one), DeleteSecurityContext(&two);
    FreeCredentialsHandle(&us), FreeCredentialsHandle(&them);
}
static BYTE seal[64], text[32];
static SecBuffer parts[2];
static SecBufferDesc whole = {SECBUFFER_VERSION, 2, parts};
static void message(const char *s) {
    SecPkgContext_Sizes z = {0};
    QueryContextAttributesA(&one, SECPKG_ATTR_SIZES, &z);
    strcpy((char *)text, s);
    parts[0] = (SecBuffer){z.cbSecurityTrailer, SECBUFFER_TOKEN, seal}, parts[1] = (SecBuffer){(ULONG)strlen(s), SECBUFFER_DATA, text};
}
T(DecryptMessage) {
    ULONG how = 99;
    if (agreed()) {
        message("a secret");
        SECURITY_STATUS r = EncryptMessage(&one, 0, &whole, 0);
        say("sealed %lx, %lu for the seal, another text %d", r, parts[0].cbBuffer, memcmp(text, "a secret", 8) != 0);
        r = DecryptMessage(&two, &whole, 0, &how);
        say("%lx, %lu, %.8s", r, how, (char *)text);
        message("another one"), EncryptMessage(&one, 0, &whole, 1);
        text[0] ^= 1;
        say("one bit is wrong %lx", DecryptMessage(&two, &whole, 1, NULL));
        parts[0].BufferType = SECBUFFER_DATA;
        say("without a seal %lx", DecryptMessage(&two, &whole, 2, &how));
    }
    apart();
    CtxtHandle none = {0};
    say("nobody %lx", DecryptMessage(&none, &whole, 0, &how));
}
T(VerifySignature) {
    ULONG how = 99;
    if (agreed()) {
        message("read me");
        SECURITY_STATUS r = MakeSignature(&one, 0, &whole, 0);
        say("signed %lx, %lu bytes, still to be read %.7s", r, parts[0].cbBuffer, (char *)text);
        r = VerifySignature(&two, &whole, 0, &how);
        say("%lx, %lu", r, how);
        message("read me"), MakeSignature(&one, 0, &whole, 1);
        text[0] = 'R';
        say("changed on the way %lx", VerifySignature(&two, &whole, 1, &how));
        parts[0].cbBuffer = 4;
        say("half a signature %lx", VerifySignature(&two, &whole, 2, &how));
    }
    apart();
    CtxtHandle none = {0};
    say("nobody %lx", VerifySignature(&none, &whole, 0, &how));
}

static BOOL quiet(LONG r) { return r == SCARD_E_NO_SERVICE || r == SCARD_E_SERVICE_STOPPED; }
T(SCardEstablishContext) {
    SCARDCONTEXT c = 0;
    LONG r = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &c);
    say("%d, with something %d", !r || quiet(r), !r == (c != 0));
    if (!r) {
        r = SCardIsValidContext(c);
        if (r) say("not valid %lx", r);
        r = SCardReleaseContext(c);
        if (r) say("not given back %lx", r);
    }
    r = SCardIsValidContext(c);
    say("over %lx", r);
    say("no such scope %lx", SCardEstablishContext(77, NULL, NULL, &c));
    say("no place %lx", SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, NULL));
}
T(SCardBeginTransaction) {
    say("no card %lx", SCardBeginTransaction(0));
    say("nothing to end %lx", SCardEndTransaction(0, SCARD_LEAVE_CARD));
    SCARDCONTEXT c = 0;
    SCARDHANDLE h = 0;
    DWORD how = 9;
    LONG r = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &c);
    if (!r) r = SCardConnectA(c, "Pd no such reader", SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &h, &how), SCardReleaseContext(c);
    say("no reader %d, no card %d", r == SCARD_E_UNKNOWN_READER || r == SCARD_E_NO_READERS_AVAILABLE || quiet(r), h == 0);
    say("still no card %lx", SCardBeginTransaction(h));
}
T(SCardStatusA) {
    char name[100] = "-";
    BYTE about[36] = {7};
    DWORD n = sizeof name, m = sizeof about, state = 9, way = 9;
    LONG r = SCardStatusA(0, name, &n, &state, &way, about, &m);
    say("no card %lx, untouched %d %d %d", r, name[0] == '-', state == 9 && way == 9, about[0] == 7);
    r = SCardStatusA(0, NULL, NULL, NULL, NULL, NULL, NULL);
    say("nothing asked %lx", r);
}
