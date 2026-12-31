// Emulator only: reads and deletes stored credentials of the user.
// libs: advapi32
// says: list all: 1168
// says: save 1
// says: read: kind 1, for pd/one, user somebody, note a note, secret secret of 12, kept 2, marks 1, alias -
// says:   pd-word = value
// says: in one byte: pd/one somebody 12
// says: a second one 1
// says: with the old secret 1
// says: read: kind 1, for pd/one, user another, note -, secret secret of 12, kept 2, marks 0, alias -
// says: list all: 2
// says:   pd/one
// says:   pd/two
// says: list pd/*: 2
// says:   pd/one
// says:   pd/two
// says: list pd/t*: 1
// says:   pd/two
// says: list none*: 1168
// says: for a server 1
// says: its secret is not told: kind 2, for server, user PD\user, note -, secret  of 0, kept 2, marks 0, alias -
// says: a user without a domain 0 2202
// says: a wrong kind 0 87
// says: a note of 255 letters 1
// says: of 256 0 1734
// says: 64 marks 1
// says: one of 257 bytes 0 87
// says: many 0 1450
// says: gone 1
// says: not there 0 1168
// says: most 1
// says: delete 1 1
// says: again 0 1168
// says: list all: 1
// says:   pd/two
#include <windows.h>
#include <wincred.h>
#include <stdio.h>

static void show(const char *what, const CREDENTIALW *c) {
    printf("%s: kind %lu, for %ls, user %ls, note %ls, secret %.*ls of %lu, kept %lu, marks %lu, alias %ls\n", what, c->Type, c->TargetName, c->UserName ? c->UserName : L"-", c->Comment ? c->Comment : L"-", (int)(c->CredentialBlobSize / 2), c->CredentialBlobSize ? (WCHAR *)c->CredentialBlob : L"", c->CredentialBlobSize, c->Persist, c->AttributeCount, c->TargetAlias ? c->TargetAlias : L"-");
    for (DWORD i = 0; i < c->AttributeCount; i++) printf("  %ls = %.*s\n", c->Attributes[i].Keyword, (int)c->Attributes[i].ValueSize, c->Attributes[i].Value);
}
static void list(const WCHAR *filter, DWORD flags) {
    CREDENTIALW **all;
    DWORD n = 0;
    if (!CredEnumerateW(filter, flags, &n, &all)) {
        printf("list %ls: %lu\n", filter ? filter : L"all", GetLastError());
        return;
    }
    printf("list %ls: %lu\n", filter ? filter : L"all", n);
    for (DWORD i = 0; i < n; i++) printf("  %ls\n", all[i]->TargetName);
    CredFree(all);
}
int main(void) {
    static CREDENTIAL_ATTRIBUTEW mark = {L"pd-word", 0, 5, (BYTE *)"value"};
    CREDENTIALW c = {0, CRED_TYPE_GENERIC, L"pd/one", L"a note", {0}, 12, (BYTE *)L"secret", CRED_PERSIST_LOCAL_MACHINE, 1, &mark, NULL, L"somebody"}, *r;
    DWORD most[CRED_TYPE_MAXIMUM] = {0};
    list(NULL, 0);
    printf("save %d\n", CredWriteW(&c, 0));
    if (CredReadW(L"PD/ONE", CRED_TYPE_GENERIC, 0, &r)) show("read", r), CredFree(r);
    CREDENTIALA *a;
    if (CredReadA("pd/one", CRED_TYPE_GENERIC, 0, &a)) printf("in one byte: %s %s %lu\n", a->TargetName, a->UserName, a->CredentialBlobSize), CredFree(a);
    c.TargetName = L"pd/two", c.AttributeCount = 0, c.CredentialBlobSize = 0, c.Comment = NULL;
    printf("a second one %d\n", CredWriteW(&c, 0));
    c.TargetName = L"pd/one", c.UserName = L"another";
    printf("with the old secret %d\n", CredWriteW(&c, CRED_PRESERVE_CREDENTIAL_BLOB));
    if (CredReadW(L"pd/one", CRED_TYPE_GENERIC, 0, &r)) show("read", r), CredFree(r);
    list(NULL, 0), list(L"pd/*", 0), list(L"pd/t*", 0), list(L"none*", 0);

    c.Type = CRED_TYPE_DOMAIN_PASSWORD, c.TargetName = L"server", c.UserName = L"PD\\user", c.CredentialBlob = (BYTE *)L"word", c.CredentialBlobSize = 8;
    printf("for a server %d\n", CredWriteW(&c, 0));
    if (CredReadW(L"server", CRED_TYPE_DOMAIN_PASSWORD, 0, &r)) show("its secret is not told", r), CredFree(r);
    c.UserName = L"no domain";
    BOOL ok = CredWriteW(&c, 0);
    printf("a user without a domain %d %lu\n", ok, GetLastError());
    c.Type = 99, ok = CredWriteW(&c, 0);
    printf("a wrong kind %d %lu\n", ok, GetLastError());
    static WCHAR text[600];
    static BYTE value[300];
    static CREDENTIAL_ATTRIBUTEW marks[64];
    for (int i = 0; i < 64; i++) marks[i].Keyword = L"pd-mark", marks[i].ValueSize = 256, marks[i].Value = value;
    wmemset(text, L'a', 255);
    c.Type = CRED_TYPE_GENERIC, c.TargetName = L"pd/long", c.Comment = text;
    printf("a note of 255 letters %d\n", CredWriteW(&c, 0));
    text[255] = L'a', ok = CredWriteW(&c, 0);
    printf("of 256 %d %lu\n", ok, GetLastError());
    c.Comment = NULL, c.AttributeCount = 64, c.Attributes = marks;
    printf("64 marks %d\n", CredWriteW(&c, 0));
    marks[5].ValueSize = 257, ok = CredWriteW(&c, 0);
    printf("one of 257 bytes %d %lu\n", ok, GetLastError());
    marks[5].ValueSize = 256;
    int made = 0;
    for (ok = TRUE; ok && made < 4000; made++) swprintf(text, 600, L"pd/many%d", made), c.TargetName = text, ok = CredWriteW(&c, 0);
    printf("many %d %lu\n", ok, GetLastError());
    while (made--) swprintf(text, 600, L"pd/many%d", made), CredDeleteW(text, CRED_TYPE_GENERIC, 0);
    printf("gone %d\n", CredDeleteW(L"pd/long", CRED_TYPE_GENERIC, 0));
    ok = CredReadW(L"pd/three", CRED_TYPE_GENERIC, 0, &r);
    printf("not there %d %lu\n", ok, GetLastError());
    printf("most %d\n", CredGetSessionTypes(CRED_TYPE_MAXIMUM, most));
    printf("delete %d %d\n", CredDeleteW(L"pd/one", CRED_TYPE_GENERIC, 0), CredDeleteW(L"server", CRED_TYPE_DOMAIN_PASSWORD, 0));
    ok = CredDeleteW(L"pd/one", CRED_TYPE_GENERIC, 0);
    printf("again %d %lu\n", ok, GetLastError());
    list(NULL, 0);
    return 0;
}
