// libs: wintrust crypt32
#include <windows.h>
#include <wintrust.h>
#include <mscat.h>
#include <softpub.h>
#include <stdio.h>

static GUID group = {0xF750E6C3, 0x38EE, 0x11D1, {0x85, 0xE5, 0, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}};
static GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

static LONG verify(DWORD choice, void *info) {
    WINTRUST_DATA d = {sizeof d};
    d.dwUIChoice = WTD_UI_NONE;
    d.fdwRevocationChecks = WTD_REVOKE_NONE;
    d.dwUnionChoice = choice;
    d.pFile = info;
    d.dwStateAction = WTD_STATEACTION_VERIFY;
    d.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &d);
    CRYPT_PROVIDER_DATA *p = WTHelperProvDataFromStateData(d.hWVTStateData);
    CRYPT_PROVIDER_SGNR *s = p ? WTHelperGetProvSignerFromChain(p, 0, FALSE, 0) : 0;
    if (s && s->csCertChain) {
        char name[256];
        CertGetNameStringA(s->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, 0, name, 256);
        printf("  signer %s, %s\n", name, s->csCertChain > 1 ? "with a chain" : "alone");
    }
    d.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &d);
    return r;
}

static void look(const wchar_t *name) {
    wprintf(L"%ls\n", wcsrchr(name, '\\') + 1);
    WINTRUST_FILE_INFO file = {sizeof file, name};
    printf("  itself: %lx\n", verify(WTD_CHOICE_FILE, &file));
    HCATADMIN admin;
    HANDLE f = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    BYTE hash[64];
    DWORD n = sizeof hash;
    if (!CryptCATAdminAcquireContext2(&admin, &group, BCRYPT_SHA256_ALGORITHM, 0, 0)) {
        printf("  no collection: %lx\n", GetLastError());
        return;
    }
    printf("  hash %d, %lu bytes\n", CryptCATAdminCalcHashFromFileHandle2(admin, f, &n, hash, 0), n);
    HCATINFO c = CryptCATAdminEnumCatalogFromHash(admin, hash, n, 0, 0);
    if (!c) {
        printf("  in no catalogue: %lx\n", GetLastError());
    } else {
        CATALOG_INFO i = {sizeof i};
        CryptCATCatalogInfoFromContext(c, &i, 0);
        wchar_t tag[130];
        for (DWORD k = 0; k < n; k++) swprintf(tag + k * 2, 3, L"%02X", hash[k]);
        WINTRUST_CATALOG_INFO w = {sizeof w};
        w.pcwszCatalogFilePath = i.wszCatalogFile;
        w.pcwszMemberFilePath = name;
        w.pcwszMemberTag = tag;
        w.hMemberFile = f;
        w.pbCalculatedFileHash = hash;
        w.cbCalculatedFileHash = n;
        w.hCatAdmin = admin;
        printf("  catalogue: %lx\n", verify(WTD_CHOICE_CATALOG, &w));
        CryptCATAdminReleaseCatalogContext(admin, c, 0);
    }
    CryptCATAdminReleaseContext(admin, 0);
    CloseHandle(f);
}

int main(void) {
    look(L"C:\\Windows\\System32\\cmd.exe");
    look(L"C:\\Windows\\System32\\ntdll.dll");
    look(L"C:\\Windows\\System32\\drivers\\etc\\protocol");
    wchar_t own[MAX_PATH];
    GetModuleFileNameW(0, own, MAX_PATH);
    look(own);
    return 0;
}
