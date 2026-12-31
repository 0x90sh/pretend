// Emulator only: reads the password vaults of the user.
// says: vaults 0, 2 of them
// says: 4bf4c442-9b8a, open 0, entries 0, 0 of them, close 0
// says: 77bc582b-f0a6, open 0, entries 0, 0 of them, close 0
// says: no such vault: 1168
#include <windows.h>
#include <stdio.h>
typedef DWORD(WINAPI *Vaults)(DWORD, DWORD *, GUID **);
typedef DWORD(WINAPI *Open)(const GUID *, DWORD, HANDLE *);
typedef DWORD(WINAPI *Entries)(HANDLE, DWORD, DWORD *, void **);
typedef DWORD(WINAPI *Close)(HANDLE *);
int main(void) {
    HMODULE v = LoadLibraryW(L"vaultcli.dll");
    Open open = (Open)GetProcAddress(v, "VaultOpenVault");
    Entries entries = (Entries)GetProcAddress(v, "VaultEnumerateItems");
    Close close = (Close)GetProcAddress(v, "VaultCloseVault");
    DWORD n = 0, k = 0;
    GUID *g = NULL, none = {1};
    HANDLE h = NULL;
    void *p = NULL;
    DWORD e = ((Vaults)GetProcAddress(v, "VaultEnumerateVaults"))(0, &n, &g);
    printf("vaults %lu, %lu of them\n", e, n);
    for (DWORD i = 0; i < n; i++) {
        printf("%08lx-%04x, open %lu", g[i].Data1, g[i].Data2, open(g + i, 0, &h));
        e = entries(h, 512, &k, &p);
        printf(", entries %lu, %lu of them, close %lu\n", e, k, close(&h));
    }
    printf("no such vault: %lu\n", open(&none, 0, &h));
    return 0;
}
