#include <windows.h>
#include <stdio.h>
int main(void) {
    const char *lv[] = {"asInvoker", "AsInvoker", "ASINVOKER", "requireadministrator", "HighestAvailable", "foo", "", " asInvoker", 0};
    const char *ui[] = {"false", "False", "TRUE", "true", "no", ""};
    for (int i = 0; lv[i]; i++)
        for (int j = 0; j < 6; j++) {
            if (i && i != 1 && j) continue;
            wchar_t dir[MAX_PATH], f[MAX_PATH];
            GetTempPathW(MAX_PATH, dir);
            GetTempFileNameW(dir, L"pdm", 0, f);
            char t[1000];
            DWORD n = sprintf(t, "<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'><trustInfo xmlns='urn:schemas-microsoft-com:asm.v3'><security><requestedPrivileges><requestedExecutionLevel level='%s' uiAccess='%s'/></requestedPrivileges></security></trustInfo></assembly>", lv[i], ui[j]);
            HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
            WriteFile(h, t, n, &n, 0);
            CloseHandle(h);
            ACTCTXW c = {sizeof c};
            c.lpSource = f;
            HANDLE a = CreateActCtxW(&c);
            ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION r = {9, 9, 9};
            DWORD e = a == INVALID_HANDLE_VALUE ? GetLastError() : 0;
            if (!e) QueryActCtxW(0, a, 0, RunlevelInformationInActivationContext, &r, sizeof r, 0);
            printf("%s %s: %lu level %d ui %lu\n", lv[i], ui[j], e, r.RunLevel, r.UiAccess);
            if (!e) ReleaseActCtx(a);
            DeleteFileW(f);
        }
    return 0;
}
