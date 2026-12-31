// What a manifest asks for when another program starts it: the supported systems decide which
// version it sees, and CreateProcess refuses one that requires an administrator.
#include <windows.h>
#include <stdio.h>
#include <string.h>
#pragma warning(disable : 4996)
#define HEAD "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
#define KNOWS "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>%s</application></compatibility>"
#define SYSTEM(id) "<supportedOS Id=\"{" id "}\"/>"
#define LEVEL "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges>" \
    "<requestedExecutionLevel level=\"%s\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo>"
#define VISTA SYSTEM("e2011457-1546-43c5-a5fe-008deee3d3f0")
#define SEVEN SYSTEM("35138b9a-5d96-4fbd-8e2d-a2440225f93a")
#define EIGHT SYSTEM("4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38")
#define NEWER SYSTEM("1f676c76-80e1-4239-95bb-83d0f6d0da78")
#define TEN SYSTEM("8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a")

static int at_least(DWORD major, DWORD minor) {
    OSVERSIONINFOEXW v = {sizeof v, major, minor};
    DWORDLONG how = VerSetConditionMask(VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL), VER_MINORVERSION, VER_GREATER_EQUAL);
    return VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, how) != 0;
}
static void start(const char *name, const char *text) {
    char me[MAX_PATH], exe[80], path[90], line[100];
    GetModuleFileNameA(0, me, sizeof me);
    sprintf(exe, "%s.exe", name);
    sprintf(path, "%s.manifest", exe);
    CopyFileA(me, exe, FALSE);
    remove(path);
    if (text) {
        FILE *f = fopen(path, "wb");
        fputs(text, f);
        fclose(f);
    }
    STARTUPINFOA si = {sizeof si};
    PROCESS_INFORMATION pi;
    sprintf(line, "%s child", exe);
    printf("%s: ", name);
    fflush(stdout);
    if (CreateProcessA(exe, line, 0, 0, TRUE, 0, 0, 0, &si, &pi)) {
        DWORD code = 0;
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
        printf(" -> %lu\n", code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else printf("error %lu\n", GetLastError());
    fflush(stdout);
    remove(path);
    DeleteFileA(exe);
}
int main(int argc, char **argv) {
    if (argc > 1) {
        OSVERSIONINFOW v = {sizeof v};
        GetVersionExW(&v);
        printf("version %lu.%lu, 6.1 %d, 6.2 %d, 10 %d", v.dwMajorVersion, v.dwMinorVersion, at_least(6, 1), at_least(6, 2), at_least(10, 0));
        fflush(stdout);
        if (argc == 2) {
            STARTUPINFOA si = {sizeof si};
            PROCESS_INFORMATION pi;
            char me[MAX_PATH], line[40] = "x child again";
            GetModuleFileNameA(0, me, sizeof me);
            printf(" | ");
            fflush(stdout);
            if (!CreateProcessA(me, line, 0, 0, TRUE, 0, 0, 0, &si, &pi)) return 1;
            WaitForSingleObject(pi.hProcess, INFINITE);
        }
        return 7;
    }
    char text[2000];
    start("none", 0);
    start("empty", HEAD "</assembly>");
    struct { const char *name, *list; } all[] = {
        {"vista", VISTA}, {"seven", SEVEN}, {"eight", EIGHT}, {"newer", NEWER}, {"ten", TEN}, {"many", TEN VISTA NEWER}, {"old", EIGHT SEVEN},
        {"other", SYSTEM("11111111-2222-3333-4444-555555555555")},
    };
    for (int i = 0; i < 8; i++) {
        sprintf(text, HEAD KNOWS "</assembly>", all[i].list);
        start(all[i].name, text);
    }
    const char *levels[] = {"asInvoker", "highestAvailable", "requireAdministrator"};
    for (int i = 0; i < 3; i++) {
        sprintf(text, HEAD LEVEL "</assembly>", levels[i]);
        start(levels[i], text);
    }
    start("broken", HEAD "<unknown/></assembly>");
    return 0;
}
