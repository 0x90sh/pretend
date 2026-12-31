#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <windows.h>

#define HEAD "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
#define NEED(attrs) "<dependentAssembly><assemblyIdentity type='win32' " attrs "/></dependentAssembly></dependency>"
#define ARCH (sizeof(void *) == 8 ? "amd64" : "x86")
#define YEAR L"http://schemas.microsoft.com/SMI/2005/WindowsSettings"
#define LIBRARY ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION
#define CLASS ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION

static HANDLE make(const char *name, const char *text) {
    FILE *f = fopen(name, "wb");
    fwrite(text, 1, strlen(text), f);
    fclose(f);
    ACTCTXA a = {sizeof a};
    a.lpSource = name;
    HANDLE h = CreateActCtxA(&a);
    DWORD e = GetLastError();
    if (h != INVALID_HANDLE_VALUE)
        printf("%s: made\n", name);
    else
        printf("%s: refused %lu\n", name, e);
    remove(name);
    return h;
}
static void find(ULONG section, const wchar_t *text) {
    ACTCTX_SECTION_KEYED_DATA d = {sizeof d};
    BOOL r = FindActCtxSectionStringW(0, NULL, section, text, &d);
    DWORD e = GetLastError();
    printf("find %ls: %d %lu", text, r, r ? 0 : e);
    if (r) {
        printf(" format %lu length %lu assembly %lu", d.ulDataFormatVersion, d.ulLength, d.ulAssemblyRosterIndex);
        const ULONG *w = d.lpData;
        if (section == CLASS)
            printf(" %ls from %ls", (wchar_t *)((char *)d.lpData + w[3]), (wchar_t *)((char *)d.lpSectionBase + w[5]));
    }
    puts("");
}
static void setting(HANDLE h, const wchar_t *space, const wchar_t *name) {
    wchar_t b[64] = L"";
    SIZE_T n = 0;
    BOOL r = QueryActCtxSettingsW(0, h, space, name, b, 64, &n);
    DWORD e = GetLastError();
    printf("setting %ls: %d %lu [%ls] %d\n", name, r, r ? 0 : e, b, (int)n);
}

int main(void) {
    static char text[4096], id[512];
    CreateDirectoryA("Pd.Side", NULL);
    FILE *f = fopen("Pd.Side\\Pd.Side.manifest", "wb");
    fprintf(f, HEAD "<assemblyIdentity type='win32' name='Pd.Side' version='1.2.3.4' processorArchitecture='%s'/><file name='side.dll'>"
                    "<windowClass>SideClass</windowClass><windowClass versioned='no'>Plain</windowClass></file></assembly>", ARCH);
    fclose(f);
    sprintf(id, "<dependency>" NEED("name='Pd.Side' version='1.2.3.4' processorArchitecture='%s'"), ARCH);
    strcpy(text, HEAD "<assemblyIdentity type='win32' name='app' version='1.0.0.0' processorArchitecture='*'/>"
        "<file name='own.dll'/><file name='another.dll'/>"
        "<dependency optional='yes'>" NEED("name='Pd.None' version='1.0.0.0' processorArchitecture='*'")
        "<application xmlns='urn:schemas-microsoft-com:asm.v3'><windowsSettings>"
        "<dpiAware xmlns='http://schemas.microsoft.com/SMI/2005/WindowsSettings'>true/pm</dpiAware></windowsSettings></application>"
        "<compatibility xmlns='urn:schemas-microsoft-com:compatibility.v1'><application>"
        "<supportedOS Id='{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}'/></application></compatibility>"
        "<trustInfo xmlns='urn:schemas-microsoft-com:asm.v3'><security><requestedPrivileges>"
        "<requestedExecutionLevel level='asInvoker' uiAccess='false'/></requestedPrivileges></security></trustInfo>");
    strcat(text, id);
    strcat(text, "</assembly>");
    HANDLE h = make("good.manifest", text);
    remove("Pd.Side\\Pd.Side.manifest");
    RemoveDirectoryA("Pd.Side");

    ULONG_PTR cookie;
    find(LIBRARY, L"side.dll");
    printf("activate %d\n", ActivateActCtx(h, &cookie));
    find(LIBRARY, L"SIDE.dll");
    find(LIBRARY, L"own.dll");
    find(LIBRARY, L"another.dll");
    find(LIBRARY, L"nobody.dll");
    find(CLASS, L"sideclass");
    find(CLASS, L"Plain");
    printf("deactivate %d\n", DeactivateActCtx(0, cookie));
    setting(h, YEAR, L"dpiAware");
    setting(h, YEAR, L"nothing");
    static union { char b[4096]; ACTIVATION_CONTEXT_DETAILED_INFORMATION i; } u;
    SIZE_T n;
    printf("details %d", QueryActCtxW(0, h, NULL, ActivationContextDetailedInformation, &u, sizeof u, &n));
    printf(" %lu assemblies, format %lu\n", u.i.ulAssemblyCount, u.i.ulFormatVersion);
    for (ULONG k = 1; k <= 2; k++) {
        static union { char b[4096]; ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION i; } a;
        BOOL r = QueryActCtxW(0, h, &k, AssemblyDetailedInformationInActivationContext, &a, sizeof a, &n);
        printf("assembly %d flags %lx %ls\n", r, a.i.ulFlags, r ? a.i.lpAssemblyEncodedAssemblyIdentity : L"");
    }
    DWORD level[3] = {9, 9, 9};
    printf("level %d", QueryActCtxW(0, h, NULL, RunlevelInformationInActivationContext, level, sizeof level, &n));
    printf(" %lu %lu\n", level[1], level[2]);
    ReleaseActCtx(h);

    make("a.manifest", HEAD "</assembly>");
    make("b.manifest", HEAD "<unknown/></assembly>");
    make("c.manifest", HEAD "<file nme='x'/></assembly>");
    make("d.manifest", HEAD "<x:other xmlns:x='urn:other'/></assembly>");
    make("e.manifest", "no xml at all");
    make("f.manifest", HEAD "<assemblyIdentity name='x' version='1.0'/></assembly>");
    sprintf(text, HEAD "%s</assembly>", id);
    make("g.manifest", text);
    make("v3.manifest", "<assembly xmlns='urn:schemas-microsoft-com:asm.v3' manifestVersion='1.0'>"
                        "<assemblyIdentity version='5.1.0.0' processorArchitecture='*' name='x' type='win32'/>"
                        "<trustInfo xmlns='urn:schemas-microsoft-com:asm.v3'><security><requestedPrivileges>"
                        "<requestedExecutionLevel level='asInvoker' uiAccess='false'/></requestedPrivileges></security></trustInfo></assembly>");
    make("v3b.manifest", "<assembly xmlns='urn:schemas-microsoft-com:asm.v3' manifestVersion='1.0'><unknown/></assembly>");
    make("v2.manifest", "<assembly xmlns='urn:schemas-microsoft-com:asm.v2' manifestVersion='1.0'></assembly>");
    make("v4.manifest", "<assembly xmlns='urn:schemas-microsoft-com:asm.v4' manifestVersion='1.0'></assembly>");
    make("none.manifest", "<assembly manifestVersion='1.0'></assembly>");
    make("version.manifest", "<assembly xmlns='urn:schemas-microsoft-com:asm.v3'></assembly>");
    static const char *inside[][2] = {{"", ""}, {"<file name='a.dll'>", "</file>"}, {"<dependency>", "</dependency>"},
                                      {"<application>", "</application>"}, {"<trustInfo>", "</trustInfo>"}, {"<localization>", "</localization>"}};
    static const char *names[] = {"localization", "resources", "stringTable", "configuration", "deployment", "entryPoint", "feature", "keyInfo", "licensing",
                                  "memberships", "migration", "registryKeys", "registryKey", "signature", "metadata", "hash", "signatureInfo", "systemProtection",
                                  "dependentOS", "windowsSettings", "security", "requestedPrivileges", "instrumentation", "directories"};
    for (int i = 0; i < 6; i++)
        for (int k = 0; k < sizeof names / sizeof *names; k++) {
            sprintf(text, HEAD "%s<%s/>%s</assembly>", inside[i][0], names[k], inside[i][1]);
            printf("%s%s, ", inside[i][0], names[k]);
            ReleaseActCtx(make("part.manifest", text));
        }
    static const char *asked[][4] = {{"win32", "AMD64", "6595b64144ccf1df", "Microsoft.Windows.Common-Controls"}, {"Win32", "*", "6595B64144CCF1DF", "microsoft.windows.common-controls"},
                                     {"WIN32", "*", "6595b64144ccf1df", "MICROSOFT.Windows.Common-Controls"}, {"win64", "*", "6595b64144ccf1df", "Microsoft.Windows.Common-Controls"}};
    for (int i = 0; i < 4; i++) {
        sprintf(text, HEAD "<dependency><dependentAssembly><assemblyIdentity type='%s' processorArchitecture='%s' publicKeyToken='%s' name='%s' version='6.0.0.0' language='*'/></dependentAssembly></dependency></assembly>",
                asked[i][0], sizeof(void *) == 4 && *asked[i][1] == 'A' ? "X86" : asked[i][1], asked[i][2], asked[i][3]);
        h = make("spelled.manifest", text);
        if (h == INVALID_HANDLE_VALUE) continue;
        static union { char b[4096]; ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION i; } a;
        ULONG k = 2;
        QueryActCtxW(0, h, &k, AssemblyDetailedInformationInActivationContext, &a, sizeof a, &n);
        printf("  %ls\n", a.i.lpAssemblyEncodedAssemblyIdentity);
        ReleaseActCtx(h);
    }
    static const char *versions[] = {"...0", "...", "..", "....", "1..2.3", "1.2.3", "01.2.3.4", "1.0.0.65535", "1.0.0.65536", "+1.0.0.0", " 1.0.0.0", "1.0.0.", "", "1.*.0.0"};
    for (int i = 0; i < sizeof versions / sizeof *versions; i++) {
        sprintf(text, HEAD "<assemblyIdentity name='x' version='%s'/></assembly>", versions[i]);
        printf("[%s] ", versions[i]);
        ReleaseActCtx(make("version.manifest", text));
    }
    static const char *spaces[] = {"v1", "v2", "v3"};
    static const char *parts[] = {
        "<i:assemblyIdentity name='x' version='1.0.0.0' type='win32'/>",
        "<i:file name='some.dll'><i:windowClass>SomeClass</i:windowClass></i:file>",
        "<i:dependency><i:dependentAssembly><i:assemblyIdentity type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' "
        "processorArchitecture='*' publicKeyToken='6595b64144ccf1df'/></i:dependentAssembly></i:dependency>",
        "<i:application><i:windowsSettings><longPathAware xmlns='http://schemas.microsoft.com/SMI/2016/WindowsSettings'>true"
        "</longPathAware><i:dpiAware>true</i:dpiAware></i:windowsSettings></i:application>",
        "<i:application/>",
        "<i:description>text</i:description>",
        "<i:noInherit/>",
        "<file xmlns='urn:schemas-microsoft-com:asm.v1' name='some.dll'/>"};
    for (int i = 0; i < 8 * 9; i++) {
        const char *in = spaces[i % 3], *out = spaces[i / 3 % 3], *part = parts[i / 9];
        sprintf(text, "<assembly xmlns='urn:schemas-microsoft-com:asm.%s' xmlns:i='urn:schemas-microsoft-com:asm.%s' manifestVersion='1.0'>%s</assembly>", out, in, part);
        printf("%.12s of %s in %s, ", part, in, out);
        h = make("space.manifest", text);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        ActivateActCtx(h, &cookie);
        if (i / 9 == 1)
            find(LIBRARY, L"some.dll"), find(CLASS, L"SomeClass");
        if (i / 9 == 2)
            find(LIBRARY, L"comctl32.dll");
        if (i / 9 == 3)
            setting(h, L"http://schemas.microsoft.com/SMI/2016/WindowsSettings", L"longPathAware"),
                setting(h, NULL, L"dpiAware"), setting(h, L"urn:schemas-microsoft-com:asm.v3", L"dpiAware");
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(h);
    }
    sprintf(text, HEAD "<dependency>" NEED("name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='%s' "
                       "publicKeyToken='6595b64144ccf1df'") "</assembly>", ARCH);
    h = make("h.manifest", text);
    for (int i = 0; i < 2; i++) {
        if (i)
            ActivateActCtx(h, &cookie);
        ACTCTX_SECTION_KEYED_DATA d = {sizeof d};
        BOOL r = FindActCtxSectionStringW(0, NULL, CLASS, L"Button", &d);
        const ULONG *w = d.lpData;
        printf("button %d: %d %d\n", i, r, r && wcschr((wchar_t *)((char *)d.lpData + w[3]), L'!'));
    }
    const char *paths[] = {"C:\\Windows\\System32\\comctl32.dll", "C:\\Windows\\System32\\comctl32", "\\\\?\\C:\\Windows\\System32\\comctl32.dll",
                           "C:/Windows/System32/comctl32.dll", "C:\\Windows\\SysWOW64\\comctl32.dll"};
    for (int i = 0; i < 5; i++) {
        char at[MAX_PATH] = "";
        HMODULE m = LoadLibraryA(paths[i]);
        DWORD e = GetLastError();
        if (m)
            GetModuleFileNameA(m, at, MAX_PATH);
        printf("%s: %d %lu, store %d, 5.82 %d, function %d\n", paths[i], m != 0, m ? 0 : e, strstr(at, "WinSxS") != 0, strstr(at, "_5.82.") != 0,
               m && GetProcAddress(m, "InitCommonControls"));
    }
    OSVERSIONINFOW v = {sizeof v};
#pragma warning(suppress : 4996)
    GetVersionExW(&v);
    printf("version %lu.%lu.%lu\n", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber);
    return 0;
}
