#include <windows.h>
#include <stdio.h>
static char dir[MAX_PATH];
static void man(char *o, const char *n, const char *more, const char *v, const char *file) {
    sprintf(o,
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"%s\" "
            "version=\"%s\"%s/><file name=\"%s\"/></assembly>",
            n, v, more, file);
}
static void put(const char *f, int id, int lang, const char *t) {
    HANDLE h = BeginUpdateResourceA(f, FALSE);
    if (!h || !UpdateResourceA(h, (char *)24, MAKEINTRESOURCEA(id), lang, (void *)t, strlen(t)) || !EndUpdateResourceA(h, FALSE))
        printf("put %lu\n", GetLastError());
}
static void ask(const char *what, const char *n, const char *more) {
    char p[MAX_PATH], t[2000];
    sprintf(p, "%sroot.manifest", dir);
    sprintf(t,
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"root\" "
            "version=\"1.0.0.0\"/><dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"%s\" "
            "version=\"1.0.0.0\"%s/></dependentAssembly></dependency></assembly>",
            n, more);
    FILE *f = fopen(p, "wb");
    fputs(t, f);
    fclose(f);
    ACTCTXA a = {sizeof a};
    a.lpSource = p;
    SetLastError(0);
    HANDLE h = CreateActCtxA(&a);
    DWORD e = GetLastError();
    DeleteFileA(p);
    printf("%s: ", what);
    if (h == INVALID_HANDLE_VALUE) {
        printf("bad %lu\n", e);
        return;
    }
    char b[4000];
    SIZE_T len;
    ULONG i = 2;
    ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *d = (void *)b;
    if (QueryActCtxW(0, h, &i, AssemblyDetailedInformationInActivationContext, b, sizeof b, &len))
        printf("%ls | %ls | %lu files\n", d->lpAssemblyEncodedAssemblyIdentity, wcsrchr(d->lpAssemblyManifestPath, '\\'), d->ulFileCount);
    else
        printf("no info %lu\n", GetLastError());
    ReleaseActCtx(h);
}
static void lib(const char *n) {
    char s[MAX_PATH], d[MAX_PATH];
    GetSystemDirectoryA(s, MAX_PATH);
    strcat(s, "\\sfc.dll");
    sprintf(d, "%s%s.dll", dir, n);
    GetModuleFileNameA(0, s, MAX_PATH);
    CopyFileA(s, d, FALSE);
}
static void path(char *o, const char *n) { sprintf(o, "%s%s.dll", dir, n); }
static void numbers(void) {
    char t[2000], p[MAX_PATH];
    int ids[] = {1, 2, 3, 7};
    for (int i = 0; i < 4; i++) {
        char n[20];
        sprintf(n, "num%d", ids[i]);
        lib(n);
        path(p, n);
        man(t, n, "", "1.0.0.0", "a.dll");
        put(p, ids[i], 1033, t);
        ask(n, n, "");
        ask("  any language", n, " language=\"*\"");
        ask("  english", n, " language=\"en-us\"");
        DeleteFileA(p);
    }
    lib("both");
    path(p, "both");
    man(t, "both", "", "1.0.0.0", "first.dll\"/><file name=\"second.dll");
    put(p, 2, 1033, t);
    man(t, "both", "", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("both, 1 has one file and 2 has two", (char *)"both", "");
    DeleteFileA(p);
    lib("both");
    path(p, "both");
    man(t, "both", "", "1.0.0.0", "first.dll\"/><file name=\"second.dll");
    put(p, 3, 1033, t);
    man(t, "both", "", "1.0.0.0", "a.dll");
    put(p, 2, 1033, t);
    ask("both, 2 has one file and 3 has two", (char *)"both", "");
    DeleteFileA(p);
    lib("two");
    path(p, "two");
    man(t, "two", "", "1.0.0.0", "a.dll");
    put(p, 2, 1031, t);
    man(t, "two", "", "1.0.0.0", "a.dll\"/><file name=\"b.dll");
    put(p, 2, 1033, t);
    ask("german one file, english two", "two", "");
    DeleteFileA(p);
    lib("none");
    path(p, "none");
    FILE *f;
    sprintf(p, "%snone.manifest", dir);
    man(t, "none", "", "1.0.0.0", "x.dll");
    f = fopen(p, "wb");
    fputs(t, f);
    fclose(f);
    ask("a library without one, and a file beside it", "none", "");
    DeleteFileA(p);
    path(p, "none");
    DeleteFileA(p);
    lib("ver");
    path(p, "ver");
    man(t, "ver", "", "1.0.0.1", "a.dll");
    put(p, 1, 1033, t);
    ask("another version", "ver", "");
    DeleteFileA(p);
    lib("lang");
    path(p, "lang");
    man(t, "lang", " language=\"en-us\"", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("its language, nobody asks", "lang", "");
    ask("its language, any", "lang", " language=\"*\"");
    ask("its language, german", "lang", " language=\"de-de\"");
    ask("its language, the same", "lang", " language=\"en-US\"");
    DeleteFileA(p);
    lib("arch");
    path(p, "arch");
    man(t, "arch", " processorArchitecture=\"amd64\"", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("amd64, nobody asks", "arch", "");
    ask("amd64, any", "arch", " processorArchitecture=\"*\"");
    ask("amd64, x86", "arch", " processorArchitecture=\"x86\"");
    DeleteFileA(p);
}
static void places(void) {
    char t[2000], p[MAX_PATH], sub[MAX_PATH];
    sprintf(sub, "%sen-us", dir);
    CreateDirectoryA(sub, 0);
    man(t, "lang", " language=\"en-us\"", "1.0.0.0", "a.dll");
    lib("en-us\\lang");
    path(p, "en-us\\lang");
    put(p, 1, 1033, t);
    ask("in en-us, nobody asks", "lang", "");
    ask("in en-us, any", "lang", " language=\"*\"");
    ask("in en-us, en-US", "lang", " language=\"en-US\"");
    ask("in en-us, en", "lang", " language=\"en\"");
    ask("in en-us, de-de", "lang", " language=\"de-de\"");
    DeleteFileA(p);
    man(t, "lang", "", "1.0.0.0", "a.dll");
    lib("en-us\\lang");
    path(p, "en-us\\lang");
    put(p, 1, 1033, t);
    ask("without a language in en-us, any", "lang", " language=\"*\"");
    ask("without a language in en-us, en-us", "lang", " language=\"en-us\"");
    DeleteFileA(p);
    RemoveDirectoryA(sub);
    lib("arch");
    path(p, "arch");
    man(t, "arch", "", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("no machine, any", "arch", " processorArchitecture=\"*\"");
    ask("no machine, x86", "arch", " processorArchitecture=\"x86\"");
    ask("no key, a key", "arch", " publicKeyToken=\"6595b64144ccf1df\"");
    DeleteFileA(p);
    lib("arch");
    path(p, "arch");
    man(t, "arch", " processorArchitecture=\"x86\"", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("x86, any", "arch", " processorArchitecture=\"*\"");
    ask("x86, x86", "arch", " processorArchitecture=\"x86\"");
    DeleteFileA(p);
    lib("arch");
    path(p, "arch");
    man(t, "arch", " processorArchitecture=\"*\"", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("star, any", "arch", " processorArchitecture=\"*\"");
    ask("star, x86", "arch", " processorArchitecture=\"x86\"");
    DeleteFileA(p);
    lib("Low");
    path(p, "Low");
    man(t, "low", "", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    ask("other case", "LOW", "");
    DeleteFileA(p);
    lib("first");
    path(p, "first");
    man(t, "other", "", "1.0.0.0", "a.dll");
    put(p, 1, 1033, t);
    sprintf(sub, "%sfirst", dir);
    CreateDirectoryA(sub, 0);
    lib("first\\first");
    char q[MAX_PATH];
    path(q, "first\\first");
    man(t, "first", "", "1.0.0.0", "a.dll");
    put(q, 1, 1033, t);
    ask("a wrong one before the right one", "first", "");
    DeleteFileA(p);
    ask("only in its folder", "first", "");
    DeleteFileA(q);
    RemoveDirectoryA(sub);
}
static void dump(const char *t, const unsigned char *b, unsigned n) {
    printf("%s %u:", t, n);
    for (unsigned i = 0; i < n; i++)
        printf("%s%02x", i % 4 ? "" : " ", b[i]);
    printf("\n");
}
static void elsewhere(void) {
    const char *m[] = {"%SystemRoot%\\system32\\", "%SystemRoot%\\system32\\mpr.dll", "C:\\Windows\\System32\\", "sub\\",
                       "%SystemRoot%/system32/",   "%windir%\\system32\\mpr"};
    for (int i = 0; i < 6; i++) {
        char d[MAX_PATH], p[MAX_PATH];
        GetTempPathA(MAX_PATH, d);
        sprintf(p, "%srv-lf%d.manifest", d, i);
        FILE *f = fopen(p, "wb");
        fprintf(f,
                "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"a\" "
                "version=\"1.0.0.0\" processorArchitecture=\"*\"/><file name=\"mpr.dll\" loadFrom=\"%s\"/><file "
                "name=\"other.dll\"/></assembly>",
                m[i]);
        fclose(f);
        ACTCTXA a = {sizeof a};
        a.lpSource = p;
        HANDLE h = CreateActCtxA(&a);
        DWORD e = GetLastError();
        DeleteFileA(p);
        printf("== %s: %s %lu\n", m[i], h == INVALID_HANDLE_VALUE ? "bad" : "good", h == INVALID_HANDLE_VALUE ? e : 0);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        ULONG_PTR c;
        ActivateActCtx(h, &c);
        for (int j = 0; j < 2; j++) {
            ACTCTX_SECTION_KEYED_DATA k = {sizeof k};
            if (FindActCtxSectionStringA(0, 0, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, j ? "other.dll" : "mpr.dll", &k)) {
                dump("data", k.lpData, k.ulLength);
                const unsigned *q = k.lpData;
                const unsigned char *s = k.lpSectionBase;
                if (q[3]) {
                    const unsigned *g = (void *)(s + q[4]);
                    printf("total %u count %u at %x: len %u at %x: %.*ls\n", q[2], q[3], q[4], g[0], g[1], g[0] / 2, (wchar_t *)(s + g[1]));
                }
            } else
                printf("not found %lu\n", GetLastError());
        }
        if (i < 3) {
            SetLastError(0);
            HMODULE l = LoadLibraryA("mpr.dll");
            char w[MAX_PATH] = "";
            GetModuleFileNameA(l, w, MAX_PATH);
            printf("loads %s\n", _strlwr(w));
            FreeLibrary(l);
        }
        DeactivateActCtx(0, c);
        ReleaseActCtx(h);
    }
}
int main(void) {
    GetTempPathA(MAX_PATH, dir);
    strcat(dir, "pd-own");
    CreateDirectoryA(dir, 0);
    strcat(dir, "\\");
    numbers();
    places();
    dir[strlen(dir) - 1] = 0;
    RemoveDirectoryA(dir);
    elsewhere();
    return 0;
}
