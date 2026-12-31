#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#pragma comment(lib, "advapi32")

static HANDLE border(const wchar_t *name, const char *sid) {
    HANDLE b = CreateBoundaryDescriptorW(name, 0);
    if (sid) {
        PSID s = NULL;
        ConvertStringSidToSidA(sid, &s);
        if (!AddSIDToBoundaryDescriptor(&b, s)) printf("no sid %lu\n", GetLastError());
        LocalFree(s);
    }
    return b;
}
static HANDLE make(const char *what, HANDLE b, const wchar_t *alias) {
    SetLastError(0);
    HANDLE h = CreatePrivateNamespaceW(NULL, b, alias);
    printf("%s: %d error %lu\n", what, h != NULL, h ? 0 : GetLastError());
    return h;
}
static HANDLE get(const char *what, HANDLE b, const wchar_t *alias) {
    SetLastError(0);
    HANDLE h = OpenPrivateNamespaceW(b, alias);
    printf("%s: %d error %lu\n", what, h != NULL, h ? 0 : GetLastError());
    return h;
}
static HANDLE event(const char *what, const wchar_t *name) {
    SetLastError(0);
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, name);
    printf("%s: %d error %lu\n", what, h != NULL, GetLastError());
    return h;
}

int main(void) {
    HANDLE all = border(L"shop", "S-1-1-0"), same = border(L"shop", "S-1-1-0"), other = border(L"shop2", "S-1-1-0"), plain = border(L"shop", NULL);
    HANDLE foreign = border(L"shop", "S-1-5-21-1-2-3-1000");
    get("open before", all, L"a");
    HANDLE a = make("make", all, L"a");
    make("make again", same, L"b");
    make("same alias", other, L"a");
    HANDLE b = get("open", same, L"b");
    HANDLE c = make("without account", plain, L"c");
    make("not my account", foreign, L"d");
    get("open not mine", foreign, L"d");
    HANDLE e = event("event", L"a\\ready"), f = event("the same by the other", L"b\\ready"), g = event("in another", L"c\\ready");
    event("no such", L"zzz\\ready");
    event("not in one", L"ready");
    SetEvent(e);
    printf("one %lu two %lu three %lu\n", WaitForSingleObject(e, 0), WaitForSingleObject(f, 0), WaitForSingleObject(g, 0));
    printf("close %d\n", ClosePrivateNamespace(b, 0));
    b = get("open again", same, L"b");
    printf("destroy %d\n", ClosePrivateNamespace(a, PRIVATE_NAMESPACE_FLAG_DESTROY));
    get("after it", all, L"x");
    event("by the one left", L"b\\ready");
    make("a new one", all, L"y");
    event("nothing in it", L"y\\ready");
    ClosePrivateNamespace(c, 0);
    get("the other after its end", plain, L"c");
    DeleteBoundaryDescriptor(all);
    return 0;
}
