// Windows.UI.Composition is told that nothing answers instead of waiting forever. Only runs
// emulated, since a real Windows has a compositor.
// quiet
// libs: runtimeobject ole32 user32
// says: queue: 0
// says: compositor: it says no
// says: still here
#include <windows.h>
#include <roapi.h>
#include <stdio.h>
#include <winstring.h>
typedef struct {
    DWORD size;
    int thread, apartment;
} Options;
int main(void) {
    RoInitialize(RO_INIT_SINGLETHREADED);
    HRESULT(WINAPI * make)(Options, void **) = (void *)GetProcAddress(LoadLibraryA("coremessaging.dll"), "CreateDispatcherQueueController");
    Options o = {sizeof o, 2, 2};
    void *queue = 0;
    printf("queue: %lx\n", make(o, &queue));
    HSTRING name = 0;
    IInspectable *it = 0;
    WindowsCreateString(L"Windows.UI.Composition.Compositor", 33, &name);
    HRESULT r = RoActivateInstance(name, &it);
    printf("compositor: %s\n", FAILED(r) ? "it says no" : "it is there");
    printf("still here\n");
    return 0;
}
