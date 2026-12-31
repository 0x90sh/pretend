// Disconnects a session, and runs a transition between two windows (dwmapi #138 begins it, #140 ends
// it). Only runs emulated, since natively it would lock the screen.
// libs: wtsapi32
// says: disconnected: 1
// says: no such session: 0
// says: transition: 0 0
// says: still here
#include <windows.h>
#include <stdio.h>
#include <wtsapi32.h>
int main(void) {
    printf("disconnected: %d\n", WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, TRUE));
    printf("no such session: %d\n", WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, 77, TRUE));
    HMODULE l = LoadLibraryA("dwmapi.dll");
    HRESULT(WINAPI * begin)(DWORD) = (void *)GetProcAddress(l, MAKEINTRESOURCEA(138));
    HRESULT(WINAPI * end)(DWORD) = (void *)GetProcAddress(l, MAKEINTRESOURCEA(140));
    HRESULT r = begin(1);
    printf("transition: %lx %lx\n", r, end(1));
    printf("still here\n");
    return 0;
}
