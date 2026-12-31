// libs: user32 gdi32 winspool
#include "draw.h"
#include <winspool.h>

static WCHAR no[] = L"no such printer";

T(OpenPrinterW) {
    HANDLE h = (HANDLE)5;
    say_e("no such printer", OpenPrinterW(no, &h, NULL));
    say("%d", h == NULL || h == (HANDLE)5);
    say("the server: %d", OpenPrinterW(NULL, &h, NULL));
    say("%d", ClosePrinter(h));
}
T(ClosePrinter) {
    say_e("nothing", ClosePrinter(NULL));
    HANDLE h;
    if (OpenPrinterW(NULL, &h, NULL)) say("%d", ClosePrinter(h));
}
T(DocumentPropertiesW) {
    say_e("no printer", DocumentPropertiesW(NULL, NULL, no, NULL, NULL, 0) >= 0);
}
T(EnumPrintersW) {
    DWORD need = 9, n = 9;
    BOOL ok = EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 4, NULL, 0, &need, &n);
    say("%d", ok ? need == 0 : GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    BYTE *b = malloc(need + 1);
    say("%d", EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 4, b, need, &need, &n));
    int named = 1;
    for (DWORD i = 0; i < n; i++) named &= ((PRINTER_INFO_4W *)b)[i].pPrinterName[0] != 0;
    say("%d", named);
    say_e("no such kind", EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 77, b, need, &need, &n));
    free(b);
}
T(GetPrinterW) {
    DWORD need = 9;
    say_e("nothing", GetPrinterW(NULL, 2, NULL, 0, &need));
}
T(DeviceCapabilitiesW) {
    say_e("no printer", DeviceCapabilitiesW(no, L"LPT1:", DC_COPIES, NULL, NULL) != (DWORD)-1);
}
T(GetDefaultPrinterW) {
    DWORD n = 0;
    BOOL ok = GetDefaultPrinterW(NULL, &n);
    DWORD e = GetLastError();
    say("%d", !ok && (e == ERROR_INSUFFICIENT_BUFFER ? n > 1 : e == ERROR_FILE_NOT_FOUND));
}
T(StartDocW) {
    DOCINFOW d = {sizeof d, L"nothing"};
    HDC dc = CreateCompatibleDC(NULL), info = CreateICW(L"DISPLAY", NULL, NULL, NULL);
    say_e("memory", StartDocW(dc, &d) > 0);
    say_e("screen", StartDocW(info, &d) > 0);
    say_e("no dc", StartDocW(NULL, &d) > 0);
    DeleteDC(dc), DeleteDC(info);
}
T(EndDoc) {
    HDC dc = CreateCompatibleDC(NULL);
    say_e("memory", EndDoc(dc) > 0);
    say_e("no dc", EndDoc(NULL) > 0);
    DeleteDC(dc);
}
T(StartPage) {
    HDC dc = CreateCompatibleDC(NULL);
    say_e("memory", StartPage(dc) > 0);
    say_e("no dc", StartPage(NULL) > 0);
    DeleteDC(dc);
}
T(EndPage) {
    HDC dc = CreateCompatibleDC(NULL);
    say_e("memory", EndPage(dc) > 0);
    say_e("no dc", EndPage(NULL) > 0);
    DeleteDC(dc);
}
static BOOL CALLBACK go_on(HDC dc, int error) {
    return TRUE;
}
T(SetAbortProc) {
    HDC dc = CreateCompatibleDC(NULL);
    say_e("memory", SetAbortProc(dc, go_on) > 0);
    say_e("no dc", SetAbortProc(NULL, go_on) > 0);
    DeleteDC(dc);
}
