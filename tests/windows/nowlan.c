// libs: wlanapi
// says: open: 0, version 2
// says: cards: 0, 0 of them
// says: news: 0
// says: a card that is not there: 1168 1168 1168
// says: close: 0, again 6
// says: the first version: 0 1, one that does not exist: 50
#include <windows.h>
#include <wlanapi.h>
#include <stdio.h>
static void WINAPI heard(WLAN_NOTIFICATION_DATA *d, void *c) { printf("heard something\n"); }
int main(void) {
    HANDLE h = 0;
    DWORD version = 0, was = 0, n = 0;
    DWORD e = WlanOpenHandle(2, 0, &version, &h);
    printf("open: %lu, version %lu\n", e, version);
    WLAN_INTERFACE_INFO_LIST *all = 0;
    e = WlanEnumInterfaces(h, 0, &all);
    printf("cards: %lu, %lu of them\n", e, all ? all->dwNumberOfItems : 77);
    printf("news: %lu\n", WlanRegisterNotification(h, WLAN_NOTIFICATION_SOURCE_ACM, TRUE, heard, 0, 0, &was));
    GUID card = {1};
    void *data = 0;
    WLAN_AVAILABLE_NETWORK_LIST *nets = 0;
    e = WlanQueryInterface(h, &card, wlan_intf_opcode_current_connection, 0, &n, &data, 0);
    DWORD e2 = WlanGetAvailableNetworkList(h, &card, 0, 0, &nets);
    printf("a card that is not there: %lu %lu %lu\n", e, e2, WlanScan(h, &card, 0, 0, 0));
    e = WlanCloseHandle(h, 0);
    printf("close: %lu, again %lu\n", e, WlanCloseHandle(h, 0));
    e = WlanOpenHandle(1, 0, &version, &h);
    printf("the first version: %lu %lu, one that does not exist: %lu\n", e, version, WlanOpenHandle(3, 0, &was, &h));
    return 0;
}
