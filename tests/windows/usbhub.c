// libs: setupapi
// says: hub opened, 24 ports
// says: port 5: status 1 speed 0 hub 0 pipes 2, 57 bytes, 046d c31c 6402
// says:   configuration 59 bytes, 2 parts, asked for 9: 9
// says:   languages 0409, maker Logitech, product USB Keyboard, text 9: error 31
// says: port 6: status 1 speed 0 hub 0 pipes 1, 46 bytes, 046d c077 7200
// says:   configuration 34 bytes, 1 parts, asked for 9: 9
// says:   languages 0409, maker Logitech, product USB Optical Mouse, text 9: error 31
// says: port 0: error 87, port 25: error 87, port 5 with little room: error 122
#include <windows.h>
#include <stdio.h>
#include <setupapi.h>
#include <initguid.h>
#include <usbiodef.h>
#include <usbioctl.h>

static HANDLE hub;
static DWORD got;

static DWORD ask(DWORD code, void *b, DWORD in, DWORD out) {
    SetLastError(0);
    return DeviceIoControl(hub, code, b, in, b, out, &got, 0) ? 0 : GetLastError();
}
static DWORD connection(ULONG port, BYTE *b, DWORD room) {
    memset(b, 0, 400);
    *(ULONG *)b = port;
    return ask(IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, b, 35, room);
}
static DWORD about(ULONG port, WORD value, WORD len, BYTE *b) {
    USB_DESCRIPTOR_REQUEST *r = (USB_DESCRIPTOR_REQUEST *)b;
    memset(b, 0, 400);
    r->ConnectionIndex = port;
    r->SetupPacket.bmRequest = 0x80;
    r->SetupPacket.bRequest = 6;
    r->SetupPacket.wValue = value;
    r->SetupPacket.wIndex = value >> 8 == 3 && value & 0xff ? 0x409 : 0;
    r->SetupPacket.wLength = len;
    return ask(IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, b, 12 + len, 12 + len);
}

int main(void) {
    HDEVINFO s = SetupDiGetClassDevsA(&GUID_DEVINTERFACE_USB_HUB, 0, 0, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA d = {sizeof d};
    char room[1024];
    SP_DEVICE_INTERFACE_DETAIL_DATA_A *x = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)room;
    BYTE b[400], t[400];
    ULONG p, ports;
    x->cbSize = sizeof *x;
    if (!SetupDiEnumDeviceInterfaces(s, 0, &GUID_DEVINTERFACE_USB_HUB, 0, &d) || !SetupDiGetDeviceInterfaceDetailA(s, &d, x, sizeof room, 0, 0)) return 1;
    hub = CreateFileA(x->DevicePath, GENERIC_WRITE, FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    memset(b, 0, sizeof b);
    ask(IOCTL_USB_GET_NODE_INFORMATION, b, sizeof(USB_NODE_INFORMATION), sizeof(USB_NODE_INFORMATION));
    ports = ((USB_NODE_INFORMATION *)b)->u.HubInformation.HubDescriptor.bNumberOfPorts;
    printf("hub %s, %lu ports\n", hub == INVALID_HANDLE_VALUE ? "missing" : "opened", ports);
    for (p = 1; p <= ports; p++) {
        USB_NODE_CONNECTION_INFORMATION_EX *c = (USB_NODE_CONNECTION_INFORMATION_EX *)b;
        DWORD all, first;
        if (connection(p, b, 400) || !c->ConnectionStatus) continue;
        printf("port %lu: status %d speed %d hub %d pipes %lu, %lu bytes, %04x %04x %04x\n", p, c->ConnectionStatus, c->Speed, c->DeviceIsHub, c->NumberOfOpenPipes, got, c->DeviceDescriptor.idVendor, c->DeviceDescriptor.idProduct, c->DeviceDescriptor.bcdDevice);
        about(p, 0x200, 200, t);
        all = got - 12;
        about(p, 0x200, 9, t);
        first = got - 12;
        printf("  configuration %lu bytes, %d parts, asked for 9: %lu\n", all == *(WORD *)(t + 14) ? all : 0, t[16], first);
        about(p, 0x300, 255, t);
        printf("  languages %04x,", *(WORD *)(t + 14));
        about(p, 0x301, 255, t);
        printf(" maker %.*ls,", t[12] / 2 - 1, (WCHAR *)(t + 14));
        about(p, 0x302, 255, t);
        printf(" product %.*ls,", t[12] / 2 - 1, (WCHAR *)(t + 14));
        printf(" text 9: error %lu\n", about(p, 0x309, 255, t));
    }
    printf("port 0: error %lu, port %lu: error %lu,", connection(0, b, 400), ports + 1, connection(ports + 1, b, 400));
    printf(" port 5 with little room: error %lu\n", connection(5, b, 34));
    return 0;
}
