// Builds a library: a copy of this program with resources added.
#pragma once
#include "api.h"

static DWORD icon_bits(BYTE *to, int size, DWORD colour) {
    BITMAPINFOHEADER h = {sizeof h, size, size * 2, 1, 32};
    DWORD points = size * size, mask = (size + 31) / 32 * 4 * size;
    memcpy(to, &h, sizeof h);
    for (DWORD i = 0; i < points; i++) ((DWORD *)(to + sizeof h))[i] = colour;
    memset(to + sizeof h + points * 4, 0, mask);
    return sizeof h + points * 4 + mask;
}
static const WCHAR *made_path(void) {
    static WCHAR path[MAX_PATH];
    GetFullPathNameW(L"pd-made.dll", MAX_PATH, path, NULL);
    return path;
}
static BYTE room[32768];
static BOOL made_file(void) {
    static const struct { WORD flags, key, id, pad; } keys[] = {{FVIRTKEY | FCONTROL, 'S', 101}, {FVIRTKEY | FSHIFT, VK_F3, 102}, {0x80, 'q', 103}};
    static const WCHAR texts[] = L"\0\5first\0\6second\0\0\0\0\0\0\0\0\0\0\0\0";
    struct { WORD zero, kind, count; } head = {0, 1, 2};
    struct { BYTE w, h, colours, none; WORD planes, bits; DWORD size; WORD id; } e;
    BYTE group[6 + 2 * 14];
    WCHAR me[MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    if (!CopyFileW(me, made_path(), FALSE)) return FALSE;
    HANDLE u = BeginUpdateResourceW(made_path(), FALSE);
    UpdateResourceW(u, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(7), 0x409, "seven", 5);
    UpdateResourceW(u, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(7), 0x407, "sieben.", 7);
    UpdateResourceW(u, (LPCWSTR)RT_RCDATA, L"DATA", 0, "hello resource", 14);
    UpdateResourceW(u, (LPCWSTR)RT_ACCELERATOR, L"KEYS", 0x409, (void *)keys, sizeof keys);
    UpdateResourceW(u, (LPCWSTR)RT_ACCELERATOR, MAKEINTRESOURCEW(9), 0x409, (void *)(keys + 2), 8);
    UpdateResourceW(u, (LPCWSTR)RT_STRING, MAKEINTRESOURCEW(1), 0x409, (void *)texts, sizeof texts - 2);
    memcpy(group, &head, 6);
    for (int i = 0; i < 2; i++) {
        int size = 16 << i;
        DWORD n = icon_bits(room, size, i ? 0xff0000ff : 0xff00ff00);
        UpdateResourceW(u, (LPCWSTR)RT_ICON, MAKEINTRESOURCEW(1 + i), 0x409, room, n);
        e.w = e.h = (BYTE)size, e.colours = e.none = 0, e.planes = 1, e.bits = 32, e.size = n, e.id = (WORD)(1 + i);
        memcpy(group + 6 + 14 * i, &e, 14);
    }
    UpdateResourceW(u, (LPCWSTR)RT_GROUP_ICON, MAKEINTRESOURCEW(1), 0x409, group, sizeof group);
    return EndUpdateResourceW(u, FALSE);
}
static HMODULE made(void) {
    if (!made_file()) say("not made, error %lu", GetLastError());
    return LoadLibraryExW(made_path(), NULL, LOAD_LIBRARY_AS_DATAFILE);
}
static void gone(HMODULE m) {
    if (m) FreeLibrary(m);
    DeleteFileW(made_path());
}
