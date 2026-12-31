#pragma once
#include "api.h"

static HANDLE open(const char *name, DWORD how) {
    return CreateFileA(name, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, how, 0, NULL);
}
static void put(const char *name, const char *text) {
    DWORD n;
    SetFileAttributesA(name, FILE_ATTRIBUTE_NORMAL);
    HANDLE h = open(name, CREATE_ALWAYS);
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}
static const char *get(const char *name) {
    static char b[4][200];
    static int i;
    char *to = b[i++ & 3];
    DWORD n = 0;
    HANDLE h = CreateFileA(name, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        sprintf(to, "error %lu", GetLastError());
        return to;
    }
    ReadFile(h, to, 199, &n, NULL);
    to[n] = 0;
    CloseHandle(h);
    return to;
}
static void drop(const char *name) {
    DWORD a = GetFileAttributesA(name);
    if (a == INVALID_FILE_ATTRIBUTES) return;
    SetFileAttributesA(name, FILE_ATTRIBUTE_NORMAL);
    if (a & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryA(name);
    else DeleteFileA(name);
}
