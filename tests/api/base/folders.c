#include "base/files.h"

T(CreateDirectoryW) {
    drop("dir");
    say_e("new", CreateDirectoryW(L"dir", NULL));
    say_e("again", CreateDirectoryW(L"dir", NULL));
    say_e("no folder above", CreateDirectoryW(L"nowhere\\dir", NULL));
    say_e("inside, with a line at the end", CreateDirectoryW(L"dir\\deep\\", NULL));
    say_e("empty", CreateDirectoryW(L"", NULL));
    say_e("wrong letters", CreateDirectoryW(L"a*b", NULL));
    say_e("NULL", CreateDirectoryW(NULL, NULL));
    say_e("disk", CreateDirectoryW(L"C:\\", NULL));
    put("a.txt", "x");
    say_e("name of a file", CreateDirectoryW(L"a.txt", NULL));
    say_e("in a file", CreateDirectoryW(L"a.txt\\b", NULL));
    drop("a.txt");
    drop("dir\\deep");
    drop("dir");
}
T(CreateDirectoryA) {
    drop("dir");
    say_e("new", CreateDirectoryA("dir", NULL));
    say("%lx", GetFileAttributesA("dir") & 0xff);
    say_e("again", CreateDirectoryA("dir", NULL));
    drop("dir");
}
T(RemoveDirectoryW) {
    CreateDirectoryA("dir", NULL);
    put("dir\\a.txt", "x");
    say_e("not empty", RemoveDirectoryW(L"dir"));
    say_e("a file", RemoveDirectoryW(L"dir\\a.txt"));
    drop("dir\\a.txt");
    HANDLE h = CreateFileA("dir", GENERIC_READ, 3, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    say_e("in use", RemoveDirectoryW(L"dir"));
    CloseHandle(h);
    say_e("empty", RemoveDirectoryW(L"dir\\"));
    say_e("again", RemoveDirectoryW(L"dir"));
    say_e("no folder above", RemoveDirectoryW(L"nowhere\\dir"));
}
T(RemoveDirectoryA) {
    CreateDirectoryA("dir", NULL);
    say_e("empty", RemoveDirectoryA("dir"));
    say_e("again", RemoveDirectoryA("dir"));
}

static void some_files(void) {
    CreateDirectoryA("many", NULL);
    CreateDirectoryA("many\\sub", NULL);
    put("many\\one.txt", "1");
    put("many\\Two.TXT", "22");
    put("many\\three.htm", "333");
    put("many\\four.html", "4444");
    put("many\\five", "55555");
}
static void clean(void) {
    const char *names[] = {"one.txt", "two.txt", "three.htm", "four.html", "five", "sub"};
    char b[40];
    for (int i = 0; i < 6; i++) sprintf(b, "many\\%s", names[i]), drop(b);
    drop("many");
}
T(FindFirstFileW) {
    WIN32_FIND_DATAW d;
    const WCHAR *masks[] = {L"many\\*", L"many\\*.*", L"many\\*.txt", L"many\\*.htm", L"many\\t*", L"many\\*.", L"many\\????", L"many\\one.*", L"many\\ONE.TXT", L"many\\sub"};
    WCHAR here[300], temp[300];
    GetCurrentDirectoryW(300, here);
    GetTempPathW(300, temp);
    SetCurrentDirectoryW(temp);
    some_files();
    for (int i = 0; i < 10; i++) {
        char all[300] = "";
        HANDLE h = FindFirstFileW(masks[i], &d);
        if (h != INVALID_HANDLE_VALUE) {
            do sprintf(all + strlen(all), " %ls", d.cFileName);
            while (FindNextFileW(h, &d));
            FindClose(h);
        }
        say("%ls:%s", masks[i], all);
    }
    say_e("none fits", FindFirstFileW(L"many\\*.zip", &d) != INVALID_HANDLE_VALUE);
    say_e("no folder", FindFirstFileW(L"nowhere\\*", &d) != INVALID_HANDLE_VALUE);
    say_e("with a line at the end", FindFirstFileW(L"many\\", &d) != INVALID_HANDLE_VALUE);
    say_e("empty", FindFirstFileW(L"", &d) != INVALID_HANDLE_VALUE);
    say_e("disk", FindFirstFileW(L"C:\\", &d) != INVALID_HANDLE_VALUE);
    clean();
    SetCurrentDirectoryW(here);
}
T(FindFirstFileA) {
    WIN32_FIND_DATAA d;
    some_files();
    HANDLE h = FindFirstFileA("many\\two.txt", &d);
    say("%d %s, size %lu, %lx", h != INVALID_HANDLE_VALUE, d.cFileName, d.nFileSizeLow, d.dwFileAttributes & 0xff);
    FILETIME c;
    HANDLE f = open("many\\two.txt", OPEN_EXISTING);
    GetFileTime(f, &c, NULL, NULL);
    CloseHandle(f);
    say("the same time as from the file: %d", !CompareFileTime(&c, &d.ftCreationTime));
    FindClose(h);
    say_e("none", FindFirstFileA("many\\two.tx", &d) != INVALID_HANDLE_VALUE);
    clean();
}
T(FindNextFileW) {
    WIN32_FIND_DATAW d;
    some_files();
    HANDLE h = FindFirstFileW(L"many\\*", &d);
    int n = 0, folders = 0;
    unsigned long long size = 0;
    do {
        n++;
        if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) folders++;
        else size += d.nFileSizeLow;
    } while (FindNextFileW(h, &d));
    say("%d entries, %d folders, %llu bytes, error %lu", n, folders, size, GetLastError());
    say_e("again", FindNextFileW(h, &d));
    FindClose(h);
    say_e("no search", FindNextFileW(INVALID_HANDLE_VALUE, &d));
    clean();
}
T(FindNextFileA) {
    WIN32_FIND_DATAA d;
    some_files();
    HANDLE h = FindFirstFileA("many\\*.txt", &d);
    say("%s", d.cFileName);
    int ok = FindNextFileA(h, &d);
    say("%d %s", ok, d.cFileName);
    say_e("no more", FindNextFileA(h, &d));
    FindClose(h);
    clean();
}
T(FindClose) {
    WIN32_FIND_DATAA d;
    HANDLE h = FindFirstFileA(".", &d);
    say_e("open", FindClose(h));
    say_e("invalid", FindClose(INVALID_HANDLE_VALUE));
    say_e("NULL", FindClose(NULL));
}
T(FindFirstFileExW) {
    WIN32_FIND_DATAW d;
    some_files();
    HANDLE h = FindFirstFileExW(L"many\\*", FindExInfoBasic, &d, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    say("%d %ls, short name '%ls'", h != INVALID_HANDLE_VALUE, d.cFileName, d.cAlternateFileName);
    int n = 1;
    while (FindNextFileW(h, &d)) n++;
    say("%d", n);
    FindClose(h);
    h = FindFirstFileExW(L"many\\*", FindExInfoStandard, &d, FindExSearchLimitToDirectories, NULL, 0);
    say("folders %d", h != INVALID_HANDLE_VALUE);
    FindClose(h);
    h = FindFirstFileExW(L"many\\t*", FindExInfoBasic, &d, FindExSearchNameMatch, NULL, FIND_FIRST_EX_CASE_SENSITIVE);
    say("with case: %ls, more %d", d.cFileName, FindNextFileW(h, &d));
    FindClose(h);
    say_e("wrong level", FindFirstFileExW(L"many\\*", 7, &d, FindExSearchNameMatch, NULL, 0) != INVALID_HANDLE_VALUE);
    say_e("devices", FindFirstFileExW(L"many\\*", 0, &d, FindExSearchLimitToDevices, NULL, 0) != INVALID_HANDLE_VALUE);
    clean();
}
T(FindFirstFileExA) {
    WIN32_FIND_DATAA d;
    some_files();
    HANDLE h = FindFirstFileExA("many\\*.html", FindExInfoStandard, &d, FindExSearchNameMatch, NULL, 0);
    say("%d %s %lu", h != INVALID_HANDLE_VALUE, d.cFileName, d.nFileSizeLow);
    FindClose(h);
    say_e("none", FindFirstFileExA("many\\*.zip", FindExInfoBasic, &d, FindExSearchNameMatch, NULL, 0) != INVALID_HANDLE_VALUE);
    clean();
}

static const char *deed(DWORD n) {
    const char *all[] = {"?", "new", "gone", "changed", "old name", "new name"};
    return all[n < 6 ? n : 0];
}
static void changes(char *b, DWORD n, char *last) {
    for (FILE_NOTIFY_INFORMATION *i = (void *)b; n; i = (void *)((char *)i + i->NextEntryOffset)) {
        char now[100];
        sprintf(now, "%s %.*ls", deed(i->Action), (int)i->FileNameLength / 2, i->FileName);
        if (strcmp(now, last)) say("%s", now);
        strcpy(last, now);
        if (!i->NextEntryOffset) break;
    }
}
T(ReadDirectoryChangesW) {
    static __declspec(align(8)) char b[2000];
    char last[100] = "";
    DWORD n = 0;
    OVERLAPPED o = {0};
    CreateDirectoryA("watch", NULL);
    CreateDirectoryA("watch\\sub", NULL);
    HANDLE h = CreateFileA("watch", FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    DWORD what = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SIZE;
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    say("%d", ReadDirectoryChangesW(h, b, sizeof b, TRUE, what, NULL, &o, NULL));
    say("nothing yet: %lu", WaitForSingleObject(o.hEvent, 30));
    CloseHandle(CreateFileA("watch\\a.txt", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL));
    say("%lu", WaitForSingleObject(o.hEvent, 5000));
    if (GetOverlappedResult(h, &o, &n, FALSE)) changes(b, n, last);
    MoveFileA("watch\\a.txt", "watch\\b.txt");
    CreateDirectoryA("watch\\sub\\deep", NULL);
    RemoveDirectoryA("watch\\sub\\deep");
    DeleteFileA("watch\\b.txt");
    Sleep(50);
    ReadDirectoryChangesW(h, b, sizeof b, TRUE, what, NULL, &o, NULL);
    say("%lu", WaitForSingleObject(o.hEvent, 5000));
    if (GetOverlappedResult(h, &o, &n, FALSE)) changes(b, n, last);
    ReadDirectoryChangesW(h, b, sizeof b, TRUE, what, NULL, &o, NULL);
    CancelIo(h);
    say_e("cancelled", GetOverlappedResult(h, &o, &n, TRUE));
    CloseHandle(o.hEvent);
    CloseHandle(h);
    drop("watch\\sub");
    drop("watch");
}
T(FindFirstChangeNotificationW) {
    CreateDirectoryA("watch", NULL);
    CreateDirectoryA("watch\\sub", NULL);
    HANDLE h = FindFirstChangeNotificationW(L"watch", FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    say("%d, %lu", h != INVALID_HANDLE_VALUE, WaitForSingleObject(h, 20));
    put("watch\\sub\\a.txt", "x");
    say("below: %lu", WaitForSingleObject(h, 50));
    put("watch\\a.txt", "x");
    say("here: %lu", WaitForSingleObject(h, 5000));
    say("next %d", FindNextChangeNotification(h));
    say("%lu", WaitForSingleObject(h, 20));
    DeleteFileA("watch\\a.txt");
    say("gone: %lu", WaitForSingleObject(h, 5000));
    FindCloseChangeNotification(h);
    say_e("no folder", FindFirstChangeNotificationW(L"nowhere", FALSE, FILE_NOTIFY_CHANGE_FILE_NAME) != INVALID_HANDLE_VALUE);
    say_e("nothing to watch", FindFirstChangeNotificationW(L"watch", FALSE, 0) != INVALID_HANDLE_VALUE);
    drop("watch\\sub\\a.txt");
    drop("watch\\sub");
    drop("watch");
}
T(FindCloseChangeNotification) {
    HANDLE h = FindFirstChangeNotificationW(L".", FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    say_e("open", FindCloseChangeNotification(h));
    say_e("again", FindCloseChangeNotification(h));
    say_e("invalid", FindCloseChangeNotification(INVALID_HANDLE_VALUE));
}
