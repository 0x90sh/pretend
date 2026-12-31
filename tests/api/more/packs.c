// Container formats through msi, cabinet, lz32 and esent. All files are made here and deleted again,
// nothing is installed.
// libs: msi cabinet lz32 esent
#include "api.h"
#include "base/wide.h"
#include <msi.h>
#include <msiquery.h>
#include <fci.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <esent.h>

T(MsiRecordGetStringW) {
    MSIHANDLE r = MsiCreateRecord(4);
    WCHAR w[40] = L"-";
    DWORD n = 40;
    MsiRecordSetStringW(r, 1, L"some text"), MsiRecordSetInteger(r, 2, -42);
    UINT e = MsiRecordGetStringW(r, 1, w, &n);
    say("%u %lu", e, n), say_w("text", w);
    n = 40, e = MsiRecordGetStringW(r, 2, w, &n);
    say("%u %lu", e, n), say_w("a number", w);
    n = 40, e = MsiRecordGetStringW(r, 3, w, &n);
    say("%u %lu", e, n), say_w("never set", w);
    n = 40, e = MsiRecordGetStringW(r, 9, w, &n);
    say("%u %lu", e, n), say_w("no such field", w);
    n = 0, e = MsiRecordGetStringW(r, 1, L"", &n);
    say("how long %u %lu", e, n);
    n = 5, e = MsiRecordGetStringW(r, 1, w, &n);
    say("little room %u %lu", e, n), say_w("text", w);
    MsiCloseHandle(r);
    n = 40;
    say("closed %u", MsiRecordGetStringW(r, 1, w, &n));
    say("no size %u", MsiRecordGetStringW(0, 1, w, NULL));
}
T(MsiGetComponentPathW) {
    WCHAR w[MAX_PATH] = L"-";
    DWORD n = MAX_PATH;
    static const WCHAR product[] = L"{5A1C7E0D-3B4D-4C5E-9122-334455667788}", part[] = L"{5A1C7E0E-3B4D-4C5E-9122-334455667788}";
    say("unknown %d", MsiGetComponentPathW(product, part, w, &n));
    n = 0;
    say("without room %d", MsiGetComponentPathW(product, part, NULL, &n));
    say("not a number %d", MsiGetComponentPathW(L"hello", part, w, &n));
    say("not a number %d", MsiGetComponentPathW(product, L"hello", w, &n));
    say("NULL %d", MsiGetComponentPathW(NULL, part, w, &n));
    say("room without its size %d", MsiGetComponentPathW(product, part, w, NULL));
}
static UINT does(MSIHANDLE d, const WCHAR *line, MSIHANDLE *row) {
    MSIHANDLE v = 0;
    UINT e = MsiDatabaseOpenViewW(d, line, &v);
    if (!e) e = MsiViewExecute(v, 0);
    if (!e && row) e = MsiViewFetch(v, row);
    if (v) MsiViewClose(v), MsiCloseHandle(v);
    return e;
}
T(MsiOpenDatabaseW) {
    WCHAR path[MAX_PATH], w[40] = L"-";
    MSIHANDLE d = 0, r = 0;
    DWORD n = 40;
    GetFullPathNameW(L"pd-test.msi", MAX_PATH, path, NULL);
    say("made %u", MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_CREATE, &d));
    say("table %u", does(d, L"CREATE TABLE `Things` (`Id` SHORT NOT NULL, `Name` CHAR(20) PRIMARY KEY `Id`)", NULL));
    say("row %u", does(d, L"INSERT INTO `Things` (`Id`, `Name`) VALUES (7, 'seven')", NULL));
    say("kept %u", MsiDatabaseCommit(d));
    MsiCloseHandle(d);
    say("read %u", MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_READONLY, &d));
    say("found %u", does(d, L"SELECT `Name` FROM `Things` WHERE `Id` = 7", &r));
    MsiRecordGetStringW(r, 1, w, &n), say_w("name", w);
    MsiCloseHandle(r);
    say("no such row %u", does(d, L"SELECT `Name` FROM `Things` WHERE `Id` = 8", &r));
    say("no such table %u", does(d, L"SELECT * FROM `Nothing`", &r));
    say("state %d", MsiGetDatabaseState(d));
    MsiCloseHandle(d);
    DeleteFileW(path);
    say("no file %u", MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_READONLY, &d));
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, "no database", 11, &n, NULL);
    CloseHandle(h);
    say("no database %u", MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_READONLY, &d));
    say("NULL %u", MsiOpenDatabaseW(NULL, (LPCWSTR)MSIDBOPEN_READONLY, &d));
    DeleteFileW(path);
}
static FNFCIFILEPLACED(placed) { say("  placed %s, %ld bytes", pszFile, cbFile); return 0; }
static FNFCIALLOC(gets) { return malloc(cb); }
static FNFCIFREE(gives) { free(memory); }
static FNFCIOPEN(opens) {
    int h = _open(pszFile, oflag, pmode);
    if (h < 0) *err = errno;
    return h;
}
static FNFCIREAD(reads) { return _read((int)hf, memory, cb); }
static FNFCIWRITE(writes) { return _write((int)hf, memory, cb); }
static FNFCICLOSE(closes) { return _close((int)hf); }
static FNFCISEEK(seeks) { return _lseek((int)hf, dist, seektype); }
static FNFCIDELETE(deletes) { return remove(pszFile); }
static FNFCIGETTEMPFILE(temporary) {
    static int n;
    sprintf(pszTempName, "pd-cab%d.tmp", n++);
    return TRUE;
}
static FNFCIGETNEXTCABINET(next) { return FALSE; }
static FNFCISTATUS(status) { return 0; }
static FNFCIGETOPENINFO(info) {
    *pdate = 0x5821, *ptime = 0x6000, *pattribs = 0x20;
    return _open(pszName, _O_RDONLY | _O_BINARY);
}
T(FCICreate) {
    ERF e = {0};
    CCAB c = {100000, 100000};
    BYTE b[200] = {0};
    char text[600];
    DWORD n;
    strcpy(c.szCab, "pd-test.cab"), strcpy(c.szDisk, "disk");
    GetCurrentDirectoryA(sizeof c.szCabPath - 1, c.szCabPath), strcat(c.szCabPath, "\\");
    for (int i = 0; i < 600; i++) text[i] = 'a' + i % 7;
    HANDLE h = CreateFileA("pd-in.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(h, text, 600, &n, NULL);
    CloseHandle(h);
    HFCI f = FCICreate(&e, placed, gets, gives, opens, reads, writes, closes, seeks, deletes, temporary, &c, NULL);
    say("%d, error %d %d", f != NULL, e.erfOper, e.erfType);
    say("added %d", FCIAddFile(f, "pd-in.txt", "inside.txt", FALSE, next, status, info, tcompTYPE_MSZIP));
    say("no such file %d", FCIAddFile(f, "pd-none.txt", "none.txt", FALSE, next, status, info, tcompTYPE_MSZIP));
    say("error %d", e.erfOper);
    say("destroyed %d", FCIDestroy(f));
    memset(&e, 0, sizeof e);
    f = FCICreate(&e, placed, gets, gives, opens, reads, writes, closes, seeks, deletes, temporary, &c, NULL);
    FCIAddFile(f, "pd-in.txt", "inside.txt", FALSE, next, status, info, tcompTYPE_MSZIP);
    say("written %d", FCIFlushCabinet(f, FALSE, next, status));
    say("destroyed %d", FCIDestroy(f));
    h = CreateFileA("pd-test.cab", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    say("shorter %d", GetFileSize(h, NULL) < 600);
    ReadFile(h, b, sizeof b, &n, NULL);
    CloseHandle(h);
    say("%.4s, version %d.%d, %d folders, %d files, %s", (char *)b, b[25], b[24], b[26], b[28], (char *)b + *(DWORD *)(b + 16) + 16);
    memset(&e, 0, sizeof e);
    f = FCICreate(NULL, placed, gets, gives, opens, reads, writes, closes, seeks, deletes, temporary, &c, NULL);
    say("nowhere to put errors %d", f != NULL);
    DeleteFileA("pd-in.txt"), DeleteFileA("pd-test.cab");
}
T(LZClose) {
    // SZDD: header, then eight literals and a back reference of three bytes
    static const BYTE packed[] = {'S', 'Z', 'D', 'D', 0x88, 0xf0, 0x27, 0x33, 'A', 't', 11, 0, 0, 0, 0xff, 'e', 'i', 'g', 'h', 't', 'e', 'e', 'n', 0x00, 0xf0, 0xf0};
    OFSTRUCT o;
    char b[20] = "";
    DWORD n;
    for (int k = 0; k < 2; k++) {
        HANDLE h = CreateFileA("pd-lz.tx_", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(h, k ? (void *)"plain text" : packed, k ? 10 : sizeof packed, &n, NULL);
        CloseHandle(h);
        INT z = LZOpenFileA("pd-lz.tx_", &o, OF_READ);
        memset(b, 0, sizeof b);
        say("%s: opened %d", k ? "plain" : "packed", z >= 0);
        int got = LZRead(z, b, 19);
        say("%d %s", got, b);
        say("back %ld", LZSeek(z, 0, 0));
        LZClose(z);
        say("read when closed %d", LZRead(z, b, 19));
        say("the file is free %d", DeleteFileA("pd-lz.tx_"));
    }
    LZClose(-1);
    say("no file %d", LZOpenFileA("pd-lz.tx_", &o, OF_READ));
}
static void path(JET_INSTANCE *i, JET_SESID s) {
    JetSetSystemParameterW(i, s, JET_paramSystemPath, 0, L"pd-jet\\");
    JetSetSystemParameterW(i, s, JET_paramTempPath, 0, L"pd-jet\\");
    JetSetSystemParameterW(i, s, JET_paramLogFilePath, 0, L"pd-jet\\");
    JetSetSystemParameterW(i, s, JET_paramRecovery, 0, L"Off");
    JetSetSystemParameterW(i, s, JET_paramMaxTemporaryTables, 0, NULL);
    JetSetSystemParameterW(i, s, JET_paramNoInformationEvent, 1, NULL);
    JetSetSystemParameterW(i, s, JET_paramEventLoggingLevel, 0, NULL);
}
static void swept(void) {
    WIN32_FIND_DATAA f;
    char name[MAX_PATH + 20];
    HANDLE h = FindFirstFileA("pd-jet\\*", &f);
    if (h != INVALID_HANDLE_VALUE) {
        do sprintf(name, "pd-jet\\%s", f.cFileName), DeleteFileA(name);
        while (FindNextFileA(h, &f));
        FindClose(h);
    }
    say("swept %d", RemoveDirectoryA("pd-jet"));
}
T(JetBeginSessionW) {
    JET_INSTANCE i = 0;
    JET_SESID s = 0, t = 0;
    JET_DBID d = 0;
    CreateDirectoryA("pd-jet", NULL);
    say("%ld", JetCreateInstanceW(&i, L"pd-one"));
    path(&i, 0);
    say("too early %ld", JetBeginSessionW(i, &s, NULL, NULL));
    say("begun %ld", JetInit(&i));
    say("%ld", JetBeginSessionW(i, &s, NULL, NULL));
    say("a second one %ld", JetBeginSessionW(i, &t, NULL, NULL));
    say("not the same %d", s && t && s != t);
    say("a database %ld", JetCreateDatabaseW(s, L"pd-jet\\pd.edb", NULL, &d, 0));
    say("closed %ld", JetCloseDatabase(s, d, 0));
    say("ended %ld %ld", JetEndSession(t, 0), JetEndSession(s, 0));
    say("over %ld", JetTerm(i));
    swept();
}
T(JetTerm) {
    JET_INSTANCE i = 0;
    JET_SESID s = 0;
    CreateDirectoryA("pd-jet", NULL);
    JetCreateInstanceW(&i, L"pd-two");
    path(&i, 0);
    JetInit(&i);
    JetBeginSessionW(i, &s, NULL, NULL);
    say("with an open session %ld", JetTerm(i));
    say("the session is gone %d", JetEndSession(s, 0) != 0);
    say("twice %ld", JetTerm(i));
    i = 0;
    JetCreateInstanceW(&i, L"pd-three");
    say("never begun %ld", JetTerm(i));
    say("no instance %ld", JetTerm(0));
    swept();
}
