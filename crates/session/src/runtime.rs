//! The start-up code of the C runtime in images that begin in the middle of a run, such as libraries
//! and programs unpacked in memory. It is recognized by its calls: it sets the security cookie first,
//! from two clocks and two numbers, and linkers place it behind the code of the program.

const COOKIE: [&str; 4] =
    ["GetSystemTimeAsFileTime", "GetCurrentThreadId", "GetCurrentProcessId", "QueryPerformanceCounter"];
/// What the runtime itself calls before it reaches the first function of the program.
const CALLS: &str = " GetSystemTimeAsFileTime GetCurrentThreadId GetCurrentProcessId QueryPerformanceCounter IsProcessorFeaturePresent InitializeSListHead InitializeCriticalSectionEx InitializeCriticalSectionAndSpinCount FlsAlloc FlsSetValue FlsGetValue TlsAlloc TlsSetValue TlsGetValue GetStartupInfoA GetStartupInfoW GetStdHandle GetFileType SetHandleCount GetCommandLineA GetCommandLineW GetEnvironmentStrings GetEnvironmentStringsA GetEnvironmentStringsW FreeEnvironmentStringsA FreeEnvironmentStringsW WideCharToMultiByte MultiByteToWideChar GetACP GetOEMCP GetCPInfo IsValidCodePage GetStringTypeA GetStringTypeW LCMapStringA LCMapStringW LCMapStringEx SetUnhandledExceptionFilter GetModuleFileNameA GetModuleFileNameW GetProcessHeap HeapCreate HeapSetInformation HeapAlloc HeapFree HeapReAlloc HeapSize GetVersion GetVersionExA GetTickCount GetTickCount64 EncodePointer DecodePointer GetLastError SetLastError GetModuleHandleA GetModuleHandleW GetModuleHandleExW FreeLibrary AreFileApisANSI ";
const LOOKED_UP: [&str; 8] = [
    "Fls",
    "InitializeCriticalSection",
    "LCMapStringEx",
    "LocaleNameToLCID",
    "CompareStringEx",
    "GetLocaleInfoEx",
    "AppPolicy",
    "EncodePointer",
];
/// How far the four calls for the cookie are apart, and how far the entry point may lie before them.
const NEAR: u64 = 0x200;
const BEFORE: u64 = 0x800;

/// One call of a library, as far as it matters here.
pub struct Made<'a> {
    pub name: &'a str,
    pub args: &'a [String],
    /// The address of the call in the program.
    pub site: u64,
    pub thread: u32,
    /// The function lies in the program itself. The runtime uses its text functions too.
    pub linked: bool,
}

impl Made<'_> {
    fn bare(&self) -> &str {
        self.name.rsplit('!').next().unwrap_or(self.name)
    }

    fn may_be_runtime(&self) -> bool {
        let says = |words: &[&str]| self.args.iter().any(|a| words.iter().any(|w| a.contains(w)));
        match self.bare() {
            _ if self.linked => true,
            "LoadLibraryExW" | "LoadLibraryW" => says(&["\"api-ms-win", "\"ext-ms-", "\"kernel32", "\"ntdll"]),
            "GetProcAddress" => says(&LOOKED_UP),
            // a table of function pointers, writable only while it is filled
            "VirtualProtect" => says(&["size=128", "size=256"]) && says(&["=PAGE_READONLY", "=PAGE_READWRITE"]),
            // functions of a runtime in a file of its own
            n if n.starts_with('_') && n.len() < self.name.len() => true,
            n => CALLS.contains(&format!(" {n} ")),
        }
    }
}

/// The calls that belong to start-up code, in the order of the list. Each start ends with the first
/// call that the runtime does not make.
pub fn start_up(calls: &[Made]) -> Vec<usize> {
    let mut out = vec![];
    let mut from: Vec<(u32, u64)> = vec![];
    for (i, c) in calls.iter().enumerate() {
        let own = calls[i..].iter().filter(|x| x.thread == c.thread).take(4);
        let cookie = c.bare() == COOKIE[0]
            && own.clone().zip(COOKIE).all(|(x, n)| x.bare() == n && x.site.abs_diff(c.site) < NEAR)
            && own.clone().count() == 4;
        // where a protector has set the cookie, the runtime begins with the features of the processor
        let api =
            |x: &Made| x.bare() == "LoadLibraryExW" && x.args.iter().any(|a| a.contains("\"api-ms-win-core-synch"));
        let features = c.bare() == "IsProcessorFeaturePresent" && own.clone().nth(1).is_some_and(api);
        if cookie || features {
            from.retain(|f| f.0 != c.thread);
            from.push((c.thread, c.site.saturating_sub(BEFORE)))
        }
        let Some(k) = from.iter().position(|f| f.0 == c.thread) else { continue };
        match c.may_be_runtime() {
            true if c.site >= from[k].1 => out.push(i),
            true => {}
            false => drop(from.remove(k)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_ends_where_the_program_begins() {
        let load = ["libfilename=L\"api-ms-win-core-fibers-l1-1-1\"".to_string()];
        let other = ["libfilename=L\"plugin.dll\"".to_string()];
        let call = |name: &'static str, site| Made { name, args: &[], site, thread: 1, linked: false };
        let cookie = || COOKIE.iter().enumerate().map(|(i, n)| call(n, 0x5000 + 8 * i as u64));
        let mut all: Vec<Made> = vec![call("GetCommandLineA", 0x1000)];
        all.extend(cookie());
        all.push(Made { name: "LoadLibraryExW", args: &load, site: 0x6000, thread: 1, linked: false });
        all.push(call("GetStringTypeW", 0x6100));
        // the program itself, which lies before the runtime
        all.push(call("GetModuleHandleA", 0x1010));
        all.push(Made { name: "LoadLibraryExW", args: &other, site: 0x1020, thread: 1, linked: false });
        all.push(call("GetStdHandle", 0x6200));
        assert_eq!(start_up(&all), [1, 2, 3, 4, 5, 6]);
        let synch = ["libfilename=L\"api-ms-win-core-synch-l1-2-0\"".to_string()];
        let late = [
            call("IsProcessorFeaturePresent", 0x4714),
            Made { name: "LoadLibraryExW", args: &synch, site: 0x710f, thread: 1, linked: false },
            call("GetACP", 0xb395),
            call("DisableThreadLibraryCalls", 0x172b),
        ];
        assert_eq!(start_up(&late), [0, 1, 2]);
        // its own text functions do not end it
        let mut all: Vec<Made> = cookie().collect();
        all.push(Made { linked: true, ..call("strcmp", 0x6000) });
        all.push(call("FlsAlloc", 0x6100));
        assert_eq!(start_up(&all), [0, 1, 2, 3, 4, 5]);
        let clock: Vec<Made> = ["GetSystemTimeAsFileTime", "Sleep", "GetTickCount"].map(|n| call(n, 0x1000)).into();
        assert!(start_up(&clock).is_empty());
    }
}
