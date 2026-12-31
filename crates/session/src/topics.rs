//! What a question to the system is about, in plain words, for `trace report` and `trace map`. A
//! number after `#` is the information class of a query, and the first matching line wins.

pub const GROUPS: &[&str] = &["debugger", "processor", "time", "lists", "trust", "hardware", "system", "identity"];

type Line = (&'static str, &'static str, &'static str);
const TOPICS: &[Line] = &[
    ("debugger", "KdDebuggerEnabled|KdDebuggerNotPresent|KdRefreshDebugger|KdDisableDebugger|KdChangeOption|KdSystemDebugControl|SystemDebugControl|SystemInformation#35|SystemInformation#149|KernelDebugger", "kernel debugger"),
    ("debugger", "=dr0|=dr1|=dr2|=dr3|=dr6|=dr7", "debug register breakpoints"),
    ("debugger", "HideFromDebugger|InformationThread#17", "hiding a thread from debuggers"),
    ("debugger", "IsDebuggerPresent|RemoteDebugger|ProcessDebug|BeingDebugged|NtGlobalFlag|PsGetProcessDebugPort|InformationProcess#7|InformationProcess#30|InformationProcess#31|OutputDebugString|heap: ", "user-mode debugger"),
    ("processor", "cpuid 0x4000|HvlQuery|HviIs|HviGet|SystemInformation#159", "hypervisor"),
    ("processor", "cpuid", "processor features"),
    ("processor", "=cr0|=cr2|=cr3|=cr4|=msr |=sgdt|=sidt|=sldt|=str$|=smsw|=xgetbv", "processor registers"),
    ("processor", "ActiveProcessor|MaximumProcessor|NumberOfProcessors|KeNumberProcessors|GetSystemInfo|GetNativeSystemInfo|LogicalProcessorInformation|ProcessorFeature|SystemInformation#0|SystemInformation#1|SystemInformation#73", "number and type of processors"),
    ("time", "rdtsc|PerformanceCounter|PerformanceFrequency|InterruptTime|SystemTime|LocalTime|TimeZoneInformation|TickCount|timeGetTime|QueryTimeIncrement|SystemInformation#3", "clock"),
    ("lists", "SystemInformation#11|SystemInformation#77|PsLoadedModule|_KLDR_DATA|Module32|EnumProcessModules|EnumDeviceDrivers|GetModuleInformation|RtlPcToFileHeader|AuxKlibQuery", "loaded drivers and libraries"),
    ("lists", "SystemInformation#16|SystemInformation#64|EnumHandleTable", "handles of all processes"),
    ("lists", "SystemInformation#66|SystemInformation#22", "kernel pool"),
    ("lists", "SystemProcessInformation|SystemInformation#5|SystemInformation#57|SystemInformation#148|PsActiveProcessHead|PsLookup|PsGetProcess|PsGetNext|PsInitialSystemProcess|_EPROCESS|Toolhelp|Process32|Thread32|EnumProcesses|QueryInformationProcess|QueryInformationThread|OpenProcess|PsGetThread|PsIsSystem|IoIsSystemThread|PsIsProtected|SeLocateProcessImageName|QueryFullProcessImageName", "processes and threads"),
    ("lists", "EnumWindows|FindWindow|GetWindowText|GetForegroundWindow", "windows"),
    ("lists", "ObReferenceObjectByName|QueryDirectoryObject|OpenDirectoryObject|IoGetDeviceObjectPointer|IoGetAttachedDevice|DriverObjectType", "other drivers and devices"),
    ("trust", "SystemInformation#103|SystemInformation#164|CiOptions|CodeIntegrity|IsolatedUserMode|SystemInformation#165", "code signing enforcement"),
    ("trust", "SecureBoot|SystemInformation#145|SystemInformation#143", "secure boot"),
    ("trust", "SigningLevel|WinVerifyTrust|CryptQueryObject|CryptCATAdmin|CiCheckSigned|CiValidate|CertGetName|CertVerify", "file signatures"),
    ("trust", "Verifier", "Driver Verifier"),
    ("trust", "SafeBoot", "safe mode"),
    ("hardware", "FirmwareTable|SystemInformation#76", "firmware tables"),
    ("hardware", "FirmwareEnvironment|SystemEnvironmentValue|FirmwareType", "firmware variables"),
    ("hardware", "Iommu|SystemInformation#169|SystemInformation#202", "protection against DMA"),
    ("hardware", "HalGetBusData|port 0xcf|=port ", "PCI devices and ports"),
    ("hardware", "Harddisk|PhysicalDrive|GetVolumeInformation|GetDiskFreeSpace|GetDriveType|GetLogicalDrive", "disks"),
    ("hardware", "PhysicalMemory|MmMapIoSpace|PhysicalAddress|VirtualForPhysical", "physical memory"),
    ("hardware", "GetAdaptersInfo|GetAdaptersAddresses|GetIfTable", "network adapters"),
    ("hardware", "GlobalMemoryStatus|PhysicallyInstalledSystemMemory|GetPerformanceInfo|sysinfo", "memory size"),
    ("system", "ServiceDescriptorTable|KiServiceTable", "system call table"),
    ("system", "GetVersion|NtBuildNumber|NtMajorVersion|NtMinorVersion|NtProductType|OSMajorVersion|OSMinorVersion|OSBuildNumber|VersionInfo|SystemInformation#88", "Windows version"),
    ("system", "SystemRoutineAddress|GetProcAddress|FilterManagerRoutine", "functions looked up by name"),
    ("identity", "GetJoinInformation|GetPrimaryDomainInformation|DsGetDcName|NetWkstaGetInfo|USERDNSDOMAIN|USERDOMAIN|LOGONSERVER", "domain membership"),
    ("identity", "GetUserName|GetComputerName|MachineGuid|LookupAccount|GetUserProfile|GetTokenInformation|QueryInformationToken|QuerySecurityContextToken|GetSystemMetrics|GetLocale|GetKeyboardLayout", "user and computer"),
    ("debugger", "=ptrace|PR_SET_DUMPABLE|PR_GET_DUMPABLE|PR_SET_PTRACER|/proc/self/status", "user-mode debugger"),
    ("processor", "=sched_getaffinity|=get_nprocs|_SC_NPROCESSORS|/proc/cpuinfo|/sys/devices/system/cpu", "number and type of processors"),
    ("time", "=clock_gettime|=gettimeofday|=localtime|=mktime|=tzset|/etc/localtime|/etc/timezone|/proc/uptime", "clock"),
    ("lists", "/proc/self/maps|=dl_iterate_phdr", "loaded drivers and libraries"),
    ("hardware", "=statfs|=statvfs|=fstatfs|=fstatvfs|/proc/mounts|/proc/self/mounts|/sys/block", "disks"),
    ("hardware", "_SC_PHYS_PAGES|_SC_AVPHYS_PAGES|/proc/meminfo", "memory size"),
    ("hardware", "=getifaddrs|=if_nameindex|SIOCGIF|/sys/class/net", "network adapters"),
    ("hardware", "/sys/class/dmi|/sys/devices/virtual/dmi", "manufacturer and model"),
    ("system", "=uname|/etc/os-release|/proc/version|/proc/sys/kernel", "system version"),
    ("system", "=getrlimit|=prlimit|=getauxval", "limits and settings of the process"),
    ("identity", "=getuid|=geteuid|=getgid|=getegid|=getpwuid|=getpwnam|=getlogin|=gethostname|machine-id|/etc/hostname", "user and computer"),
    ("system", "=getenv|=secure_getenv|=wgetenv|=GetEnvironmentVariable", "environment variables"),
];

pub fn class(args: &str) -> Option<u64> {
    let i = args.find("class=")? + 6;
    let v: String = args[i..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
    // the class is a 32-bit value, the upper half of the register is undefined
    v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok()).map(|v| v & 0xffff_ffff)
}

pub fn about(name: &str, args: &str) -> Option<(&'static str, &'static str)> {
    let mut all = format!("={name}");
    if let Some(c) = class(args).filter(|_| name.contains("Query") || name.contains("SetInformation")) {
        all += &format!("#{c} ")
    }
    all += args;
    let fits = |p: &str| match p.split_once('#') {
        Some(_) => all.contains(&format!("{p} ")),
        None => p.strip_suffix('$').map_or_else(|| all.contains(p), |p| all == p),
    };
    TOPICS.iter().find(|t| t.1.split('|').any(fits)).map(|t| (t.0, t.2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meanings() {
        assert_eq!(
            about("ZwQuerySystemInformation", "systeminformationclass=0x23, systeminformation=0x10"),
            Some(("debugger", "kernel debugger"))
        );
        assert_eq!(
            about("ZwQuerySystemInformation", "systeminformationclass=0xb, systeminformation=0x10"),
            Some(("lists", "loaded drivers and libraries"))
        );
        assert_eq!(about("ZwQuerySystemInformation", "systeminformationclass=0xb3, systeminformation=0x10"), None);
        assert_eq!(class("filehandle=4, fileinformationclass=0x9d0e2ba500000005"), Some(5));
        assert_eq!(about("nt!KdDebuggerEnabled", "").map(|t| t.0), Some("debugger"));
        assert_eq!(about("cpuid 0x40000000 (hypervisor name)", ""), Some(("processor", "hypervisor")));
        assert_eq!(about("cr4", "").map(|t| t.0), Some("processor"));
        assert_eq!((about("str", "").map(|t| t.1), about("strcmp", "")), (Some("processor registers"), None));
        assert_eq!(about("ExAllocatePool2", "flags=0x40"), None);
        assert_eq!(about("NetGetJoinInformation", "server=NULL"), Some(("identity", "domain membership")));
        assert_eq!(about("GetEnvironmentVariableA", "name=\"USERDNSDOMAIN\"").map(|t| t.1), Some("domain membership"));
        assert_eq!(about("GetEnvironmentVariableA", "name=\"HOME\"").map(|t| t.1), Some("environment variables"));
        assert_eq!(about("prlimit64", "pid=0, what=RLIMIT_NOFILE").map(|t| t.0), Some("system"));
        assert_eq!(about("open", "path=\"/proc/self/status\"").map(|t| t.0), Some("debugger"));
        assert!(TOPICS.iter().all(|t| GROUPS.contains(&t.0)));
    }
}
