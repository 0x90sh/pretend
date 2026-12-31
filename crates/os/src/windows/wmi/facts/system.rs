//! Windows itself, the computer as a whole, its settings and its users.

use super::*;
use crate::windows::info::{self, SWAP};
use crate::windows::root::{DAY, INSTALLED};
use crate::windows::token::{self, Sid};
use crate::windows::{lsa, netapi, sam};

const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CONTROL: &str = r"SYSTEM\CurrentControlSet\Control";
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const LOGON: &str = "255905";

/// `Microsoft Windows 11 Pro`. The registry still has the name of the previous version.
fn caption(w: &Windows) -> String {
    let get = |n: &str| w.reg.text(&format!(r"\Registry\Machine\{NT}"), n).unwrap_or_default();
    let new = get("CurrentBuild").parse::<u32>().is_ok_and(|b| b >= 22000);
    format!(
        "Microsoft {}",
        if new { get("ProductName").replace("Windows 10", "Windows 11") } else { get("ProductName") }
    )
}

pub fn os_name(w: &Windows) -> String {
    format!(r"{}|C:\WINDOWS|\Device\Harddisk0\Partition3", caption(w))
}

pub fn version(w: &Windows) -> String {
    format!("10.0.{}", w.reg.text(&format!(r"\Registry\Machine\{NT}"), "CurrentBuild").unwrap_or_default())
}

fn after(k: &Maker, days: u64) -> u64 {
    (INSTALLED + days * DAY).min(k.m.unix() - k.m.now())
}

fn accounts(k: &Maker) -> Vec<(sam::Person, Sid)> {
    let me = &k.m.sys.world.me;
    k.w.sam.people.iter().map(|p| (p.clone(), token::in_own(me, p.rid))).collect()
}

fn zone(k: &Maker) -> String {
    format!(r"{NT}\Time Zones\{}", k.text(&format!(r"{CONTROL}\TimeZoneInformation"), "TimeZoneKeyName"))
}

fn starters(k: &Maker) -> Vec<(String, String, String, String, String)> {
    let mut out = vec![];
    let me = &k.m.sys.world.me;
    let sid = token::user_sid(me).text();
    let user = format!(r"{}\{}", me.realm(&k.m.sys.world.host), me.user);
    let places = [
        (
            format!(r"\Registry\User\{sid}\{RUN}"),
            format!(r"HKU\{sid}\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            &user,
            sid.as_str(),
        ),
        (
            format!(r"\Registry\Machine\{RUN}"),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            &"Public".to_string(),
            "",
        ),
    ];
    for (key, shown, user, sid) in places {
        let Some(values) = k.w.reg.find(&key).and_then(|n| k.w.reg.keys.get(n)) else { continue };
        for v in values.values.iter() {
            let line = from_wide(&v.data).trim_end_matches('\0').to_string();
            out.push((v.name.to_string(), line, shown.clone(), user.clone(), sid.to_string()))
        }
    }
    let folders = [
        (format!(r"C:\Users\{}\AppData\Roaming", me.user), "Startup", &user, sid.as_str()),
        (r"C:\ProgramData".into(), "Common Startup", &"Public".to_string(), ""),
    ];
    for (at, shown, user, sid) in folders {
        for (name, id) in files::list(k.m, &format!(r"{at}\Microsoft\Windows\Start Menu\Programs\Startup")) {
            if k.m.sys.world.files.get(id).is_some_and(|n| n.data().is_some())
                && !name.eq_ignore_ascii_case("desktop.ini")
            {
                let stem = name.rsplit_once('.').map_or(&*name, |n| n.0).to_string();
                out.push((stem, name.clone(), shown.into(), user.clone(), sid.to_string()))
            }
        }
    }
    out
}

pub fn all(k: &mut Maker) -> bool {
    let name = &*k.class.name.clone();
    let me = k.m.sys.world.me.clone();
    let host = k.m.sys.world.host.to_string();
    let user = format!(r"{}\{}", me.realm(&host), me.user);
    let boot = k.m.unix() - k.m.now();
    let ahead = minutes_ahead(k.w);
    let kb = |pages: u64| pages * 4;
    let pages = info::pages(k.m);
    let all = pages + SWAP as u64;
    match name {
        "Win32_PageFileSetting" | "Win32_PageFile" | "Win32_ScheduledJob" | "Win32_NamedJobObject" | "Win32_ShadowStorage" | "Win32_ShadowCopy" | "FirewallProduct" | "AntiSpywareProduct"
        | "Win32_ServerFeature" | "SystemRestore" | "Win32_ProgramGroup" | "Win32_DfsNode" | "Win32_DfsTarget" => {}
        "Win32_OperatingSystem" => {
            let build = k.text(NT, "CurrentBuild");
            let programs = k.w.around.list().len() + k.w.procs.values().filter(|p| p.exit.is_none()).count();
            let free = kb(pages / 2);
            k.add(row! {
                "Caption": caption(k.w), "Name": os_name(k.w), "Description": "", "Version": version(k.w), "BuildNumber": build, "BuildType": k.text(NT, "CurrentType"), "Manufacturer": "Microsoft Corporation",
                "OSArchitecture": "64-bit", "OperatingSystemSKU": 48, "OSProductSuite": 256, "SuiteMask": 272, "OSType": 18, "ProductType": 1, "SerialNumber": k.text(NT, "ProductId"),
                "RegisteredUser": k.text(NT, "RegisteredOwner"), "Organization": k.text(NT, "RegisteredOrganization"), "InstallDate": k.time(INSTALLED), "LastBootUpTime": k.time(boot),
                "LocalDateTime": k.time(k.m.unix()), "CurrentTimeZone": ahead, "CodeSet": "1252", "CountryCode": "1", "Locale": "0409", "OSLanguage": 1033, "MUILanguages": vec!["en-US"],
                "BootDevice": r"\Device\HarddiskVolume1", "SystemDevice": r"\Device\HarddiskVolume3", "SystemDirectory": r"C:\WINDOWS\system32", "SystemDrive": "C:", "WindowsDirectory": r"C:\WINDOWS",
                "TotalVisibleMemorySize": kb(pages), "FreePhysicalMemory": free, "TotalVirtualMemorySize": kb(all), "FreeVirtualMemory": kb(all - all.min(1_821_300 * 4 / 3) / 4 * 3),
                "SizeStoredInPagingFiles": kb(SWAP as u64), "FreeSpaceInPagingFiles": kb(SWAP as u64) - 131_072, "MaxNumberOfProcesses": u32::MAX, "MaxProcessMemorySize": 137_438_953_344u64,
                "NumberOfProcesses": programs, "NumberOfUsers": 2, "ServicePackMajorVersion": 0, "ServicePackMinorVersion": 0, "DataExecutionPrevention_Available": true,
                "DataExecutionPrevention_32BitApplications": true, "DataExecutionPrevention_Drivers": true, "DataExecutionPrevention_SupportPolicy": 2, "Debug": false, "Distributed": false,
                "EncryptionLevel": 256, "ForegroundApplicationBoost": 2, "PortableOperatingSystem": false, "Primary": true, "Status": "OK",
            })
        }
        "Win32_ComputerSystem" => {
            let joined = me.flat().is_some();
            const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
            let get = |n: &str| k.text(BIOS, n);
            let cores = k.m.cpu.profile.cores;
            let row = row! {
                "Name": host.as_str(), "Caption": host.as_str(), "Description": "AT/AT COMPATIBLE", "DNSHostName": host.as_str(), "Domain": if joined { me.domain.clone() } else { me.group() }, "Workgroup": if joined { Value::Null } else { Value::from(me.group()) }, "DomainRole": joined as u32,
                "PartOfDomain": joined, "Roles": vec!["LM_Workstation", "LM_Server", "NT"], "UserName": user, "PrimaryOwnerName": k.text(NT, "RegisteredOwner"),
                "Manufacturer": get("SystemManufacturer"), "Model": get("SystemProductName"), "SystemFamily": get("SystemFamily"), "SystemSKUNumber": get("SystemSKU"), "ChassisSKUNumber": "Default string",
                "SystemType": "x64-based PC", "PCSystemType": 1, "PCSystemTypeEx": 1, "NumberOfProcessors": 1, "NumberOfLogicalProcessors": cores, "TotalPhysicalMemory": pages * 4096,
                "HypervisorPresent": hardware::virtual_machine(k.m), "CurrentTimeZone": ahead, "DaylightInEffect": ahead != -(k.number(&format!(r"{CONTROL}\TimeZoneInformation"), "Bias").unwrap_or(0) as i32 as i64),
                "EnableDaylightSavingsTime": true, "AdminPasswordStatus": 3, "KeyboardPasswordStatus": 3, "PowerOnPasswordStatus": 3, "FrontPanelResetStatus": 3, "AutomaticManagedPagefile": true,
                "AutomaticResetBootOption": true, "AutomaticResetCapability": true, "BootROMSupported": true, "BootStatus": vec![0; 10], "BootupState": "Normal boot", "ChassisBootupState": 3,
                "InfraredSupported": false, "NetworkServerModeEnabled": true, "OEMStringArray": vec!["Default string"; 4], "PauseAfterReset": -1, "PowerState": 0, "PowerSupplyState": 3, "ResetCapability": 1,
                "ResetCount": -1, "ResetLimit": -1, "ThermalState": 3, "WakeUpType": 6, "Status": "OK",
            };
            k.add(row)
        }
        "Win32_TimeZone" => {
            let at = zone(k);
            let raw = k.w.reg.find(&format!(r"\Registry\Machine\{at}")).and_then(|n| k.w.reg.value(n, "TZI")).map_or(vec![], |v| v.data.to_vec());
            if raw.len() < 44 {
                return true;
            }
            let long = |i: usize| i32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
            let part = |i: usize, n: usize| u16::from_le_bytes(raw[i + n * 2..][..2].try_into().unwrap()) as u32;
            let (s, d) = (12, 28);
            let shown = k.text(&at, "Display");
            k.add(row! {
                "Caption": shown.as_str(), "Description": shown.as_str(), "Bias": -long(0), "StandardBias": long(4), "DaylightBias": long(8),
                "StandardName": k.text(&at, "Std"), "StandardYear": part(s, 0), "StandardMonth": part(s, 1), "StandardDayOfWeek": part(s, 2), "StandardDay": part(s, 3), "StandardHour": part(s, 4),
                "StandardMinute": part(s, 5), "StandardSecond": part(s, 6), "StandardMillisecond": part(s, 7),
                "DaylightName": k.text(&at, "Dlt"), "DaylightYear": part(d, 0), "DaylightMonth": part(d, 1), "DaylightDayOfWeek": part(d, 2), "DaylightDay": part(d, 3), "DaylightHour": part(d, 4),
                "DaylightMinute": part(d, 5), "DaylightSecond": part(d, 6), "DaylightMillisecond": part(d, 7),
            })
        }
        "Win32_LocalTime" | "Win32_UTCTime" => {
            let ahead = if name == "Win32_UTCTime" { 0 } else { ahead };
            let [y, mo, d, h, mi, s] = calendar(k.m.unix(), ahead);
            let day = ((k.m.unix() / 1_000_000_000).saturating_add_signed(ahead * 60) / 86_400 + 4) % 7;
            let first = (day + 35 - (d - 1)) % 7;
            k.add(row! {
                "Year": y, "Month": mo, "Day": d, "Hour": h, "Minute": mi, "Second": s, "DayOfWeek": day, "Quarter": (mo + 2) / 3, "WeekInMonth": (d - 1 + first) / 7 + 1,
            })
        }
        "Win32_Environment" => {
            let sid = token::user_sid(&me).text();
            for (key, who, system) in [(format!(r"\Registry\Machine\{CONTROL}\Session Manager\Environment"), "<SYSTEM>".to_string(), true), (format!(r"\Registry\User\{sid}\Environment"), user, false)] {
                let Some(node) = k.w.reg.find(&key).and_then(|n| k.w.reg.keys.get(n)) else { continue };
                let list: Vec<(String, String)> = node.values.iter().map(|v| (v.name.to_string(), from_wide(&v.data).trim_end_matches('\0').to_string())).collect();
                for (n, v) in list {
                    let shown = format!(r"{who}\{n}");
                    k.add(row! { "Caption": shown.as_str(), "Description": shown.as_str(), "Name": n, "UserName": who.as_str(), "SystemVariable": system, "VariableValue": v, "Status": "OK" })
                }
            }
        }
        "Win32_Registry" => k.add(row! {
            "Caption": "Registry", "Description": "Registry", "Name": os_name(k.w), "CurrentSize": 148, "MaximumSize": 8192, "ProposedSize": 8192, "InstallDate": k.time(INSTALLED), "Status": "OK",
        }),
        "Win32_BootConfiguration" => k.add(row! {
            "Caption": r"\Device\Harddisk0\Partition3", "Description": r"\Device\Harddisk0\Partition3", "Name": "BootConfiguration", "BootDirectory": r"C:\WINDOWS", "ConfigurationPath": r"C:\WINDOWS",
            "LastDrive": "C:", "ScratchDirectory": r"C:\WINDOWS\system32\config\systemprofile\AppData\Local\Temp", "TempDirectory": r"C:\WINDOWS\system32\config\systemprofile\AppData\Local\Temp",
        }),
        "Win32_PageFileUsage" => k.add(row! {
            "*": r"C:\pagefile.sys", "AllocatedBaseSize": SWAP as u64 * 4 / 1024, "CurrentUsage": 128, "PeakUsage": 214, "TempPageFile": false, "InstallDate": k.time(INSTALLED),
        }),
        "Win32_UserAccount" => {
            for (p, sid) in accounts(k) {
                let off = p.flags & sam::DISABLED != 0;
                k.add(row! {
                    "Caption": format!(r"{host}\{}", p.name), "Name": p.name.as_str(), "FullName": p.full.as_str(), "Description": p.comment(), "Domain": host.as_str(), "SID": sid.text(), "SIDType": 1,
                    "AccountType": 512, "LocalAccount": true, "Disabled": off, "Lockout": p.flags & sam::LOCKED != 0, "PasswordRequired": p.flags & sam::NO_PASSWORD_NEEDED == 0,
                    "PasswordExpires": p.flags & sam::FOR_EVER == 0, "PasswordChangeable": true, "Status": if off { "Degraded" } else { "OK" },
                })
            }
        }
        "Win32_Group" => {
            for g in k.w.sam.groups.clone() {
                let sid = if g.own { token::in_own(&me, g.rid) } else { token::sid(5, &[32, g.rid]) };
                k.add(row! {
                    "Caption": format!(r"{host}\{}", g.name), "Name": g.name.as_str(), "Description": g.comment.as_str(), "Domain": host.as_str(), "SID": sid.text(), "SIDType": 4, "LocalAccount": true,
                    "Status": "OK",
                })
            }
        }
        "Win32_SystemAccount" => {
            for a in lsa::system_accounts() {
                let shown = format!(r"{host}\{}", a.name);
                k.add(row! { "Caption": shown.as_str(), "Description": shown.as_str(), "Name": a.name, "Domain": host.as_str(), "SID": a.sid.text(), "SIDType": 5, "LocalAccount": true, "Status": "OK" })
            }
        }
        "Win32_SID" => {
            let people = accounts(k).into_iter().map(|(p, s)| (s, p.name, host.clone()));
            let groups = lsa::ready_groups().iter().map(|g| (token::sid(5, &[32, g.0]), g.1.to_string(), "BUILTIN".to_string()));
            let all: Vec<_> = people.chain(groups).collect();
            for (sid, name, domain) in all {
                let raw = sid.bytes();
                k.add(row! { "SID": sid.text(), "SidLength": raw.len(), "BinaryRepresentation": raw, "AccountName": name, "ReferencedDomainName": domain })
            }
        }
        "Win32_NetworkLoginProfile" => {
            let (p, _) = accounts(k).into_iter().find(|p| p.0.rid == crate::owner::RID).unwrap();
            k.add(row! {
                "Caption": me.user.as_str(), "Name": user, "Description": "Network login profile settings for  on ", "FullName": p.full.as_str(), "Comment": "", "UserComment": "", "NumberOfLogons": p.logons,
                "BadPasswordCount": 0, "PrimaryGroupId": 513, "UserId": p.rid, "Privileges": 2, "Flags": p.flags | 1, "CodePage": 0, "CountryCode": 0, "LogonServer": r"\\*", "UnitsPerWeek": 168,
                "UserType": "Normal Account", "HomeDirectory": "", "HomeDirectoryDrive": "", "Profile": "", "ScriptPath": "", "Parameters": "", "Workstations": "", "AuthorizationFlags": 0,
            })
        }
        "Win32_UserProfile" => {
            let part = cim::find(r"root\cimv2", "Win32_FolderRedirectionHealth").map_or(Value::Null, |c| Value::Object(Arc::new(Object::new(&c).with(row! { "Redirected": false }))));
            let all = [(token::user_sid(&me).text(), format!(r"C:\Users\{}", me.user), false), ("S-1-5-20".into(), r"C:\WINDOWS\ServiceProfiles\NetworkService".into(), true), ("S-1-5-19".into(), r"C:\WINDOWS\ServiceProfiles\LocalService".into(), true), ("S-1-5-18".into(), r"C:\WINDOWS\system32\config\systemprofile".into(), true)];
            for (sid, path, special) in all {
                let mut row = row! { "SID": sid, "LocalPath": path, "Special": special, "Loaded": true, "HealthStatus": 3, "RoamingConfigured": false, "Status": 0, "LastUseTime": k.time(k.m.unix()) };
                for n in ["AppDataRoaming", "Contacts", "Desktop", "Documents", "Downloads", "Favorites", "Links", "Music", "Pictures", "SavedGames", "Searches", "StartMenu", "Videos"] {
                    row.push((n, part.clone()))
                }
                k.add(row)
            }
        }
        "Win32_LogonSession" => k.add(row! { "LogonId": LOGON, "LogonType": 2, "AuthenticationPackage": "NTLM", "StartTime": k.time(boot + 9_000_000_000) }),
        "Win32_Share" => {
            for s in netapi::SHARES {
                k.add(row! { "Caption": s.remark, "Description": s.remark, "Name": s.name, "Path": s.path, "Type": s.kind, "AllowMaximum": true, "Status": "OK" })
            }
        }
        "Win32_NTDomain" => k.add(row! { "Caption": host.as_str(), "Description": host.as_str(), "Name": format!("Domain: {host}"), "Status": "Unknown" }),
        "Win32_Desktop" => {
            let own = |n: &str| k.mine(r"Control Panel\Desktop", n);
            let row = row! {
                "Name": user, "BorderWidth": k.mine(r"Control Panel\Desktop\WindowMetrics", "BorderWidth").map_or(1, |_| 1), "CoolSwitch": Value::Null, "CursorBlinkRate": own("CursorBlinkRate"),
                "DragFullWindows": own("DragFullWindows").is_some_and(|v| v != "0"), "IconTitleFaceName": "Segoe UI", "IconTitleSize": 9, "IconTitleWrap": true, "Pattern": "(None)",
                "ScreenSaverActive": own("ScreenSaveActive").is_some_and(|v| v != "0"), "ScreenSaverTimeout": own("ScreenSaveTimeOut"), "Wallpaper": own("WallPaper").or(own("Wallpaper")), "WallpaperStretched": true, "WallpaperTiled": false,
            };
            k.add(row)
        }
        "Win32_QuickFixEngineering" => {
            for (i, (id, what, days)) in [("KB5046633", "Update", 0), ("KB5045935", "Update", 0), ("KB5047771", "Security Update", 1), ("KB5048685", "Security Update", 27), ("KB5050021", "Security Update", 58)].iter().enumerate() {
                let [y, mo, d, ..] = calendar(after(k, *days), ahead);
                k.add(row! {
                    "Caption": format!("{}support.microsoft.com/{}{}", if i < 2 { "http://" } else { "https://" }, if i < 2 { "?kbid=" } else { "help/" }, &id[2..]), "CSName": host.as_str(), "Description": *what,
                    "FixComments": "", "HotFixID": *id, "InstalledBy": r"NT AUTHORITY\SYSTEM", "InstalledOn": format!("{mo}/{d}/{y}"), "ServicePackInEffect": "",
                })
            }
        }
        "Win32_StartupCommand" => {
            for (n, line, place, user, sid) in starters(k) {
                k.add(row! { "Caption": n.as_str(), "Description": n.as_str(), "Name": n, "Command": line, "Location": place, "User": user, "UserSID": sid })
            }
        }
        "Win32_Product" => {
            let at = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
            for id in k.below(at).into_iter().filter(|n| n.starts_with('{') && n.len() == 38) {
                let key = format!(r"{at}\{id}");
                let get = |n: &str| Some(k.text(&key, n)).filter(|t| !t.is_empty());
                let row = row! {
                    "IdentifyingNumber": id, "Name": get("DisplayName"), "Caption": get("DisplayName"), "Description": get("DisplayName"), "Vendor": get("Publisher"), "Version": get("DisplayVersion"),
                    "InstallDate": get("InstallDate"), "InstallLocation": get("InstallLocation"), "InstallSource": get("InstallSource"), "InstallState": 5, "AssignmentType": 1, "Language": "1033",
                };
                k.add(row)
            }
        }
        "Win32_OptionalFeature" => {
            for (n, text, on) in FEATURES {
                k.add(row! { "Name": *n, "Caption": *text, "InstallState": if *on { 1 } else { 2 } })
            }
        }
        "Win32_WinSAT" => k.add(row! {
            "CPUScore": "9.3", "D3DScore": "9.9", "DiskScore": "9.1", "GraphicsScore": "7.4", "MemoryScore": "9.3", "WinSPRLevel": "7.4", "TimeTaken": "MostRecentAssessment", "WinSATAssessmentState": 1,
        }),
        "Win32_OSRecoveryConfiguration" => k.add(row! {
            "Name": os_name(k.w), "AutoReboot": true, "DebugFilePath": r"%SystemRoot%\MEMORY.DMP", "ExpandedDebugFilePath": r"C:\WINDOWS\MEMORY.DMP", "DebugInfoType": k.number(&format!(r"{CONTROL}\CrashControl"), "CrashDumpEnabled"),
            "KernelDumpOnly": false, "MiniDumpDirectory": r"%SystemRoot%\Minidump", "ExpandedMiniDumpDirectory": r"C:\WINDOWS\Minidump", "OverwriteExistingDebugFile": true, "SendAdminAlert": false,
            "WriteDebugInfo": true, "WriteToSystemLog": true,
        }),
        "Win32_DCOMApplication" => {
            for id in k.below(r"SOFTWARE\Classes\AppID").into_iter().filter(|n| n.starts_with('{')) {
                let name = Some(k.text(&format!(r"SOFTWARE\Classes\AppID\{id}"), "")).filter(|t| !t.is_empty());
                k.add(row! { "AppID": id, "Caption": name.clone(), "Description": name.clone(), "Name": name })
            }
        }
        "Win32_ClassicCOMClass" => {
            for id in k.below(r"SOFTWARE\Classes\CLSID").into_iter().filter(|n| n.starts_with('{')) {
                let name = Some(k.text(&format!(r"SOFTWARE\Classes\CLSID\{id}"), "")).filter(|t| !t.is_empty());
                k.add(row! { "ComponentId": id, "Caption": name.clone(), "Description": name.clone(), "Name": name })
            }
        }
        "Win32_AutochkSetting" => k.add(row! { "SettingID": os_name(k.w), "UserInputDelay": 8 }),
        "Win32_WMISetting" => {
            let at = r"C:\WINDOWS\system32\wbem";
            k.add(row! {
                "ASPScriptEnabled": Value::Null, "BuildVersion": format!("{}.1", k.text(NT, "CurrentBuild")), "DatabaseDirectory": format!(r"{at}\repository"), "InstallationDirectory": at,
                "LoggingDirectory": format!(r"{at}\Logs\"), "LoggingLevel": 1, "MaxLogFileSize": 65_536, "MofSelfInstallDirectory": format!(r"{at}\MOF"), "EnableEvents": true, "EnableStartupHeapPreallocation": false,
                "HighThresholdOnClientObjects": 20_000_000, "LowThresholdOnClientObjects": 10_000_000, "HighThresholdOnEvents": 20_000_000, "LowThresholdOnEvents": 10_000_000, "MaxWaitOnClientObjects": 60_000,
                "MaxWaitOnEvents": 2000, "BackupInterval": 30,
            })
        }
        "Win32_PowerPlan" => {
            for (id, n, text, on) in [
                ("381b4222-f694-41f0-9685-ff5bb260df2e", "Balanced", "Automatically balances performance with energy consumption on capable hardware.", true),
                ("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", "High performance", "Favors performance, but may use more energy.", false),
                ("a1841308-3541-4fab-bc81-f71556f20b4a", "Power saver", "Saves energy by reducing your computer's performance where possible.", false),
            ] {
                k.add(row! { "InstanceID": format!(r"Microsoft:PowerPlan\{{{id}}}"), "ElementName": n, "Description": text, "IsActive": on })
            }
        }
        "Win32_DeviceGuard" => k.add(row! {
            "InstanceIdentifier": "4ff40742-2649-41b8-bdd1-e80fad1cce80", "Version": "1.0", "AvailableSecurityProperties": vec![1, 2, 3, 5, 6, 7], "RequiredSecurityProperties": vec![0], "SecurityServicesConfigured": vec![0],
            "SecurityServicesRunning": vec![0], "SecurityFeaturesEnabled": vec![0], "SmmIsolationLevel": 0, "CodeIntegrityPolicyEnforcementStatus": 2, "UsermodeCodeIntegrityPolicyEnforcementStatus": 0,
            "VirtualizationBasedSecurityStatus": 0, "VirtualMachineIsolation": false, "VirtualMachineIsolationProperties": vec![0],
        }),
        "AntiVirusProduct" => {
            let [y, mo, d, h, mi, s] = calendar(boot, 0);
            let day = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(boot / DAY % 7) as usize];
            let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][mo as usize - 1];
            k.add(row! {
                "displayName": "Windows Defender", "instanceGuid": "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}", "pathToSignedProductExe": "windowsdefender://",
                "pathToSignedReportingExe": r"%ProgramFiles%\Windows Defender\MsMpeng.exe", "productState": 0x6_1100, "timestamp": format!("{day}, {d:02} {month} {y} {h:02}:{mi:02}:{s:02} GMT"),
            })
        }
        "MSFT_MpComputerStatus" => {
            let (fresh, id) = (k.time(boot.saturating_sub(5 * DAY / 24)), rpc::uuid_text(&crate::owner::guid(me.machine)).to_uppercase());
            let mut row = row! {
                "ComputerID": id, "ComputerState": 0, "AMRunningMode": "Normal", "AMEngineVersion": "1.1.24090.11", "AMProductVersion": "4.18.24090.11", "AMServiceVersion": "4.18.24090.11", "NISEngineVersion": "1.1.24090.11",
                "DefenderSignaturesOutOfDate": false, "FullScanAge": u32::MAX, "FullScanOverdue": false, "FullScanRequired": false, "QuickScanAge": 0, "QuickScanOverdue": false, "QuickScanStartTime": fresh.as_str(),
                "QuickScanEndTime": fresh.as_str(), "LastFullScanSource": 0, "LastQuickScanSource": 2, "ProductStatus": 524_288, "RealTimeScanDirection": 0, "RebootRequired": false, "SmartAppControlState": "Off",
                "TamperProtectionSource": "Signatures", "IsVirtualMachine": hardware::virtual_machine(k.m), "InitializationProgress": "ServiceStartedSuccessfully", "DeviceControlState": "Disabled",
                "DeviceControlDefaultEnforcement": "Unknown", "QuickScanSignatureVersion": "1.421.212.0", "TroubleShootingMode": "Disabled",
            };
            for n in ["AMServiceEnabled", "AntispywareEnabled", "AntivirusEnabled", "BehaviorMonitorEnabled", "IoavProtectionEnabled", "IsTamperProtected", "NISEnabled", "OnAccessProtectionEnabled", "RealTimeProtectionEnabled"] {
                row.push((n, true.into()))
            }
            for (version, age, day) in [("AntispywareSignatureVersion", "AntispywareSignatureAge", "AntispywareSignatureLastUpdated"), ("AntivirusSignatureVersion", "AntivirusSignatureAge", "AntivirusSignatureLastUpdated"), ("NISSignatureVersion", "NISSignatureAge", "NISSignatureLastUpdated")] {
                row.extend([(version, "1.421.212.0".into()), (age, 0.into()), (day, fresh.as_str().into())])
            }
            k.add(row)
        }
        "SoftwareLicensingProduct" => {
            k.add(row! {
                "ID": "4de7cb65-cdf1-4de9-8ae8-e3cce27b9f2c", "ApplicationID": "55c92734-d682-4d71-983e-d6ec3f16059f", "Name": "Windows(R), Professional edition", "Description": "Windows(R) Operating System, RETAIL channel",
                "LicenseFamily": "Professional", "LicenseStatus": 1, "LicenseStatusReason": 0x4004_0401u32, "LicenseIsAddon": false, "GenuineStatus": 0, "GracePeriodRemaining": 0, "PartialProductKey": "3V66T",
                "ProductKeyChannel": "Retail", "ProductKeyID": format!("{}-00", k.text(NT, "ProductId")), "RemainingAppReArmCount": 1000, "RemainingSkuReArmCount": 1000, "RequiredClientCount": 0,
            })
        }
        "SoftwareLicensingService" => k.add(row! {
            "Version": format!("{}.{}", version(k.w), k.number(NT, "UBR").unwrap_or(0)), "ClientMachineID": Value::Null, "IsKeyManagementServiceMachine": 0, "OA3xOriginalProductKey": "", "PolicyCacheRefreshRequired": 0,
            "RemainingWindowsReArmCount": 1001, "RequiredClientCount": u32::MAX, "KeyManagementServiceHostCaching": true, "KeyManagementServicePort": 1688, "KeyManagementServiceListeningPort": 0, "SubscriptionStatus": 0,
        }),
        _ => return false,
    }
    true
}

const FEATURES: &[(&str, &str, bool)] = &[
    ("Printing-PrintToPDFServices-Features", "Microsoft Print to PDF", true),
    ("Printing-XPSServices-Features", "Microsoft XPS Document Writer", true),
    ("Printing-Foundation-Features", "Print and Document Services", true),
    ("Printing-Foundation-InternetPrinting-Client", "Internet Printing Client", true),
    ("SearchEngine-Client-Package", "Windows Search", true),
    ("MSRDC-Infrastructure", "Remote Differential Compression API Support", true),
    ("WCF-Services45", "WCF Services", true),
    ("WCF-TCP-PortSharing45", "TCP Port Sharing", true),
    ("NetFx4-AdvSrvs", ".NET Framework 4.8 Advanced Services", true),
    ("MediaPlayback", "Media Features", true),
    ("WindowsMediaPlayer", "Windows Media Player Legacy", true),
    ("WorkFolders-Client", "Work Folders Client", true),
    ("NetFx3", ".NET Framework 3.5 (includes .NET 2.0 and 3.0)", false),
    ("SMB1Protocol", "SMB 1.0/CIFS File Sharing Support", false),
    ("TelnetClient", "Telnet Client", false),
    ("TFTP", "TFTP Client", false),
    ("Microsoft-Hyper-V-All", "Hyper-V", false),
    ("Microsoft-Hyper-V", "Hyper-V Platform", false),
    ("VirtualMachinePlatform", "Virtual Machine Platform", false),
    ("HypervisorPlatform", "Windows Hypervisor Platform", false),
    ("Containers-DisposableClientVM", "Windows Sandbox", false),
    ("Microsoft-Windows-Subsystem-Linux", "Windows Subsystem for Linux", false),
    ("IIS-WebServerRole", "Internet Information Services", false),
    ("DirectPlay", "DirectPlay", false),
    ("LegacyComponents", "Legacy Components", false),
];
