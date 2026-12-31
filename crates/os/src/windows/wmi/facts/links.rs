//! Associations between WMI objects.

use super::*;
use crate::windows::{lsa, services, token};

fn place(host: &str, o: &Object) -> String {
    format!(r"\\{host}\root\cimv2:{}", o.path())
}

fn paths(k: &mut Maker, here: &str, class: &str) -> Result<Vec<String>, Why> {
    let host = k.m.sys.world.host.clone();
    let Some(c) = cim::find(here, class) else { return Ok(vec![]) };
    let list = super::all(k.w, k.m, here, &c, None)?.ok_or_else(|| not_built(class))?;
    Ok(list.iter().map(|o| place(&host, o)).collect())
}

fn each(k: &mut Maker, here: &str, sides: [(&'static str, &str); 2]) -> Result<bool, Why> {
    let [(one, a), (two, b)] = sides;
    let (a, b) = (paths(k, here, a)?, paths(k, here, b)?);
    for x in &a {
        for y in &b {
            k.add(row! { one: x.as_str(), two: y.as_str() })
        }
    }
    Ok(true)
}

fn key(host: &str, class: &str, name: &str, v: &str) -> String {
    format!(r#"\\{host}\root\cimv2:{class}.{name}="{}""#, v.replace('\\', r"\\").replace('"', "\\\""))
}

const SHOWN: &[&str] = &[
    "Win32_Keyboard",
    "Win32_PointingDevice",
    "Win32_USBController",
    "Win32_USBHub",
    "Win32_IDEController",
    "Win32_SCSIController",
    "Win32_SoundDevice",
    "Win32_NetworkAdapter",
    "Win32_VideoController",
    "Win32_DiskDrive",
    "Win32_Processor",
];

pub fn all(k: &mut Maker, here: &str) -> Result<bool, Why> {
    let name = &*k.class.name.clone();
    let host = k.m.sys.world.host.to_string();
    let up = "GroupComponent";
    let part = "PartComponent";
    let pc = "Win32_ComputerSystem";
    let path = |class: &str, name: &str, v: &str| key(&host, class, name, v);
    Ok(match name {
        "Win32_ComputerSystemProcessor" => each(k, here, [(up, pc), (part, "Win32_Processor")])?,
        "Win32_SystemPartitions" => each(k, here, [(up, pc), (part, "Win32_DiskPartition")])?,
        "Win32_SystemServices" => each(k, here, [(up, pc), (part, "Win32_Service")])?,
        "Win32_SystemSystemDriver" => each(k, here, [(up, pc), (part, "Win32_SystemDriver")])?,
        "Win32_SystemProcesses" => each(k, here, [(up, pc), (part, "Win32_Process")])?,
        "Win32_SystemUsers" => each(k, here, [(up, pc), (part, "Win32_UserAccount")])?,
        "Win32_SystemBIOS" => each(k, here, [(up, pc), (part, "Win32_BIOS")])?,
        "Win32_SystemOperatingSystem" => each(k, here, [(up, pc), (part, "Win32_OperatingSystem")])?,
        "Win32_SystemLoadOrderGroups" => each(k, here, [(up, pc), (part, "Win32_LoadOrderGroup")])?,
        "Win32_SystemNetworkConnections" => each(k, here, [(up, pc), (part, "Win32_NetworkConnection")])?,
        "Win32_SystemBootConfiguration" => each(k, here, [("Element", pc), ("Setting", "Win32_BootConfiguration")])?,
        "Win32_SystemTimeZone" => each(k, here, [("Element", pc), ("Setting", "Win32_TimeZone")])?,
        "Win32_SystemDesktop" => each(k, here, [("Element", pc), ("Setting", "Win32_Desktop")])?,
        "Win32_OperatingSystemQFE" => {
            each(k, here, [("Antecedent", "Win32_OperatingSystem"), ("Dependent", "Win32_QuickFixEngineering")])?
        }
        "Win32_OperatingSystemAutochkSetting" => {
            each(k, here, [("Element", "Win32_OperatingSystem"), ("Setting", "Win32_AutochkSetting")])?
        }
        "Win32_AssociatedProcessorMemory" => {
            each(k, here, [("Antecedent", "Win32_CacheMemory"), ("Dependent", "Win32_Processor")])?
        }
        "Win32_PhysicalMemoryLocation" => {
            each(k, here, [(up, "Win32_PhysicalMemoryArray"), (part, "Win32_PhysicalMemory")])?
        }
        "Win32_MemoryDeviceArray" => each(k, here, [(up, "Win32_MemoryArray"), (part, "Win32_MemoryDevice")])?,
        "Win32_MemoryArrayLocation" => {
            each(k, here, [("Antecedent", "Win32_PhysicalMemoryArray"), ("Dependent", "Win32_MemoryArray")])?
        }
        "Win32_MemoryDeviceLocation" => {
            let (a, b) = (paths(k, here, "Win32_PhysicalMemory")?, paths(k, here, "Win32_MemoryDevice")?);
            for (a, b) in a.into_iter().zip(b) {
                k.add(row! { "Antecedent": a, "Dependent": b })
            }
            true
        }
        "Win32_DiskDriveToDiskPartition" => {
            each(k, here, [("Antecedent", "Win32_DiskDrive"), ("Dependent", "Win32_DiskPartition")])?
        }
        "Win32_DiskDrivePhysicalMedia" => {
            each(k, here, [("Antecedent", "Win32_PhysicalMedia"), ("Dependent", "Win32_DiskDrive")])?
        }
        "Win32_DriverForDevice" => {
            each(k, here, [("Antecedent", "Win32_Printer"), ("Dependent", "Win32_PrinterDriver")])?
        }
        "Win32_PrinterSetting" => {
            each(k, here, [("Element", "Win32_Printer"), ("Setting", "Win32_PrinterConfiguration")])?
        }
        "Win32_VideoSettings" => {
            each(k, here, [("Element", "Win32_VideoController"), ("Setting", "CIM_VideoControllerResolution")])?
        }
        "Win32_ControllerHasHub" => {
            each(k, here, [("Antecedent", "Win32_USBController"), ("Dependent", "Win32_USBHub")])?
        }
        "Win32_LogicalDiskToPartition" => {
            if let Some((_, id, _, start, _)) = storage::parts().last() {
                k.add(row! {
                    "Antecedent": path("Win32_DiskPartition", "DeviceID", &id), "Dependent": path("Win32_LogicalDisk", "DeviceID", "C:"), "StartingAddress": start,
                    "EndingAddress": start + crate::windows::root::DISK_SIZE + 4095,
                })
            }
            true
        }
        "Win32_LogicalDiskRootDirectory" => {
            k.add(
                row! { up: path("Win32_LogicalDisk", "DeviceID", "C:"), part: path("Win32_Directory", "Name", r"C:\") },
            );
            true
        }
        "Win32_MountPoint" => {
            let first = paths(k, here, "Win32_Volume")?.into_iter().next();
            k.add(row! { "Directory": path("Win32_Directory", "Name", r"C:\"), "Volume": first });
            true
        }
        "Win32_NetworkAdapterSetting" => {
            let (a, b) =
                (paths(k, here, "Win32_NetworkAdapter")?, paths(k, here, "Win32_NetworkAdapterConfiguration")?);
            for (a, b) in a.into_iter().zip(b) {
                k.add(row! { "Element": a, "Setting": b })
            }
            true
        }
        "Win32_LoggedOnUser" => {
            let user = &k.m.sys.world.me.user;
            k.add(row! {
                "Antecedent": format!(r#"\\.\root\cimv2:Win32_Account.Domain="{host}",Name="{user}""#), "Dependent": format!(r#"\\.\root\cimv2:Win32_LogonSession.LogonId="{}""#, system::LOGON),
            });
            true
        }
        "Win32_SessionProcess" => {
            let c = cim::find(here, "Win32_Process").ok_or(Why::Code(no::CLASS))?;
            for p in super::all(k.w, k.m, here, &c, None)?.unwrap_or_default() {
                if p.get("SessionId").int() == Some(1) && *p.get("ExecutablePath") != Value::Null {
                    k.add(row! { "Antecedent": path("Win32_LogonSession", "LogonId", system::LOGON), "Dependent": place(&host, &p) })
                }
            }
            true
        }
        "Win32_GroupUser" => {
            for g in k.w.sam.groups.clone() {
                for s in &g.members {
                    let Some(a) = lsa::by_sid(k.w, &k.m.sys.world, s) else { continue };
                    let class = if s.1.len() > 3 { "Win32_UserAccount" } else { "Win32_SystemAccount" };
                    k.add(row! {
                        up: format!(r#"\\{host}\root\cimv2:Win32_Group.Domain="{host}",Name="{}""#, g.name), part: format!(r#"\\{host}\root\cimv2:{class}.Domain="{host}",Name="{}""#, a.name),
                    })
                }
            }
            true
        }
        "Win32_AccountSID" => {
            let me = k.m.sys.world.me.clone();
            let people =
                k.w.sam.people.iter().map(|p| ("Win32_UserAccount", p.name.clone(), token::in_own(&me, p.rid)));
            let groups =
                lsa::ready_groups().iter().map(|g| ("Win32_Group", g.1.to_string(), token::sid(5, &[32, g.0])));
            for (class, name, sid) in people.chain(groups).collect::<Vec<_>>() {
                k.add(row! { "Element": format!(r#"\\{host}\root\cimv2:{class}.Domain="{host}",Name="{name}""#), "Setting": path("Win32_SID", "SID", &sid.text()) })
            }
            true
        }
        "Win32_UserInDomain" | "Win32_GroupInDomain" => {
            return each(
                k,
                here,
                [
                    (up, "Win32_NTDomain"),
                    (part, if name == "Win32_UserInDomain" { "Win32_UserAccount" } else { "Win32_Group" }),
                ],
            )
        }
        "Win32_UserDesktop" => {
            let user = k.m.sys.world.me.user.clone();
            for d in paths(k, here, "Win32_Desktop")? {
                k.add(row! { "Element": format!(r#"\\{host}\root\cimv2:Win32_UserAccount.Domain="{host}",Name="{user}""#), "Setting": d })
            }
            true
        }
        "Win32_ShareToDirectory" => {
            for s in crate::windows::netapi::SHARES.iter().filter(|s| !s.path.is_empty()) {
                k.add(row! { "Share": path("Win32_Share", "Name", s.name), "SharedElement": path("Win32_Directory", "Name", s.path) })
            }
            true
        }
        "Win32_DependentService" => {
            let all = services::all(k.w);
            let class = |i: &services::Info| if i.driver() { "Win32_SystemDriver" } else { "Win32_Service" };
            for i in &all {
                for n in i.needs.iter().filter(|n| !n.starts_with('+')) {
                    let Some(on) = all.iter().find(|x| x.name.eq_ignore_ascii_case(n)) else { continue };
                    k.add(row! { "Antecedent": path(class(on), "Name", &on.name), "Dependent": path(class(i), "Name", &i.name) })
                }
            }
            true
        }
        "Win32_LoadOrderGroupServiceMembers" => {
            for i in services::all(k.w).iter().filter(|i| !i.group.is_empty()) {
                let class = if i.driver() { "Win32_SystemDriver" } else { "Win32_Service" };
                k.add(row! { up: path("Win32_LoadOrderGroup", "Name", &i.group), part: path(class, "Name", &i.name) })
            }
            true
        }
        "Win32_PnPDevice" => {
            for class in SHOWN {
                let c = cim::find(here, class).ok_or(Why::Code(no::CLASS))?;
                for o in super::all(k.w, k.m, here, &c, None)?.unwrap_or_default() {
                    if let Some(id) = o.get("PNPDeviceID").text() {
                        k.add(row! { "SameElement": place(&host, &o), "SystemElement": path("Win32_PnPEntity", "DeviceID", id) })
                    }
                }
            }
            true
        }
        "Win32_SystemDevices" => {
            for class in SHOWN {
                each(k, here, [(up, pc), (part, class)])?;
            }
            true
        }
        "Win32_USBControllerDevice" | "Win32_IDEControllerDevice" | "Win32_SCSIControllerDevice" => {
            let (class, kind) = match name {
                "Win32_USBControllerDevice" => ("Win32_USBController", "USB"),
                "Win32_IDEControllerDevice" => ("Win32_IDEController", "HDC"),
                _ => ("Win32_SCSIController", "SCSIAdapter"),
            };
            let all = crate::windows::devices::list(&k.m.sys.world.me, &k.m.cpu.profile);
            for (i, x) in all.iter().enumerate() {
                let mut at = x.up;
                while at != 0 && at != i {
                    if all[at].class == kind && all[at].bus() != "USB" {
                        k.add(row! { "Antecedent": path(class, "DeviceID", &all[at].id), "Dependent": path("Win32_PnPEntity", "DeviceID", &x.id) });
                        break;
                    }
                    at = all[at].up
                }
            }
            true
        }
        "Win32_DeviceBus" => {
            let list = plug::list(k);
            for x in list.iter().filter(|x| matches!(x.bus(), "PCI" | "ACPI" | "USB")) {
                let n = if x.bus() == "PCI" {
                    x.location.rsplit('(').next().and_then(|l| l.split(',').next()).unwrap_or("0")
                } else {
                    "0"
                };
                k.add(row! { "Antecedent": path("Win32_Bus", "DeviceID", &format!("{}_BUS_{n}", x.bus())), "Dependent": path("Win32_PnPEntity", "DeviceID", &x.id) })
            }
            true
        }
        "Win32_SystemDriverPNPEntity" => {
            let list = plug::list(k);
            for x in list.iter().filter(|x| !x.service.is_empty() && !x.service.starts_with('\\')) {
                k.add(row! { "Antecedent": path("Win32_PnPEntity", "DeviceID", &x.id), "Dependent": path("Win32_SystemDriver", "Name", &x.service) })
            }
            true
        }
        "Win32_SessionConnection"
        | "Win32_ConnectionShare"
        | "Win32_LogonSessionMappedDisk"
        | "Win32_PrinterShare"
        | "Win32_PrinterController"
        | "Win32_SerialPortSetting"
        | "Win32_POTSModemToSerialPort"
        | "Win32_1394ControllerDevice"
        | "Win32_ActiveRoute"
        | "Win32_DfsNodeTarget"
        | "Win32_NamedJobObjectProcess"
        | "Win32_NamedJobObjectLimit"
        | "Win32_NamedJobObjectSecLimit"
        | "Win32_NamedJobObjectStatistics"
        | "Win32_ShadowFor"
        | "Win32_ShadowOn"
        | "Win32_ShadowBy"
        | "Win32_ShadowDiffVolumeSupport"
        | "Win32_ShadowVolumeSupport"
        | "Win32_PageFileElementSetting"
        | "Win32_ComClassEmulator"
        | "Win32_ComClassAutoEmulator" => true,
        _ => return Ok(false),
    })
}
