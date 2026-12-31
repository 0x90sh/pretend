//! The mainboard and its components, read from the firmware tables as Windows does it.

use super::*;
use crate::windows::firmware;

struct Table {
    kind: u8,
    b: Vec<u8>,
    texts: Vec<String>,
}

impl Table {
    fn u8(&self, at: usize) -> Option<u32> {
        self.b.get(at).map(|b| *b as u32)
    }

    fn u16(&self, at: usize) -> Option<u32> {
        Some(self.u8(at)? | self.u8(at + 1)? << 8)
    }

    fn u32(&self, at: usize) -> Option<u32> {
        Some(self.u16(at)? | self.u16(at + 2)? << 16)
    }

    fn text(&self, at: usize) -> Option<&str> {
        let n = *self.b.get(at)? as usize;
        self.texts.get(n.checked_sub(1)?).map(|t| &**t)
    }

    fn cache(&self) -> Option<u32> {
        self.u16(9).map(|n| if n & 0x8000 != 0 { (n & 0x7fff) * 64 } else { n })
    }
}

fn tables(all: &[u8]) -> Vec<Table> {
    let (mut b, mut out) = (&all[8..], vec![]);
    while b.len() > 4 {
        let (table, rest) = b.split_at((b[1] as usize).min(b.len()));
        let end = rest.windows(2).position(|x| x == [0, 0]).unwrap_or(rest.len());
        let texts = rest[..end].split(|c| *c == 0).map(|t| t.iter().map(|c| *c as char).collect()).collect();
        out.push(Table { kind: b[0], b: table.to_vec(), texts });
        b = rest.get(end + 2..).unwrap_or(&[])
    }
    out
}

pub fn virtual_machine(m: &Machine) -> bool {
    pretend_core::model::cpuid(&m.cpu, 1, 0)[2] >> 31 != 0
}

pub fn all(k: &mut Maker) -> bool {
    let name = &*k.class.name.clone();
    let raw = firmware::smbios(k.m);
    let all = tables(&raw);
    let of = |kind: u8| all.iter().filter(move |t| t.kind == kind);
    let (Some(bios), Some(system)) = (of(0).next(), of(1).next()) else { return false };
    match name {
        "Win32_Refrigeration" | "Win32_HeatPipe" => {}
        "Win32_BIOS" => {
            let (lines, version) = (k.texts(r"HARDWARE\DESCRIPTION\System", "SystemBiosVersion"), bios.text(5));
            let day: Vec<&str> = bios.text(8).unwrap_or("").split('/').collect();
            let day = if let [m, d, y] = day[..] { format!("{y}{m}{d}000000.000000+000") } else { String::new() };
            let can = |i: u32| if i < 32 { bios.u32(0xa) } else { bios.u16(0x12) }.is_some_and(|v| v >> (i % 32) & 1 != 0);
            let first = lines.first().cloned();
            k.add(row! {
                "*": version, "SMBIOSBIOSVersion": version, "SoftwareElementID": version, "Version": first, "BIOSVersion": lines,
                "BiosCharacteristics": (0..48).filter(|i| can(*i)).collect::<Vec<u32>>(),
                "InstallableLanguages": of(13).next().and_then(|t| t.u8(4)), "CurrentLanguage": of(13).next().and_then(|t| t.text(0x15)), "ListOfLanguages": of(13).next().map(|t| t.texts.clone()),
                "Manufacturer": bios.text(4), "ReleaseDate": day, "SerialNumber": system.text(7), "PrimaryBIOS": true,
                "SystemBiosMajorVersion": bios.u8(0x14), "SystemBiosMinorVersion": bios.u8(0x15),
                "EmbeddedControllerMajorVersion": bios.u8(0x16), "EmbeddedControllerMinorVersion": bios.u8(0x17),
                "SMBIOSPresent": true, "SMBIOSMajorVersion": raw[1], "SMBIOSMinorVersion": raw[2],
                "SoftwareElementState": 3, "TargetOperatingSystem": 0, "Status": "OK",
            })
        }
        "Win32_ComputerSystemProduct" => {
            // the first three fields of the UUID are little-endian
            let id: Vec<String> = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15].iter().map(|i| format!("{:02X}", system.b[8 + i])).collect();
            let id = format!("{}-{}-{}-{}-{}", id[..4].concat(), id[4..6].concat(), id[6..8].concat(), id[8..10].concat(), id[10..].concat());
            k.add(row! {
                "Caption": "Computer System Product", "Description": "Computer System Product", "Name": system.text(5), "Vendor": system.text(4),
                "Version": system.text(6), "IdentifyingNumber": system.text(7), "UUID": id,
            })
        }
        "Win32_BaseBoard" => {
            for t in of(2) {
                k.add(row! {
                    "*": "Base Board", "Tag": "Base Board", "Manufacturer": t.text(4), "Product": t.text(5), "Version": t.text(6), "SerialNumber": t.text(7),
                    "HostingBoard": true, "HotSwappable": false, "PoweredOn": true, "Removable": false, "Replaceable": true, "RequiresDaughterBoard": false, "Status": "OK",
                    "ConfigOptions": of(12).next().map(|t| t.texts.clone()),
                })
            }
        }
        "Win32_SystemEnclosure" => {
            for (i, t) in of(3).enumerate() {
                k.add(row! {
                    "*": "System Enclosure", "Tag": format!("System Enclosure {i}"), "Manufacturer": t.text(4), "Version": t.text(6), "SerialNumber": t.text(7),
                    "SMBIOSAssetTag": t.text(8), "ChassisTypes": t.u8(5).map(|n| vec![n & 0x7f]), "LockPresent": t.u8(5).is_some_and(|n| n & 0x80 != 0), "SecurityStatus": t.u8(0xc),
                })
            }
        }
        "Win32_Processor" => processors(k, of(4).collect(), of(7).collect()),
        "Win32_CacheMemory" => {
            for (i, t) in of(7).enumerate() {
                let bits = |at: usize| (0..16).filter(|i| t.u16(at).is_some_and(|v| v >> i & 1 != 0)).collect::<Vec<u32>>();
                let how = t.u16(5).unwrap_or(0);
                k.add(row! {
                    "*": "Cache Memory", "DeviceID": format!("Cache Memory {i}"), "Purpose": t.text(4), "Level": (how & 7) + 3, "Location": how >> 5 & 3,
                    "WritePolicy": [2, 3, 4, 5][how as usize >> 8 & 3], "InstalledSize": t.cache(), "MaxCacheSize": t.cache(), "NumberOfBlocks": t.cache(), "BlockSize": 1024,
                    "SupportedSRAM": bits(0xb), "CurrentSRAM": bits(0xd), "ErrorCorrectType": t.u8(0x10), "CacheType": t.u8(0x11), "Associativity": t.u8(0x12),
                    "Availability": 3, "StatusInfo": 3, "Status": "OK",
                })
            }
        }
        "Win32_PhysicalMemory" => {
            for (i, t) in of(17).filter(|t| t.u16(0xc) != Some(0)).enumerate() {
                let size = match t.u16(0xc) {
                    Some(0x7fff) => t.u32(0x1c).unwrap_or(0) as u64,
                    n => n.unwrap_or(0) as u64,
                };
                let place = of(20).find(|x| x.u16(0xc) == t.u16(2));
                let form = match t.u8(0xe) {
                    Some(9) => 8,
                    Some(0xd) => 12,
                    n => n.unwrap_or(0),
                };
                k.add(row! {
                    "*": "Physical Memory", "Tag": format!("Physical Memory {i}"), "Capacity": size << 20, "TotalWidth": t.u16(8), "DataWidth": t.u16(0xa),
                    "FormFactor": form, "DeviceLocator": t.text(0x10), "BankLabel": t.text(0x11), "MemoryType": 0, "SMBIOSMemoryType": t.u8(0x12), "TypeDetail": t.u16(0x13),
                    "Speed": t.u16(0x15), "Manufacturer": t.text(0x17), "SerialNumber": t.text(0x18), "PartNumber": t.text(0x1a), "Attributes": t.u8(0x1b).map(|a| a & 15),
                    "ConfiguredClockSpeed": t.u16(0x20), "MinVoltage": t.u16(0x22), "MaxVoltage": t.u16(0x24), "ConfiguredVoltage": t.u16(0x26),
                    "InterleavePosition": place.and_then(|p| p.u8(0x11)), "InterleaveDataDepth": place.and_then(|p| p.u8(0x12)),
                })
            }
        }
        "Win32_PhysicalMemoryArray" => {
            for (i, t) in of(16).enumerate() {
                k.add(row! {
                    "*": "Physical Memory Array", "Tag": format!("Physical Memory Array {i}"), "Location": t.u8(4), "Use": t.u8(5), "MemoryErrorCorrection": t.u8(6),
                    "MaxCapacity": t.u32(7), "MaxCapacityEx": t.u32(7), "MemoryDevices": t.u16(0xd),
                })
            }
        }
        "Win32_MemoryArray" | "Win32_MemoryDevice" => {
            let (kind, what) = if name == "Win32_MemoryArray" { (19, "Memory Array") } else { (20, "Memory Device") };
            for (i, t) in of(kind).enumerate() {
                k.add(row! { "*": what, "DeviceID": format!("{what} {i}"), "StartingAddress": t.u32(4), "EndingAddress": t.u32(8) })
            }
        }
        "Win32_Fan" => {
            for (i, _) in of(27).enumerate() {
                k.add(row! { "*": "Cooling Device", "DeviceID": format!(r"root\cimv2 {i}"), "ActiveCooling": true, "Availability": 3, "StatusInfo": 2, "Status": "OK" })
            }
        }
        "Win32_TemperatureProbe" | "Win32_VoltageProbe" | "Win32_CurrentProbe" => {
            let kind = match name {
                "Win32_VoltageProbe" => 26,
                "Win32_TemperatureProbe" => 28,
                _ => 29,
            };
            for (i, t) in of(kind).enumerate() {
                k.add(row! {
                    "*": "Numeric Sensor", "Description": t.text(4), "DeviceID": format!(r"root\cimv2 {i}"), "Status": "OK",
                    "MaxReadable": t.u16(6), "MinReadable": t.u16(8), "Resolution": t.u16(0xa), "Tolerance": t.u16(0xc), "Accuracy": t.u16(0xe),
                })
            }
        }
        "Win32_PortConnector" => {
            for (i, t) in of(8).enumerate() {
                let plug = |at: usize| if t.u8(at) == Some(0x12) { 64 } else { 0 };
                let plugs = if plug(5) + plug(7) == 0 { vec![0] } else { vec![plug(5), plug(7)] };
                k.add(row! {
                    "*": "Port Connector", "Tag": format!("Port Connector {i}"), "InternalReferenceDesignator": t.text(4), "ExternalReferenceDesignator": t.text(6),
                    "ConnectorType": plugs, "PortType": t.u8(8),
                })
            }
        }
        "Win32_SystemSlot" => {
            for (i, t) in of(9).enumerate() {
                let (a, b) = (t.u8(0xb).unwrap_or(0), t.u8(0xc).unwrap_or(0));
                k.add(row! {
                    "*": "System Slot", "Tag": format!("System Slot {i}"), "SlotDesignation": t.text(4), "MaxDataWidth": t.u8(6), "CurrentUsage": t.u8(7), "ConnectorType": vec![0],
                    "Shared": a & 8 != 0, "PMESignal": b & 1 != 0, "SupportsHotPlug": b & 2 != 0, "VccMixedVoltageSupport": vec![2], "SegmentGroupNumber": t.u16(0xd),
                    "BusNumber": t.u8(0xf), "DeviceNumber": t.u8(0x10), "FunctionNumber": t.u8(0x10).map(|n| n & 7), "Status": "OK",
                })
            }
        }
        "Win32_OnBoardDevice" => {
            for (i, t) in of(10).enumerate() {
                k.add(row! {
                    "*": "On Board Device", "Description": t.text(5), "Tag": format!("On Board Device {i}"),
                    "DeviceType": t.u8(4).map(|n| n & 0x7f), "Enabled": t.u8(4).is_some_and(|n| n & 0x80 != 0),
                })
            }
        }
        "Win32_MotherboardDevice" => k.add(row! {
            "*": "Motherboard", "DeviceID": "Motherboard", "CreationClassName": "Win32_MotherBoardDevice", "Availability": 3, "PrimaryBusType": "PCI", "SecondaryBusType": "ISA", "Status": "OK",
        }),
        "MSSmBios_RawSMBiosTables" => k.add(row! {
            "Active": true, "InstanceName": "SMBiosData", "DmiRevision": raw[3], "Size": raw.len() - 8, "SMBiosData": raw[8..].to_vec(),
            "SmbiosMajorVersion": raw[1], "SmbiosMinorVersion": raw[2], "Used20CallingMethod": false,
        }),
        "MS_SystemInformation" => {
            let board = |at: usize| of(2).next().and_then(|t| t.text(at));
            k.add(row! {
                "Active": true, "InstanceName": r"ROOT\mssmbios\0000_0", "BIOSVendor": bios.text(4), "BIOSVersion": bios.text(5), "BIOSReleaseDate": bios.text(8),
                "BiosMajorRelease": bios.u8(0x14), "BiosMinorRelease": bios.u8(0x15), "ECFirmwareMajorRelease": bios.u8(0x16), "ECFirmwareMinorRelease": bios.u8(0x17),
                "SystemManufacturer": system.text(4), "SystemProductName": system.text(5), "SystemVersion": system.text(6), "SystemSKU": system.text(0x19), "SystemFamily": system.text(0x1a),
                "BaseBoardManufacturer": board(4), "BaseBoardProduct": board(5), "BaseBoardVersion": board(6),
            })
        }
        _ => return false,
    }
    true
}

fn processors(k: &mut Maker, list: Vec<&Table>, caches: Vec<&Table>) {
    let c = &k.m.cpu;
    let (model, vm) = (c.profile.model(), virtual_machine(k.m));
    let size = |level: usize| caches.get(level).and_then(|t| t.cache());
    let (family, _, _) = model.numbers();
    let (cores, threads) = (c.profile.cores / c.profile.threads(), c.profile.cores);
    let load = 2 + k.m.now() / 1_000_000_000 * 7 % 9;
    for (i, t) in list.iter().enumerate() {
        let what = root::processor(model);
        let clock = t.u16(0x16);
        k.add(row! {
            "Caption": what.as_str(), "Description": what.as_str(), "Name": model.brand, "DeviceID": format!("CPU{i}"), "Role": "CPU", "Manufacturer": model.vendor(),
            "Architecture": 9, "AddressWidth": 64, "DataWidth": 64, "Family": t.u16(0x28), "Level": family, "ProcessorType": 3, "Version": "",
            "ProcessorId": format!("{:08X}{:08X}", t.u32(0xc).unwrap_or(0), t.u32(8).unwrap_or(0)), "SocketDesignation": t.text(4), "UpgradeMethod": t.u8(0x19),
            "CurrentVoltage": t.u8(0x11).map(|v| v & 0x7f), "ExtClock": t.u16(0x12), "CurrentClockSpeed": clock, "MaxClockSpeed": clock,
            "L2CacheSize": size(1), "L3CacheSize": size(2), "L3CacheSpeed": 0, "LoadPercentage": load,
            "NumberOfCores": cores, "NumberOfEnabledCore": cores, "NumberOfLogicalProcessors": threads, "ThreadCount": threads,
            "SerialNumber": t.text(0x20), "AssetTag": t.text(0x21), "PartNumber": t.text(0x22), "Characteristics": t.u16(0x26),
            "VirtualizationFirmwareEnabled": !vm, "VMMonitorModeExtensions": !vm, "SecondLevelAddressTranslationExtensions": !vm,
            "Availability": 3, "CpuStatus": 1, "StatusInfo": 3, "Status": "OK", "PowerManagementSupported": false,
        })
    }
}
