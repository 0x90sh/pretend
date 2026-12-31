//! Plug and play devices, and the classes that describe some of them in more detail.

use super::*;
use crate::windows::devices::{self, Device};
use crate::windows::user::{HEIGHT, WIDTH};

pub fn shown(s: &str) -> String {
    let mut parts: Vec<&str> = s.split(';').collect();
    let mut last = parts.pop().unwrap_or("").to_string();
    if let (Some(text), Some(n)) = (parts.last(), last.strip_prefix('(').and_then(|l| l.strip_suffix(')'))) {
        if text.contains("%1") {
            let mut t = text.to_string();
            for (i, v) in n.split(',').enumerate() {
                t = t.replace(&format!("%{}", i + 1), v)
            }
            last = t
        }
    }
    last
}

fn said(x: &Device) -> (String, String, String) {
    let desc = shown(&x.desc);
    (if x.name.is_empty() { desc.clone() } else { x.name.clone() }, desc, shown(&x.maker))
}

fn driver(k: &Maker, x: &Device, name: &str) -> String {
    k.w.reg.text(&format!(r"{}\{}", devices::CLASSES, x.driver), name).unwrap_or_default()
}

fn day(s: &str, rest: &str) -> String {
    let p: Vec<u32> = s.split('-').filter_map(|p| p.parse().ok()).collect();
    if let [m, d, y] = p[..] {
        format!("{y:04}{m:02}{d:02}{rest}")
    } else {
        String::new()
    }
}

fn usual(x: &Device) -> Row {
    let (name, desc, _) = said(x);
    row! {
        "Caption": name.as_str(), "Name": name.as_str(), "Description": desc, "DeviceID": x.id.as_str(), "PNPDeviceID": x.id.as_str(),
        "ConfigManagerErrorCode": 0, "ConfigManagerUserConfig": false, "Status": "OK",
    }
}

fn with(mut a: Row, b: Row) -> Row {
    a.extend(b);
    a
}

pub fn list(k: &Maker) -> Vec<Device> {
    devices::list(&k.m.sys.world.me, &k.m.cpu.profile).into_iter().skip(1).collect()
}

pub fn of_class(k: &Maker, class: &str) -> Vec<Device> {
    list(k).into_iter().filter(|x| x.class == class).collect()
}

fn class_id(x: &Device) -> Option<&str> {
    x.driver.split('\\').next().filter(|c| !c.is_empty())
}

fn printer(k: &Maker) -> Option<(String, String)> {
    let line = k.mine(r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Device")?;
    let mut parts = line.split(',');
    Some((parts.next()?.to_string(), if line.contains("PDF") { "PORTPROMPT:" } else { parts.nth(1)? }.to_string()))
}

fn screens(k: &Maker) -> Vec<(Device, Vec<u8>)> {
    let edid = |x: Device| {
        let key = k.w.reg.find(&format!(r"{}\{}\Device Parameters", devices::ENUM, x.id))?;
        let b = k.w.reg.value(key, "EDID")?.data.clone();
        (b.len() >= 128).then(|| (x, b.to_vec()))
    };
    of_class(k, "Monitor").into_iter().filter_map(edid).collect()
}

fn screen_text(b: &[u8], kind: u8) -> String {
    let part = (54..126).step_by(18).find(|i| b[*i..*i + 4] == [0, 0, 0, kind]);
    part.map_or(String::new(), |i| {
        b[i + 5..i + 18].iter().map(|c| *c as char).collect::<String>().trim_end().to_string()
    })
}

pub fn all(k: &mut Maker) -> bool {
    let name = &*k.class.name.clone();
    match name {
        "Win32_CDROMDrive"
        | "Win32_FloppyDrive"
        | "Win32_TapeDrive"
        | "Win32_Battery"
        | "Win32_PortableBattery"
        | "Win32_1394Controller"
        | "Win32_ParallelPort"
        | "Win32_SerialPort"
        | "Win32_POTSModem"
        | "Win32_InfraredDevice"
        | "Win32_PCMCIAController"
        | "Win32_DMAChannel"
        | "Win32_SerialPortConfiguration"
        | "Win32_PrintJob"
        | "Win32_TCPIPPrinterPort" => {}
        "Win32_PnPEntity" => {
            for x in list(k) {
                let some = |l: &Vec<String>| if l.is_empty() { Value::Null } else { l.clone().into() };
                let maker = said(&x).2;
                let more = row! {
                    "ClassGuid": class_id(&x), "CompatibleID": some(&x.compatible), "HardwareID": some(&x.hardware), "Manufacturer": maker,
                    "PNPClass": Some(x.class.as_str()).filter(|c| !c.is_empty()), "Present": true, "Service": Some(x.service.as_str()).filter(|s| !s.is_empty() && !s.starts_with('\\')),
                };
                k.add(with(usual(&x), more))
            }
        }
        "Win32_PnPSignedDriver" => {
            for x in list(k).iter().filter(|x| !x.driver.is_empty()) {
                let (name, desc, maker) = said(x);
                let who = driver(k, x, "ProviderName");
                let row = row! {
                    "ClassGuid": class_id(x), "CompatID": x.compatible.first().cloned(), "HardWareID": x.hardware.first().cloned(), "Description": desc.as_str(),
                    "DeviceClass": x.class.to_uppercase(), "DeviceID": x.id.as_str(), "DeviceName": desc.as_str(), "FriendlyName": Some(name).filter(|n| *n != desc),
                    "DriverDate": day(&driver(k, x, "DriverDate"), "000000.******+***"), "DriverVersion": driver(k, x, "DriverVersion"), "DriverProviderName": who.as_str(),
                    "InfName": driver(k, x, "InfPath"), "IsSigned": true, "Signer": if who == "Microsoft" { "Microsoft Windows" } else { "Microsoft Windows Hardware Compatibility Publisher" },
                    "Location": Some(shown(&x.location)).filter(|l| !l.is_empty()), "Manufacturer": maker, "PDO": x.object.as_str(),
                    "CreationClassName": Value::Null, "SystemCreationClassName": Value::Null, "SystemName": Value::Null,
                };
                k.add(row)
            }
        }
        "Win32_VideoController" => {
            for (i, x) in of_class(k, "Display").iter().enumerate() {
                let maker = said(x).2;
                let memory =
                    k.w.reg
                        .find(&format!(r"{}\{}", devices::CLASSES, x.driver))
                        .and_then(|d| k.w.reg.value(d, "HardwareInformation.MemorySize"));
                let memory = memory.and_then(|v| Some(u32::from_le_bytes(v.data.get(..4)?.try_into().ok()?)));
                let more = row! {
                    "DeviceID": format!("VideoController{}", i + 1), "AdapterCompatibility": maker, "AdapterDACType": driver(k, x, "HardwareInformation.DacType"), "AdapterRAM": memory,
                    "Availability": 3, "CurrentBitsPerPixel": 32, "CurrentHorizontalResolution": WIDTH, "CurrentVerticalResolution": HEIGHT, "CurrentNumberOfColors": 1u64 << 32,
                    "CurrentNumberOfColumns": 0, "CurrentNumberOfRows": 0, "CurrentRefreshRate": 60, "CurrentScanMode": 4, "MaxRefreshRate": 75, "MinRefreshRate": 50, "DitherType": 0,
                    "DriverDate": day(&driver(k, x, "DriverDate"), "000000.000000-000"), "DriverVersion": driver(k, x, "DriverVersion"), "InfFilename": driver(k, x, "InfPath"),
                    "InfSection": driver(k, x, "InfSection"), "Monochrome": false, "VideoArchitecture": 5, "VideoMemoryType": 2,
                    "VideoModeDescription": format!("{WIDTH} x {HEIGHT} x 4294967296 colors"), "VideoProcessor": driver(k, x, "HardwareInformation.ChipType"),
                };
                k.add(with(usual(x), more))
            }
        }
        "Win32_DisplayConfiguration" => {
            for x in of_class(k, "Display") {
                let name = said(&x).0;
                k.add(row! {
                    "Caption": name.as_str(), "Description": name.as_str(), "DeviceName": name.as_str(), "SettingID": name.as_str(), "BitsPerPel": 32, "DisplayFlags": 0, "DisplayFrequency": 60,
                    "LogPixels": 96, "PelsWidth": WIDTH, "PelsHeight": HEIGHT, "SpecificationVersion": 1025, "DriverVersion": Value::Null,
                })
            }
        }
        "Win32_DisplayControllerConfiguration" => {
            for x in of_class(k, "Display") {
                let name = said(&x).0;
                k.add(row! {
                    "*": name.as_str(), "SettingID": name, "BitsPerPixel": 32, "ColorPlanes": 1, "DeviceEntriesInAColorTable": u32::MAX, "DeviceSpecificPens": u32::MAX, "HorizontalResolution": WIDTH,
                    "VerticalResolution": HEIGHT, "RefreshRate": 60, "VideoMode": format!("{WIDTH} by {HEIGHT} pixels, True Color, 60 Hertz"),
                })
            }
        }
        "CIM_VideoControllerResolution" => {
            for (x, y) in [(640, 480), (800, 600), (1024, 768), (1280, 720), (1280, 1024), (1600, 900), (WIDTH, HEIGHT)]
            {
                let name = format!("{x} x {y} x 4294967296 colors @ 60 Hertz");
                k.add(row! {
                    "Caption": name.as_str(), "Description": name.as_str(), "SettingID": name.as_str(), "HorizontalResolution": x, "VerticalResolution": y, "NumberOfColors": 1u64 << 32, "RefreshRate": 60,
                    "ScanMode": 4,
                })
            }
        }
        "Win32_DesktopMonitor" => {
            for (i, x) in of_class(k, "Monitor").iter().enumerate() {
                let (_, desc, maker) = said(x);
                let more = row! {
                    "*": desc.as_str(), "DeviceID": format!("DesktopMonitor{}", i + 1), "MonitorType": desc.as_str(), "MonitorManufacturer": maker, "Availability": 8, "PixelsPerXLogicalInch": 96,
                    "PixelsPerYLogicalInch": 96,
                };
                k.add(with(usual(x), more))
            }
        }
        "WmiMonitorID" => {
            for (x, b) in screens(k) {
                let wide = |t: &str, n: usize| {
                    t.chars().map(|c| c as u32).chain(std::iter::repeat(0)).take(n).collect::<Vec<u32>>()
                };
                let id = (b[8] as u32) << 8 | b[9] as u32;
                let maker: String = [10, 5, 0].iter().map(|s| (64 + (id >> s & 31) as u8) as char).collect();
                let name = screen_text(&b, 0xfc);
                k.add(row! {
                    "Active": true, "InstanceName": format!("{}_0", x.id), "ManufacturerName": wide(&maker, 16), "ProductCodeID": wide(&format!("{:02X}{:02X}", b[11], b[10]), 16),
                    "SerialNumberID": wide(&screen_text(&b, 0xff), 16), "UserFriendlyName": wide(&name, 13), "UserFriendlyNameLength": 13, "WeekOfManufacture": b[16],
                    "YearOfManufacture": 1990 + b[17] as u32,
                })
            }
        }
        "WmiMonitorBasicDisplayParams" => {
            for (x, b) in screens(k) {
                k.add(row! {
                    "Active": true, "InstanceName": format!("{}_0", x.id), "VideoInputType": b[20] >> 7, "MaxHorizontalImageSize": b[21], "MaxVerticalImageSize": b[22],
                    "DisplayTransferCharacteristic": b[23],
                })
            }
        }
        // 5 is HDMI
        "WmiMonitorConnectionParams" => {
            for (x, _) in screens(k) {
                k.add(row! { "Active": true, "InstanceName": format!("{}_0", x.id), "VideoOutputTechnology": 5 })
            }
        }
        "Win32_Keyboard" => {
            let layout = k.mine(r"Keyboard Layout\Preload", "1").unwrap_or("00000409".into());
            for x in of_class(k, "Keyboard") {
                let more = row! {
                    "Caption": "Enhanced (101- or 102-key)", "Name": "Enhanced (101- or 102-key)", "Layout": layout.as_str(), "NumberOfFunctionKeys": 12, "PowerManagementSupported": false,
                };
                k.add(with(usual(&x), more))
            }
        }
        "Win32_PointingDevice" => {
            for x in of_class(k, "Mouse") {
                let section = format!("{}{}", driver(k, &x, "InfSection"), driver(k, &x, "InfSectionExt"));
                let more = row! {
                    "DeviceInterface": 162, "HardwareType": said(&x).1, "InfFileName": driver(k, &x, "InfPath"), "InfSection": section, "Manufacturer": said(&x).2, "NumberOfButtons": 0,
                    "PointingType": 2, "PowerManagementSupported": false,
                };
                k.add(with(usual(&x), more))
            }
        }
        "Win32_USBController" => {
            for x in of_class(k, "USB").iter().filter(|x| x.bus() == "PCI") {
                k.add(with(usual(x), row! { "Manufacturer": said(x).2, "ProtocolSupported": 16 }))
            }
        }
        "Win32_USBHub" => {
            for x in of_class(k, "USB").iter().filter(|x| x.bus() == "USB") {
                k.add(usual(x))
            }
        }
        "Win32_IDEController" => {
            for x in of_class(k, "HDC") {
                k.add(with(usual(&x), row! { "Manufacturer": said(&x).2, "ProtocolSupported": 37 }))
            }
        }
        "Win32_SCSIController" => {
            for x in of_class(k, "SCSIAdapter") {
                k.add(with(usual(&x), row! { "Manufacturer": said(&x).2, "DriverName": x.service.as_str(), "ProtocolSupported": 2, "Availability": 3, "StatusInfo": 3 }))
            }
        }
        "Win32_SoundDevice" => {
            for x in of_class(k, "MEDIA") {
                let (name, _, maker) = said(&x);
                k.add(with(usual(&x), row! { "Manufacturer": maker, "ProductName": name, "PowerManagementSupported": false, "StatusInfo": 3 }))
            }
        }
        "Win32_Printer" => {
            let Some((name, port)) = printer(k) else { return true };
            k.add(row! {
                "Caption": name.as_str(), "Name": name.as_str(), "DeviceID": name.as_str(), "DriverName": name, "PortName": port, "Attributes": 580, "Default": true, "Local": true, "Network": false, "Shared": false,
                "Published": false, "Hidden": false, "Queued": false, "Direct": false, "RawOnly": false, "WorkOffline": false, "SpoolEnabled": true, "KeepPrintedJobs": false, "DoCompleteFirst": true,
                "EnableBIDI": false, "EnableDevQueryPrint": false, "Capabilities": vec![4, 2], "CapabilityDescriptions": vec!["Copies", "Color"], "HorizontalResolution": 600, "VerticalResolution": 600,
                "PrintProcessor": "winprint", "PrintJobDataType": "RAW", "Priority": 1, "DefaultPriority": 0, "PrinterState": 0, "PrinterStatus": 3, "ExtendedPrinterStatus": 2, "DetectedErrorState": 0,
                "ExtendedDetectedErrorState": 0, "AveragePagesPerMinute": 0, "JobCountSinceLastReset": 0, "LanguagesSupported": vec![48], "PaperSizesSupported": vec![7, 1, 8, 1, 21, 22],
                "PrinterPaperNames": vec!["Letter", "Tabloid", "Legal", "Statement", "A3", "A4"], "Status": "Unknown",
            })
        }
        "Win32_PrinterDriver" => {
            if let Some((name, _)) = printer(k) {
                k.add(row! { "Name": format!("{name},4,Windows x64"), "SupportedPlatform": "Windows x64", "Version": 4, "SystemName": Value::Null })
            }
        }
        "Win32_PrinterConfiguration" => {
            if let Some((name, _)) = printer(k) {
                k.add(row! {
                    "Caption": name.as_str(), "Description": name.as_str(), "Name": name.as_str(), "DeviceName": name.as_str(), "SettingID": name, "Color": 2, "Copies": 1, "Orientation": 1, "PaperSize": "Letter",
                    "HorizontalResolution": 600, "VerticalResolution": 600, "Scale": 100, "DriverVersion": 1539, "SpecificationVersion": 1025,
                })
            }
        }
        "Win32_Bus" => {
            let mut buses: Vec<u32> = list(k)
                .iter()
                .filter(|x| x.bus() == "PCI")
                .filter_map(|x| x.location.rsplit('(').next()?.split(',').next()?.parse().ok())
                .collect();
            buses.sort();
            buses.dedup();
            let all = buses.into_iter().map(|n| ("PCI", 5, n)).chain([("ACPI", 17, 0), ("ISA", 1, 0), ("USB", 15, 0)]);
            for (what, kind, n) in all {
                k.add(row! { "*": "Bus", "DeviceID": format!("{what}_BUS_{n}"), "BusNum": n, "BusType": kind })
            }
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn texts() {
        assert_eq!(shown("@cpu.inf,%x%;Intel Processor"), "Intel Processor");
        assert_eq!(shown("@cpu.inf,%x%;(Standard system devices)"), "(Standard system devices)");
        assert_eq!(
            shown(r"@System32\drivers\pci.sys,#65536;PCI bus %1, device %2, function %3;(0,31,3)"),
            "PCI bus 0, device 31, function 3"
        );
        assert_eq!(day("6-21-2006", "000000"), "20060621000000");
    }
}
