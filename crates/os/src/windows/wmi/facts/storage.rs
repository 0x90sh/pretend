//! The disk, its partitions and volumes.

use super::*;
use crate::owner;
use crate::windows::disk::{LENGTH, PARTS, PRODUCT, REVISION};
use crate::windows::root::{DISK_FREE, DISK_SIZE};

pub const DRIVE: &str = r"\\.\PHYSICALDRIVE0";
/// WMI reports the size of a disk in whole cylinders.
const CYLINDER: u64 = 255 * 63 * 512;
const BOOT_FREE: u64 = 71 << 20;

pub fn parts() -> impl Iterator<Item = (usize, String, &'static str, u64, u64)> {
    let kinds = [(0, "GPT: System"), (2, "GPT: Basic Data")];
    kinds
        .into_iter()
        .enumerate()
        .map(|(n, (i, kind))| (i, format!("Disk #0, Partition #{n}"), kind, PARTS[i].1, PARTS[i].2))
}

fn id(m: &Machine, part: usize) -> String {
    let mut b = owner::guid(m.sys.world.me.disk);
    b[0] = b[0].wrapping_add(part as u8);
    rpc::uuid_text(&b)
}

fn volume(m: &Machine, part: usize) -> String {
    if part == 2 {
        format!(r"\\?\{}\", crate::windows::root::VOLUME_ID)
    } else {
        format!(r"\\?\Volume{{{}}}\", id(m, part + 1))
    }
}

fn object(m: &Machine, kind: &str, what: &str) -> String {
    let sub = "{6d9b0c52-3f1e-11f0-91a4-806e6f6e6963}";
    format!(
        "{{1}}\\\\{}\\root/Microsoft/Windows/Storage/Providers_v2\\WSP_{kind}.ObjectId=\"{sub}:{what}\"",
        m.sys.world.host
    )
}

pub fn all(k: &mut Maker) -> bool {
    let name = &*k.class.name.clone();
    let serial = k.m.sys.world.me.disk_serial.clone();
    let disk = plug::of_class(k, "DiskDrive").into_iter().next().unwrap_or_default();
    let path = format!(r"\\?\{}#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}", disk.id.to_lowercase().replace('\\', "#"));
    let place = "PCI Slot 1 : Bus 1 : Device 0 : Function 0 : Adapter 1";
    let cylinders = LENGTH / CYLINDER;
    match name {
        "Win32_MappedLogicalDisk" | "Win32_DiskQuota" | "Win32_QuotaSetting" | "Win32_VolumeQuota" | "Win32_VolumeQuotaSetting" | "Win32_VolumeUserQuota" | "MSFT_StoragePool" => {}
        "Win32_DiskDrive" => k.add(row! {
            "Caption": PRODUCT, "Model": PRODUCT, "Name": DRIVE, "DeviceID": DRIVE, "Description": "Disk drive", "Index": 0, "InterfaceType": "SCSI", "Manufacturer": "(Standard disk drives)",
            "BytesPerSector": 512, "Capabilities": vec![3, 4], "CapabilityDescriptions": vec!["Random Access", "Supports Writing"], "ConfigManagerErrorCode": 0, "ConfigManagerUserConfig": false,
            "FirmwareRevision": REVISION, "MediaLoaded": true, "MediaType": "Fixed hard disk media", "Partitions": parts().count(), "PNPDeviceID": disk.id, "SerialNumber": serial,
            "SCSIBus": 0, "SCSILogicalUnit": 0, "SCSIPort": 0, "SCSITargetId": 0, "SectorsPerTrack": 63, "TotalHeads": 255, "TracksPerCylinder": 255, "Status": "OK",
            "Size": cylinders * CYLINDER, "TotalCylinders": cylinders, "TotalTracks": cylinders * 255, "TotalSectors": cylinders * 255 * 63,
        }),
        "Win32_PhysicalMedia" => k.add(row! { "Tag": DRIVE, "SerialNumber": serial, "CreationClassName": Value::Null }),
        "Win32_DiskPartition" => {
            for (i, (_, name, kind, start, len)) in parts().enumerate() {
                k.add(row! {
                    "Caption": name.as_str(), "Name": name.as_str(), "DeviceID": name, "Description": kind, "Type": kind, "Index": i, "DiskIndex": 0, "BlockSize": 512, "NumberOfBlocks": len / 512,
                    "Size": len, "StartingOffset": start, "Bootable": i == 0, "BootPartition": i == 0, "PrimaryPartition": true,
                })
            }
        }
        "Win32_LogicalDisk" => k.add(row! {
            "Caption": "C:", "Name": "C:", "DeviceID": "C:", "Description": "Local Fixed Disk", "Access": 0, "DriveType": 3, "MediaType": 12, "FileSystem": "NTFS", "Size": DISK_SIZE,
            "FreeSpace": DISK_FREE, "MaximumComponentLength": 255, "Compressed": false, "SupportsDiskQuotas": false, "SupportsFileBasedCompression": true, "VolumeName": "",
            "VolumeSerialNumber": format!("{:08X}", k.m.sys.world.me.volume),
        }),
        "Win32_Volume" => {
            for part in [2, 0] {
                let (main, name) = (part == 2, volume(k.m, part));
                let shown = if main { r"C:\".to_string() } else { name.clone() };
                k.add(row! {
                    "Caption": shown.as_str(), "Name": shown.as_str(), "DeviceID": name, "DriveLetter": main.then_some("C:"), "Label": if main { "" } else { "SYSTEM" }, "DriveType": 3,
                    "FileSystem": if main { "NTFS" } else { "FAT32" }, "Capacity": if main { DISK_SIZE } else { PARTS[0].2 }, "FreeSpace": if main { DISK_FREE } else { BOOT_FREE },
                    "BlockSize": if main { 4096 } else { 1024 }, "Automount": true, "BootVolume": main, "SystemVolume": !main, "PageFilePresent": main, "Compressed": false,
                    "IndexingEnabled": main, "MaximumFileNameLength": 255, "SerialNumber": if main { k.m.sys.world.me.volume } else { k.m.sys.world.me.volume.rotate_left(13) },
                    "SupportsDiskQuotas": main, "SupportsFileBasedCompression": main, "CreationClassName": Value::Null, "SystemCreationClassName": Value::Null,
                })
            }
        }
        "MSFT_Disk" => k.add(row! {
            "ObjectId": object(k.m, "Disk.ObjectId", &format!("DI:{path}")), "UniqueId": format!("eui.{}", serial.replace(['_', '.'], "")), "UniqueIdFormat": 8, "Path": path, "Number": 0,
            "FriendlyName": PRODUCT, "Model": PRODUCT, "SerialNumber": serial.as_str(), "FirmwareVersion": REVISION, "AdapterSerialNumber": serial.replace(['_', '.'], ""),
            "Location": place, "BusType": 17, "Size": LENGTH, "AllocatedSize": PARTS.iter().map(|p| p.2).sum::<u64>(), "LargestFreeExtent": LENGTH - PARTS[2].1 - PARTS[2].2 - (1 << 20),
            "LogicalSectorSize": 512, "PhysicalSectorSize": 512, "Guid": format!("{{{}}}", id(k.m, 0)), "PartitionStyle": 2, "NumberOfPartitions": 3, "ProvisioningType": 2, "HealthStatus": 0,
            "OperationalStatus": vec![0xd010], "OfflineReason": 0, "BootFromDisk": true, "IsBoot": true, "IsSystem": true, "IsClustered": false, "IsHighlyAvailable": false, "IsOffline": false,
            "IsReadOnly": false, "IsScaleOut": false,
        }),
        "MSFT_PhysicalDisk" => k.add(row! {
            "ObjectId": object(k.m, "PhysicalDisk", &format!("PD:{{{}}}", id(k.m, 0))), "UniqueId": format!("eui.{}", serial.replace(['_', '.'], "")), "UniqueIdFormat": 3, "DeviceId": "0",
            "FriendlyName": PRODUCT, "Model": PRODUCT, "SerialNumber": serial.as_str(), "FirmwareVersion": REVISION, "AdapterSerialNumber": serial.replace(['_', '.'], ""), "PhysicalLocation": place,
            "BusType": 17, "MediaType": 4, "Size": LENGTH, "AllocatedSize": LENGTH, "LogicalSectorSize": 512, "PhysicalSectorSize": 512, "SpindleSpeed": 0, "HealthStatus": 0,
            "OperationalStatus": vec![2], "CanPool": false, "CannotPoolReason": vec![6], "IsPartial": true, "SupportedUsages": vec![1, 2, 3, 4, 5], "Usage": 1, "VirtualDiskFootprint": 0,
        }),
        "MSFT_Partition" => {
            for (i, p) in PARTS.iter().enumerate() {
                let main = i == 2;
                let mut there = vec![volume(k.m, i)];
                if main {
                    there.insert(0, r"C:\".into())
                }
                k.add(row! {
                    "ObjectId": object(k.m, "Partition.ObjectId", &format!("PR:{{{}}}", id(k.m, i + 1))), "UniqueId": format!("{{{}}}{path}", id(k.m, i + 1)), "DiskId": path.as_str(), "DiskNumber": 0,
                    "PartitionNumber": i + 1, "DriveLetter": if main { 'C' as u32 } else { 0 }, "GptType": format!("{{{}}}", rpc::uuid_text(&p.0)), "Guid": format!("{{{}}}", id(k.m, i + 1)),
                    "AccessPaths": if i == 1 { Value::Null } else { there.into() }, "Offset": p.1, "Size": p.2, "OperationalStatus": 1, "IsActive": false, "IsBoot": main, "IsDAX": false, "IsHidden": i == 1,
                    "IsOffline": false, "IsReadOnly": false, "IsShadowCopy": false, "IsSystem": i == 0, "NoDefaultDriveLetter": !main, "TransitionState": 1,
                })
            }
        }
        "MSFT_Volume" => {
            for part in [2, 0] {
                let main = part == 2;
                k.add(row! {
                    "ObjectId": object(k.m, "Volume.ObjectId", &format!("VO:{}", volume(k.m, part))), "UniqueId": volume(k.m, part), "Path": volume(k.m, part),
                    "DriveLetter": main.then_some('C' as u32), "DriveType": 3, "FileSystem": if main { "NTFS" } else { "FAT32" }, "FileSystemLabel": if main { "" } else { "SYSTEM" },
                    "FileSystemType": if main { 14 } else { 6 }, "HealthStatus": 0, "OperationalStatus": vec![2], "Size": if main { DISK_SIZE } else { PARTS[0].2 },
                    "SizeRemaining": if main { DISK_FREE } else { BOOT_FREE }, "AllocationUnitSize": if main { 4096 } else { 1024 }, "DedupMode": 4,
                })
            }
        }
        _ => return false,
    }
    true
}
