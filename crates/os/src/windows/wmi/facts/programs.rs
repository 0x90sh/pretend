//! Processes, threads, services and drivers, and their performance counters.

use super::*;
use crate::windows::info::{self, SWAP};
use crate::windows::root::{DISK_FREE, DISK_SIZE, VOLUME};
use crate::windows::services::{self, Info};
use crate::windows::{nsi, token};

struct Program {
    pid: u32,
    parent: u32,
    name: String,
    path: Option<String>,
    line: Option<String>,
    born: u64,
    session: u32,
    threads: Vec<(u32, u64, bool)>,
    handles: u32,
    memory: u64,
    /// Kernel and user time in units of 100 ns.
    ran: [u64; 2],
}

fn unix(t: u64) -> u64 {
    (t - filetime(0)) * 100
}

fn programs(k: &Maker) -> Vec<Program> {
    let mut out = vec![];
    let boss = k.w.acting(k.m).has(&token::sid(5, &[32, 544]), false);
    for x in k.w.around.list() {
        let known = !x.name.is_empty() && x.name.contains('.') && (boss || !x.system);
        let path = known.then(|| format!("C:{}", x.place(k.m)));
        let line = path.as_ref().map(|p| match x.name {
            "firefox.exe" | "OneDrive.exe" => format!("\"{p}\""),
            "explorer.exe" => r"C:\WINDOWS\Explorer.EXE".into(),
            "svchost.exe" => format!("{p} -k netsvcs -p"),
            _ => p.clone(),
        });
        let threads = (0..x.threads).map(|i| (if x.pid == 0 { 0 } else { x.pid + 8 + i * 12 }, 0, true)).collect();
        out.push(Program {
            pid: x.pid,
            parent: x.parent,
            name: if x.pid == 0 { "System Idle Process" } else { x.name }.into(),
            path,
            line,
            born: x.born(k.m),
            session: x.session(),
            threads,
            handles: x.handles,
            memory: (x.megabytes as u64) << 20,
            ran: info::times(k.m, x.pid, x.threads as u64),
        })
    }
    for p in k.w.procs.values().filter(|p| p.exit.is_none()) {
        let threads =
            k.w.tasks
                .values()
                .filter(|t| t.pid == p.pid && !t.ended)
                .map(|t| (t.tid, t.start, t.wait.is_some()))
                .collect();
        let t = k.w.process_time(k.m, p.pid);
        out.push(Program {
            pid: p.pid,
            parent: p.parent,
            name: p.name.to_string(),
            path: Some(p.path.replacen(VOLUME, "C:", 1)),
            line: Some(p.command.to_string()),
            born: filetime(p.started),
            session: k.w.session(p.pid),
            threads,
            handles: p.handles.len() as u32,
            memory: 9 << 20,
            ran: [t / 900 / 156_250 * 156_250, t / 100 / 156_250 * 156_250],
        })
    }
    out
}

fn state(s: u32) -> &'static str {
    ["Unknown", "Stopped", "Start Pending", "Stop Pending", "Running", "Continue Pending", "Pause Pending", "Paused"]
        [(s as usize).min(7) * (s < 8) as usize]
}

fn service(k: &mut Maker, i: &Info) -> Row {
    let words = k.text(&format!(r"SYSTEM\CurrentControlSet\Services\{}", i.name), "Description");
    let words = if words.starts_with('@') { k.m.said(&words) } else { Some(words) };
    let path = match i.path.strip_prefix(r"\SystemRoot\").or(i.path.strip_prefix(r"\systemroot\")) {
        Some(p) => format!(r"C:\WINDOWS\{p}"),
        None if i.path.to_lowercase().starts_with(r"system32\") => format!(r"C:\WINDOWS\{}", i.path),
        None => i.path.strip_prefix(r"\??\").unwrap_or(&i.path).to_string(),
    };
    let kind = match i.kind & 0xff {
        1 => "Kernel Driver",
        2 => "File System Driver",
        4 => "Adapter",
        8 => "Recognizer Driver",
        _ if i.alone => "Own Process",
        0x10 | 0x110 => "Own Process",
        0x20 | 0x120 => "Share Process",
        _ => "Unknown",
    };
    let live = &i.now;
    row! {
        "Caption": i.title.as_str(), "DisplayName": i.title.as_str(), "Name": i.name.as_str(), "Description": if i.driver() { Some(i.title.clone()) } else { words }, "PathName": path, "ServiceType": kind,
        "StartMode": ["Boot", "System", "Auto", "Manual", "Disabled"].get(i.start as usize).copied().unwrap_or("Unknown"), "ErrorControl": ["Ignore", "Normal", "Severe", "Critical"].get(i.error as usize).copied().unwrap_or("Unknown"),
        "State": state(live.state), "Status": if live.exit == 0 || live.exit == 1077 { "OK" } else { "Degraded" }, "Started": i.runs(), "AcceptStop": live.takes & 1 != 0, "AcceptPause": live.takes & 2 != 0,
        "StartName": i.account.as_str(), "ExitCode": live.exit, "ServiceSpecificExitCode": live.own_exit, "TagId": i.tag, "DesktopInteract": i.kind & 0x100 != 0,
    }
}

pub fn all(k: &mut Maker) -> bool {
    let name = &*k.class.name.clone();
    match name {
        "Win32_Process" => {
            let version = system::version(k.w);
            for p in programs(k) {
                let (kb, handle, known) = (p.memory / 1024, p.pid.to_string(), p.pid > 4 && p.path.is_some());
                let row = row! {
                    "*": p.name, "Handle": handle, "ProcessId": p.pid, "ParentProcessId": p.parent, "ExecutablePath": p.path, "CommandLine": p.line, "CreationDate": k.time(unix(p.born)), "SessionId": p.session,
                    "ThreadCount": p.threads.len(), "HandleCount": p.handles, "Priority": if p.pid == 0 { 0 } else { 8 }, "KernelModeTime": p.ran[0], "UserModeTime": p.ran[1], "WindowsVersion": version.as_str(),
                    "WorkingSetSize": p.memory, "PeakWorkingSetSize": kb * 12 / 10, "PageFileUsage": kb * 7 / 10, "PeakPageFileUsage": kb * 8 / 10, "PrivatePageCount": p.memory * 7 / 10, "PageFaults": p.memory / 2048,
                    "VirtualSize": p.memory * 38 + (2 << 40), "PeakVirtualSize": p.memory * 40 + (2 << 40), "QuotaPagedPoolUsage": 166, "QuotaPeakPagedPoolUsage": 175, "QuotaNonPagedPoolUsage": 20,
                    "QuotaPeakNonPagedPoolUsage": 23, "MinimumWorkingSetSize": known.then_some(200), "MaximumWorkingSetSize": known.then_some(1380),
                    "ReadOperationCount": p.memory >> 16, "ReadTransferCount": p.memory / 3, "WriteOperationCount": p.memory >> 19, "WriteTransferCount": p.memory >> 5, "OtherOperationCount": p.memory >> 14,
                    "OtherTransferCount": p.memory >> 8,
                };
                k.add(row)
            }
        }
        "Win32_Thread" => {
            let now = filetime(k.m.unix());
            for p in programs(k) {
                for (tid, start, waits) in &p.threads {
                    k.add(row! {
                        "Handle": tid.to_string(), "ProcessHandle": p.pid.to_string(), "ProcessCreationClassName": "Win32_Process", "Priority": if p.pid == 0 { 0 } else { 8 }, "PriorityBase": if p.pid == 0 { 0 } else { 8 },
                        "StartAddress": *start as u32, "ThreadState": if *waits { 5 } else { 2 }, "ThreadWaitReason": if *waits { 6 } else { 0 }, "KernelModeTime": p.ran[0] / 70_000, "UserModeTime": p.ran[1] / 70_000,
                        "ElapsedTime": (now - p.born) / 10_000,
                    })
                }
            }
        }
        "Win32_Service" => {
            for i in services::all(k.w).into_iter().filter(|i| !i.driver() && i.kind & 0xc0 != 0x40) {
                let late = k.number(&format!(r"SYSTEM\CurrentControlSet\Services\{}", i.name), "DelayedAutostart") == Some(1);
                let mut row = service(k, &i);
                row.extend(row! { "ProcessId": i.now.pid, "CheckPoint": i.now.step, "WaitHint": i.now.wait, "DelayedAutoStart": late });
                k.add(row)
            }
        }
        "Win32_SystemDriver" => {
            for i in services::all(k.w).into_iter().filter(|i| i.driver()) {
                let row = service(k, &i);
                k.add(row)
            }
        }
        "Win32_LoadOrderGroup" => {
            for (i, n) in k.texts(r"SYSTEM\CurrentControlSet\Control\ServiceGroupOrder", "List").iter().enumerate() {
                k.add(row! { "*": n.as_str(), "GroupOrder": i + 1, "DriverEnabled": true, "Status": "OK" })
            }
        }
        "Win32_PerfFormattedData_PerfOS_Processor" => {
            for i in 0..=k.m.cpu.profile.cores {
                let name = if i == k.m.cpu.profile.cores { "_Total".to_string() } else { i.to_string() };
                k.add(row! {
                    "Name": name, "PercentIdleTime": 93, "PercentProcessorTime": 6, "PercentUserTime": 4, "PercentPrivilegedTime": 2, "PercentC1Time": 90, "PercentC2Time": 0, "PercentC3Time": 0, "PercentDPCTime": 0,
                    "PercentInterruptTime": 0, "InterruptsPersec": 1204, "DPCRate": 0, "DPCsQueuedPersec": 96, "C1TransitionsPersec": 1822, "C2TransitionsPersec": 0, "C3TransitionsPersec": 0,
                })
            }
        }
        "Win32_PerfFormattedData_PerfOS_System" => {
            let all = programs(k);
            k.add(row! {
                "Processes": all.len(), "Threads": all.iter().map(|p| p.threads.len()).sum::<usize>(), "SystemUpTime": k.m.now() / 1_000_000_000, "ContextSwitchesPersec": 9124, "SystemCallsPersec": 48_210,
                "ProcessorQueueLength": 0, "FileReadOperationsPersec": 120, "FileWriteOperationsPersec": 74, "FileReadBytesPersec": 184_320, "FileWriteBytesPersec": 61_440, "FileControlOperationsPersec": 410,
                "FileControlBytesPersec": 12_288, "FileDataOperationsPersec": 194, "ExceptionDispatchesPersec": 0, "FloatingEmulationsPersec": 0, "AlignmentFixupsPersec": 0, "PercentRegistryQuotaInUse": 3,
            })
        }
        "Win32_PerfFormattedData_PerfOS_Memory" => {
            let pages = info::pages(k.m);
            let limit = (pages + SWAP as u64) * 4096;
            let (free, used) = (pages / 2 * 4096, (1_821_300 * 4096u64).min(limit / 4 * 3));
            k.add(row! {
                "AvailableBytes": free, "AvailableKBytes": free >> 10, "AvailableMBytes": free >> 20, "CommittedBytes": used, "CommitLimit": limit, "PercentCommittedBytesInUse": used * 100 / limit,
                "CacheBytes": 214_106_112, "CacheBytesPeak": 611_336_192, "PoolPagedBytes": 534_208_512, "PoolNonpagedBytes": 336_490_496, "PoolPagedAllocs": 612_004, "PoolNonpagedAllocs": 380_120, "PagesPersec": 0,
                "PageFaultsPersec": 2104, "PageReadsPersec": 0, "PageWritesPersec": 0, "PagesInputPersec": 0, "PagesOutputPersec": 0, "CacheFaultsPersec": 120, "DemandZeroFaultsPersec": 1022,
                "FreeSystemPageTableEntries": 12_300_214,
            })
        }
        "Win32_PerfFormattedData_PerfProc_Process" => {
            let now = filetime(k.m.unix());
            let mut seen = BTreeMap::<String, u32>::new();
            for p in programs(k) {
                let stem = if p.pid == 0 { "Idle" } else { p.name.trim_end_matches(".exe") }.to_string();
                let n = seen.entry(stem.clone()).or_default();
                let name = if *n == 0 { stem } else { format!("{stem}#{n}") };
                *n += 1;
                k.add(row! {
                    "Name": name, "IDProcess": p.pid, "CreatingProcessID": p.parent, "ThreadCount": p.threads.len(), "HandleCount": p.handles, "ElapsedTime": (now - p.born) / 10_000_000, "PriorityBase": if p.pid == 0 { 0 } else { 8 },
                    "WorkingSet": p.memory, "WorkingSetPeak": p.memory * 12 / 10, "WorkingSetPrivate": p.memory / 2, "PrivateBytes": p.memory * 7 / 10, "PageFileBytes": p.memory * 7 / 10, "PageFileBytesPeak": p.memory * 8 / 10,
                    "VirtualBytes": p.memory * 38 + (2 << 40), "VirtualBytesPeak": p.memory * 40 + (2 << 40), "PoolPagedBytes": 170_000, "PoolNonpagedBytes": 21_000, "PercentProcessorTime": 0, "PercentUserTime": 0,
                    "PercentPrivilegedTime": 0, "PageFaultsPersec": 0, "IODataBytesPersec": 0, "IODataOperationsPersec": 0, "IOOtherBytesPersec": 0, "IOOtherOperationsPersec": 0, "IOReadBytesPersec": 0,
                    "IOReadOperationsPersec": 0, "IOWriteBytesPersec": 0, "IOWriteOperationsPersec": 0,
                })
            }
        }
        "Win32_PerfFormattedData_PerfDisk_LogicalDisk" => {
            for name in ["C:", "_Total"] {
                k.add(row! {
                    "Name": name, "FreeMegabytes": DISK_FREE >> 20, "PercentFreeSpace": DISK_FREE * 100 / DISK_SIZE, "PercentIdleTime": 99, "PercentDiskTime": 0, "PercentDiskReadTime": 0, "PercentDiskWriteTime": 0,
                    "CurrentDiskQueueLength": 0, "AvgDiskQueueLength": 0, "AvgDiskReadQueueLength": 0, "AvgDiskWriteQueueLength": 0, "DiskBytesPersec": 0, "DiskReadBytesPersec": 0, "DiskWriteBytesPersec": 0,
                    "DiskReadsPersec": 0, "DiskWritesPersec": 0, "DiskTransfersPersec": 0, "AvgDiskBytesPerRead": 0, "AvgDiskBytesPerWrite": 0, "AvgDiskBytesPerTransfer": 0, "AvgDisksecPerRead": 0,
                    "AvgDisksecPerWrite": 0, "AvgDisksecPerTransfer": 0, "SplitIOPerSec": 0,
                })
            }
        }
        "Win32_PerfFormattedData_Tcpip_NetworkInterface" => k.add(row! {
            "Name": nsi::ETHERNET.text.replace('(', "[").replace(')', "]"), "CurrentBandwidth": nsi::ETHERNET.speed, "BytesReceivedPersec": 0, "BytesSentPersec": 0, "BytesTotalPersec": 0, "PacketsPersec": 0,
            "PacketsReceivedPersec": 0, "PacketsSentPersec": 0, "OutputQueueLength": 0, "OffloadedConnections": 0, "PacketsOutboundDiscarded": 0, "PacketsOutboundErrors": 0, "PacketsReceivedDiscarded": 0,
            "PacketsReceivedErrors": 0, "PacketsReceivedUnknown": 0, "PacketsReceivedUnicastPersec": 0, "PacketsReceivedNonUnicastPersec": 0, "PacketsSentUnicastPersec": 0, "PacketsSentNonUnicastPersec": 0,
            "TCPActiveRSCConnections": 0, "TCPRSCAveragePacketSize": 0, "TCPRSCCoalescedPacketsPersec": 0, "TCPRSCExceptionsPersec": 0,
        }),
        _ => return false,
    }
    true
}
