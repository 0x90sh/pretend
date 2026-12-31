//! Event log entries from before the program starts. The machine was booted once a day and shut down
//! some hours later.

use super::*;

const DAY: u64 = 86_400;
const NOBODY: &str = "00000000-0000-0000-0000-000000000000";

struct Day<'a> {
    on: u64,
    now: u64,
    today: bool,
    all: &'a mut Vec<Record>,
}

impl Day<'_> {
    fn add(
        &mut self,
        after: u64,
        source: &str,
        id: u32,
        kind: u16,
        version: Option<u32>,
        texts: &[&str],
    ) -> &mut Record {
        let time = self.on + after * 10_000_000 + (self.all.len() as u64).wrapping_mul(0x9e37_79b9) % 9_999_999;
        let from = if source == "Microsoft-Windows-Kernel-General" {
            (4, 8)
        } else {
            (1000 + (source.len() as u32 % 9) * 212, 1100 + (after as u32 % 97) * 4)
        };
        self.all.push(Record {
            time,
            source: source.into(),
            id,
            kind,
            texts: texts.iter().map(|t| t.to_string()).collect(),
            version,
            from,
            ..Default::default()
        });
        self.all.last_mut().unwrap()
    }

    fn new(&mut self, after: u64, source: &str, id: u32, version: u32, texts: &[&str]) -> &mut Record {
        self.add(after, source, id, 4, Some(version), texts)
    }

    fn old(&mut self, after: u64, source: &str, id: u32, texts: &[&str]) -> &mut Record {
        self.add(after, source, id, 4, None, texts)
    }
}

pub fn before(m: &Machine, log: &str) -> Vec<Record> {
    let now = m.unix() / 100 + binxml::TO_1970;
    let start = now - m.now() / 100;
    let me = &m.sys.world.me;
    let mix = |i: u64| {
        (me.chance ^ i.wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_mul(0xd6e8_feb8_6659_fd93).rotate_left(23)
    };
    let mut all = vec![];
    for day in (0..24u64).rev() {
        let r = mix(day);
        let on = if day == 0 { start } else { start - (day * DAY - r % 7200) * 10_000_000 };
        let off = (2 + (r >> 20) % 9) * 3600;
        let mut d = Day { on, now, today: day == 0, all: &mut all };
        match log {
            "system" => system(m, &mut d, day, off),
            "application" => application(&mut d, day),
            "security" => security(m, &mut d, off),
            _ => {}
        }
        let (today, now) = (d.today, d.now);
        all.retain(|r| !today || r.time < now)
    }
    all.sort_by_key(|r| r.time);
    all
}

fn system(m: &Machine, d: &mut Day, day: u64, off: u64) {
    let user = token::user_sid(&m.sys.world.me);
    let system = token::sid(5, &[18]).bytes();
    let start = binxml::stamp(d.on);
    d.new(0, "Microsoft-Windows-Kernel-General", 12, 0, &["10", "0", "22631", "4317", "0", "0", &start]).who =
        system.clone();
    d.new(0, "Microsoft-Windows-Kernel-Boot", 20, 1, &["true", "true", &(40 - day).to_string(), "0"]).who =
        system.clone();
    d.new(0, "Microsoft-Windows-Kernel-Boot", 27, 1, &["0", ""]).who = system.clone();
    d.old(1, "EventLog", 0x8000_1779, &["", "10.00.", "22631", "", "Multiprocessor Free", "0"]);
    d.old(1, "EventLog", 0x8000_1775, &[]);
    d.old(2, "EventLog", 0x8000_177d, &["", "", "", "", "8", "", ""]);
    for i in 0..m.cpu.profile.cores {
        d.new(
            3,
            "Microsoft-Windows-Kernel-Processor-Power",
            55,
            1,
            &["0", &i.to_string(), "1", "1", "3600", "100", "42", "8", "4"],
        )
        .who = system.clone()
    }
    d.new(9, "Microsoft-Windows-DHCP-Client", 50036, 0, &[]).who = token::sid(5, &[19]).bytes();
    d.new(14, "Microsoft-Windows-Winlogon", 7001, 0, &["1", &user.text()]).who = system.clone();
    for (i, s) in
        ["Windows Modules Installer", "Background Intelligent Transfer Service", "Windows Update"].iter().enumerate()
    {
        let i = i as u64;
        d.new(60 + i * 131, "Service Control Manager", 0x4000_1b7c, 0, &[s, "running"]);
        d.new(900 + i * 417, "Service Control Manager", 0x4000_1b7c, 0, &[s, "stopped"]);
    }
    for (at, from, to) in [(75, "demand start", "auto start"), (1330, "auto start", "demand start")] {
        d.new(
            at,
            "Service Control Manager",
            0x4000_1b80,
            0,
            &["Background Intelligent Transfer Service", from, to, "BITS"],
        )
        .who = system.clone()
    }
    let hive = format!(r"\??\C:\Users\{}\ntuser.dat", m.sys.world.me.user);
    d.new(16, "Microsoft-Windows-Kernel-General", 16, 0, &[&hive.len().to_string(), &hive, "412", "37"]).who =
        system.clone();
    if day % 7 == 3 {
        let title = "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602";
        let (id, service) = ("5c9b1f5e-6f3a-4b0b-9d0c-0d6c5f7b2a11", "7971f918-a847-4430-9279-4a52d1efe18d");
        d.new(390, "Microsoft-Windows-WindowsUpdateClient", 43, 1, &[title, id, "200"]).who = system.clone();
        d.new(400, "Microsoft-Windows-WindowsUpdateClient", 19, 1, &[title, id, "200", service]).who = system.clone()
    }
    if !d.today {
        d.new(off, "Microsoft-Windows-Winlogon", 7002, 0, &["1", &user.text()]).who = system.clone();
        d.old(off + 4, "EventLog", 0x8000_1776, &[]);
        let stop = binxml::stamp(d.on + (off + 5) * 10_000_000);
        d.new(off + 5, "Microsoft-Windows-Kernel-General", 13, 0, &[&stop]).who = system
    }
}

fn application(d: &mut Day, day: u64) {
    let system = token::sid(5, &[18]).bytes();
    d.new(6, "Microsoft-Windows-WMI", 5615, 2, &[]).who = system.clone();
    d.new(7, "Microsoft-Windows-WMI", 5617, 2, &[]).who = system.clone();
    d.old(20, "SecurityCenter", 1, &[]);
    d.old(45, "Software Protection Platform Service", 0xc000_400a, &[]);
    d.old(76, "Software Protection Platform Service", 0x4000_4000, &["2126-01-01T00:00:00Z", "RulesEngine"]);
    d.old(
        180,
        "ESENT",
        326,
        &[
            "svchost",
            "1836,D,50",
            "DS_Token_DB: ",
            "1",
            r"C:\Windows\system32\config\systemprofile\AppData\Local\DataSharing\Storage\DSTokenDB2.dat",
            "0",
            "[1] 0.000",
            "1 0",
            "lgpos = 00000001:0001:0000, dbv = 1568.20.0",
        ],
    )
    .category = 1;
    if day % 5 == 1 {
        d.old(5000, "Windows Error Reporting", 1001, &["", "0", "AppHangB1", "Not available", "0", "SearchHost.exe"]);
    }
    if day % 9 == 4 {
        let product = b"{1F4EBF31-6C5B-4B5C-8D21-2E3B0C7F2A64}".to_vec();
        let began = binxml::stamp(d.on + 2500 * 10_000_000);
        d.new(2500, "Microsoft-Windows-RestartManager", 10000, 0, &["0", &began]).who = system.clone();
        d.new(2503, "Microsoft-Windows-RestartManager", 10001, 0, &["0", &began]).who = system.clone();
        let r = d.old(
            2504,
            "MsiInstaller",
            1035,
            &["Microsoft Update Health Tools", "5.72.0.0", "1033", "0", "Microsoft Corporation", "(NULL)"],
        );
        (r.who, r.data) = (system, product)
    }
}

fn security(m: &Machine, d: &mut Day, off: u64) {
    let audit = |d: &mut Day, after: u64, id: u32, version: u32, task: u16, texts: &[&str]| {
        d.add(after, "Microsoft-Windows-Security-Auditing", id, 8, Some(version), texts).category = task
    };
    let me = &m.sys.world.me;
    let (host, user) = (me.host.clone(), token::user_sid(me).text());
    let (pc, group) = (format!("{}$", host.to_uppercase()), me.group());
    let logon = format!("{:#x}", 0x3_1000 + d.on / 10_000_000 % 0x2_0000);
    let on = |d: &mut Day, after: u64, who: [&str; 4], kind: &str, by: [&str; 3], program: &str| {
        let [sid, name, domain, id] = who;
        let own = [
            if kind == "0" { ["S-1-0-0", "-", "-", "0x0"] } else { ["S-1-5-18", pc.as_str(), group.as_str(), "0x3e7"] },
            [sid, name, domain, id],
        ]
        .concat();
        let rest = [
            kind,
            by[0],
            by[1],
            by[2],
            NOBODY,
            "-",
            "-",
            "0",
            "0x33c",
            program,
            "-",
            "-",
            if kind == "0" { "-" } else { "%%1833" },
            "-",
            "-",
            "-",
            "-",
            "%%1843",
            "0x0",
            "%%1842",
        ];
        audit(d, after, 4624, 3, 12544, &[own, rest.to_vec()].concat());
    };
    audit(d, 0, 4608, 0, 12288, &[]);
    on(d, 0, ["S-1-5-18", "SYSTEM", "NT AUTHORITY", "0x3e7"], "0", ["-", "-", "-"], "");
    let services = [
        ("S-1-5-20", "NETWORK SERVICE", "0x3e4"),
        ("S-1-5-19", "LOCAL SERVICE", "0x3e5"),
        ("S-1-5-18", "SYSTEM", "0x3e7"),
    ];
    let rights = "SeAssignPrimaryTokenPrivilege\r\n\t\t\tSeTcbPrivilege\r\n\t\t\tSeSecurityPrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeLoadDriverPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeAuditPrivilege\r\n\t\t\tSeSystemEnvironmentPrivilege\r\n\t\t\tSeImpersonatePrivilege\r\n\t\t\tSeDelegateSessionUserImpersonatePrivilege";
    for (i, (sid, name, id)) in services.iter().chain([&services[2]; 6]).enumerate() {
        let at = 2 + i as u64 * i as u64 * 9;
        on(
            d,
            at,
            [sid, name, "NT AUTHORITY", id],
            "5",
            ["Advapi  ", "Negotiate", "-"],
            r"C:\Windows\System32\services.exe",
        );
        audit(d, at, 4672, 0, 12548, &[sid, name, "NT AUTHORITY", id, rights]);
    }
    on(
        d,
        13,
        [&user, &me.user, &host, &logon],
        "2",
        ["User32 ", "Negotiate", &host],
        r"C:\Windows\System32\svchost.exe",
    );
    if !d.today {
        audit(d, off, 4634, 0, 12545, &[&user, &me.user, &host, &logon, "2"]);
        d.new(off + 4, "Microsoft-Windows-Eventlog", 1100, 0, &[]);
    }
}
