//! The older interface to the security authority, [MS-LSAD] and [MS-LSAT]: account and privilege
//! names, account rights, and the identity of the computer.

use super::lsa::{close, names, sids, To};
use super::rpc::{Held, In, Ndr, No, Service};
use super::token::own_domain;
use super::*;
use crate::world::World;

pub const ROOTS: Service =
    Service { id: "0d72a7d4-6148-11d1-b4aa-00c04fb66ea0", name: "certificate service", port: "keysvc", call: roots };
fn roots(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    const NAME_NOT_RESOLVED: u32 = 12007;
    match (op, a.u32()?) {
        (0, 12 | 14) => {
            w.partial(m, "certificate lists are not updated from Microsoft");
            Ok(Ndr::new().u32s(&[0, 0, NAME_NOT_RESOLVED]))
        }
        (0, 1000) => Ok(Ndr::new().u32s(&[0, 0, 0])),
        (_, what) => Err(No::Unknown(format!("unsupported task {what}"))),
    }
}

/// The group policy client. The machine is not in a domain and has no policies.
pub const GROUPS: Service = Service {
    id: "2eb08e3e-639f-4fba-97b1-14f878961076",
    name: "group policy",
    port: "LRPC-a7c15e08b36df24190",
    call: groups,
};

fn groups(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => Ok(o.u64(m.cpu.random()).u64(m.cpu.random()).u32s(&[0, 0]).u32(0)),
        3 => {
            if a.ptr()? {
                a.text()?;
            }
            Ok(o.raw(&w.rpc.add(Held::Policy(0))).u32(0))
        }
        4 => {
            let there = w.rpc.remove(&a.handle()?).is_some();
            Ok(o.raw(&[0; 20]).u32(if there { 0 } else { 6 }))
        }
        5 | 6 => Ok(o.u32(0).ptr(false).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

pub const POLICY: Service =
    Service { id: "12345778-1234-abcd-ef00-0123456789ab", name: "security policy", port: "LSARPC_ENDPOINT", call };

const VIEW: u32 = 1;
const VIEW_AUDIT: u32 = 2;
const CREATE_ACCOUNT: u32 = 0x10;
const LOOKUP: u32 = 0x800;
pub const READ: u32 = 0x2_0000 | LOOKUP | VIEW;
const RIGHTS: (u32, u32) = (READ | 8, 0xf_1fff);

fn granted(w: &Windows, m: &Machine, want: u32) -> Result<u32, u32> {
    let all = if w.elevated(m) { RIGHTS.1 } else { RIGHTS.0 };
    let short = [(1 << 31, 0x2_0006), (1 << 30, 0x2_07f8), (1 << 29, READ), (1 << 28, 0xf_0fff)];
    let whole = short.iter().fold(want & 0x0fff_ffff, |n, (bit, all)| if want & bit != 0 { n | all } else { n });
    match whole {
        n if n & 0x100_0000 != 0 => Err(st::PRIVILEGE_NOT_HELD),
        n if n & !(all | 0x200_0000) != 0 => Err(st::ACCESS_DENIED),
        n if n & 0x200_0000 != 0 => Ok(all),
        n => Ok(n),
    }
}

fn wanted(op: u32, a: &mut In) -> Result<u32, No> {
    match a.ptr()? {
        true if op == 6 => _ = a.u16()?,
        true => _ = a.text()?,
        false => {}
    }
    let (_, root, name, _, sd, quality) = (a.u32()?, a.ptr()?, a.ptr()?, a.u32()?, a.ptr()?, a.ptr()?);
    if root || name || sd {
        return Err(No::Unknown("a policy name is not supported".into()));
    }
    if quality {
        a.u32s(3)?
    }
    a.u32()
}

fn allows(w: &Windows, h: &[u8; 20], need: u32) -> Result<(), u32> {
    match w.rpc.get(h) {
        Some(Held::Policy(have)) if have & need == need => Ok(()),
        Some(Held::Policy(_)) => Err(st::ACCESS_DENIED),
        _ => Err(st::INVALID_HANDLE),
    }
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => close(w, a),
        6 | 44 | 130 => {
            let o = if op == 130 { o.u32s(&[1, 1, 1, 7]) } else { o };
            let want = wanted(op, a)?;
            Ok(match granted(w, m, want) {
                Ok(have) => o.raw(&w.rpc.add(Held::Policy(have))).u32(st::SUCCESS),
                Err(s) => o.raw(&[0; 20]).u32(s),
            })
        }
        7 | 46 => {
            let (h, class) = (a.handle()?, a.u16()?);
            match allows(w, &h, if matches!(class, 1 | 2) { VIEW_AUDIT } else { VIEW }) {
                Ok(()) => about(&m.sys.world, class),
                Err(s) => Ok(o.ptr(false).u32(s)),
            }
        }
        36..=38 => rights(w, m, op, a),
        45 => {
            if a.ptr()? {
                a.text()?;
            }
            a.ptr()?;
            let far = a.ptr()?;
            let Some(who) = super::lsa::by_sid(w, &m.sys.world, &w.acting(m).user) else {
                return Ok(o.ptr(false).ptr(false).u32(st::NONE_MAPPED));
            };
            let o = o.ptr(true).unicode(&who.name).name(&who.name).align(4).ptr(far);
            Ok(if far { o.ptr(true).unicode(&who.domain).name(&who.domain).align(4) } else { o }.u32(st::SUCCESS))
        }
        60..=67 | 69 => creds::call(w, m, op, a),
        15 | 57 => names(w, m, a, op == 57),
        68 => sids(w, m, a, To::Sid),
        58 => sids(w, m, a, To::Number),
        14 => sids(w, m, a, To::Short),
        31 | 33 => {
            a.handle()?;
            a.u32()?;
            let name = if a.ptr()? { a.text()? } else { String::new() };
            let found = PRIVILEGES.iter().zip(2..).find(|(p, _)| p.0.eq_ignore_ascii_case(&name));
            let s = if found.is_some() { st::SUCCESS } else { st::NO_SUCH_PRIVILEGE };
            if op == 31 {
                return Ok(o.u32(found.map_or(0, |x| x.1)).u32(0).u32(s));
            }
            let o = match found {
                Some((p, _)) => o.ptr(true).unicode(p.1).name(p.1),
                None => o.ptr(false),
            };
            Ok(o.u16(0x409).u32(s))
        }
        32 => {
            a.handle()?;
            let nr = a.u32()?;
            Ok(match nr.checked_sub(2).and_then(|i| PRIVILEGES.get(i as usize)) {
                Some(p) => o.ptr(true).unicode(p.0).name(p.0).u32(st::SUCCESS),
                None => o.ptr(false).u32(st::NO_SUCH_PRIVILEGE),
            })
        }
        86 if !w.elevated(m) => Ok(o.ptr(false).u32(st::PRIVILEGE_NOT_HELD)),
        _ => Err(No::Unknown("".into())),
    }
}

fn rights(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let (h, who) = (a.handle()?, a.sid()?);
    let need = if op == 37 { LOOKUP | CREATE_ACCOUNT } else { LOOKUP };
    if let Err(s) = allows(w, &h, need).and_then(|_| if w.elevated(m) { Ok(()) } else { Err(st::ACCESS_DENIED) }) {
        return Ok(if op == 36 { o.u32(0).ptr(false) } else { o }.u32(s));
    }
    let key = who.text();
    let have = w.sam.rights.get(&key).cloned();
    if op == 36 {
        let Some(have) = have else { return Err(No::Unknown(format!("the rights of account {key} are not known"))) };
        let n = have.len() as u32;
        let o = have.iter().fold(o.u32(n).ptr(true).u32(n), |o, r| o.unicode(r));
        return Ok(have.iter().fold(o, |o, r| o.name(r)).u32(st::SUCCESS));
    }
    let all = op == 38 && a.raw(1)?[0] != 0;
    let n = a.u32()?;
    if a.ptr()? && a.u32()? != n || n > 256 {
        return Err(No::Garbled);
    }
    let there = (0..n).map(|_| a.u32().and_then(|_| a.ptr())).collect::<Result<Vec<_>, _>>()?;
    let list =
        there.into_iter().map(|t| if t { a.text() } else { Ok(String::new()) }).collect::<Result<Vec<_>, _>>()?;
    let known =
        |r: &str| PRIVILEGES.iter().map(|p| p.0).chain(LOGONS.split_whitespace()).find(|p| p.eq_ignore_ascii_case(r));
    let Some(list) = list.iter().map(|r| known(r)).collect::<Option<Vec<_>>>() else {
        return Ok(o.u32(st::NO_SUCH_PRIVILEGE));
    };
    let name = super::lsa::by_sid(w, &m.sys.world, &who).map_or(key.clone(), |x| x.name);
    let mut left = have.unwrap_or_default();
    for r in &list {
        left.retain(|x| x != r);
        if op == 37 {
            left.push(r.to_string())
        }
    }
    if all {
        left.clear()
    }
    let (does, whose) = if op == 37 { ("grants", "to") } else { ("removes", "from") };
    m.event(What::Process {
        text: format!(
            "{does} the rights {} {whose} the account {name}",
            if all { "of all kinds".into() } else { list.join(", ") }
        )
        .into(),
    });
    w.partial(m, "rights granted to an account are stored but not applied at logon");
    Arc::make_mut(&mut w.sam).rights.insert(key, left);
    Ok(o.u32(st::SUCCESS))
}

pub fn about(pc: &World, class: u16) -> Result<Ndr, No> {
    let host = &*pc.host;
    let (group, joined) = (pc.me.group(), pc.me.flat().is_some());
    let domain = super::token::sid(5, &[&[21], &pc.me.domain_ids().0[..]].concat());
    let o = Ndr::new().ptr(true).u16(class).align(4);
    let o = match class {
        3 if joined => o.unicode(&group).ptr(true).name(&group).sid(&domain),
        3 => o.unicode(&group).ptr(false).name(&group),
        5 => o.unicode(host).ptr(true).name(host).sid(&own_domain(&pc.me)),
        6 => o.u16(3),
        12 if joined => {
            let dns = &pc.me.domain;
            let o = o.unicode(&group).unicode(dns).unicode(dns).raw(&crate::owner::guid(pc.me.domain_ids().1));
            o.ptr(true).name(&group).name(dns).name(dns).sid(&domain)
        }
        12 => o.unicode(&group).u32s(&[0; 4]).raw(&[0; 16]).ptr(false).name(&group),
        c => return Err(No::Unknown(format!("unsupported policy information class {c}"))),
    };
    Ok(o.u32(st::SUCCESS))
}

/// Account rights that never appear in a token.
const LOGONS: &str = "SeInteractiveLogonRight SeNetworkLogonRight SeBatchLogonRight SeServiceLogonRight SeRemoteInteractiveLogonRight \
    SeDenyInteractiveLogonRight SeDenyNetworkLogonRight SeDenyBatchLogonRight SeDenyServiceLogonRight SeDenyRemoteInteractiveLogonRight";
const PRIVILEGES: &[(&str, &str)] = &[
    ("SeCreateTokenPrivilege", "Create a token object"),
    ("SeAssignPrimaryTokenPrivilege", "Replace a process level token"),
    ("SeLockMemoryPrivilege", "Lock pages in memory"),
    ("SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process"),
    ("SeMachineAccountPrivilege", "Add workstations to domain"),
    ("SeTcbPrivilege", "Act as part of the operating system"),
    ("SeSecurityPrivilege", "Manage auditing and security log"),
    ("SeTakeOwnershipPrivilege", "Take ownership of files or other objects"),
    ("SeLoadDriverPrivilege", "Load and unload device drivers"),
    ("SeSystemProfilePrivilege", "Profile system performance"),
    ("SeSystemtimePrivilege", "Change the system time"),
    ("SeProfileSingleProcessPrivilege", "Profile single process"),
    ("SeIncreaseBasePriorityPrivilege", "Increase scheduling priority"),
    ("SeCreatePagefilePrivilege", "Create a pagefile"),
    ("SeCreatePermanentPrivilege", "Create permanent shared objects"),
    ("SeBackupPrivilege", "Back up files and directories"),
    ("SeRestorePrivilege", "Restore files and directories"),
    ("SeShutdownPrivilege", "Shut down the system"),
    ("SeDebugPrivilege", "Debug programs"),
    ("SeAuditPrivilege", "Generate security audits"),
    ("SeSystemEnvironmentPrivilege", "Modify firmware environment values"),
    ("SeChangeNotifyPrivilege", "Bypass traverse checking"),
    ("SeRemoteShutdownPrivilege", "Force shutdown from a remote system"),
    ("SeUndockPrivilege", "Remove computer from docking station"),
    ("SeSyncAgentPrivilege", "Synchronize directory service data"),
    ("SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation"),
    ("SeManageVolumePrivilege", "Perform volume maintenance tasks"),
    ("SeImpersonatePrivilege", "Impersonate a client after authentication"),
    ("SeCreateGlobalPrivilege", "Create global objects"),
    ("SeTrustedCredManAccessPrivilege", "Access Credential Manager as a trusted caller"),
    ("SeRelabelPrivilege", "Modify an object label"),
    ("SeIncreaseWorkingSetPrivilege", "Increase a process working set"),
    ("SeTimeZonePrivilege", "Change the time zone"),
    ("SeCreateSymbolicLinkPrivilege", "Create symbolic links"),
    ("SeDelegateSessionUserImpersonatePrivilege", "Obtain an impersonation token for another user in the same session"),
];
