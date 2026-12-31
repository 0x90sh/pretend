//! Security: tokens, access checks and security descriptors.

use super::ob::Thing;
use super::*;
use crate::windows::token::Token;

fn nothing(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

fn capture(w: &mut Windows, m: &mut Machine, tid: u32, pid: u32, to: u64) -> Ans {
    let (client, level) = match w.tasks.get(&tid).and_then(|t| t.token) {
        Some((id, n)) => {
            let own = if let Some(crate::windows::obj::Ob::Token(t)) = w.ob(id) { t.level } else { 0 };
            let level = if n <= 3 { n } else { own };
            (w.show_object(m, id).unwrap_or(0), level)
        }
        None => (0, 0),
    };
    if client != 0 {
        w.add_ref(m, client, 1);
    }
    let t = w.procs.get(&pid).map_or(0, |p| p.token);
    let at = w.show_object(m, t).unwrap_or(0);
    if at != 0 {
        w.add_ref(m, at, 1);
    }
    m.cpu.poke(to, &Bytes::new().u64(client).u32(level).u32(0).u64(at).u64(pid as u64).0);
    Ok(0)
}

fn about_token(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let t = token_at(w, a[0])?;
    let small = match a[1] as u32 {
        8 => Some(if t.primary { 1 } else { 2 }),
        12 => Some(t.session),
        18 => Some(1),
        20 => Some((t.integrity >= 12288) as u32),
        29 => Some(0),
        _ => None,
    };
    if let Some(v) = small {
        m.cpu.poke(a[2], &v.to_le_bytes());
        return Ok(0);
    }
    if a[1] as u32 == 10 {
        // `TOKEN_STATISTICS`
        let b =
            Bytes::new().u64(t.id).u64(t.logon).u64(i64::MAX as u64).u32(if t.primary { 1 } else { 2 }).u32(t.level);
        let b = b.u32(4096).u32(3800).u32(t.groups.len() as u32).u32(t.rights.len() as u32).u64(t.modified).0;
        let at = w.pool(m, b.len() as u64, tag(b"Se  "), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(at, &b);
        m.cpu.poke(a[2], &at.to_le_bytes());
        return Ok(0);
    }
    let (sid, flags) = match a[1] as u32 {
        1 => (t.user.bytes(), 0),
        4 => (t.owner.bytes(), 0),
        5 => (t.group.bytes(), 0),
        25 => (crate::windows::token::sid(16, &[t.integrity]).bytes(), 0x60),
        c => return unknown(format!("unsupported token information class {c}")),
    };
    let at = w.pool(m, 0x10 + sid.len() as u64, tag(b"Se  "), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(at, &Bytes::new().u64(at + 0x10).u64(flags).raw(&sid).0);
    m.cpu.poke(a[2], &at.to_le_bytes());
    Ok(0)
}

const START: &[&str] =
    &["InitializeSidLookupTable", "SepVariableInitialization", "SepInitializeSingletonAttributesStructures"];

pub fn starts(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let i = a[0] as usize;
    // the kernel exports a different variable under the same name
    let loader = w.ke().nt.facts.as_ref().and_then(|f| f.rva("KeLoaderBlock")).map(|r| w.ke().layout.nt + r as u64);
    if i == 0 {
        // `LOADER_PARAMETER_BLOCK` and its extension, with default contents
        let e = w.pool(m, 0x3000, tag(b"Ldr "), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let b = w.pool(m, 0x1000, tag(b"Ldr "), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(b + 0xf0, &e.to_le_bytes());
        if let Some(at) = loader {
            w.put64(m, at, b)
        }
    }
    let Some(name) = START.get(i) else {
        if let Some(at) = loader {
            let b = peek_n(m, at, 8);
            w.free_pool(m, peek_n(m, b + 0xf0, 8));
            w.free_pool(m, b);
            w.put64(m, at, 0)
        }
        if let (Some(at), Some(to)) =
            (w.symbol("SeExports"), w.symbol("SepExports").filter(|_| w.symbol(START[1]).is_some()))
        {
            w.put64(m, at, to)
        }
        w.k().misc.starting = false;
        w.k().misc.system_objs = w.objs.next();
        return w.job_done(m);
    };
    w.k().misc.starting = true;
    match w.symbol(name) {
        Some(f) => Err(w.call(m, "IopLoadDriver", name, f, &[], kernel_step!(starts), &[a[0] + 1])),
        None => starts(w, m, &[a[0] + 1]),
    }
}

pub const ROWS: Rows = &[
    ("SeQueryHSTIResults", |w, m, a| {
        w.put(m, a[2], &[0; 4]);
        Err(Out::St(st::NOT_FOUND))
    }),
    ("SeSinglePrivilegeCheck", |w, m, a| Ok((a[1] as u8 == 0 || w.acting(m).may(a[0] as u32)) as u64)),
    ("SePrivilegeCheck", |w, m, a| {
        if a[2] as u8 == 0 {
            return Ok(1);
        }
        let n = peek_n(m, a[0], 4).min(64);
        let t = w.acting(m);
        Ok((0..n).all(|i| t.may(peek_n(m, a[0] + 8 + i * 12, 4) as u32)) as u64)
    }),
    ("SeAccessCheck", access_check),
    ("SeCaptureSubjectContext", |w, m, a| {
        let (tid, pid) = (m.tid(), m.pid());
        capture(w, m, tid, pid, a[0])
    }),
    ("SeCaptureSubjectContextEx", |w, m, a| {
        let pid = w.pid_at(a[1])?;
        let tid = if a[0] == 0 { 0 } else { w.tid_at(a[0])? };
        capture(w, m, tid, pid, a[2])
    }),
    ("SeReleaseSubjectContext", |w, m, a| {
        for o in [0, 0x10] {
            let at = peek_n(m, a[0] + o, 8);
            if at != 0 && w.kobj(at).is_some() {
                w.deref(m, at);
            }
        }
        Ok(0)
    }),
    ("SeLockSubjectContext", nothing),
    ("SeUnlockSubjectContext", nothing),
    ("SeQueryInformationToken", about_token),
    ("SeQueryAuthenticationIdToken", |w, m, a| {
        let t = token_at(w, a[0])?;
        m.cpu.poke(a[1], &t.logon.to_le_bytes());
        Ok(0)
    }),
    ("SeQuerySessionIdToken", |w, m, a| {
        let t = token_at(w, a[0])?;
        m.cpu.poke(a[1], &t.session.to_le_bytes());
        Ok(0)
    }),
    ("SeTokenIsAdmin", |w, _, a| Ok((token_at(w, a[0])?.integrity >= 12288) as u64)),
    ("SeTokenIsRestricted", |w, _, a| Ok(!token_at(w, a[0])?.restricted.is_empty() as u64)),
    ("SeTokenIsWriteRestricted", nothing),
    ("SeTokenType", |w, _, a| Ok(if token_at(w, a[0])?.primary { 1 } else { 2 })),
    ("SeTokenImpersonationLevel", |w, _, a| Ok(token_at(w, a[0])?.level as u64)),
    ("SeGetCachedSigningLevel", |_, _, _| Err(Out::St(st::NOT_FOUND))),
    ("SeCaptureSecurityDescriptor", |w, m, a| {
        let b = secure::Sd::load(m, a[0])?.bytes(0xf);
        let at = w.pool(m, b.len() as u64, tag(b"Se  "), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(at, &b);
        m.cpu.poke(a[4], &at.to_le_bytes());
        Ok(0)
    }),
    ("SeReleaseSecurityDescriptor", |w, m, a| {
        if a[0] != 0 && w.piece_of(a[0]).is_some_and(|p| p.0 == a[0]) {
            w.free_pool(m, a[0]);
        }
        Ok(0)
    }),
    ("SeAuditingFileEvents", nothing),
    ("SeAuditingFileOrGlobalEvents", nothing),
    ("SeAuditingAnyFileEventsWithContext", nothing),
    ("SeAuditingHardLinkEvents", nothing),
    ("SeOpenObjectAuditAlarm", nothing),
    ("SeOpenObjectForDeleteAuditAlarm", nothing),
    ("SeDeleteObjectAuditAlarm", nothing),
    ("SeReportSecurityEvent", nothing),
    ("SeReportSecurityEventWithSubCategory", nothing),
    ("SeSetAuditParameter", nothing),
    ("SeRegisterLogonSessionTerminatedRoutine", nothing),
    ("SeRegisterLogonSessionTerminatedRoutineEx", nothing),
    ("SeUnregisterLogonSessionTerminatedRoutine", nothing),
    ("SeUnregisterLogonSessionTerminatedRoutineEx", nothing),
    ("SeMarkLogonSessionForTerminationNotification", nothing),
    ("SeLocateProcessImageName", |w, m, a| {
        let pid = w.pid_at(a[0])?;
        let p = match w.procs.get(&pid) {
            Some(p) if pid != SYSTEM => p.path.to_string(),
            _ => w
                .around
                .get(pid)
                .filter(|_| pid != SYSTEM)
                .map_or(String::new(), |o| format!("{}{}", crate::windows::root::VOLUME, o.place(m))),
        };
        let at = w.text_block(m, &p, b"SeOn").ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(a[1], &at.to_le_bytes());
        Ok(0)
    }),
    ("ObGetObjectSecurity", |w, m, a| {
        let device = w.ke().io.devices.values().find(|d| d.at == a[0]).map(|d| d.sd.clone());
        let own = device.or_else(|| w.number_of(a[0]).and_then(|i| w.sd_of(m, i)).map(|s| Arc::new(s.bytes(0x1f))));
        let own = own.or_else(|| w.ke().misc.rights.get(&a[0]).cloned()).or_else(|| match w.kobj(a[0]) {
            Some(Thing::Driver(_)) => crate::windows::sddl::from_text("O:BAG:SYD:(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BA)")
                .map(|s| Arc::new(s.bytes(0x1f))),
            _ => None,
        });
        m.cpu.poke(a[2], &[1]);
        let at = match own {
            Some(b) => {
                let at =
                    w.pool(m, b.len() as u64, tag(b"ObSq"), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
                m.cpu.poke(at, &b);
                at
            }
            None => 0,
        };
        m.cpu.poke(a[1], &at.to_le_bytes());
        Ok(0)
    }),
    ("ObReleaseObjectSecurity", |w, m, a| {
        if a[1] as u8 != 0 && a[0] != 0 {
            w.free_pool(m, a[0]);
        }
        Ok(0)
    }),
    ("ObSetSecurityObjectByPointer", super::io::set_security),
];

fn token_at(w: &Windows, at: u64) -> Result<Arc<Token>, Out> {
    match w.kobj(at) {
        Some(Thing::Ob(id)) => match w.ob(*id) {
            Some(crate::windows::obj::Ob::Token(t)) => Ok(t.clone()),
            _ => unknown(format!("{at:#x} is not a token")),
        },
        _ => unknown(format!("{at:#x} is not a token of the emulated machine")),
    }
}

fn access_check(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [sd, subject, _, want, before, _, map, mode, given, status] = a[..10] else { unreachable!() };
    let map: [u32; 4] = [0, 4, 8, 12].map(|o| peek_n(m, map + o, 4) as u32);
    let want = secure::widen(&map, want as u32);
    let (code, got) = if mode as u8 == 0 || sd == 0 {
        (0, if want & secure::MOST != 0 { map[3] } else { want } | before as u32)
    } else {
        let d = secure::Sd::load(m, sd)?;
        let client = peek_n(m, subject, 8);
        let t = token_at(w, if client != 0 { client } else { peek_n(m, subject + 0x10, 8) })
            .unwrap_or_else(|_| w.acting(m));
        if client != 0 && peek_n(m, subject + 8, 4) < 2 {
            // a token at identification level cannot be used for access
            m.cpu.poke(given, &[0; 4]);
            m.cpu.poke(status, &st::BAD_IMPERSONATION_LEVEL.to_le_bytes());
            return Ok(0);
        }
        match d.judge(&t, want, &map, before as u32) {
            Ok(g) => (0, g),
            Err(s) => (s, 0),
        }
    };
    m.cpu.poke(given, &got.to_le_bytes());
    m.cpu.poke(status, &code.to_le_bytes());
    Ok((code == 0) as u64)
}

impl Windows {
    pub fn text_block(&mut self, m: &mut Machine, t: &str, mark: &[u8; 4]) -> Option<u64> {
        let t = to_wide(t);
        let at = self.pool(m, 16 + t.len() as u64 + 2, tag(mark), true, true)?;
        m.cpu.poke(
            at,
            &Bytes::new().u16(t.len() as u16).u16((t.len() as u16).saturating_add(2)).u32(0).u64(at + 16).raw(&t).0,
        );
        Some(at)
    }

    pub fn show_token(&mut self, m: &mut Machine, id: u32, t: &Token) -> Option<u64> {
        const T: &str = "_TOKEN";
        let at = self.new_struct(m, T, &format!("of {}", t.user.text()), ob::HEAD as u32);
        let nr = self.ke().types.names.get("Token").copied()?;
        self.object_head(m, at, nr, 1);
        Arc::make_mut(&mut self.k().things).insert(at, Thing::Ob(id));
        let bits = |on: u32| t.rights.iter().filter(|r| r.1 as u32 & on == on).fold(0u64, |v, r| v | 1 << r.0);
        let all: Vec<(Vec<u8>, u32)> =
            std::iter::once((t.user.bytes(), 0)).chain(t.groups.iter().map(|g| (g.0.bytes(), g.1))).collect();
        let list = self.pool(m, all.iter().map(|x| x.0.len() as u64 + 24).sum(), tag(b"Toke"), true, true)?;
        let mut to = list + all.len() as u64 * 16;
        for (i, (b, on)) in all.iter().enumerate() {
            m.cpu.poke(list + i as u64 * 16, &Bytes::new().u64(to).u32(*on).0);
            m.cpu.poke(to, b);
            to += b.len().next_multiple_of(8) as u64
        }
        if let Some(l) = self.pool(m, 0x30, tag(b"Toke"), true, true) {
            m.cpu.poke(l, &Bytes::new().u64(0).u64(l + 8).u64(l + 8).u64(0).u64(l + 0x20).u64(l + 0x20).0);
            self.set(m, at, T, "pSecurityAttributes", l)
        }
        let lock = self.pool(m, 0x68, tag(b"Toke"), false, true)?;
        m.cpu.poke(lock, &Bytes::new().u64(lock).u64(lock).0);
        let more = self.pool(m, 0x60 + t.dacl.len() as u64, tag(b"Toke"), true, true)?;
        m.cpu.poke(more, &t.group.bytes());
        m.cpu.poke(more + 0x60, &t.dacl);
        let owner = all.iter().position(|x| x.0 == t.owner.bytes()).unwrap_or(0);
        for (f, v) in [
            ("PrimaryGroup", more),
            ("DefaultDacl", if t.dacl.is_empty() { 0 } else { more + 0x60 }),
            ("DefaultOwnerIndex", owner as u64),
            ("TokenLock", lock),
            ("TokenId", t.id),
            ("AuthenticationId", t.logon),
            ("ModifiedId", t.modified),
            ("Privileges.Present", bits(0)),
            ("Privileges.Enabled", bits(2)),
            ("Privileges.EnabledByDefault", bits(1)),
            ("SessionId", t.session as u64),
            ("UserAndGroupCount", all.len() as u64),
            ("RestrictedSidCount", 0),
            ("UserAndGroups", list),
            ("RestrictedSids", 0),
            ("TokenType", if t.primary { 1 } else { 2 }),
            ("ImpersonationLevel", t.level as u64),
            ("TokenFlags", if t.integrity >= 12288 { 0x2000 } else { 0x2a00 }),
            ("TokenInUse", 1),
            ("IntegrityLevelIndex", all.len() as u64 - 1),
            ("MandatoryPolicy", 3),
        ] {
            self.set(m, at, T, f, v)
        }
        Some(at)
    }
}
