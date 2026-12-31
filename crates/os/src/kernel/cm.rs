//! The registry for drivers: the same one as for programs, with the functions that only drivers
//! have.

use super::*;
use crate::windows::reg;

#[derive(Clone, Keep)]
pub struct Hook {
    pub cookie: u64,
    pub func: u64,
    pub context: u64,
    pub altitude: Arc<str>,
    /// Address and context of the key objects to which the routine attached one, by object number.
    contexts: Arc<BTreeMap<u32, (u64, u64)>>,
    /// The same of objects that no longer exist, until the routine was notified.
    gone: VecDeque<(u64, u64)>,
}

/// `RegNtCallbackObjectContextCleanup`
const CLEANUP: u64 = 40;
/// Size of a `REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION`: object, context and a reserved field.
const CLEANUP_SIZE: u64 = 0x18;

fn height(t: &str) -> f64 {
    t.parse().unwrap_or(0.0)
}

fn register(w: &mut Windows, m: &mut Machine, func: u64, altitude: String, context: u64, to: u64) -> Ans {
    if !altitude.is_empty() && w.ke().hooks.iter().any(|h| *h.altitude == altitude) {
        return Err(Out::St(st::FLT_INSTANCE_ALTITUDE_COLLISION));
    }
    // the cookie contains the system time, as on Windows
    let cookie = filetime(m.unix()) + w.ke().hooks.len() as u64;
    let hooks = Arc::make_mut(&mut w.k().hooks);
    let (contexts, gone) = (Arc::default(), VecDeque::new());
    hooks.push(Hook { cookie, func, context, altitude: altitude.into(), contexts, gone });
    // the highest altitude is called first
    hooks.sort_by(|a, b| height(&b.altitude).total_cmp(&height(&a.altitude)));
    m.cpu.poke(to, &cookie.to_le_bytes());
    w.link_hooks(m)?;
    Ok(0)
}

impl Windows {
    fn link_hooks(&mut self, m: &mut Machine) -> Result<(), Out> {
        let Some(head) = self.symbol("CallbackListHead").or_else(|| self.symbol("CmpCallBackListHead")) else {
            return Ok(());
        };
        let mut all = vec![];
        for h in self.ke().hooks.clone().iter() {
            let at = self.pool(m, 0x50, tag(b"CMcb"), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
            m.cpu.poke(at + 0x10, &Bytes::new().u64(0).u64(h.cookie).u64(h.context).u64(h.func).0);
            self.put_text(m, at + 0x30, &h.altitude);
            all.push(at)
        }
        self.put_list(m, head, &all);
        self.var(m, "CmpCallBackCount", &(all.len() as u32).to_le_bytes());
        Ok(())
    }

    /// The context that the routine of `h` attached to the key object at `object`, or 0.
    pub fn key_context(&self, h: &Hook, object: u64) -> u64 {
        self.number_of(object).and_then(|id| h.contexts.get(&id)).map_or(0, |x| x.1)
    }

    pub fn key_object_gone(&mut self, m: &mut Machine, id: u32) {
        if !self.ke.as_ref().is_some_and(|k| k.hooks.iter().any(|h| h.contexts.contains_key(&id))) {
            return;
        }
        for h in Arc::make_mut(&mut self.k().hooks) {
            h.gone.extend(Arc::make_mut(&mut h.contexts).remove(&id))
        }
        self.add_job(m, kernel_step!(return_contexts), "", &[0, 0, 0, 0, 0, 1])
    }

    fn cleanup_list(&mut self, m: &mut Machine, all: &[(u64, u64)]) -> Result<u64, Out> {
        let b = all.iter().fold(Bytes::new(), |b, (object, context)| b.u64(*object).u64(*context).u64(0)).0;
        let at = self.pool(m, b.len() as u64, tag(b"CMcc"), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(at, &b);
        Ok(at)
    }

    fn key_named(&self, m: &mut Machine, base: u32, path: u64) -> Result<Option<u32>, Out> {
        if base & 0x4000_0000 != 0 {
            let e = self.driver_handle(m, path)?;
            return Ok(match self.ob(e.obj) {
                Some(crate::windows::obj::Ob::Key(k)) => Some(*k),
                _ => None,
            });
        }
        let path = self.named_path(m, base, path)?;
        Ok(self.reg.find(&path))
    }

    fn named_path(&self, m: &Machine, base: u32, path: u64) -> Result<String, Out> {
        let t = short_text(m, path);
        let root = match base & 0xff {
            0 => String::new(),
            1 => r"\Registry\Machine\System\CurrentControlSet\Services\".into(),
            2 => r"\Registry\Machine\System\CurrentControlSet\Control\".into(),
            3 => r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\".into(),
            4 => r"\Registry\Machine\Hardware\DeviceMap\".into(),
            5 => format!(r"\Registry\User\{}\", crate::windows::token::user_sid(&m.sys.world.me).text()),
            _ => return Err(Out::St(st::INVALID_PARAMETER)),
        };
        Ok(format!("{root}{t}").trim_end_matches('\\').to_string())
    }

    fn need_key(&self, m: &mut Machine, base: u64, path: u64) -> Result<u32, Out> {
        self.key_named(m, base as u32, path)?.ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))
    }
}

/// Notifies one routine of every context in a list: its address, the next index, the number of entries, the routine
/// and its own context. If the last argument is set, the contexts of objects that no longer exist follow.
fn return_contexts(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (list, i, n, func, context, more) = (a[0], a[1], a[2], a[3], a[4], a[5]);
    if i < n {
        let what = format!("registry callback {}", w.place_name(func));
        let args = [context, CLEANUP, list + i * CLEANUP_SIZE];
        let next = [list, i + 1, n, func, context, more];
        return Err(w.call(m, "CmpCallCallBacksEx", &what, func, &args, kernel_step!(return_contexts), &next));
    }
    w.free_pool(m, list);
    if more == 0 {
        return Ok(0);
    }
    let first = |h: &mut Hook| Some((h.gone.pop_front()?, h.func, h.context));
    let Some((x, func, context)) = Arc::make_mut(&mut w.k().hooks).iter_mut().find_map(first) else {
        return w.job_done(m);
    };
    let list = w.cleanup_list(m, &[x])?;
    return_contexts(w, m, &[list, 0, 1, func, context, more])
}

pub fn short_text(m: &Machine, at: u64) -> String {
    let mut b = vec![0; 1040];
    let n = m.cpu.peek(at, &mut b);
    from_wide(&b[..n & !1]).split('\0').next().unwrap_or("").into()
}

pub fn unicode(m: &Machine, at: u64) -> String {
    let mut b = vec![0; peek_n(m, at, 2) as usize & !1];
    let n = m.cpu.peek(peek_n(m, at + 8, 8), &mut b);
    from_wide(&b[..n & !1])
}

pub const ROWS: Rows = &[
    ("CmRegisterCallback", |w, m, a| register(w, m, a[0], String::new(), a[1], a[2])),
    ("CmRegisterCallbackEx", |w, m, a| {
        let t = text(m, a[1])?;
        register(w, m, a[0], t, a[3], a[4])
    }),
    ("CmUnRegisterCallback", |w, m, a| {
        let i = w.ke().hooks.iter().position(|h| h.cookie == a[0]).ok_or(Out::St(st::INVALID_PARAMETER))?;
        let h = Arc::make_mut(&mut w.k().hooks).remove(i);
        w.link_hooks(m)?;
        let all: Vec<(u64, u64)> = h.gone.iter().chain(h.contexts.values()).copied().collect();
        if all.is_empty() {
            return Ok(0);
        }
        let list = w.cleanup_list(m, &all)?;
        return_contexts(w, m, &[list, 0, all.len() as u64, h.func, h.context, 0])
    }),
    ("CmGetCallbackVersion", |_, m, a| {
        for (p, v) in [(a[0], 0u32), (a[1], 2)] {
            if p != 0 {
                m.cpu.poke(p, &v.to_le_bytes());
            }
        }
        Ok(0)
    }),
    ("CmCallbackGetKeyObjectID", |w, m, a| key_id(w, m, a[1], a[2], a[3])),
    ("CmCallbackGetKeyObjectIDEx", |w, m, a| key_id(w, m, a[1], a[2], a[3])),
    ("CmCallbackReleaseKeyObjectIDEx", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("CmSetCallbackObjectContext", |w, m, a| {
        let cookie = m.cpu.read_u64(a[1])?;
        let id = w.number_of(a[0]).filter(|id| matches!(w.ob(*id), Some(crate::windows::obj::Ob::Key(_))));
        let hook = Arc::make_mut(&mut w.k().hooks).iter_mut().find(|h| h.cookie == cookie);
        let (Some(id), Some(hook)) = (id, hook) else { return Err(Out::St(st::INVALID_PARAMETER)) };
        let contexts = Arc::make_mut(&mut hook.contexts);
        let old = if a[2] == 0 { contexts.remove(&id) } else { contexts.insert(id, (a[0], a[2])) };
        if a[3] != 0 {
            m.cpu.poke(a[3], &old.map_or(0, |x| x.1).to_le_bytes());
        }
        Ok(0)
    }),
    ("RtlCheckRegistryKey", |w, m, a| w.need_key(m, a[0], a[1]).map(|_| 0)),
    ("RtlWriteRegistryValue", |w, m, a| {
        let k = w.need_key(m, a[0], a[1])?;
        let name = short_text(m, a[2]);
        let len = (a[5] as u32 as usize).min(1 << 20);
        m.sys.world.files.may_write((len + name.len() + 100) as u64)?;
        let b = m.cpu.read_vec(a[4], len)?;
        w.write_value(m, k, &name, a[3] as u32, b);
        Ok(0)
    }),
    ("RtlDeleteRegistryValue", |w, m, a| {
        let k = w.need_key(m, a[0], a[1])?;
        let name = short_text(m, a[2]);
        if w.drop_value(m, k, &name) {
            Ok(0)
        } else {
            Err(Out::St(st::OBJECT_NAME_NOT_FOUND))
        }
    }),
    ("RtlCreateRegistryKey", |w, m, a| match w.key_named(m, a[0] as u32, a[1])? {
        Some(_) => Ok(0),
        None => {
            let path = w.named_path(m, a[0] as u32, a[1])?;
            w.make_key(m, &path, 0, None, "")?;
            Ok(0)
        }
    }),
    ("RtlQueryRegistryValues", |w, m, a| query_table(w, m, &[a[0], a[1], a[2], a[3], 0, 0, 0])),
    ("RtlQueryRegistryValuesEx", |w, m, a| query_table(w, m, &[a[0], a[1], a[2], a[3], 0, 0, 0])),
];

fn key_id(w: &mut Windows, m: &mut Machine, key: u64, id: u64, name: u64) -> Ans {
    if id != 0 {
        m.cpu.poke(id, &key.to_le_bytes());
    }
    if name != 0 {
        let path = w.object_path(m, key);
        let at = w.text_block(m, &path, b"CMcb").ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(name, &at.to_le_bytes());
    }
    Ok(0)
}

mod row {
    pub const SIZE: u64 = 0x38;
    pub const SUBKEY: u32 = 1;
    pub const TOP: u32 = 2;
    pub const REQUIRED: u32 = 4;
    pub const NO_VALUE: u32 = 8;
    pub const NO_EXPAND: u32 = 0x10;
    pub const DIRECT: u32 = 0x20;
    pub const DELETE: u32 = 0x40;
    pub const CHECK: u32 = 0x100;
}

/// RTL_QUERY_REGISTRY_TABLE: routine, flags, name, target, type, default and its length.
struct Row {
    func: u64,
    flags: u32,
    name: u64,
    entry: u64,
    kind: u32,
    default: u64,
    len: u32,
}

impl Row {
    fn read(m: &Machine, table: u64, i: u64) -> Row {
        let q = |o: u64| peek_n(m, table + i * row::SIZE + o, 8);
        Row {
            func: q(0),
            flags: q(8) as u32,
            name: q(0x10),
            entry: q(0x18),
            kind: q(0x20) as u32,
            default: q(0x28),
            len: q(0x30) as u32,
        }
    }

    fn last(&self) -> bool {
        self.func == 0 && self.flags & (row::SUBKEY | row::DIRECT) == 0
    }
}

fn query_table(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.free_pool(m, a[6]);
    if let Some(s) = a.get(7).map(|s| *s as u32).filter(|s| s >> 31 != 0 && *s != st::BUFFER_TOO_SMALL) {
        return Err(Out::St(s));
    }
    let top = w.need_key(m, a[0], a[1])?;
    let (mut i, mut key) = (a[4], if a[5] != 0 { a[5] as u32 } else { top });
    loop {
        let r = Row::read(m, a[2], i);
        if r.last() || i > 10_000 {
            return Ok(0);
        }
        i += 1;
        if r.flags & (row::TOP | row::SUBKEY) != 0 {
            key = top
        }
        if r.flags & row::SUBKEY != 0 {
            let path = format!(r"{}\{}", w.reg.path(top), short_text(m, r.name));
            match w.reg.find(&path) {
                Some(k) => key = k,
                None if r.flags & row::REQUIRED != 0 => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
                None => {
                    while !Row::read(m, a[2], i).last() && Row::read(m, a[2], i).flags & row::SUBKEY == 0 && i < 10_000
                    {
                        i += 1
                    }
                }
            }
            continue;
        }
        if r.name == 0 {
            if r.flags & row::NO_VALUE != 0 && r.func != 0 {
                let args = [0, 0, 0, 0, a[3], r.entry];
                return Err(w.call(
                    m,
                    "RtlpCallQueryRegistryRoutine",
                    "registry routine without a value",
                    r.func,
                    &args,
                    kernel_step!(query_table),
                    &[a[0], a[1], a[2], a[3], i, key as u64, 0],
                ));
            }
            match next_value(w, m, &[a[0], a[1], a[2], a[3], i, key as u64, 0])? {
                Some(o) => return Err(o),
                None => continue,
            }
        }
        let name = short_text(m, r.name);
        let Some((kind, b)) = value_of(w, m, key, &name, &r)? else { continue };
        if r.flags & row::DELETE != 0 {
            w.drop_value(m, key, &name);
        }
        if r.flags & row::DIRECT != 0 {
            direct(w, m, &r, kind, &b)?;
            continue;
        }
        let data =
            w.pool(m, b.len() as u64 + 2, tag(b"RtlR"), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(data, &b);
        if kind == reg::MULTI && r.flags & row::NO_EXPAND == 0 {
            match next_text(w, m, &[a[0], a[1], a[2], a[3], i, key as u64, data, data, data + b.len() as u64]) {
                Some(o) => return Err(o),
                None => continue,
            }
        }
        let what = format!("registry value {name:?} for {}", w.place_name(r.func));
        let args = [r.name, kind as u64, data, b.len() as u64, a[3], r.entry];
        return Err(w.call(
            m,
            "RtlpCallQueryRegistryRoutine",
            &what,
            r.func,
            &args,
            kernel_step!(query_table),
            &[a[0], a[1], a[2], a[3], i, key as u64, data],
        ));
    }
}

fn all_values(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.free_pool(m, a[7]);
    if let Some(s) = a.get(8).map(|s| *s as u32).filter(|s| s >> 31 != 0 && *s != st::BUFFER_TOO_SMALL) {
        return Err(Out::St(s));
    }
    match next_value(w, m, &a[..7])? {
        Some(o) => Err(o),
        None => query_table(w, m, &[&a[..6], &[0]].concat()),
    }
}

fn next_value(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Result<Option<Out>, Out> {
    let r = Row::read(m, a[2], a[4] - 1);
    if r.func == 0 {
        return Ok(None);
    }
    let mut nth = a[6];
    let (name, kind, b) = loop {
        let name = w.reg.keys.get(a[5] as u32).and_then(|k| k.values.get(nth as usize)).map(|v| v.name.to_string());
        let Some(name) = name else { return Ok(None) };
        nth += 1;
        if let Some((kind, b)) = value_of(w, m, a[5] as u32, &name, &r)? {
            break (name, kind, b);
        }
    };
    let wide = crate::windows::wide0(&name);
    let data = w
        .pool(m, (b.len() + wide.len()) as u64 + 2, tag(b"RtlR"), true, true)
        .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(data, &wide);
    m.cpu.poke(data + wide.len() as u64, &b);
    let what = format!("registry value {name:?} for {}", w.place_name(r.func));
    let args = [data, kind as u64, data + wide.len() as u64, b.len() as u64, a[3], r.entry];
    let next = [&a[..6], &[nth, data]].concat();
    Ok(Some(w.call(m, "RtlpCallQueryRegistryRoutine", &what, r.func, &args, kernel_step!(all_values), &next)))
}

fn all_texts(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if let Some(s) = a.get(9).map(|s| *s as u32).filter(|s| s >> 31 != 0 && *s != st::BUFFER_TOO_SMALL) {
        w.free_pool(m, a[6]);
        return Err(Out::St(s));
    }
    match next_text(w, m, a) {
        Some(o) => Err(o),
        None => query_table(w, m, &[&a[..6], &[0]].concat()),
    }
}

fn next_text(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Option<Out> {
    let (at, end) = (a[7], a[8]);
    let mut n = 0;
    while at + n + 2 <= end && peek_n(m, at + n, 2) != 0 {
        n += 2
    }
    if n == 0 {
        w.free_pool(m, a[6]);
        return None;
    }
    let r = Row::read(m, a[2], a[4] - 1);
    let what = format!("registry value {:?} for {}", short_text(m, r.name), w.place_name(r.func));
    let args = [r.name, reg::SZ as u64, at, n + 2, a[3], r.entry];
    Some(w.call(
        m,
        "RtlpCallQueryRegistryRoutine",
        &what,
        r.func,
        &args,
        kernel_step!(all_texts),
        &[&a[..7], &[at + n + 2, end]].concat(),
    ))
}

fn value_of(w: &Windows, m: &Machine, key: u32, name: &str, r: &Row) -> Result<Option<(u32, Vec<u8>)>, Out> {
    let kind = r.kind & 0xff_ffff;
    let (t, b) = match w.reg.value(key, name) {
        Some(v) => (v.kind, v.data.to_vec()),
        None if r.flags & row::REQUIRED != 0 => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        None if kind == 0 => return Ok(None),
        None => {
            let len = match r.len {
                0 if matches!(kind, reg::SZ | reg::EXPAND) => to_wide(&short_text(m, r.default)).len() + 2,
                0 if kind == reg::DWORD => 4,
                n => n.min(1 << 16) as usize,
            };
            let mut b = vec![0; len];
            m.cpu.peek(r.default, &mut b);
            (kind, b)
        }
    };
    if t == reg::EXPAND && r.flags & row::NO_EXPAND == 0 {
        let s = crate::windows::services::spelled(from_wide(&b).trim_end_matches('\0'));
        return Ok(Some((reg::SZ, crate::windows::wide0(&s))));
    }
    Ok(Some((t, b)))
}

fn direct(w: &mut Windows, m: &mut Machine, r: &Row, kind: u32, b: &[u8]) -> Result<(), Out> {
    let small = Out::St(st::BUFFER_TOO_SMALL);
    let want = r.kind >> 24;
    if r.flags & row::CHECK != 0 && want != 0 && want != kind && !(want == reg::EXPAND && kind == reg::SZ) {
        return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
    }
    let to = r.entry;
    if matches!(kind, reg::SZ | reg::EXPAND | reg::MULTI) {
        let (room, buf) = (peek_n(m, to + 2, 2), peek_n(m, to + 8, 8));
        let len = b.len().saturating_sub(if kind == reg::MULTI { 0 } else { 2 }) as u16;
        if buf == 0 {
            let at = w.pool(m, b.len() as u64, tag(b"RtlR"), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
            m.cpu.poke(at, b);
            m.cpu.poke(to, &Bytes::new().u16(len).u16(b.len() as u16).u32(0).u64(at).0);
        } else if room as usize >= b.len() {
            m.cpu.poke(buf, b);
            m.cpu.poke(to, &len.to_le_bytes());
        } else {
            return Err(small);
        }
        return Ok(());
    }
    if b.len() <= 4 {
        m.cpu.poke(to, b);
        return Ok(());
    }
    // a buffer begins with its size: negative for the bytes alone, otherwise size and type are
    // stored in front of them
    let have = peek_n(m, to, 4) as u32 as i32;
    if have < 0 {
        if (have.unsigned_abs() as usize) < b.len() {
            return Err(small);
        }
        m.cpu.poke(to, b);
    } else {
        if (have as usize) < b.len() + 8 {
            return Err(small);
        }
        m.cpu.poke(to, &Bytes::new().u32(b.len() as u32).u32(kind).raw(b).0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::mm::tests::machine;
    use crate::windows::obj::Ob;

    const ROUTINE: u64 = 0xffff_f800_1234_0000;
    const OWN: u64 = 7;

    fn call(w: &mut Windows, m: &mut Machine, name: &str, a: &[u64]) -> Ans {
        let mut all = [0; ARGS];
        all[..a.len()].copy_from_slice(a);
        ROWS.iter().find(|r| r.0 == name).unwrap().1(w, m, &all)
    }

    /// Object and context of the notification with which the kernel has just called the routine.
    fn cleaned(m: &Machine) -> (u64, u64) {
        let r = &m.cpu.regs;
        assert_eq!((r.pc, r.r[RCX as usize], r.r[RDX as usize]), (ROUTINE, OWN, CLEANUP));
        (peek_n(m, r.r[8], 8), peek_n(m, r.r[8] + 8, 8))
    }

    fn routine_returns(w: &mut Windows, m: &mut Machine) -> Ans {
        let f = w.side(m).frames.pop().unwrap();
        m.cpu.regs = (*f.regs).clone();
        (f.then.0)(w, m, &[&f.data[..], &[0]].concat())
    }

    #[test]
    fn contexts_of_key_objects_go_back_to_their_routine() {
        let (mut w, mut m) = machine();
        let (w, m) = (&mut w, &mut m);
        let stack = w.new_stack(m, 0x6000).unwrap();
        m.cpu.regs.mode = pretend_core::arch::mode::KERNEL;
        m.cpu.regs.r[RSP as usize] = stack.1 - 0x100;
        w.reg = reg::Hive::empty();
        Arc::make_mut(&mut w.k().types).names.insert("Key".into(), 44);
        let mut key = |name: &str| {
            let k = w.reg.make(name);
            let id = w.new_obj(Ob::Key(k));
            (id, w.show_object(m, id).unwrap())
        };
        let (one, two) = (key(r"\Registry\User\One"), key(r"\Registry\User\Two"));

        let cookie = w.pool(m, 0x10, tag(b"Test"), false, true).unwrap();
        let old = cookie + 8;
        assert_eq!(call(w, m, "CmRegisterCallback", &[ROUTINE, OWN, cookie]).ok(), Some(0));
        for (key, context, before) in
            [(one, 0x11, 0), (one, 0x12, 0x11), (two, 0x21, 0), (two, 0, 0x21), (two, 0x22, 0)]
        {
            assert_eq!(call(w, m, "CmSetCallbackObjectContext", &[key.1, cookie, context, old]).ok(), Some(0));
            assert_eq!(peek_n(m, old, 8), before);
            let h = w.ke().hooks[0].clone();
            assert_eq!(w.key_context(&h, key.1), context)
        }
        for (object, cookie) in [(one.1 + 8, cookie), (one.1, old)] {
            let r = call(w, m, "CmSetCallbackObjectContext", &[object, cookie, 1, 0]);
            assert!(matches!(r, Err(Out::St(st::INVALID_PARAMETER))))
        }

        w.handles_gone(m, one.0);
        let job = w.k().jobs.pop_front().unwrap();
        assert!(matches!((job.act.0)(w, m, &job.data), Err(Out::Open)));
        assert_eq!(cleaned(m), (one.1, 0x12));
        assert!(matches!(routine_returns(w, m), Err(Out::Set)));

        // the second object is closed as well, but the driver unregisters before the system gets to it
        w.handles_gone(m, two.0);
        let number = peek_n(m, cookie, 8);
        assert!(matches!(call(w, m, "CmUnRegisterCallback", &[number]), Err(Out::Open)));
        assert_eq!(cleaned(m), (two.1, 0x22));
        assert_eq!(routine_returns(w, m).ok(), Some(0));
        let job = w.k().jobs.pop_front().unwrap();
        assert!(matches!((job.act.0)(w, m, &job.data), Err(Out::Set)));
        assert!(matches!(call(w, m, "CmUnRegisterCallback", &[number]), Err(Out::St(st::INVALID_PARAMETER))))
    }
}
