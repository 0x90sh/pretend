//! Event tracing by drivers. No session listens until one is started from outside. Then the providers that it names are
//! enabled, so drivers write their events, and the list of calls shows the content.

use super::misc::{token_at, zero};
use super::*;
use crate::net::glob;
use crate::windows::rpc::uuid_text;

mod content;
mod fields;
pub use content::shown;

const PROVIDERS: usize = 10_000;
const LEVEL: u8 = 0xff;
const KEYWORDS: u64 = !0;
const SESSION: u16 = 0x12;
/// `EventProviderSetTraits`.
const TRAITS: u32 = 2;

#[derive(Clone, Default, Keep)]
struct Provider {
    name: Arc<str>,
    id: [u8; 16],
    driver: Arc<str>,
    /// Registered by a driver, not by a library that one imports.
    own: bool,
    func: u64,
    context: u64,
    /// Registered for WPP messages, whose callback has other arguments.
    classic: bool,
    on: bool,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    providers: Arc<BTreeMap<u64, Provider>>,
    wanted: Arc<Vec<Arc<str>>>,
}

impl Provider {
    fn is_for(&self, name: &str) -> bool {
        match name {
            "*" => self.own,
            _ => glob(name, &self.name) || glob(name, &self.driver) || glob(name, &uuid_text(&self.id)),
        }
    }
}

impl State {
    fn is_wanted(&self, p: &Provider) -> bool {
        !p.on && self.wanted.iter().any(|n| p.is_for(n))
    }

    fn next_wanted(&self, from: u64) -> Option<u64> {
        self.providers.range(from..).find(|p| self.is_wanted(p.1)).map(|p| *p.0)
    }
}

impl Windows {
    /// Starts a session for the providers with a name, a GUID or a driver, or with `*` for those of all drivers.
    pub fn listen(&mut self, m: &mut Machine, name: &str) {
        let name = name.trim_matches(['{', '}']);
        let s = &mut self.k().etw;
        if !s.wanted.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            Arc::make_mut(&mut s.wanted).push(name.into())
        }
        let whom = if name == "*" { "all drivers, but not to the libraries that they import" } else { name };
        let there = s.providers.values().filter(|p| p.is_for(name)).count();
        let now = match there {
            0 => "No provider matches yet, each one is enabled when it registers".to_string(),
            1 => "1 provider matches now".to_string(),
            n => format!("{n} providers match now"),
        };
        m.note(format!("a trace session listens to {whom}. {now}"), Sure::Exact);
        if there > 0 {
            self.add_job(m, kernel_step!(enable_all), "", &[0, 0])
        }
    }

    fn provider(&self, m: &Machine, id: u64, func: u64, context: u64, classic: bool) -> Provider {
        // if this call is the last thing that a driver does, the return address is outside of it
        let places = [func, id, m.cpu.regs.pc];
        let images: Vec<&Image> = places.iter().filter_map(|at| self.image_at(*at)).collect();
        let driver = images.iter().find_map(|i| self.ke().drivers.iter().rfind(|d| d.base == i.base));
        let mut b = [0; 16];
        m.cpu.peek(id, &mut b);
        Provider {
            name: content::provider(m, id).into(),
            id: b,
            driver: driver.map_or("".into(), |d| d.name.clone()),
            // only drivers unpack code to places outside of all images
            own: driver.map_or(images.is_empty(), |d| !d.library),
            func,
            context,
            classic,
            on: false,
        }
    }

    /// Enables a provider if a session wants it. With a callback the result is a call, after which `then` continues. It
    /// gets the memory that the arguments point to, which it has to free, and `data`.
    fn enable(&mut self, m: &mut Machine, handle: u64, then: Act, data: &[u64]) -> Option<Out> {
        let p = self.ke().etw.providers.get(&handle).filter(|p| self.ke().etw.is_wanted(p))?.clone();
        // each call has its own, because a callback can register another provider before it reads its arguments
        let room = if p.func == 0 { Some(0) } else { self.pool(m, 0x20, tag(b"EtwF"), false, true) };
        let Some(room) = room else { return Some(Out::St(st::INSUFFICIENT_RESOURCES)) };
        Arc::make_mut(&mut self.k().etw.providers).get_mut(&handle)?.on = true;
        if p.func == 0 {
            return None;
        }
        let (points_to, args) = if p.classic {
            // `WPP_TRACE_ENABLE_CONTEXT`: number of the session, level, reserved, flags
            let context = Bytes::new().raw(&p.id).u16(SESSION).u8(LEVEL).u8(0).u64(KEYWORDS);
            (context, vec![room, 1, room + 16, p.context])
        } else {
            // the GUID of the source is empty if a program started the session
            (Bytes::new(), vec![room, 1, LEVEL as u64, KEYWORDS, 0, 0, p.context])
        };
        m.cpu.poke(room, &points_to.to(0x20).0);
        let what = format!("trace callback {}", self.place_name(p.func));
        let out = self.call(m, "EtwpEnableCallback", &what, p.func, &args, then, &[&[room][..], data].concat());
        if !matches!(out, Out::Open) {
            self.free_pool(m, room);
        }
        Some(out)
    }
}

/// `a` is the memory of the last call and the first handle that is left.
fn enable_all(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.free_pool(m, a[0]);
    let mut from = a[1];
    while let Some(handle) = w.ke().etw.next_wanted(from) {
        from = handle + 1;
        if let Some(out) = w.enable(m, handle, kernel_step!(enable_all), &[from]) {
            return Err(out);
        }
    }
    w.job_done(m)
}

fn enable_one(w: &mut Windows, m: &mut Machine, handle: u64) -> Ans {
    let then = kernel_step!(|w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    });
    match w.enable(m, handle, then, &[]) {
        Some(out) => Err(out),
        None => Ok(0),
    }
}

/// `to` gets the handle before the callback runs, as on Windows.
fn register(w: &mut Windows, m: &mut Machine, id: u64, func: u64, context: u64, to: u64, classic: bool) -> Ans {
    token_at(w, m, to)?;
    let handle = w.token();
    if func != 0 {
        let piece = w.keep_callback(m, "trace", func, context)?;
        w.free_pool(m, piece);
        if let Some(c) = w.k().misc.callbacks.last_mut() {
            c.handle = handle
        }
    }
    if w.ke().etw.providers.len() < PROVIDERS {
        let p = w.provider(m, id, func, context, classic);
        Arc::make_mut(&mut w.k().etw.providers).insert(handle, p);
    }
    enable_one(w, m, handle)
}

fn unregister(w: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    w.k().misc.callbacks.retain(|c| &*c.kind != "trace" || c.handle != a[0]);
    Arc::make_mut(&mut w.k().etw.providers).remove(&a[0]);
    Ok(0)
}

/// The traits of a provider contain its name, which a session may be waiting for.
fn set_information(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = if a[1] as u32 == TRAITS { content::name_in_traits(m, a[2], a[3] as u32 as usize) } else { None };
    let Some(name) = name else { return Ok(0) };
    if let Some(p) = Arc::make_mut(&mut w.k().etw.providers).get_mut(&a[0]) {
        p.name = name.into()
    }
    enable_one(w, m, a[0])
}

fn is_on(w: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    Ok(w.ke().etw.providers.get(&a[0]).is_some_and(|p| p.on) as u64)
}

pub const ROWS: Rows = &[
    ("EtwRegister", |w, m, a| register(w, m, a[0], a[1], a[2], a[3], false)),
    ("EtwRegisterEx", |w, m, a| register(w, m, a[0], 0, 0, a[3], false)),
    ("EtwRegisterClassicProvider", |w, m, a| register(w, m, a[0], a[2], a[3], a[4], true)),
    ("EtwUnregister", unregister),
    ("EtwSetInformation", set_information),
    ("EtwEventEnabled", is_on),
    ("EtwProviderEnabled", is_on),
    ("EtwWrite", zero),
    ("EtwWriteEx", zero),
    ("EtwWriteTransfer", zero),
    ("EtwWriteString", zero),
    ("EtwWriteStartScenario", zero),
    ("EtwWriteEndScenario", zero),
    ("EtwTelemetryCoverageReport", zero),
    ("EtwActivityIdControl", |_, m, a| {
        if matches!(a[0] as u32, 1 | 3 | 5) {
            m.cpu.poke(a[1], &[0; 16]);
        }
        Ok(0)
    }),
    ("EtwSendTraceBuffer", zero),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::mm::tests::machine;
    use pretend_core::mem::{Back, R, W};

    /// The GUID of a source, and behind it the place for its handle.
    const AT: u64 = 0x10_0000;
    const HANDLE: u64 = AT + 0x20;
    const CALLBACK: u64 = 0x1_4000_1000;

    fn driver() -> (Windows, Machine) {
        let (mut w, mut m) = machine();
        m.cpu.map(AT, 0x1000, R | W, Back::Zero, 0, 0, AT);
        m.cpu.poke(AT, &[0x11; 16]);
        let stack = w.new_stack(&mut m, STACK).unwrap();
        m.cpu.regs.mode |= pretend_core::arch::mode::KERNEL;
        m.cpu.regs.r[RSP as usize] = stack.1 - 0x100;
        (w, m)
    }

    fn ask(w: &mut Windows, m: &mut Machine, name: &str, a: &[u64]) -> Ans {
        let mut all = [0; ARGS];
        all[..a.len()].copy_from_slice(a);
        (rows()[name])(w, m, &all)
    }

    #[test]
    fn nobody_listens_by_default() {
        let (mut w, mut m) = driver();
        assert_eq!(ask(&mut w, &mut m, "EtwRegister", &[AT, CALLBACK, 7, HANDLE]).ok(), Some(0));
        let handle = peek_n(&m, HANDLE, 8);
        assert_ne!(handle, 0);
        for name in ["EtwEventEnabled", "EtwProviderEnabled"] {
            assert_eq!(ask(&mut w, &mut m, name, &[handle, 4, 1]).ok(), Some(0), "{name}")
        }
    }

    #[test]
    fn a_source_that_registers_is_told_at_once() {
        let (mut w, mut m) = driver();
        w.listen(&mut m, "*");
        let ways = [
            ("EtwRegister", [AT, CALLBACK, 7, HANDLE, 0]),
            ("EtwRegisterClassicProvider", [AT, 0, CALLBACK, 7, HANDLE]),
        ];
        for (name, args) in ways {
            assert!(matches!(ask(&mut w, &mut m, name, &args), Err(Out::Open)), "{name}");
            let (pc, r) = (m.cpu.regs.pc, m.cpu.regs.r);
            assert_eq!((pc, r[RDX as usize]), (CALLBACK, 1), "{name}");
            let mut id = [0; 16];
            m.cpu.peek(r[RCX as usize], &mut id);
            if name == "EtwRegister" {
                assert_eq!((id, r[8], r[9]), ([0; 16], 0xff, !0));
                let more = [4, 5, 6].map(|i| peek_n(&m, r[RSP as usize] + 8 + i * 8, 8));
                assert_eq!(more, [0, 0, 7])
            } else {
                assert_eq!((id, peek_n(&m, r[8], 8), r[9]), ([0x11; 16], 0xffff_ffff_00ff_0012, 7))
            }
            let handle = peek_n(&m, HANDLE, 8);
            assert_eq!(ask(&mut w, &mut m, "EtwProviderEnabled", &[handle, 4, 0]).ok(), Some(1), "{name}");
            assert_eq!(ask(&mut w, &mut m, "EtwUnregister", &[handle]).ok(), Some(0), "{name}");
            assert_eq!(ask(&mut w, &mut m, "EtwProviderEnabled", &[handle, 4, 0]).ok(), Some(0), "{name}")
        }
    }

    #[test]
    fn a_callback_that_registers_another_source_keeps_its_arguments() {
        let (mut w, mut m) = driver();
        w.listen(&mut m, "*");
        let args = [AT, 0, CALLBACK, 7, HANDLE];
        assert!(matches!(ask(&mut w, &mut m, "EtwRegisterClassicProvider", &args), Err(Out::Open)));
        let (id, context) = (m.cpu.regs.r[RCX as usize], m.cpu.regs.r[8]);
        assert!(matches!(ask(&mut w, &mut m, "EtwRegister", &[AT, CALLBACK, 7, HANDLE]), Err(Out::Open)));
        assert_ne!(m.cpu.regs.r[RCX as usize], id);
        assert_eq!((peek_n(&m, id, 8), peek_n(&m, context, 2)), (0x1111_1111_1111_1111, SESSION as u64));
        while let Some(f) = w.side(&m).frames.pop() {
            assert!(w.ke().pool.pieces.contains_key(&f.data[0]));
            assert_eq!((f.then.0)(&mut w, &mut m, &f.data).ok(), Some(0));
            assert!(!w.ke().pool.pieces.contains_key(&f.data[0]))
        }
    }

    #[test]
    fn a_later_session_goes_through_all_sources() {
        let (mut w, mut m) = driver();
        let mut handles = vec![];
        for func in [CALLBACK, 0, CALLBACK + 0x100] {
            assert_eq!(ask(&mut w, &mut m, "EtwRegister", &[AT, func, 7, HANDLE]).ok(), Some(0));
            handles.push(peek_n(&m, HANDLE, 8))
        }
        w.listen(&mut m, "Another-Source");
        assert_eq!(w.ke().jobs.len(), 0);
        w.listen(&mut m, "{11111111-1111-1111-1111-111111111111}");
        assert_eq!(w.ke().jobs.len(), 1);
        let mut data = vec![0, 0];
        for func in [CALLBACK, CALLBACK + 0x100] {
            assert!(matches!(enable_all(&mut w, &mut m, &data), Err(Out::Open)));
            assert_eq!(m.cpu.regs.pc, func);
            data = w.side(&m).frames.last().unwrap().data.to_vec()
        }
        assert!(!matches!(enable_all(&mut w, &mut m, &data), Err(Out::Open)));
        for h in handles {
            assert_eq!(ask(&mut w, &mut m, "EtwEventEnabled", &[h, AT]).ok(), Some(1))
        }
    }

    #[test]
    fn a_name_can_come_after_the_registration() {
        let (mut w, mut m) = driver();
        w.listen(&mut m, "Acme.*");
        assert_eq!(ask(&mut w, &mut m, "EtwRegister", &[AT, CALLBACK, 7, HANDLE]).ok(), Some(0));
        let handle = peek_n(&m, HANDLE, 8);
        m.cpu.poke(AT + 0x100, b"\x0c\0Acme.Disk\0");
        let traits = [handle, TRAITS as u64, AT + 0x100, 12];
        assert!(matches!(ask(&mut w, &mut m, "EtwSetInformation", &traits), Err(Out::Open)));
        assert_eq!(shown(&w, &m, "EtwWrite", "reghandle", 0, &[handle]).unwrap(), "Acme.Disk");
        assert_eq!(ask(&mut w, &mut m, "EtwSetInformation", &traits).ok(), Some(0))
    }

    #[test]
    fn libraries_are_only_meant_by_name() {
        let p = Provider { name: "Acme-Filter".into(), driver: "filter".into(), ..Default::default() };
        assert!(!p.is_for("*"));
        for n in ["acme-filter", "Acme*", "FILTER", "00000000-0000-0000-0000-000000000000"] {
            assert!(p.is_for(n), "{n}")
        }
        assert!(Provider { own: true, ..p }.is_for("*"))
    }

    #[test]
    fn a_source_belongs_to_the_driver_that_it_lies_in() {
        let (mut w, mut m) = driver();
        let [kernel, driver, library, outside]: [u64; 4] = [1 << 40, 2 << 40, 3 << 40, 4 << 40];
        let image = |base: u64| Image {
            name: "x.sys".into(),
            path: "".into(),
            base,
            size: 0x1000,
            node: None,
            known: Default::default(),
            entry: 0,
            mapped: true,
            connected: true,
            driver: 0,
            start: 0,
            pdata: (0, 0),
            exports: Default::default(),
        };
        let loaded = |base: u64, imported: bool| load::Driver {
            name: "x".into(),
            path: "".into(),
            object: 0,
            base,
            phase: load::Phase::Runs,
            leaving: false,
            library: imported,
            missing: Default::default(),
        };
        w.k().images = Arc::new([kernel, driver, library].map(image).to_vec());
        w.k().drivers = Arc::new(vec![loaded(driver, false), loaded(library, true)]);
        let mut own = |back: u64, func: u64| {
            m.cpu.regs.pc = back;
            w.provider(&m, AT, func, 0, false).own
        };
        assert!(own(driver, 0));
        assert!(own(outside, 0));
        // registering is the last thing that its entry point does
        assert!(own(kernel, driver));
        assert!(!own(kernel, 0));
        assert!(!own(library, library))
    }
}
