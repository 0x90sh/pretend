//! The audio service: endpoints and streams. The engine consumes the shared ring buffer of a stream
//! in real time on the clock of the machine without playing it, and a microphone records silence.

use super::reg::{Hive, BINARY, DWORD, SZ};
use super::rpc::{Held, In, Ndr, No, Service};
use super::*;
use crate::owner::{self, Owner};
use pretend_keep::Keep;

pub const DEVICES: Service =
    Service { id: "923f85b3-bbee-4edf-8059-f569fa64a027", name: "sound devices", port: "audiosrv", call: devices };
pub const STREAMS: Service = Service {
    id: "cd682e75-3749-4a4d-a6b1-c027ed8a4c13",
    name: "sound streams",
    port: "AudioClientRpc",
    call: streams,
};

pub const POLICY: Service = Service {
    id: "88abcbc3-34ea-76ae-8215-767520655a23",
    name: "resource policy",
    port: "LRPC-5b8e0f7d43c12a96b1",
    call: policy,
};

pub const EVENTS: &str = r"\BaseNamedObjects\AudioEngineDuplicateHandleApiPort-";
const PORTS: u64 = 816_963_000;

const RATE: u32 = 48_000;
const PERIOD: u64 = 10_000_000;
/// Default and shortest period of a device, in units of 100 ns.
const PERIODS: [u64; 2] = [100_000, 30_000];
const HEAD: u64 = 0x400;
const PACKETS: u64 = 0x200;
const PACKET: u64 = 0x40;
const FEWEST: u64 = 25;
const LONGEST: u64 = 100_000_000;
const MOST: u64 = 0x400_0000;

pub const NOT_FOUND: u32 = 0x8007_0490;
const NO_MEMORY: u32 = 0x8007_000e;
const NOT_READY: u32 = 0x8889_0001;
const BAD_FORMAT: u32 = 0x8889_0008;
const NOT_EXCLUSIVE: u32 = 0x8889_000e;
/// `AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM`.
const CONVERT: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Keep)]
pub struct Format {
    float: bool,
    channels: u32,
    rate: u32,
    bits: u32,
}

impl Format {
    fn read(b: &[u8]) -> Option<Format> {
        let n = |i: usize| b.get(i..i + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u32);
        let kind = if n(0) == 0xfffe { n(24) } else { n(0) };
        let f = Format { float: kind == 3, channels: n(2), rate: n(4) | n(6) << 16, bits: n(14) };
        let bits: &[u32] = if f.float { &[32, 64] } else { &[8, 16, 24, 32] };
        let fits = matches!(kind, 1 | 3)
            && bits.contains(&f.bits)
            && (1..=32).contains(&f.channels)
            && (100..=768_000).contains(&f.rate);
        fits.then_some(f)
    }

    fn bytes(self) -> Vec<u8> {
        let frame = self.frame();
        let b = Bytes::new()
            .u16(0xfffe)
            .u16(self.channels as u16)
            .u32(self.rate)
            .u32(self.rate * frame)
            .u16(frame as u16)
            .u16(self.bits as u16);
        let mask = if self.channels == 1 { 4 } else { 3 };
        let b = b.u16(22).u16(self.bits as u16).u32(mask).u32(if self.float { 3 } else { 1 });
        b.raw(&[0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71]).0
    }

    fn frame(self) -> u32 {
        self.channels * self.bits / 8
    }

    fn loudest(self, b: &[u8]) -> u32 {
        let one = |s: &[u8]| match (self.float, s.len()) {
            (true, 4) => f32::from_le_bytes(s.try_into().unwrap()).abs() as f64,
            (true, _) => f64::from_le_bytes(s.try_into().unwrap()).abs(),
            (_, 1) => (s[0] as f64 - 128.0).abs() / 128.0,
            (_, n) => (i16::from_le_bytes([s[n - 2], s[n - 1]]) as f64).abs() / 32768.0,
        };
        let most = b.chunks_exact(self.bits as usize / 8).map(one).fold(0.0, f64::max);
        (most.min(1.0) * 1000.0) as u32
    }

    fn text(self) -> String {
        let kind = if self.float { "float" } else { "bit" };
        let channels = if self.channels == 1 { "mono".into() } else { format!("{} channels", self.channels) };
        format!("{} Hz, {} {kind}, {channels}", self.rate, self.bits)
    }
}

fn mixed(mic: bool) -> Format {
    Format { float: true, channels: 2 - mic as u32, rate: RATE, bits: 32 }
}

fn native(mic: bool) -> Format {
    Format { float: false, bits: 16, ..mixed(mic) }
}

#[derive(Clone, Default, Keep)]
pub struct Sound {
    streams: BTreeMap<u64, Stream>,
    count: u64,
    pub sessions: BTreeMap<u64, volume::Session>,
    pub devices: volume::Devices,
}

#[derive(Clone, Keep)]
struct Stream {
    pid: u32,
    mic: bool,
    format: Format,
    section: u32,
    memory: u32,
    start: u64,
    ring: u64,
    packets: u64,
    event: Option<u32>,
    due: Option<u64>,
    frames: u64,
    note: u32,
    played: u64,
    loudest: u32,
    peak: u32,
    loud: volume::Loud,
}

impl Sound {
    pub fn due(&self) -> Option<u64> {
        self.streams.values().filter_map(|s| s.due).min()
    }

    pub fn state(&self, pid: u32, mic: bool) -> u32 {
        let mut own = self.streams.values().filter(|s| s.pid == pid && s.mic == mic).peekable();
        if own.peek().is_none() {
            return 2;
        }
        own.any(|s| s.due.is_some()) as u32
    }

    pub fn peak(&self, mic: bool, pid: Option<u32>) -> u32 {
        let own = self.streams.values().filter(|s| s.mic == mic && s.due.is_some() && pid.is_none_or(|p| p == s.pid));
        (own.map(|s| s.peak).max().unwrap_or(0) as f32 / 1000.0).to_bits()
    }

    pub fn has_port(&self, port: u64) -> bool {
        port.checked_sub(PORTS).is_some_and(|n| self.streams.contains_key(&n))
    }
}

impl Stream {
    fn get(&self, m: &Machine, at: u64) -> u64 {
        let mut b = [0; 8];
        m.cpu.mem.object_read(self.memory, at, &mut b);
        u64::from_le_bytes(b)
    }

    fn put(&self, m: &mut Machine, at: u64, b: Bytes) {
        m.cpu.object_write(self.memory, at, &b.0)
    }

    fn piece(&self, m: &Machine, at: u64, n: u64) -> Vec<u8> {
        let mut out = vec![0; n as usize];
        let (first, second) = out.split_at_mut(n.min(self.ring - at % self.ring) as usize);
        m.cpu.mem.object_read(self.memory, self.start + at % self.ring, first);
        m.cpu.mem.object_read(self.memory, self.start, second);
        out
    }

    fn hear(&self, m: &mut Machine, at: u64, n: u64, note: &Bytes) -> bool {
        let next = self.get(m, 8);
        let (read, write) = (next & 0xffff_ffff, (next >> 32) % self.packets);
        let after = (write + 1) % self.packets;
        if after == read {
            return false;
        }
        let place = self.start + at % self.ring;
        m.cpu.object_write(self.memory, place, &vec![0; n as usize]);
        let packet = Bytes::new()
            .u32(0)
            .u32(place as u32)
            .to(0x10)
            .raw(&note.0[..0x28])
            .u32((n / self.format.frame() as u64) as u32);
        self.put(m, PACKETS + write * PACKET, packet.to(PACKET as usize));
        self.put(m, 12, Bytes::new().u32(after as u32));
        true
    }

    fn step(&mut self, m: &mut Machine, now: u64) {
        let frame = self.format.frame() as u64;
        let period = self.format.rate as u64 * PERIOD / 1_000_000_000;
        let (start, clock) = (self.frames, now / 100);
        self.frames += period;
        let rate = (self.format.rate as f32).to_bits();
        let note = Bytes::new().u64(start).u64(self.frames).u64(period).u64(clock).u32(rate).u32(2);
        let (written, read) = (self.get(m, 0x18), self.get(m, 0x20));
        let there = written.wrapping_sub(read).min(self.ring);
        let (from, to) = if self.mic { (written, 0x18) } else { (read, 0x20) };
        let mut n = there.min(period * frame);
        n -= n % frame;
        if self.mic {
            let room = self.ring - there >= period * frame;
            n = if room && self.hear(m, from, period * frame, &note) { period * frame } else { 0 }
        }
        self.peak = 0;
        if n > 0 {
            if !self.mic {
                self.peak = self.format.loudest(&self.piece(m, from, n))
            }
            self.loudest = self.loudest.max(self.peak);
            self.played += n / frame;
            self.put(m, to, Bytes::new().u64(from.wrapping_add(n)))
        }
        self.note ^= 1;
        self.put(m, if self.note == 1 { 0x50 } else { 0x28 }, note);
        if start == 0 {
            self.put(m, 0x88, Bytes::new().u64(period).u64(clock))
        }
        if n == 0 {
            self.put(m, 0x78, Bytes::new().u64(start));
            self.put(m, 0x90, Bytes::new().u64(clock));
            self.put(m, 0xa0, Bytes::new().u64(from))
        }
        self.put(m, 0xa8, Bytes::new().u32(self.note).u32(if n > 0 { 7 } else { 5 }))
    }

    fn over(&mut self) -> Option<String> {
        let (played, loudest) = (std::mem::take(&mut self.played), std::mem::take(&mut self.loudest));
        if played == 0 {
            return None;
        }
        let time = played as f64 / self.format.rate as f64;
        let what = if self.mic { "recorded" } else { "played" };
        let loud = if loudest == 0 { "silence".into() } else { format!("sound, peak at {} %", loudest.div_ceil(10)) };
        Some(format!("{what} {time:.2} s of {loud}: {}", self.format.text()))
    }
}

impl Windows {
    pub fn sound_goes_on(&mut self, m: &mut Machine) {
        let now = m.now();
        while let Some(at) = self.sound.due().filter(|t| *t <= now) {
            let mut events = vec![];
            for s in self.sound.streams.values_mut().filter(|s| s.due == Some(at)) {
                s.step(m, at);
                s.due = Some((at + PERIOD).max(now.saturating_sub(100 * PERIOD)));
                events.extend(s.event)
            }
            events.into_iter().for_each(|e| self.set_event(m, e))
        }
    }

    pub fn sound_ends(&mut self, m: &mut Machine, pid: u32) {
        let gone: Vec<u64> = self.sound.streams.iter().filter(|(_, s)| s.pid == pid).map(|(n, _)| *n).collect();
        gone.into_iter().for_each(|n| self.no_stream(m, n));
        for mic in [false, true] {
            self.sound.sessions.remove(&volume::session(pid, mic));
        }
    }

    fn no_stream(&mut self, m: &mut Machine, n: u64) {
        let Some(mut s) = self.sound.streams.remove(&n) else { return };
        if let Some(t) = s.over() {
            m.event(What::Process { text: t.into() })
        }
        s.event.into_iter().chain((s.ring > 0).then_some(s.section)).for_each(|o| self.unref(m, o))
    }
}

pub fn event(w: &mut Windows, m: &mut Machine, port: u64, h: u64) -> Result<(), Out> {
    let e = w.need(m, h, "Event", 2)?;
    kind_of!(w, e, Ob::Event { .. } => ())?;
    let Some(s) = w.sound.streams.get_mut(&(port - PORTS)) else { return Ok(()) };
    let old = s.event.replace(e);
    w.hold(e);
    old.into_iter().for_each(|o| w.unref(m, o));
    Ok(())
}

pub fn endpoint(me: &Owner, mic: bool) -> String {
    let id = if mic { devices::microphone(me) } else { devices::speaker(me) };
    format!("{{0.0.{}.00000000}}.{{{id}}}", mic as u32)
}

pub fn which(m: &Machine, id: &str) -> Option<bool> {
    let id = id.split('|').next().unwrap();
    [false, true].into_iter().find(|mic| endpoint(&m.sys.world.me, *mic).eq_ignore_ascii_case(id))
}

fn devices(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    Ok(match op {
        6 => Ndr::new().raw(&w.rpc.add(Held::Sound(0))).u32(0),
        7 => {
            let h = a.handle()?;
            w.rpc.remove(&h);
            Ndr::new().raw(&[0; 20]).u32(0)
        }
        0 => Ndr::new().u32(12).ptr(true).sized(&Bytes::new().u32(12).u32(1).u32(0).0).u32(0),
        5 => Ndr::new().u32s(&[0, 2, 0]),
        25 => {
            let mic = a.u16()? == 1;
            let id = if mic { devices::microphone(&m.sys.world.me) } else { devices::speaker(&m.sys.world.me) };
            Ndr::new().ptr(true).text(&format!("{{{id}}}")).u32(0).u32(0)
        }
        _ => return Err(No::Unknown("".into())),
    })
}

fn policy(_: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        2 => Ok(Ndr::new().u32(0).u32(NOT_FOUND)),
        16 => match (a.u32()?, a.u32()?) {
            (7, 4) => Ok(Ndr::new().u32(4).sized(&[0; 4]).u32(0)),
            (what, _) => Err(No::Unknown(format!("unsupported setting {what}"))),
        },
        _ => Err(No::Unknown("".into())),
    }
}

fn purpose(a: &mut In) -> Result<(), No> {
    a.skip_to(8)?;
    let b = a.raw(176)?;
    let more = b[116..120] != [0; 4];
    if more {
        let n = a.u32()? as usize;
        a.raw(n)?;
    }
    Ok(())
}

fn format(a: &mut In) -> Result<Vec<u8>, No> {
    let more = a.u32()? as usize;
    if more > 0x1000 {
        return Err(No::Garbled);
    }
    a.raw(18 + more)
}

fn give_format(n: Ndr, f: Format) -> Ndr {
    n.ptr(true).u32(22).raw(&f.bytes())
}

fn taken(f: Option<Format>, mic: bool, flags: u32) -> bool {
    let own = mixed(mic);
    f.is_some_and(|f| flags & CONVERT != 0 || f.rate == own.rate && f.channels == own.channels)
}

fn streams(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let pid = m.pid();
    let fail = |n: Ndr, e: u32| Ok(n.u32(e));
    match op {
        0 | 60 | 61 | 62 => {
            let Some(mic) = which(m, &a.text()?) else { return fail(Ndr::new().ptr(false), NOT_FOUND) };
            fail(give_format(Ndr::new(), if op == 0 || op == 60 { mixed(mic) } else { native(mic) }), 0)
        }
        1 => {
            let mic = which(m, &a.text()?);
            let exclusive = a.u16()? == 1;
            purpose(a)?;
            let f = Format::read(&format(a)?);
            let near = a.ptr()?;
            let Some(mic) = mic else { return fail(Ndr::new().ptr(false), NOT_FOUND) };
            match (exclusive, near) {
                (true, _) => fail(Ndr::new().ptr(false), if f == Some(native(mic)) { 0 } else { BAD_FORMAT }),
                _ if taken(f, mic, 0) => fail(Ndr::new().ptr(false), 0),
                (_, true) => fail(give_format(Ndr::new(), mixed(mic)), 1),
                _ => fail(Ndr::new().ptr(false), BAD_FORMAT),
            }
        }
        2 | 65 => {
            let mic = which(m, &a.text()?);
            if op == 2 {
                purpose(a)?
            }
            a.u32()?;
            let first = a.ptr()?;
            if first {
                a.u64()?;
            }
            let second = a.ptr()?;
            let mut n = Ndr::new();
            for (there, v) in [first, second].into_iter().zip(PERIODS) {
                n = n.ptr(there);
                if there {
                    n = n.u64(v)
                }
            }
            fail(n, if mic.is_some() { 0 } else { NOT_FOUND })
        }
        4 => {
            let id = a.text()?;
            let exclusive = a.u16()? == 1;
            let flags = a.u32()?;
            let f = Format::read(&format(a)?);
            let none = Ndr::new().ptr(false).align(4).raw(&[0; 20]);
            let Some(mic) = which(m, &id) else { return fail(none, NOT_FOUND) };
            if exclusive {
                w.partial(m, "a program requests exclusive access to a sound device, which is not allowed");
                return fail(none, NOT_EXCLUSIVE);
            }
            let Some(f) = f.filter(|f| taken(Some(*f), mic, flags)) else { return fail(none, BAD_FORMAT) };
            w.sound.count += 1;
            let n = w.sound.count;
            let s = Stream {
                pid,
                mic,
                format: f,
                section: 0,
                memory: 0,
                start: 0,
                ring: 0,
                packets: 0,
                event: None,
                due: None,
                frames: 0,
                note: 0,
                played: 0,
                loudest: 0,
                peak: 0,
                loud: Default::default(),
            };
            w.sound.streams.insert(n, s);
            let h = w.rpc.add(Held::Sound(n));
            volume::enter(w, pid, mic);
            let name = volume::title(w, m, pid, mic, true);
            fail(Ndr::new().ptr(true).text(&name).align(4).raw(&h), 0)
        }
        122 => fail(Ndr::new().u32(0), 0),
        5..=22 => with_stream(w, m, op, a),
        _ => volume::call(w, m, op, a).unwrap_or(Err(No::Unknown("".into()))),
    }
}

fn with_stream(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let h = a.handle()?;
    let Some(Held::Sound(n)) = w.rpc.get(&h).cloned() else { return Err(No::Garbled) };
    let Some(s) = w.sound.streams.get(&n).cloned() else { return Err(No::Garbled) };
    Ok(match op {
        5 => {
            w.no_stream(m, n);
            w.rpc.remove(&h);
            Ndr::new().raw(&[0; 20]).u32(0)
        }
        6 => {
            let id = volume::enter(w, s.pid, s.mic);
            Ndr::new().raw(&w.rpc.add(Held::SoundSession(id))).u32(0)
        }
        7 => {
            a.u16()?;
            let (time, rate) = (a.u64()?, s.format.rate as u64);
            let more = [0, 2, 0, 14][(rate != RATE as u64) as usize + 2 * (!s.mic) as usize];
            let frames = (time.min(LONGEST) * rate).div_ceil(10_000_000).max(rate * 22 / 1000 + more);
            let size = frames * s.format.frame() as u64;
            if size > MOST {
                w.partial(m, format!("a sound buffer of {size} bytes exceeds the limit"));
                return Ok(Ndr::new().raw(&[0; 0x68]).u32(NO_MEMORY));
            }
            ring(w, m, n, size, time)
        }
        8 | 9 => {
            let now = m.now();
            let s = w.sound.streams.get_mut(&n).unwrap();
            if s.ring == 0 {
                return Ok(Ndr::new().u32(NOT_READY));
            }
            s.due = (op == 8).then_some(now + PERIOD);
            let note = if op == 8 {
                s.put(m, 0xac, Bytes::new().u32(1));
                Some(format!(
                    "{}: {}",
                    if s.mic { "records from the microphone" } else { "plays sound" },
                    s.format.text()
                ))
            } else {
                s.put(m, 0xac, Bytes::new().u32(4));
                s.over()
            };
            if let Some(t) = note {
                m.event(What::Process { text: t.into() })
            }
            m.yield_now();
            Ndr::new().u32(0)
        }
        13 => {
            let s = w.sound.streams.get_mut(&n).unwrap();
            let gone: Vec<u32> = s.event.take().into_iter().chain((s.ring > 0).then_some(s.section)).collect();
            (s.ring, s.due) = (0, None);
            gone.into_iter().for_each(|o| w.unref(m, o));
            Ndr::new().u32(0)
        }
        14 => Ndr::new().u64(0).u32(0),
        15..=21 => volume::of_stream(&mut w.sound.streams.get_mut(&n).unwrap().loud, s.format.channels, op, a)?,
        _ => return Err(No::Unknown(format!("with format {}", s.format.text()))),
    })
}

fn ring(w: &mut Windows, m: &mut Machine, n: u64, size: u64, time: u64) -> Ndr {
    let port = to_wide(&format!("{EVENTS}{}", PORTS + n));
    let (mic, format) = (w.sound.streams[&n].mic, w.sound.streams[&n].format);
    let most = if mic { (format.rate as u64 * 11 / 1000).max(1) * format.frame() as u64 } else { 0 };
    let packets = if mic { (size.div_ceil(most) + 2).max(FEWEST) } else { 0 };
    let start = (PACKETS + packets * PACKET).next_multiple_of(HEAD);
    let end = start + size;
    let whole = end + most;
    let b = Bytes::new().u32(1).u32(whole as u32).to(0xbc).u32(u32::MAX).to(0xc8).raw(b"DCPE").u32(0xdc).raw(&port);
    let b = b.to(0x150).u32(packets as u32).u64(time).to(0x164).u32(u32::MAX).u32(PACKETS as u32).u32(start as u32);
    let b = b.u32(end as u32).u32(whole as u32).to(0x180).raw(&format.bytes());
    let memory = m.cpu.mem.new_object(whole.next_multiple_of(0x1000), Some(b.to(start as usize).0.into()));
    let sect = mm::Sect {
        size: whole.next_multiple_of(0x1000),
        prot: mm::READWRITE,
        flags: 0x800_0000,
        object: memory,
        node: None,
        path: None,
        image: None,
    };
    let section = w.new_obj(Ob::Section(Arc::new(sect)));
    w.hold(section);
    let s = w.sound.streams.get_mut(&n).unwrap();
    (s.section, s.memory, s.start, s.ring, s.packets) = (section, memory, start, size, packets);
    const PLAYS: u128 = 0xcd773740_b187_4974_a1d5_e0ff91372277;
    const RECORDS: u128 = 0xf64a6da6_e8af_4b7b_bca8_847ae765d538;
    let id = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let way = owner::guid(if mic { RECORDS } else { PLAYS });
    let head = Ndr::new().raw(&way).u32(size as u32).u32s(&[0, 0]).u64(id).u64(n + 0xa00);
    let mut r = head.u32s(&[0; 8]).u32s(&[1, 1, 1, 0]).u32s(&[0; 4]).u32(0);
    r.things.push((section, 6));
    r
}

pub fn fill(h: &mut Hive, me: &Owner, card: &str) {
    const ROOT: &str = r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio";
    const CARD: &str = "High Definition Audio Device";
    for mic in [false, true] {
        let id = endpoint(me, mic);
        let place = format!(r"{ROOT}\{}\{}", if mic { "Capture" } else { "Render" }, &id[17..]);
        let k = h.make(&place);
        h.set(k, "DeviceState", DWORD, 1u32.to_le_bytes().to_vec());
        let path =
            format!(r"{{2}}.\\?\{}#{{6994ad04-93ef-11d0-a3cc-00a0c9223196}}\", card.replace('\\', "#").to_lowercase());
        let (name, form, icon, wave, topo, jack) = match mic {
            false => ("Speakers", 1u32, 3010, "eSpeakerWave", "eSpeakerTopo", "DFF21CE1"),
            true => ("Microphone", 4, 3014, "eMicInWave", "eMicInTopo", "DFF21BE1"),
        };
        let node = format!(r"SWD\MMDEVAPI\{id}");
        let interface = format!(
            r"\\?\{}#{{{}}}",
            node.replace('\\', "#"),
            if mic { "2eef81be-33fa-4800-9670-1cd474972c3f" } else { "e6327cad-dcec-4949-ae8a-991e976a79d2" }
        );
        let k = h.make(&format!(r"{place}\Properties"));
        let texts = [
            ("a45c254e-df1c-4efd-8020-67d146a850e0},2", name.to_string()),
            ("a45c254e-df1c-4efd-8020-67d146a850e0},24", "HDAUDIO".into()),
            ("b3f8fa53-0004-438e-9003-51a46e139bfc},6", CARD.into()),
            ("b3f8fa53-0004-438e-9003-51a46e139bfc},2", format!("{{1}}.{card}")),
            ("b3f8fa53-0004-438e-9003-51a46e139bfc},11", format!("{path}{topo}")),
            ("233164c8-1b2c-4c7d-bc68-b671687a2567},1", format!("{path}{wave}")),
            ("1da5d803-d492-4edd-8c23-e0c0ffee7f0e},2", "{00000000-0000-0000-0000-000000000000}".into()),
            ("1da5d803-d492-4edd-8c23-e0c0ffee7f0e},8", format!("{{{jack}-F70F-11D0-B917-00A0C9223196}}")),
            ("259abffc-50a7-47ce-af08-68c9a7d73366},12", format!(r"%windir%\system32\mmres.dll,-{icon}")),
            ("9c119480-ddc2-4954-a150-5bd240d454ad},1", interface.clone()),
            ("9c119480-ddc2-4954-a150-5bd240d454ad},2", node.clone()),
            ("9c119480-ddc2-4954-a150-5bd240d454ad},9", interface),
            ("9c119480-ddc2-4954-a150-5bd240d454ad},10", node),
        ];
        for (key, v) in texts {
            h.set(k, &format!("{{{key}"), SZ, wide0(&v))
        }
        for (key, v) in [("0", form), ("7", 1), ("3", if mic { 0 } else { 3 })] {
            if v != 0 {
                h.set(k, &format!("{{1da5d803-d492-4edd-8c23-e0c0ffee7f0e}},{key}"), DWORD, v.to_le_bytes().to_vec())
            }
        }
        let blob = |b: Vec<u8>| Bytes::new().u32(0x41).u32(1).raw(&b).0;
        let formats = [
            ("f19f064d-082c-4e27-bc73-6882a1bb8e4c},0", native(mic).bytes()),
            ("e4870e26-3cc5-4cd2-ba46-ca0a9a70ed04},0", native(mic).bytes()),
            ("e4870e26-3cc5-4cd2-ba46-ca0a9a70ed04},3", native(mic).bytes()),
            ("3d6e1656-2e50-4c4c-8d85-d0acae3c6c68},2", native(mic).bytes()),
            ("3d6e1656-2e50-4c4c-8d85-d0acae3c6c68},3", native(mic).bytes()),
            ("e4870e26-3cc5-4cd2-ba46-ca0a9a70ed04},1", PERIODS[0].to_le_bytes().to_vec()),
        ];
        for (key, b) in formats {
            h.set(k, &format!("{{{key}"), BINARY, blob(b))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        let cd = Bytes::new().u16(1).u16(2).u32(44_100).u32(176_400).u16(4).u16(16).u16(0).0;
        let f = Format::read(&cd).unwrap();
        assert_eq!(f, Format { float: false, channels: 2, rate: 44_100, bits: 16 });
        assert_eq!(Format::read(&f.bytes()), Some(f));
        assert_eq!(Format::read(&mixed(true).bytes()), Some(mixed(true)));
        assert!(!taken(Some(f), false, 0) && taken(Some(f), false, CONVERT));
        assert_eq!(Format::read(&Bytes::new().u16(0x55).u16(2).u32(44_100).to(18).0), None);
        assert_eq!(Format::read(&[]), None);
        assert_eq!(f.loudest(&[0, 0, 0, 0xc0]), 500);
        assert_eq!(mixed(false).loudest(&0.25f32.to_le_bytes()), 250);
    }
}
