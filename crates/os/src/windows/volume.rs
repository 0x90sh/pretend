//! The volume control of the audio service: sessions, streams, devices and meters. Nothing is
//! played, so volumes are only stored, and the meter of the speakers shows what the program itself
//! plays.

use super::audio::{endpoint, which, NOT_FOUND};
use super::rpc::{Held, In, Ndr, No};
use super::*;
use pretend_keep::Keep;

/// 1.0 as an `f32`.
const FULL: u32 = 0x3f80_0000;
/// The lowest volume of the speakers and the size of a step, in dB.
const LOWEST: f32 = -65.25;
const STEP: f32 = 0.03125;
const KEYS: u32 = 50;
const INVALID: u32 = 0x8007_0057;

#[derive(Clone, Keep)]
pub struct Session {
    pid: u32,
    mic: bool,
    name: Arc<str>,
    icon: Arc<str>,
    group: [u8; 16],
    loud: Loud,
}

#[derive(Clone, Copy, Keep)]
pub struct Loud {
    all: u32,
    channels: [u32; 2],
    mute: bool,
}

impl Default for Loud {
    fn default() -> Loud {
        Loud { all: FULL, channels: [FULL; 2], mute: false }
    }
}

#[derive(Clone, Copy, Keep)]
pub struct Devices(pub [Loud; 2]);
impl Default for Devices {
    fn default() -> Devices {
        Devices([Loud { all: 0.5f32.to_bits(), channels: [0.5f32.to_bits(); 2], mute: false }, Loud::default()])
    }
}

pub fn session(pid: u32, mic: bool) -> u64 {
    (pid as u64) << 1 | mic as u64
}

pub fn title(w: &Windows, m: &Machine, pid: u32, mic: bool, exact: bool) -> String {
    let exe = w.procs.get(&pid).map_or("".into(), |p| p.path.clone());
    let end = if exact { format!("|1%b{pid}") } else { String::new() };
    format!("{}|{exe}%b{{00000000-0000-0000-0000-000000000000}}{end}", endpoint(&m.sys.world.me, mic))
}

pub fn enter(w: &mut Windows, pid: u32, mic: bool) -> u64 {
    let n = session(pid, mic);
    let group = crate::owner::guid(crate::owner::Dice(n ^ 0x5e55_1045).uuid());
    w.sound.sessions.entry(n).or_insert_with(|| Session {
        pid,
        mic,
        name: "".into(),
        icon: "".into(),
        group,
        loud: Loud::default(),
    });
    n
}

fn float(a: &mut In) -> Result<u32, No> {
    a.u32()
}

fn scalar(v: u32) -> bool {
    (0.0..=1.0).contains(&f32::from_bits(v))
}

fn changed(a: &mut In, who: bool) -> Result<bool, No> {
    if who && a.ptr()? {
        a.raw(16)?;
    }
    let there = a.ptr()?;
    if there {
        a.u32()?;
    }
    Ok(there)
}

fn floats(a: &mut In) -> Result<Vec<u32>, No> {
    let n = a.u32()?;
    if a.u32()? != n || n > 32 {
        return Err(No::Garbled);
    }
    (0..n).map(|_| a.u32()).collect()
}

fn mark(n: Ndr, there: bool) -> Ndr {
    let n = n.ptr(there);
    if there {
        n.u32(1)
    } else {
        n
    }
}

fn give(n: Ndr, v: &[u32]) -> Ndr {
    n.u32(v.len() as u32).u32s(v).u32(0)
}

/// The volume curve of the speakers; half of the scale is about 10 dB less.
fn level(scalar: u32) -> f32 {
    let v = f32::from_bits(scalar);
    if v <= 0.0 {
        return LOWEST;
    }
    (34.32 * v.log10()).clamp(LOWEST, 0.0)
}

fn from_level(db: f32) -> u32 {
    if db <= LOWEST {
        return 0;
    }
    10f32.powf(db.min(0.0) / 34.32).to_bits()
}

impl Loud {
    fn set(&mut self, channel: u32, v: u32) {
        match self.channels.get_mut(channel as usize) {
            Some(c) => {
                *c = v;
                self.all = self.channels.map(f32::from_bits).into_iter().fold(0.0, f32::max).to_bits()
            }
            None => (self.all, self.channels) = (v, [v; 2]),
        }
    }
}

pub fn of_stream(loud: &mut Loud, channels: u32, op: u32, a: &mut In) -> Result<Ndr, No> {
    let n = Ndr::new();
    let at = |c: u32| c.min(1) as usize;
    Ok(match op {
        16 => n.u32(channels).u32(0),
        17 => {
            let (c, v) = (a.u32()?, float(a)?);
            let there = changed(a, false)?;
            if c >= channels || !scalar(v) {
                return Ok(mark(n, there).u32(INVALID));
            }
            loud.channels[at(c)] = v;
            mark(n, there).u32(0)
        }
        18 => {
            let c = a.u32()?;
            if c >= channels {
                return Ok(n.u32(0).u32(INVALID));
            }
            n.u32(loud.channels[at(c)]).u32(0)
        }
        19 => {
            let v = floats(a)?;
            let there = changed(a, false)?;
            if v.len() != channels as usize || !v.iter().all(|v| scalar(*v)) {
                return Ok(mark(n, there).u32(INVALID));
            }
            v.iter().enumerate().for_each(|(i, v)| loud.channels[at(i as u32)] = *v);
            mark(n, there).u32(0)
        }
        21 => {
            let v: Vec<u32> = (0..a.u32()?.min(channels)).map(|c| loud.channels[at(c)]).collect();
            give(n, &v)
        }
        _ => return Err(No::Unknown("unsupported volume request for a stream".into())),
    })
}

pub fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Option<Result<Ndr, No>> {
    let device = matches!(op, 85 | 95);
    let more = matches!(op, 23..=27 | 30 | 32..=47 | 52 | 55..=58 | 86..=94 | 96..=117);
    (device || more).then(|| if device { open(w, m, op, a) } else { with_handle(w, m, op, a) })
}

fn open(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Some(mic) = which(m, &a.text()?) else {
        let n = Ndr::new().raw(&[0; 20]);
        return Ok(if op == 85 { n.u32(0) } else { n }.u32(NOT_FOUND));
    };
    let h = w.rpc.add(if op == 85 { Held::SoundPrograms(mic) } else { Held::Loudness(mic) });
    let n = Ndr::new().raw(&h);
    Ok(if op == 85 { n.u32(1) } else { n }.u32(0))
}

fn with_handle(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let h = a.handle()?;
    let held = w.rpc.get(&h).cloned();
    if matches!(op, 55 | 86 | 96) {
        w.rpc.remove(&h);
        return Ok(Ndr::new().raw(&[0; 20]).u32(0));
    }
    let n = if matches!(op, 47 | 52) { Ndr::new() } else { Ndr::new().raw(&h) };
    match held {
        Some(Held::SoundSession(id)) if op < 60 => of_session(w, m, id, n, op, a),
        Some(Held::SoundPrograms(mic)) => programs(w, m, mic, n, op, a),
        Some(Held::Loudness(mic)) if op > 96 => of_device(w, mic, n, op, a),
        _ => Err(No::Garbled),
    }
}

fn of_session(w: &mut Windows, m: &mut Machine, id: u64, n: Ndr, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Some(s) = w.sound.sessions.get(&id).cloned() else { return Err(No::Garbled) };
    let mut new = s.clone();
    let r = match op {
        23 | 24 => n.ptr(true).text(&title(w, m, s.pid, s.mic, op == 24)).u32(0),
        26 => n.u32(s.pid).u32(0),
        27 => n.u32(w.sound.state(s.pid, s.mic)).u32(0),
        30 => n.u32(1),
        32 => n.ptr(true).text(&s.name).u32(0),
        34 => n.ptr(true).text(&s.icon).u32(0),
        33 | 35 => {
            let t: Arc<str> = a.text()?.into();
            *(if op == 33 { &mut new.name } else { &mut new.icon }) = t;
            n.u32(0)
        }
        36 => n.raw(&s.group).u32(0),
        37 => {
            new.group = a.raw(16)?.try_into().unwrap();
            n.u32(0)
        }
        38 => n.u32(s.loud.all).u32(0),
        39 => {
            let v = float(a)?;
            let there = changed(a, true)?;
            if scalar(v) {
                new.loud.all = v
            }
            mark(n, there).u32(if scalar(v) { 0 } else { INVALID })
        }
        40 => n.u32(s.loud.mute as u32).u32(0),
        41 => {
            new.loud.mute = a.u32()? != 0;
            let there = changed(a, true)?;
            mark(n, there).u32(0)
        }
        42 | 57 => n.u32(2).u32(0),
        43 => {
            let (c, v) = (a.u32()? as usize, float(a)?);
            let there = changed(a, true)?;
            let good = c < 2 && scalar(v);
            if good {
                new.loud.channels[c] = v
            }
            mark(n, there).u32(if good { 0 } else { INVALID })
        }
        44 => match s.loud.channels.get(a.u32()? as usize) {
            Some(v) => n.u32(*v).u32(0),
            None => n.u32(0).u32(INVALID),
        },
        45 => {
            let v = floats(a)?;
            let there = changed(a, true)?;
            let good = v.len() == 2 && v.iter().all(|v| scalar(*v));
            if good {
                new.loud.channels.copy_from_slice(&v)
            }
            mark(n, there).u32(if good { 0 } else { INVALID })
        }
        46 => give(n, &s.loud.channels[..a.u32()?.min(2) as usize]),
        47 | 52 => n.u32(0),
        56 => n.u32(w.sound.peak(s.mic, Some(s.pid))).u32(0),
        58 => give(n, &vec![w.sound.peak(s.mic, Some(s.pid)); a.u32()?.min(2) as usize]),
        _ => return Err(No::Unknown("unsupported request about a program with sound".into())),
    };
    w.sound.sessions.insert(id, new);
    Ok(r)
}

fn programs(w: &mut Windows, m: &mut Machine, mic: bool, n: Ndr, op: u32, a: &mut In) -> Result<Ndr, No> {
    let list: Vec<(u64, u32)> =
        w.sound.sessions.iter().filter(|(_, s)| s.mic == mic).map(|(n, s)| (*n, s.pid)).collect();
    Ok(match op {
        87 => {
            let mut n = n.u32(list.len() as u32).ptr(true).u32(list.len() as u32);
            for (id, _) in &list {
                n = n.raw(&w.rpc.add(Held::SoundSession(*id)))
            }
            n = n.ptr(true).u32(list.len() as u32);
            for _ in &list {
                n = n.ptr(true)
            }
            for (_, pid) in &list {
                n = n.text(&title(w, m, *pid, mic, true))
            }
            n.u32(0)
        }
        88 | 89 | 90 => {
            let pid = m.pid();
            let id = enter(w, pid, mic);
            let h = w.rpc.add(Held::SoundSession(id));
            let n = n.raw(&h);
            if op == 88 { n.ptr(true).text(&title(w, m, pid, mic, true)) } else { n }.u32(0)
        }
        91 | 92 | 94 => n.u32(0),
        93 => {
            a.u64()?;
            n.u32(0)
        }
        _ => return Err(No::Unknown("unsupported request about programs with sound".into())),
    })
}

fn of_device(w: &mut Windows, mic: bool, n: Ndr, op: u32, a: &mut In) -> Result<Ndr, No> {
    let peak = w.sound.peak(mic, None);
    let Devices(all) = &mut w.sound.devices;
    let l = &mut all[mic as usize];
    if matches!(op, 100 | 101 | 104 | 105 | 108 | 116 | 117) {
        a.raw(16)?;
    }
    let channel = if matches!(op, 104..=107) { a.u32()? } else { u32::MAX };
    let wrong = channel != u32::MAX && channel > 1;
    let now = l.channels.get(channel as usize).copied().unwrap_or(l.all);
    Ok(match op {
        // ENDPOINT_HARDWARE_SUPPORT_VOLUME, _MUTE and _METER
        97 => n.u32(7).u32(0),
        98 => n.u32(LOWEST.to_bits()).u32(0).u32(STEP.to_bits()).u32(0),
        99 | 113 => n.u32(2).u32(0),
        100 | 101 | 104 | 105 => {
            let v = float(a)?;
            let there = changed(a, true)?;
            let db = matches!(op, 100 | 104);
            let good = !wrong && if db { (LOWEST..=0.0).contains(&f32::from_bits(v)) } else { scalar(v) };
            if good {
                l.set(channel, if db { from_level(f32::from_bits(v)) } else { v })
            }
            mark(n, there).u32(if good { 0 } else { INVALID })
        }
        102 | 103 | 106 | 107 if wrong => n.u32(0).u32(INVALID),
        102 | 106 => n.u32(level(now).to_bits()).u32(0),
        103 | 107 => n.u32(now).u32(0),
        108 => {
            l.mute = a.u32()? != 0;
            let there = changed(a, true)?;
            mark(n, there).u32(0)
        }
        109 => n.u32(l.mute as u32).u32(0),
        110 | 111 => n.u32(0),
        112 => n.u32(peak).u32(0),
        114 => give(n, &vec![peak; a.u32()?.min(2) as usize]),
        115 => n.u32((f32::from_bits(l.all) * KEYS as f32).round() as u32).u32(KEYS + 1).u32(0),
        116 | 117 => {
            let there = changed(a, true)?;
            let step = 1.0 / KEYS as f32;
            let v = f32::from_bits(l.all) + if op == 116 { step } else { -step };
            l.set(u32::MAX, v.clamp(0.0, 1.0).to_bits());
            mark(n, there).u32(0)
        }
        _ => return Err(No::Unknown("unsupported volume request for a device".into())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(level(FULL), 0.0);
        assert_eq!(level(0), LOWEST);
        assert!((level(0.5f32.to_bits()) + 10.33).abs() < 0.01);
        for v in [0.1f32, 0.37, 0.9] {
            assert!((f32::from_bits(from_level(level(v.to_bits()))) - v).abs() < 0.001)
        }
        assert!(!scalar(f32::NAN.to_bits()) && !scalar(1.5f32.to_bits()) && scalar(0));
    }

    #[test]
    fn channels() {
        let mut l = Loud::default();
        l.set(0, 0.25f32.to_bits());
        assert_eq!((f32::from_bits(l.all), l.channels[1]), (1.0, FULL));
        l.set(u32::MAX, 0.5f32.to_bits());
        assert_eq!(l.channels, [0.5f32.to_bits(); 2]);
    }
}
