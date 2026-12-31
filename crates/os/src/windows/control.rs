//! Control requests to devices. Those about files are in `fsctl`.

use super::file::{Body, Dev};
use super::request::Op;
use super::root::VOLUME;
use super::*;
use crate::machine::Place;

pub const CALLS: &[(&str, Call)] = &[("DeviceIoControlFile", control), ("FsControlFile", control)];

fn control(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, event, apc, context, iosb, code, input, in_len, out, out_len, ..] = *a;
    // the control code contains the required access: 1 read, 2 write
    let need = code as u32 >> 14 & 3;
    let have = w.handle(m, h)?.access;
    // `FSCTL_SET_SPARSE` does not declare that it needs write, append or attribute access
    if have & need != need || code as u32 == 0x9_00c4 && have & 0x106 == 0 {
        w.file(m, h, 0)?;
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let (id, f) = w.file_itself(m, h, 0)?;
    if code as u32 >> 16 == 9 && have & 3 == 0 && matches!(f.body, Body::Dev(Dev::Volume | Dev::Drive(_) | Dev::Disk)) {
        return Err(Out::St(st::INVALID_DEVICE_REQUEST));
    }
    let f = f.clone();
    let r = w.begin(m, id, event, apc, context, iosb)?;
    let (code, in_len, out_len) = (code as u32, in_len as u32 as u64, out_len as u32 as u64);
    let c = Control { code, input, in_len, out, out_len };
    if let Body::Own(fo) = f.body {
        let fs = w.numbers.name(w.current.0) == Some("NtFsControlFile");
        return w.control_own(m, id, fo, r, &c, fs);
    }
    let (s, info) = match &f.body {
        b if code >> 12 == 0x12 && !matches!(b, Body::Sock(_)) => (st::INVALID_DEVICE_REQUEST, 0),
        Body::Dev(Dev::Nsi) if code == nsi::CHANGES => return w.request(m, r, Op::Never),
        Body::Dev(Dev::Nsi) if code == nsi::CANCEL => {
            let of = if in_len == 8 { m.cpu.read_u64(input)? } else { m.cpu.read_u32(input)? as u64 };
            let pid = m.pid();
            match w.cancel_io(m, |io| io.pid == pid && io.req.file == id && (io.req.iosb == of || io.req.to == of)) {
                0 => (st::NOT_FOUND, 0),
                _ => (st::SUCCESS, 0),
            }
        }
        Body::Media(t) => media::control(w, m, *t, &c)?,
        Body::Filter(of) => return filters::control(w, m, id, *of, &r, &c),
        Body::Con(e) => console::control(w, m, e, f.access, &c)?,
        Body::Sock(_) => {
            drop(f);
            return afd::control(w, m, r, &c);
        }
        Body::Pipe(_) | Body::Dev(Dev::Pipes) | Body::Std(_) => return pipe::control(w, m, r, &f.body, &c),
        Body::Dev(d) => device_control(w, m, *d, &c)?,
        Body::Disk(n) => fsctl::control(w, m, *n, &c, have)?,
        Body::Mailslot { .. } | Body::Own(_) | Body::Over => (st::INVALID_DEVICE_REQUEST, 0),
    };
    let (pid, tid) = (m.pid(), m.tid());
    w.end_io(m, &r, pid, tid, s, info, false);
    Ok(s)
}

#[derive(Clone, Copy, Debug)]
pub struct Control {
    pub code: u32,
    pub input: u64,
    pub in_len: u64,
    pub out: u64,
    pub out_len: u64,
}

impl Control {
    pub fn read(&self, m: &mut Machine) -> Result<Vec<u8>, Out> {
        Ok(m.cpu.read_vec(self.input, self.in_len.min(1 << 24) as usize)?)
    }

    pub fn give(&self, m: &mut Machine, b: &[u8]) -> Result<(u32, u64), Out> {
        if self.out_len < b.len() as u64 {
            return Ok((st::BUFFER_TOO_SMALL, 0));
        }
        m.cpu.write(self.out, b)?;
        Ok((st::SUCCESS, b.len() as u64))
    }

    pub fn unknown<T>(&self, m: &mut Machine, what: &str) -> Result<T, Out> {
        let b = m.cpu.read_vec(self.input, self.in_len.min(256) as usize).unwrap_or_default();
        let hex: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
        unknown(format!(
            "unsupported request {:#x} to {what}, {} bytes in ({}), {} bytes out",
            self.code,
            self.in_len,
            hex.join(" "),
            self.out_len
        ))
    }
}

fn device_control(w: &mut Windows, m: &mut Machine, d: Dev, c: &Control) -> Result<(u32, u64), Out> {
    match (d, c.code) {
        (Dev::Null, _) => Ok((st::INVALID_DEVICE_REQUEST, 0)),
        // `IOCTL_BEEP_SET`: frequency and duration
        (Dev::Beep, 0x1_0000) => {
            let b = c.read(m)?;
            let Some([high, long]) =
                b.get(..8).map(|b| [0, 4].map(|i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap())))
            else {
                return Ok((st::INVALID_PARAMETER, 0));
            };
            match high {
                0 => {}
                0x25..=0x7fff => {
                    m.event(What::Process { text: format!("plays a tone of {high} Hz for {long} ms").into() })
                }
                _ => return Ok((st::INVALID_PARAMETER, 0)),
            }
            Ok((st::SUCCESS, 0))
        }
        (Dev::Beep, _) => Ok((st::INVALID_DEVICE_REQUEST, 0)),
        (Dev::Cng | Dev::Ksec, 0x39_0004 | 0x39_0008) => {
            let n = c.out_len.min(1 << 20);
            let b: Vec<u8> = (0..n.div_ceil(8)).flat_map(|_| m.cpu.random().to_le_bytes()).take(n as usize).collect();
            m.cpu.write(c.out, &b)?;
            m.flow(c.out, n, true, Place::Random);
            Ok((st::SUCCESS, n))
        }
        // encrypts and decrypts memory for this process, for all processes or for this logon
        (Dev::Ksec | Dev::Cng, 0x39_000e | 0x39_0012 | 0x39_0016 | 0x39_001a | 0x39_001e | 0x39_0022) => {
            let nr = (c.code - 0x39_000e) >> 2;
            let mut b = c.read(m)?;
            if b.is_empty() || b.len() % 8 != 0 || c.out_len < c.in_len {
                return Ok((st::INVALID_PARAMETER, 0));
            }
            cng::hide(&mut b, [m.pid(), 0, 1][nr as usize / 2], nr & 1 == 1);
            c.give(m, &b)
        }
        (Dev::Ksec | Dev::Cng, 0x39_007a | 0x39_007e) => {
            let hides = c.code == 0x39_007a;
            let mut b = c.read(m)?;
            match () {
                _ if b.is_empty() || b.len() % 8 != 0 || c.out_len < c.in_len => return Ok((st::INVALID_PARAMETER, 0)),
                _ if !hides && w.acting(m).user != token::sid(5, &[18]) => return Ok((st::ACCESS_DENIED, 0)),
                _ => cng::hide(&mut b, 2, !hides),
            }
            c.give(m, &b)
        }
        (Dev::Cng | Dev::Ksec, _) => cng::control(w, m, c),
        (Dev::Config, _) => pnp::control(w, m, c),
        (Dev::Mounts, _) => mounts(m, c),
        (Dev::Nsi, _) => nsi::control(w, m, c),
        (Dev::NetBt, 0x21_009a) => c.give(m, &Bytes::new().to(0x38).u32(1).0),
        (Dev::Dfs, 0x6_01e8) => Ok((st::NO_MORE_ENTRIES, 0)),
        (Dev::Dfs, 0x6_01e0) => Ok((st::BAD_NETWORK_PATH, 0)),
        (Dev::Around, 0x13_0023) => {
            m.event(What::Net { text: "queries the computers of the workgroup, which returns no list".into() });
            Ok((st::NO_BROWSER_SERVERS_FOUND, 0))
        }
        (Dev::Blocks, 0x22_413c | 0x22_4140) => {
            w.partial(m, "drivers provide no WMI data blocks (WmiOpenBlock)");
            Ok((st::WMI_GUID_NOT_FOUND, 0))
        }
        (Dev::Volume, _) => disk::control(m, Some(2), c),
        (Dev::Drive(l), 0x4d_0008) => disk::name(m, Some((l - b'A') as usize), c),
        (Dev::Drive(_), _) => disk::control(m, Some(2), c),
        (Dev::Disk, _) => disk::control(m, None, c),
        (Dev::Pnp(i), _) => {
            let all = devices::list(&m.sys.world.me, &m.cpu.profile);
            let x = &all[i as usize];
            match x.bus() {
                "USB" if x.id.starts_with(r"USB\ROOT_HUB") => usb::control(m, &all, i as usize, c),
                "HID" => hid::control(m, x, c),
                "STORAGE"
                    if let Some(i) = disk::PARTS.iter().position(|p| x.id.ends_with(&format!("#{:016X}", p.1))) =>
                {
                    disk::control(m, Some(i), c)
                }
                _ => c.unknown(m, &format!("the device {}", x.id)),
            }
        }
        _ => c.unknown(m, &format!("the device {d:?}")),
    }
}

fn mounts(m: &mut Machine, c: &Control) -> Result<(u32, u64), Out> {
    if matches!(c.code, 0x6d_0030 | 0x6d_0034 | 0x6d_0008) {
        let b = c.read(m)?;
        let names = [from_wide(&b), from_wide(b.get(1..).unwrap_or(&[]))];
        if root::more_drives(&m.sys.world.files).into_iter().any(|d| names.iter().any(|n| n.contains(&root::drive(d))))
        {
            return c.unknown(m, "the mount manager for an added drive");
        }
    }
    match c.code {
        // `IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH`, `IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS`
        0x6d_0030 | 0x6d_0034 => {
            let t = to_wide("C:");
            let b = Bytes::new().u32(t.len() as u32 + 4).raw(&t).u32(0);
            if c.out_len < b.0.len() as u64 {
                if c.out_len >= 4 {
                    m.cpu.write(c.out, &b.0[..4])?;
                }
                return Ok((st::BUFFER_OVERFLOW, 4));
            }
            c.give(m, &b.0)
        }
        // `IOCTL_MOUNTMGR_QUERY_POINTS`
        0x6d_0008 => {
            let texts =
                [to_wide(r"\DosDevices\C:"), vec![0x5c, 0x1f, 0x3a, 0x9e, 0, 0, 0x10, 0, 0, 0, 0, 0], to_wide(VOLUME)];
            let guid = [to_wide(&format!(r"\??\{}", root::VOLUME_ID)), texts[1].clone(), texts[2].clone()];
            let start = 8 + 2 * 24;
            let (mut head, mut tail) = (Bytes::new(), vec![]);
            for t in texts.iter().chain(&guid) {
                head = head.u32((start + tail.len()) as u32).u32(t.len() as u32);
                tail.extend(t)
            }
            let b = Bytes::new().u32((start + tail.len()) as u32).u32(2).raw(&head.0).raw(&tail);
            if c.out_len < b.0.len() as u64 {
                if c.out_len >= 8 {
                    m.cpu.write(c.out, &b.0[..8])?;
                }
                return Ok((st::BUFFER_OVERFLOW, 8));
            }
            c.give(m, &b.0)
        }
        // `IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT`
        0x6d_003c => c.give(m, &1u32.to_le_bytes()),
        _ => c.unknown(m, "the mount manager"),
    }
}
