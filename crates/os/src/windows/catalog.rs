//! Signature catalogs, which list the hashes of files that carry no signature themselves. The
//! service only finds the catalog for a hash, the program verifies the signature.

use super::rpc::{In, Ndr, No, Service};
use super::*;
use crate::vfs::{Data, HostFile, Kind};
use std::path::PathBuf;
use std::sync::OnceLock;

pub const SERVICE: Service =
    Service { id: "f50aac00-c7f3-428e-a022-a6b71bfb9d43", name: "signature catalogs", port: "keysvc", call };

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        2 => {
            let group = a.text()?;
            a.u16()?;
            let n = a.u32()?;
            if n > 64 || a.u32()? != n {
                return Err(No::Garbled);
            }
            let print = a.raw(n as usize)?;
            let (found, looked) = having(m, &group, &print);
            if found.is_empty() && n != 0 {
                let what = "files signed by a catalog outside C:\\Windows\\System32\\catroot count as unsigned";
                if w.noted.insert(what.into()) {
                    let hex: String = print.iter().map(|b| format!("{b:02x}")).collect();
                    m.note(format!("{what}. The first one has the hash {hex}: {looked}"), Sure::Partial)
                }
            }
            let o = Ndr::new().u32(found.len() as u32).ptr(!found.is_empty());
            if found.is_empty() {
                return Ok(o.u32(0));
            }
            let o = found.iter().fold(o.u32(found.len() as u32), |o, _| o.ptr(true));
            Ok(found.iter().fold(o, |o, n| o.text(n)).u32(0))
        }
        5 => Ok(Ndr::new().u32(0)),
        12 => Ok(Ndr::new().u32(1).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

pub(crate) fn having(m: &mut Machine, group: &str, print: &[u8]) -> (Vec<String>, String) {
    let files = &m.sys.world.files;
    let Some(dir) = files.find(&format!("/C:/Windows/System32/catroot/{}", group.replace(['/', '\\'], ""))) else {
        return (vec![], format!("there is no catalog folder {group}"));
    };
    let want = [&[4, print.len() as u8], print].concat();
    let has =
        |d: &[u8]| (0..d.len().saturating_sub(want.len() - 1)).any(|i| d[i] == 4 && d[i..i + want.len()] == want[..]);
    let list = files.list(dir);
    let file = |e: &crate::vfs::Entry| match files.get(e.id).map(|n| &n.kind) {
        Some(Kind::File(d)) => Some(d.clone()),
        _ => None,
    };
    let key = |h: &HostFile| (h.path.clone(), h.at.map_or(0, |a| a.0));
    // Windows has thousands of catalogs, so the hashes are read once, when the first program asks
    type Known = (HashMap<(PathBuf, u64), u32>, Vec<(u64, u32)>);
    static KNOWN: OnceLock<Known> = OnceLock::new();
    let (cats, starts) = KNOWN.get_or_init(|| {
        let all: Vec<_> =
            list.iter().filter_map(|e| if let Some(Data::Host(h)) = file(e) { Some(h) } else { None }).collect();
        let starts = pick::each(all.len(), |i| {
            let b = all[i].load();
            if b.first() != Some(&0x30) {
                return None;
            }
            let known = b.windows(10).filter(|w| w[0] == 4 && (w[1] == 20 || w[1] == 32));
            Some(known.map(|w| (u64::from_le_bytes(w[2..].try_into().unwrap()), i as u32)).collect::<Vec<_>>())
        });
        let cats = all
            .iter()
            .zip(&starts)
            .enumerate()
            .filter(|(_, x)| x.1.is_some())
            .map(|(i, x)| (key(x.0), i as u32))
            .collect();
        let mut starts = starts.into_iter().flatten().flatten().collect::<Vec<_>>();
        starts.sort_unstable();
        (cats, starts)
    });
    let start = print.first_chunk().map_or(0, |c| u64::from_le_bytes(*c));
    let maybe: Vec<_> =
        starts[starts.partition_point(|s| s.0 < start)..].iter().take_while(|s| s.0 == start).map(|s| s.1).collect();
    let looked = format!(
        "{} catalogs exist, {} were read before, {} of them contain a hash with the same start",
        list.len(),
        cats.len(),
        maybe.len()
    );
    let left: Vec<_> = list
        .iter()
        .filter_map(|e| match file(e)? {
            Data::Host(h) if cats.get(&key(&h)).is_some_and(|i| !maybe.contains(i)) => None,
            d => (d.len() < 64 << 20).then_some(e),
        })
        .collect();
    let found = left.into_iter().filter(|e| m.file_whole(e.id).is_some_and(|b| has(&b)));
    (found.map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect(), looked)
}
