//! An archive with the system files of a Windows installation, for hosts without Windows. Layout:
//! `PRETENDW`, the individually compressed files, a compressed index, then offset and size of the
//! index; identical content is stored once.

use super::pick::{each, line, listed, Picked, CATALOGUES};
use super::themes;
use crate::pe::Pe;
use crate::vfs::HostFile;
use miniz_oxide::{deflate::compress_to_vec_zlib, inflate::decompress_to_vec_zlib_with_limit};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

const MAGIC: &[u8; 8] = b"PRETENDW";
const LIST: u64 = 64 << 20;

pub fn piece(path: &Path, at: u64, size: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(at))?;
    let mut b = vec![];
    f.take(size).read_to_end(&mut b)?;
    decompress_to_vec_zlib_with_limit(&b, len as usize).map_err(|_| std::io::Error::other("the data is damaged"))
}

pub fn read(path: &Path) -> Result<Vec<(String, HostFile)>, String> {
    let no = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let mut f = std::fs::File::open(path).map_err(no)?;
    let mut b = [0; 8];
    f.read_exact(&mut b).map_err(no)?;
    if b != *MAGIC {
        return Err(format!("{} was not made by pretend pack", path.display()));
    }
    let end = f.seek(SeekFrom::End(-16)).map_err(no)?;
    let mut b = [0; 16];
    f.read_exact(&mut b).map_err(no)?;
    let (at, size) = (u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap()));
    if at.checked_add(size) != Some(end) {
        return Err(format!("{} is not complete, copy it again", path.display()));
    }
    let t = piece(path, at, size, LIST).map_err(no)?;
    let one = |l: &str| -> Option<(String, HostFile)> {
        let (at, l) = l.split_once(' ')?;
        let (size, l) = l.split_once(' ')?;
        let p = line(l)?;
        Some((p.place, HostFile::packed(path.into(), p.len, at.parse().ok()?, size.parse().ok()?)))
    };
    String::from_utf8_lossy(&t)
        .lines()
        .map(one)
        .collect::<Option<_>>()
        .ok_or(format!("the list in {} is damaged", path.display()))
}

/// The hash by which a catalog identifies a file, computed without its signature and checksum.
fn print(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    let Ok((pe, _)) = Pe::head(b) else { return Sha256::digest(b).into() };
    let nt = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
    let sum = nt + 24 + 64;
    let entry = nt + 24 + if pe.bits == 64 { 112 } else { 96 } + 4 * 8;
    if entry + 8 > b.len() {
        return Sha256::digest(b).into();
    }
    let sign = u32::from_le_bytes(b[entry..entry + 4].try_into().unwrap()) as usize;
    let end = if sign > entry { sign.min(b.len()) } else { b.len() };
    h.update(&b[..sum]);
    h.update(&b[sum + 4..entry]);
    h.update(&b[entry + 8..end]);
    h.update(&[0; 8][..(8 - end % 8) % 8]);
    h.finalize().into()
}

fn prints(b: &[u8]) -> impl Iterator<Item = [u8; 32]> + '_ {
    b.windows(34).filter(|w| w[0] == 4 && w[1] == 32).map(|w| w[2..].try_into().unwrap())
}

fn catalogues(root: &Path, list: &[Picked]) -> HashSet<String> {
    let (cats, files): (Vec<_>, Vec<_>) =
        list.iter().partition(|p| p.place.to_lowercase().starts_with(&CATALOGUES.to_lowercase()));
    let own: HashMap<[u8; 32], usize> =
        each(files.len(), |i| std::fs::read(root.join(&files[i].from)).map(|b| print(&b)))
            .into_iter()
            .enumerate()
            .filter_map(|(i, p)| Some((p.ok()?, i)))
            .collect();
    let known = each(cats.len(), |i| {
        let b = std::fs::read(root.join(&cats[i].from)).unwrap_or_default();
        prints(&b).filter_map(|p| own.get(&p).copied()).collect::<HashSet<_>>()
    });
    let mut of: HashMap<usize, Vec<usize>> = HashMap::new();
    known.iter().enumerate().for_each(|(c, k)| k.iter().for_each(|f| of.entry(*f).or_default().push(c)));
    let mut of: Vec<_> = of.into_values().collect();
    of.sort_by_key(|c| (c.len(), c[0]));
    let mut taken = HashSet::new();
    for c in of {
        if !c.iter().any(|c| taken.contains(c)) {
            taken.insert(*c.iter().min_by_key(|c| (cats[**c].len, **c)).unwrap());
        }
    }
    taken.into_iter().map(|c| cats[c].place.clone()).collect()
}

pub fn write(root: &Path, to: &Path, say: &mut (dyn FnMut(&str) + Send)) -> Result<(usize, u64), String> {
    let no = |e: std::io::Error| format!("cannot write {}: {e}", to.display());
    let part = to.with_extension("part");
    let mut out = std::io::BufWriter::new(std::fs::File::create(&part).map_err(no)?);
    say("searching for the Windows system files");
    let list = listed(root, None)?;
    say("searching for their signatures");
    let cats = catalogues(root, &list);
    let cat = CATALOGUES.to_lowercase();
    let list: Vec<_> =
        list.into_iter().filter(|p| !p.place.to_lowercase().starts_with(&cat) || cats.contains(&p.place)).collect();
    let all: u64 = list.iter().map(|p| p.len).sum();
    out.write_all(MAGIC).map_err(no)?;
    type Known = HashMap<[u8; 32], (u64, u64)>;
    let state = Mutex::new((out, MAGIC.len() as u64, Known::new(), 0u64, 0u64));
    let (say, failed) = (Mutex::new(say), Mutex::new(None));
    let places = each(list.len(), |i| {
        if failed.lock().unwrap().is_some() {
            return None;
        }
        let b = std::fs::read(root.join(&list[i].from)).ok().filter(|b| b.len() as u64 == list[i].len)?;
        let sum: [u8; 32] = Sha256::digest(&b).into();
        let known = state.lock().unwrap().2.get(&sum).copied();
        let packed = if known.is_none() { compress_to_vec_zlib(&b, 6) } else { vec![] };
        let mut s = state.lock().unwrap();
        s.3 += b.len() as u64;
        if s.3 * 10 / all.max(1) > s.4 {
            s.4 = s.3 * 10 / all.max(1);
            say.lock().unwrap()(&format!("{} % of {} MB", s.4 * 10, all >> 20))
        }
        if let Some(p) = known.or_else(|| s.2.get(&sum).copied()) {
            return Some(p);
        }
        let p = (s.1, packed.len() as u64);
        if let Err(e) = s.0.write_all(&packed) {
            *failed.lock().unwrap() = Some(e);
            return None;
        }
        s.1 += p.1;
        s.2.insert(sum, p);
        Some(p)
    });
    let failed = failed.into_inner().unwrap();
    let (mut out, at, ..) = state.into_inner().unwrap();
    let there: Vec<_> = list.iter().zip(places).filter_map(|(p, at)| Some((p, at?))).collect();
    let mut theme = String::new();
    let mut at = at;
    if failed.is_none() {
        say.lock().unwrap()("reading the visual theme");
        let files = list.iter().map(|p| (p.place.clone(), HostFile::new(root.join(&p.from), p.len))).collect();
        let source = themes::Source::new(&super::root::only(files), None, None);
        match source.theme() {
            Ok(t) => {
                let b = source.write(t);
                let z = compress_to_vec_zlib(&b, 6);
                out.write_all(&z).map_err(no)?;
                theme = format!("{at} {} {} {}\n", z.len(), b.len(), themes::NAME);
                at += z.len() as u64
            }
            Err(e) => say.lock().unwrap()(&format!("controls will use the classic look: {e}")),
        }
    }
    let t: String =
        there.iter().map(|(p, (at, size))| format!("{at} {size} {} {}\n", p.len, p.place)).chain([theme]).collect();
    let t = compress_to_vec_zlib(t.as_bytes(), 6);
    let end = [at.to_le_bytes(), (t.len() as u64).to_le_bytes()].concat();
    let done = failed
        .map_or(Ok(()), Err)
        .and_then(|_| out.write_all(&t))
        .and_then(|_| out.write_all(&end))
        .and_then(|_| out.into_inner().map_err(|e| e.into_error())?.sync_all());
    if let Err(e) = done.and_then(|_| std::fs::rename(&part, to)) {
        let _ = std::fs::remove_file(&part);
        return Err(no(e));
    }
    Ok((there.len(), at + t.len() as u64 + 16))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn there_and_back() {
        let dir = std::env::temp_dir().join(format!("pretend-pack-{}", std::process::id()));
        let sys = dir.join("Windows/System32");
        std::fs::create_dir_all(&sys).unwrap();
        for (n, b) in
            [("ntdll.dll", &b"one"[..]), ("c_1252.nls", &[7; 9000]), ("c_437.nls", &[7; 9000]), ("secret.txt", b"mine")]
        {
            std::fs::write(sys.join(n), b).unwrap()
        }
        let to = dir.join("windows.pack");
        write(&dir, &to, &mut |_| ()).unwrap();
        let l = read(&to).unwrap();
        assert_eq!(
            l.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            ["Windows/System32/c_1252.nls", "Windows/System32/c_437.nls", "Windows/System32/ntdll.dll"]
        );
        assert!(l[0].1.data()[..] == [7; 9000] && l[1].1.data() == l[0].1.data() && l[2].1.data()[..] == *b"one");
        assert!(std::fs::metadata(&to).unwrap().len() < 1000);
        let b = std::fs::read(&to).unwrap();
        std::fs::write(&to, &b[..b.len() - 9]).unwrap();
        assert!(read(&to).err().unwrap().contains("not complete"));
        std::fs::write(&to, [&b"PRETENDX"[..], &b[8..]].concat()).unwrap();
        assert!(read(&to).err().unwrap().contains("not made by"));
        std::fs::remove_dir_all(&dir).unwrap()
    }
}
