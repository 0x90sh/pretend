//! Files that stay with the caller until the program opens them. The machine knows their names and
//! sizes, and the content comes over the connection of a running command; the caller only hands out
//! what it has offered.

use crate::brake::lock;
use crate::engine::Caller;
use crate::look::unb64;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub const QUESTION: &str = "{\"want\":";
pub const ANSWER: &str = "{\"file\":";
/// Begins a line with the next part of a file that the client writes before the answer comes.
pub const PART: &str = "{\"part\":";
const PIECE: u64 = 32 << 20;
const MOST: u64 = 1 << 30;

type Answer = Result<Vec<u8>, String>;

pub struct Line {
    to: Mutex<Box<dyn Write + Send>>,
    waiting: Mutex<HashMap<u64, Sender<Answer>>>,
    who: Arc<Caller>,
    lends: AtomicBool,
}

static BUSY: Mutex<Vec<Weak<Line>>> = Mutex::new(vec![]);

pub struct Busy(Weak<Line>);
impl Drop for Busy {
    fn drop(&mut self) {
        let mut all = lock(&BUSY);
        if let Some(i) = all.iter().rposition(|l| l.ptr_eq(&self.0)) {
            all.remove(i);
        }
    }
}

impl Line {
    pub fn new(to: impl Write + Send + 'static, who: Arc<Caller>) -> Line {
        Line { to: Mutex::new(Box::new(to)), waiting: Default::default(), who, lends: false.into() }
    }

    pub fn send(&self, t: &[u8]) -> bool {
        let mut to = lock(&self.to);
        to.write_all(t).and_then(|_| to.flush()).is_ok()
    }

    pub fn lends(&self) {
        self.lends.store(true, Ordering::SeqCst)
    }

    pub fn busy(self: &Arc<Line>) -> Busy {
        let me = Arc::downgrade(self);
        if self.lends.load(Ordering::SeqCst) {
            lock(&BUSY).push(me.clone())
        }
        Busy(me)
    }

    pub fn answered(&self, l: &str) {
        let Ok(v) = serde_json::from_str::<Value>(l) else { return };
        let Some(to) = v["file"].as_u64().and_then(|n| lock(&self.waiting).remove(&n)) else { return };
        let bytes = v["b64"].as_str().and_then(unb64);
        let _ = to.send(bytes.ok_or_else(|| v["error"].as_str().unwrap_or("the answer is malformed").into()));
    }

    fn part(&self, offer: &str, path: &str, from: u64, len: u64, all: u64) -> Answer {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let (send, back) = channel();
        lock(&self.waiting).insert(id, send);
        let q = json!({"id": id, "offer": offer, "path": path, "from": from, "len": len, "all": all});
        let mut r = Err("the connection was closed".to_string());
        if self.send(format!("{QUESTION}{q}}}\n").as_bytes()) {
            loop {
                match back.recv_timeout(Duration::from_millis(100)) {
                    Ok(a) => r = a,
                    Err(RecvTimeoutError::Timeout) if !self.who.has_left() => continue,
                    _ => {}
                }
                break;
            }
        }
        lock(&self.waiting).remove(&id);
        r.and_then(|b| if b.len() as u64 == len { Ok(b) } else { Err("its size has changed".into()) })
    }
}

pub fn fetch(offer: &str, path: &Path, len: u64) -> Answer {
    if len > MOST {
        return Err(format!("it has {}, at most {} are allowed", crate::say::size(len), crate::say::size(MOST)));
    }
    let lines: Vec<Arc<Line>> = lock(&BUSY).iter().rev().filter_map(Weak::upgrade).collect();
    let mut why = "no connected client has it".to_string();
    'next: for l in lines {
        let mut b = Vec::with_capacity(len as usize);
        while (b.len() as u64) < len {
            let from = b.len() as u64;
            match l.part(offer, &path.to_string_lossy(), from, PIECE.min(len - from), len) {
                Ok(p) => b.extend(p),
                Err(e) => {
                    why = e;
                    continue 'next;
                }
            }
        }
        return Ok(b);
    }
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Me = Arc<Mutex<Option<Weak<Line>>>>;
    struct Lender(Me, fn(&Value) -> String);
    impl Write for Lender {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let v: Value = serde_json::from_slice(b).unwrap();
            let l = lock(&self.0).as_ref().unwrap().upgrade().unwrap();
            let a = format!("{ANSWER}{},{}}}", v["want"]["id"], (self.1)(&v["want"]));
            std::thread::spawn(move || l.answered(&a));
            Ok(b.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn lender(with: fn(&Value) -> String) -> Arc<Line> {
        let me = Me::default();
        let l = Arc::new(Line::new(Lender(me.clone(), with), Default::default()));
        *lock(&me) = Some(Arc::downgrade(&l));
        l.lends();
        l
    }

    #[test]
    fn one_who_has_it_is_enough() {
        let path = Path::new("a/b.dll");
        assert!(fetch("x", path, 3).unwrap_err().contains("no connected client"));
        let has = lender(|w| format!("\"b64\":\"{}\"", if w["path"] == "a/b.dll" { "YWJj" } else { "" }));
        let not = lender(|_| "\"error\":\"there is no such file\"".into());
        let one = not.busy();
        assert_eq!(fetch("x", path, 3).unwrap_err(), "there is no such file");
        let (two, three) = (has.busy(), not.busy());
        assert_eq!(fetch("x", path, 3).unwrap(), b"abc");
        assert!(fetch("x", path, 4).is_err(), "another size");
        assert!(fetch("x", path, MOST + 1).unwrap_err().contains("at most"));
        drop((one, two, three));
        assert!(fetch("x", path, 3).unwrap_err().contains("no connected client"));
    }
}
