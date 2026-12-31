//! Calls from services into programs, to methods of objects a program has handed out. The port of
//! the program first gets a connection request, then the interface to bind, then one call at a time.

use super::rpc::{uuid, Ndr};
use super::*;
use pretend_keep::Keep;

type Id = [u8; 16];
/// The interface with `RemQueryInterface` and `RemRelease`.
const KEEPER: &str = "00000134-0000-0000-c000-000000000046";
const ASK: u32 = 3;
const RELEASE: u32 = 5;
const RUN_DOWN: u32 = 12;
const RESULTS: usize = 0x38;
const CONNECT: u16 = 0x200a;
const CALL: u16 = 0x2001;
const BIND: u16 = 0x6001;
const CLOSED: u16 = 5;
const HEAD: usize = 0x18;
const LONG: usize = 0xc00;
const MOST: usize = 4096;

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Target {
    pub exporter: u64,
    object: u64,
    pub place: Id,
    interface: Id,
    refs: u32,
}

impl Target {
    pub fn read(b: &[u8]) -> Option<Target> {
        let u32 = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
        let u64 = |at: usize| Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?));
        let id = |at: usize| b.get(at..at + 16)?.try_into().ok();
        if b.get(..8)? != b"MEOW\x01\0\0\0" {
            return None;
        }
        Some(Target { interface: id(8)?, refs: u32(0x1c)?, exporter: u64(0x20)?, object: u64(0x28)?, place: id(0x30)? })
    }

    pub fn same(&self, o: &Target) -> bool {
        (self.exporter, self.object) == (o.exporter, o.object)
    }

    pub fn borrowed(&self) -> Target {
        Target { refs: 0, ..self.clone() }
    }
}

#[derive(Clone, Keep)]
enum Call {
    Do { to: Target, interface: Id, op: u32, args: Vec<u8> },
    Ask(Target, Id),
    Release(Target),
    For { place: Id, interface: Id, op: u32, args: Vec<u8> },
}

pub struct ForClient<'a> {
    pub place: Id,
    pub interface: &'a str,
    pub op: u32,
    pub args: Vec<u8>,
    pub by: [u8; 20],
    pub who: Arc<token::Token>,
}

type Way = (u64, u32);
#[derive(Clone, Default, Keep)]
struct Line {
    context: Option<(u64, u32)>,
    bound: Vec<Id>,
    calls: VecDeque<Call>,
    open: Option<(u32, u16)>,
    more: BTreeMap<(Id, Id), Option<(Id, u32)>>,
    asked: Option<(Id, Id)>,
    count: u32,
    by: Option<[u8; 20]>,
    who: Option<Arc<token::Token>>,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    lines: BTreeMap<Way, Line>,
    count: u32,
}

impl State {
    pub fn who_asks(&self, message: u32) -> Option<Arc<token::Token>> {
        let (way, kind) = self.with(message)?;
        Some(self.speaks(way, kind))
    }

    fn speaks(&self, way: Way, kind: u16) -> Arc<token::Token> {
        let own = || if way.1 == 0 { token::Token::system() } else { token::Token::of_system(20, "RpcSs") };
        self.lines.get(&way).and_then(|l| l.who.clone()).filter(|_| kind == CALL).unwrap_or_else(|| Arc::new(own()))
    }

    fn with(&self, message: u32) -> Option<(Way, u16)> {
        self.lines.iter().find_map(|(x, l)| l.open.filter(|o| o.0 == message).map(|o| (*x, o.1)))
    }
}

fn begin(n: u64) -> Ndr {
    let mix = |k: u64| (n ^ k).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27).to_le_bytes();
    let o = Ndr::new().u16(5).u16(7).u32s(&[1, 0]).raw(&mix(1)).raw(&mix(2)).raw(&[0; 0x1c]);
    o.raw(&mix(3)).raw(&mix(4)).raw(&[0; 0x38])
}

fn found(words: &[u8]) -> Option<(Id, u32)> {
    let b = words.get(RESULTS..RESULTS + 0x38)?;
    let u32 = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    (words[0] == rpc::RESPONSE as u8 && u32(0) != 0 && u32(4) == 1 && u32(8) == 0)
        .then(|| (b[0x28..].try_into().unwrap(), u32(0x14)))
}

impl Windows {
    fn back(&mut self) -> &mut State {
        Arc::make_mut(&mut self.back)
    }

    pub fn call_object(
        &mut self,
        m: &mut Machine,
        to: &Target,
        interface: &str,
        op: u32,
        args: impl FnOnce(Ndr) -> Ndr,
    ) {
        let args = args(Ndr::new()).b;
        self.push_call(m, to.exporter, Call::Do { to: to.clone(), interface: uuid(interface), op, args })
    }

    pub fn release_object(&mut self, m: &mut Machine, x: &Target) {
        if x.refs != 0 {
            self.push_call(m, x.exporter, Call::Release(x.clone()))
        }
    }

    fn push_call(&mut self, m: &mut Machine, exporter: u64, call: Call) {
        let line = self.back().lines.entry((exporter, 0)).or_default();
        if line.calls.len() >= MOST {
            return m.note("a program does not answer calls from a service, further calls are lost", Sure::Partial);
        }
        line.calls.push_back(call);
        self.next_call(m, (exporter, 0))
    }

    pub fn ask_object(&mut self, m: &mut Machine, exporter: u64, c: ForClient) {
        let s = self.back();
        s.count += 1;
        let way = (exporter, s.count);
        let calls =
            VecDeque::from([Call::For { place: c.place, interface: uuid(c.interface), op: c.op, args: c.args }]);
        s.lines.insert(way, Line { calls, by: Some(c.by), who: Some(c.who), ..Default::default() });
        self.next_call(m, way)
    }

    pub fn run_down(&mut self, m: &mut Machine, exporter: u64, objects: &[u64]) {
        let Some(place) = self.com.keeper(exporter) else { return };
        let s = self.back();
        s.count += 1;
        let way = (exporter, s.count);
        let n = objects.len() as u32;
        let args = objects.iter().fold(begin(exporter ^ s.count as u64).u32s(&[n, n]), |o, x| o.u64(*x)).b;
        let calls = VecDeque::from([Call::For { place, interface: uuid(KEEPER), op: RUN_DOWN, args }]);
        s.lines.insert(way, Line { calls, ..Default::default() });
        self.next_call(m, way)
    }

    pub fn exporter_gone(&mut self, m: &mut Machine, exporter: u64) {
        let all: Vec<Way> = self.back.lines.range((exporter, 0)..=(exporter, u32::MAX)).map(|l| *l.0).collect();
        for way in all {
            self.line_over(m, way, None)
        }
    }

    fn line_over(&mut self, m: &mut Machine, way: Way, words: Option<Vec<u8>>) {
        let Some(line) = self.back().lines.remove(&way) else { return };
        if let Some(by) = line.by {
            self.server_said(m, &by, words)
        }
    }

    fn other_interface(line: &mut Line, m: &mut Machine) -> bool {
        let Some(Call::Do { to, interface, .. }) = line.calls.front() else { return true };
        if to.interface == *interface {
            return true;
        }
        match line.more.get(&(to.place, *interface)) {
            Some(Some(_)) => {}
            None => {
                let ask = Call::Ask(to.clone(), *interface);
                line.calls.push_front(ask)
            }
            Some(None) => {
                m.note(format!("an object of a program has no interface {}", rpc::uuid_text(interface)), Sure::Partial);
                line.calls.pop_front();
                return false;
            }
        }
        true
    }

    fn next_call(&mut self, m: &mut Machine, way: Way) {
        let exporter = way.0;
        let line = self.back().lines.entry(way).or_default();
        while line.open.is_none() && !Self::other_interface(line, m) {}
        let first = match line.calls.front().filter(|_| line.open.is_none()) {
            Some(Call::Do { interface, .. } | Call::For { interface, .. }) => *interface,
            Some(_) => uuid(KEEPER),
            None => return,
        };
        let place =
            self.com.listens(exporter).map(|(pid, port)| (pid, self.walk(0, &format!(r"\RPC Control\{port}"), true)));
        let (Some((pid, Ok(obj::Walk::Is(port)))), Some(keeper)) = (place, self.com.keeper(exporter)) else {
            m.note("a service has a call for an object of a program that cannot be reached", Sure::Partial);
            return self.line_over(m, way, None);
        };
        let line = self.back().lines.entry(way).or_default();
        line.count += 1;
        let context = line.context;
        let mut long = vec![];
        let (kind, words) = match line.bound.iter().position(|i| *i == first) {
            _ if line.context.is_none() => (CONNECT, vec![]),
            None => {
                let b = Ndr::new().u32s(&[rpc::BIND, 0, 0]).raw(&first).u32s(&[0, 1, line.bound.len() as u32]);
                (BIND, b.raw(&[0; 0x20]).b)
            }
            Some(bound) => {
                let o = begin(exporter.wrapping_add(line.count as u64));
                let (place, op, args) = match line.calls.pop_front().unwrap() {
                    Call::Do { to, interface, op, args } => {
                        let other = line.more.get(&(to.place, interface)).copied().flatten();
                        (other.map_or(to.place, |o| o.0), op, o.raw(&args))
                    }
                    Call::For { place, op, args, .. } => (place, op, Ndr::new().raw(&args)),
                    Call::Ask(of, interface) => {
                        line.asked = Some((of.place, interface));
                        (keeper, ASK, o.raw(&of.place).u32(5).u16(1).u32(1).raw(&interface))
                    }
                    Call::Release(x) => {
                        let mut all = vec![(x.place, x.refs)];
                        all.extend(line.more.iter().filter(|(k, _)| k.0 == x.place).filter_map(|(_, v)| *v));
                        line.more.retain(|k, _| k.0 != x.place);
                        let o = o.u16(all.len() as u16).u32(all.len() as u32);
                        (keeper, RELEASE, all.iter().fold(o, |o, (place, refs)| o.raw(place).u32s(&[*refs, 0])))
                    }
                };
                let is_long = args.b.len() > LONG;
                let b = Ndr::new().u32s(&[rpc::REQUEST, 0, if is_long { 5 } else { 1 }, line.count, bound as u32, op]);
                let b = b.raw(&[0; 0x18]).raw(&place);
                if is_long {
                    long = args.b;
                    (CALL, b.u32s(&[long.len() as u32, 0]).b)
                } else {
                    (CALL, b.raw(&args.b).b)
                }
            }
        };
        let who = self.back.speaks(way, kind);
        let from = if way.1 == 0 { dcom::own_pid(self) } else { self.around.number(com::OWN_PID) };
        let open = self.message_to(m, port, kind, &words, long, (from, 0xf4c), who, context);
        self.back().lines.entry(way).or_default().open = Some((open, kind));
        if kind == CONNECT && way.1 == 0 {
            m.event(What::Process { text: format!("a service calls an object of process {pid}").into() })
        }
    }

    pub fn call_connected(&mut self, m: &mut Machine, message: u32, context: Option<(u64, u32)>) -> bool {
        let Some((way, CONNECT)) = self.back.with(message) else { return false };
        if context.is_none() {
            m.note("a program does not accept calls from services", Sure::Partial);
            self.line_over(m, way, None);
            return true;
        }
        let line = self.back().lines.entry(way).or_default();
        (line.context, line.open) = (context, None);
        self.next_call(m, way);
        true
    }

    pub fn call_answered(&mut self, m: &mut Machine, message: u32, words: &[u8], long: &[u8]) -> bool {
        let Some((way, asked @ (CALL | BIND))) = self.back.with(message) else { return false };
        let line = self.back().lines.entry(way).or_default();
        line.open = None;
        if let Some(k) = line.asked.take_if(|_| asked == CALL) {
            line.more.insert(k, found(words));
        }
        match (asked, words.first_chunk().map_or(u32::MAX, |b| u32::from_le_bytes(*b))) {
            (BIND, rpc::BIND) => line.bound.extend(words.get(12..28).map(|b| Id::try_from(b).unwrap())),
            (CALL, rpc::RESPONSE) if way.1 != 0 => {
                let u32 = |at: usize| words.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
                let all = if u32(8) & 4 != 0 {
                    &long[..long.len().min(u32(HEAD) as usize)]
                } else {
                    words.get(HEAD..).unwrap_or(&[])
                };
                self.close_line(m, way);
                self.line_over(m, way, Some(all.to_vec()));
                return true;
            }
            (CALL, rpc::RESPONSE) => {}
            _ => {
                m.note(format!("a program rejected a call from a service: {}", rpc::dump(words)), Sure::Partial);
                if asked == BIND || way.1 != 0 {
                    self.line_over(m, way, None);
                    return true;
                }
            }
        }
        self.next_call(m, way);
        true
    }

    fn close_line(&mut self, m: &mut Machine, way: Way) {
        let context = self.back.lines.get(&way).and_then(|l| l.context);
        let port = self.com.listens(way.0).map(|(_, port)| self.walk(0, &format!(r"\RPC Control\{port}"), true));
        if let (Some(context), Some(Ok(obj::Walk::Is(port)))) = (context, port) {
            let now = filetime(m.unix());
            let who = self.back.speaks(way, CLOSED);
            self.message_to(m, port, CLOSED, &now.to_le_bytes(), vec![], (0, 0), who, Some(context));
        }
    }
}
