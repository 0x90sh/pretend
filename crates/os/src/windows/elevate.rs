//! The Application Information service, which starts elevated programs. The consent prompt is always
//! accepted.

use super::launch::Launch;
use super::rpc::{In, Ndr, No, Service};
use super::token::Token;
use super::*;

pub const LAUNCH: Service = Service {
    id: "201ef99a-7fa0-444c-9399-19ba84f12a1a",
    name: "elevated start",
    port: "LRPC-3f61b7c90de2845a1c",
    call,
};

const WRONG: u32 = 87;

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    if op != 0 {
        return Err(No::Unknown("".into()));
    }
    let program = if a.ptr()? { a.text()? } else { String::new() };
    let line = if a.ptr()? { a.text()? } else { String::new() };
    let (how, flags) = (a.u32()?, a.u32()?);
    let folder = a.text()?;
    a.text()?;
    let title = a.ptr()?;
    a.u32s(7)?;
    let (used, show) = (a.u32()?, a.u16()? as u32);
    if title {
        a.text()?;
    }
    a.u32s(2)?;
    let o = Ndr::new();
    if program.is_empty() && line.is_empty() {
        return Ok(o.u32s(&[0; 5]).u32(WRONG));
    }
    let own = m.pid();
    let (at, more) = (w.procs[&own].token, how & 1 != 0);
    let caller = w.objs.get(at).and_then(|o| if let Ob::Token(t) = &o.kind { Some((**t).clone()) } else { None });
    let mut token = caller.unwrap_or_else(|| Token::user(&m.sys.world.me, 0x3_e7a1));
    if more && token.integrity < 12288 {
        let what = if program.is_empty() { &line } else { &program };
        m.event(What::Process { text: format!("requests administrator rights for {what}, which are granted").into() });
        token = Token::user(&m.sys.world.me, token.logon ^ 0x3c).raised();
    }
    let command = if line.is_empty() { format!("\"{program}\"") } else { line };
    let l = Launch {
        command,
        program: Some(program).filter(|p| !p.is_empty()),
        folder,
        parent: own,
        token: Some(token),
        show: if used & 1 != 0 { show } else { 1 },
        suspended: flags & 4 != 0,
        ..Default::default()
    };
    Ok(match w.launch(m, l)? {
        Ok((pid, tid)) => {
            let (p, t) = (w.procs[&pid].obj, w.tasks[&tid].obj);
            let (p, t) = (w.new_handle(m, p, 0x1f_ffff, 0), w.new_handle(m, t, 0x1f_ffff, 0));
            // `TokenElevationTypeFull` or `TokenElevationTypeLimited`
            o.u32s(&[p as u32, t as u32, pid, tid, if more { 2 } else { 3 }, 0])
        }
        Err(e) => o.u32s(&[0; 5]).u32(e),
    })
}
