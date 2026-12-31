//! The credential vaults behind `vaultcli.dll`, empty as on a new machine. The interface is
//! undocumented, so the formats are those the library accepts.

use super::rpc::{Held, In, Ndr, No, Service};
use super::*;

pub const VAULT: Service = Service { id: "bb8b98e8-84dd-45e7-9f34-c3fb6155eeed", name: "vault", port: "Vault", call };

const NOT_FOUND: u32 = 1168;
const INVALID_HANDLE: u32 = 6;

struct Vault {
    id: &'static str,
    name: &'static str,
    folder: &'static str,
}

const ALL: [Vault; 2] = [
    Vault {
        id: "4bf4c442-9b8a-41a0-b380-dd4a704ddb28",
        name: "Web Credentials",
        folder: r"\4BF4C442-9B8A-41A0-B380-DD4A704DDB28",
    },
    Vault { id: "77bc582b-f0a6-4e15-4e80-61736b6f3b29", name: "Windows Credentials", folder: "" },
];

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        12 => {
            m.event(What::Process { text: "lists the credential vaults of the user".into() });
            let ids = ALL.iter().flat_map(|v| rpc::uuid(v.id)).collect::<Vec<_>>();
            return Ok(o.u32(ALL.len() as u32).ptr(true).u32(ALL.len() as u32).raw(&ids).u32(0));
        }
        9 => {
            let id = a.raw(16)?;
            let which = ALL.iter().position(|v| rpc::uuid(v.id)[..] == id);
            return Ok(match which {
                Some(i) => o.raw(&w.rpc.add(Held::Vault(i as u8))).u32(0),
                None => o.raw(&[0; 20]).u32(NOT_FOUND),
            });
        }
        5 | 10 | 11 => {}
        _ => return Err(No::Unknown(String::new())),
    }
    let h = a.handle()?;
    let Some(Held::Vault(i)) = w.rpc.get(&h) else {
        return Ok(if op == 10 { o.raw(&[0; 20]) } else { o.u32(0).u32(0) }.u32(INVALID_HANDLE));
    };
    let v = &ALL[*i as usize];
    match op {
        5 if *i == 1 && !w.creds.is_empty() => {
            Err(No::Unknown("credentials saved by a program are not supported as vault items".into()))
        }
        5 => {
            m.event(What::Process {
                text: format!("lists the credentials in the vault {}, none found", v.name).into(),
            });
            Ok(o.u32(0).ptr(false).u32(0))
        }
        10 => {
            w.rpc.remove(&h);
            Ok(o.raw(&[0; 20]).u32(0))
        }
        _ => {
            a.u32()?;
            let what = a.u16()?;
            let text = match what {
                1 => v.name.to_string(),
                4 => format!(r"C:\Users\{}\AppData\Local\Microsoft\Vault{}", m.sys.world.me.user, v.folder),
                _ => return Err(No::Unknown(format!("unsupported vault property {what}"))),
            };
            Ok(o.u16(what).u16(what).ptr(true).text(&text).u32(0))
        }
    }
}
