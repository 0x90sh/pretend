//! Compares the emulator with a real processor, on generated instructions only: `forms` covers
//! single instructions, `x87` every x87 encoding, `blocks` random sequences and `ring` the system
//! level. `run` and `elf` serve the comparison of the other architectures.

#[cfg_attr(not(unix), allow(dead_code))]
mod gen;
#[cfg(unix)]
mod native;
#[cfg(windows)]
mod ring;
mod run;
#[cfg(unix)]
mod test;
#[cfg(windows)]
mod whp;
#[cfg(unix)]
mod x87;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let [_, mode, from, to] = &args[..] {
        if mode == "run" {
            return run::main(from, to);
        }
    }
    if args.len() > 3 && args[1] == "elf" {
        return run::elf(&args[2..]);
    }

    #[cfg(windows)]
    if args.len() > 1 && args[1] == "ring" {
        return ring::main(&args[2..]);
    }

    #[cfg(unix)]
    test::main();
    #[cfg(not(unix))]
    {
        eprintln!("the judge of x86 runs on Linux only, from Windows with: bash tools/w.sh judge forms");
        std::process::exit(2);
    }
}
