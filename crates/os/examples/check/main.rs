//! Compares programs with their run on a real Linux; works only there.

#[cfg(unix)]
mod linux;

fn main() {
    #[cfg(unix)]
    linux::main();
    #[cfg(not(unix))]
    eprintln!("this compares with a real Linux and only runs there");
}
