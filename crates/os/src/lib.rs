//! The operating systems around the program. Nothing in here opens a file, connection or process of
//! the host, except files the user provided by name (see [`vfs::HostFile`]).

#[macro_use]
mod step;

pub mod bare;
pub mod elf;
pub mod event;
pub mod kernel;
pub mod linux;
pub mod machine;
mod md5;
pub mod net;
pub mod owner;
pub mod pe;
mod short;
pub mod tls;
pub mod vfs;
pub mod windows;
pub mod world;

pub use event::{Event, Sure, What};
pub use machine::{Answer, End, Machine, Need, Os, Snap, Stop, Unknown};
