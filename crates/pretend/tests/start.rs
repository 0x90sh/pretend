//! Commands that start at the same time have to share one background process, or their sessions are
//! lost.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn pretend(home: &std::path::Path, what: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pretend"));
    c.arg(what)
        .env("PRETEND_HOME", home)
        .env("PRETEND_PLACE", "here")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

fn running(l: &mut [Child]) -> usize {
    l.iter_mut().filter_map(|c| c.try_wait().unwrap().is_none().then_some(())).count()
}

fn until(l: &mut [Child], n: usize) -> bool {
    (0..200).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        running(l) == n
    })
}

#[test]
fn one_for_a_folder() {
    let home = std::env::temp_dir().join(format!("pretend-start-{}", std::process::id()));
    let start = || (0..5).map(|_| pretend(&home, "daemon").spawn().unwrap()).collect::<Vec<_>>();
    let mut first = start();
    let one = until(&mut first, 1);
    let stopped = pretend(&home, "stop").status().unwrap().success();
    let mut next = start();
    let gone = until(&mut first, 0);
    let again = until(&mut next, 1);
    let last = pretend(&home, "stop").status().unwrap().success() && until(&mut next, 0);
    for c in first.iter_mut().chain(&mut next) {
        let _ = c.kill();
    }
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!((one, stopped, gone, again, last), (true, true, true, true, true));
}
