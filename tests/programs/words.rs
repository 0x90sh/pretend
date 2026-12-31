#[inline(never)]
fn say(t: &str) {
    println!("{t}");
}

fn main() {
    let n = std::env::args().count();
    if n > 1 {
        say("unknown role");
    }
    if n > 2 {
        say("no such record");
    }
    if n > 3 {
        say("length");
    }
    say("login first");
}
