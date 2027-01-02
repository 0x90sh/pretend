//! The commands and their options. The command line, the help texts and MCP are all generated from
//! this table.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty {
    Text,
    Num,
    Flag,
    List,
    /// Text, `@FILE` for the content of a file, or `hex:...`.
    Bytes,
    /// `INSIDE=LOCAL` or just `LOCAL`, repeatable. A folder is taken whole.
    Files,
    File,
    /// The root folder of a Linux system.
    Root,
    Save,
}

pub struct Opt {
    pub name: &'static str,
    pub ty: Ty,
    pub about: &'static str,
}

pub struct Cmd {
    pub name: &'static str,
    pub about: &'static str,
    pub words: &'static [&'static str],
    pub opts: &'static [Opt],
    pub example: &'static str,
}

const fn o(name: &'static str, ty: Ty, about: &'static str) -> Opt {
    Opt { name, ty, about }
}
use std::borrow::Cow;
use Ty::*;

/// What `--at` takes.
pub const AT_ABOUT: &str = "moment: main@12,345, t3 (end of branch t3), now-1, first ADDR, last ADDR, FUNC#2, \"after main@12,345\" (once that call has returned), start, end, unpacked (start of the original program in a packed file, \"unpacked in 2004\" for process 2004) or a name from note. Default: where the last command ended";
const AT: Opt = o("at", Text, AT_ABOUT);
const LINES: Opt = o("lines", Num, "maximum lines (40)");
const PROCESS: Opt =
    o("process", Num, "the program of another process that this one started, by the number that run names");

pub const CMDS: &[Cmd] = &[
    Cmd {
        name: "open",
        about: "Load a program into a fresh machine: ELF, PE, raw code, or a session saved with note. Scripts, .lnk, .msi and .reg files start with the program Windows associates with them. Nothing runs yet. Without a file, list the sessions.",
        words: &["file", "args"],
        opts: &[
            o("file", File, "program to load"),
            o("args", List, "program arguments"),
            o("stdin", Bytes, "standard input: text, @FILE or hex:4142"),
            o("files", Files, "additional files, INSIDE=LOCAL (C:\\data\\in.txt=in.txt, also \\\\server\\share\\in.txt), INSIDE=LOCAL@2026-11-30 for another date. LOCAL alone is placed next to the program. The program's own folder keeps its layout"),
            o("root", Root, "Linux: root folder with loader and libraries, in place of the system files that Pretend finds itself"),
            o("env", List, "environment variables, NAME=value"),
            o("host", Text, "computer name"),
            o("user", Text, "user name"),
            o("domain", Text, "Windows: the domain of the computer and its user, corp.example"),
            o("ram", Text, "installed memory, 4G or 8192M (16G)"),
            o("date", Text, "initial clock in UTC, \"2026-12-24 18:30\""),
            o("uptime", Text, "time since the system started, 25m, 3h or 12d (41m)"),
            o("path", Text, "path of the program inside the machine"),
            o("cwd", Text, "working directory inside the machine"),
            o("admin", Flag, "Windows: run as administrator. Implied if the manifest requests it"),
            o("service", Text, "Windows: start it through the service manager under this name, as SYSTEM and without a screen"),
            o("net", Text, "off (default), play: every name resolves and answers, ask: stop at every connection"),
            o("seed", Num, "create a different machine: random numbers, addresses, names, serial numbers and user files (1)"),
            o("cores", Num, "number of logical processors (12)"),
            o("preferred", Flag, "Windows: load the program at the address in its header instead of another one"),
            o("raw", Flag, "treat the file as raw code"),
            o("arch", Text, "raw: x64 x86 x16 arm64 arm thumb cortexm riscv64 riscv32 mips mipsel mips64 mips64el ppc ppc64 ppc64el sparc sparc64 s390x m68k tricore. Any program also accepts a processor model: haswell, zen2, cortex-m4, 68040, alderlake-avx512"),
            o("bits", Num, "raw: 64, 32 or 16, for x86"),
            o("base", Text, "raw: address of the first byte"),
            o("entry", Text, "raw: offset of the first instruction. Windows library: export to call"),
            o("os", Text, "raw: linux, windows or none. none runs an ELF as firmware, without an operating system"),
            o("svd", File, "firmware: SVD file that names the registers of the microcontroller"),
            o("console", Flag, "Windows: use a console window instead of pipes"),
            o("memory", Num, "memory limit in MB (2048)"),
            o("disk", Num, "limit for files and output in MB (512)"),
            o("careful", Flag, "use only the interpreter: slower, but a smaller attack surface for hostile programs"),
            o("trust", Flag, "saved session: also load its rules, which are Python code and run on the host with --here, and accept its limits. false also leaves out the rules of teach --keep"),
            o("close", Text, "close a session, or all"),
        ],
        example: "pretend open ./program --stdin \"AAAA\\n\" -- --verbose",
    },
    Cmd {
        name: "run",
        about: "Run until something happens and report why it stopped: ended, crashed, reached, unknown, waiting, limit. A change at an earlier moment creates a new branch and keeps the old run.",
        words: &["until"],
        opts: &[
            o("until", List, "address, function (puts, kernel32!CreateFileW), moment (main@5,000, now+10), +1000 instructions, unpacked (as in look) or end"),
            AT,
            o("when", Text, "condition: \"eax==5 and [rdi]!=0\". Without a place to stop at, it is checked before every instruction"),
            o("hit", Num, "stop at the n-th occurrence (1)"),
            o("count", Text, "maximum number of instructions (10 billion, no limit if time is set)"),
            o("event", Text, "stop after a system call (openat, Nt*) or a kind of event: file, net, output, module, fault, thread, process"),
            o("watch", Text, "stop after a write to memory: x:0x404000:4. r: for reads, rw: for both"),
            o("set", List, "changes to make first: eax=1, u32:0x404000=7, x:rdi=\"text\", x:rsi=hex:9090, input[3]=0x41, file:NAME[3]=0x41, file:NAME=@LOCAL, zf=1, pc=0x401200, name:HOST=1.2.3.4. At start: args=\"-v file\", args[1]=x, env:NAME=value. Windows: type:101=\"text\", click:OK, choose:103=\"English\", menu:File/Open, key:Ctrl+S, close:, registry:KEY\\VALUE=1 (creates missing keys). Drivers: ioctl:DEVICE:CODE=hex:01, read:DEVICE=64, write:DEVICE=hex:01, release:DEVICE, process:NAME, end:NAME, handle:PROCESS, image:DLL, load:NAME, unload:NAME, plug:NAME, etw:* (a trace session listens), time:5s. The value none removes"),
            o("stdin", Bytes, "new standard input: text, @FILE or hex:4142"),
            o("files", Files, "files to add or replace, INSIDE=LOCAL or INSIDE=LOCAL@DATE"),
            o("answer", Text, "result of the pending call: 0, or NAME=0"),
            o("net", Text, "off, play or ask, as in open"),
            o("guess", Flag, "continue with made-up results for unknown calls and list them"),
            o("expect", Text, "condition expected at the end: \"exit 0\", \"printed \\\"ok\\\"\", ended, crashed, reached, eax==1"),
            o("show", List, "items to show where it stops, as in look"),
            o("time", Num, "time limit in seconds (60)"),
            LINES,
        ],
        example: "pretend run s1 0x401234 --hit 3",
    },
    Cmd {
        name: "look",
        about: "Show the state at a moment without changing anything. Items:
regs, xmm, stack, args (at the start of a function), callers, threads
code, code:ADDR:20, code:F:all, code:ADDR:rest (to the end of the function), code:A..B
il:METHOD (.NET, Class.* for a whole class), x:ADDR:64 (bytes), s:ADDR or s:ADDR:LEN (text)
ptrs:ADDR:12 (a table of pointers with the texts behind them)
any expression: [rbx+rcx], u32:0x404000, rax*2
strings:PART, strings:MODULE!PART, strings:*!PART, find:\"text\", find:L\"text\", find:48??6c, find:0x1234
modules, modules:PART (details), maps, imports:PART
dump:MODULE (as a file, also for code that exists only in memory such as mem1, and for unpacked programs)
functions, names:PART, names:MODULE! (without symbols, functions are recognized by what they do)
output, errors, input, files, file:PATH, net, windows (as the user sees them)
irql, drivers, devices, callbacks, timers (kernel state when a driver runs)
picture (the windows as a PNG file), picture:WINDOW, picture:console
branches, repeats (replays the run and compares)",
        words: &["what"],
        opts: &[
            o("what", List, "items to show. The first can be a moment"),
            o("at", Text, "moment. first or last alone: first or last time the shown address was reached"),
            o("thread", Num, "show the state of this thread, even if it is waiting"),
            o("save", Save, "write the bytes of x:, file:, output or dump: to a local file"),
            LINES,
        ],
        example: "pretend look s1 now-1 \"regs, x:rsi:32, s:rdi\"",
    },
    Cmd {
        name: "calls",
        about: "List system calls with arguments and results. Includes module loads, output, faults and the answers you supplied.",
        words: &["filter"],
        opts: &[
            o("filter", Text, "name (Nt*) or text in the line. a|b matches either, -a excludes"),
            o("kind", Text, "call, file, net, output, module, fault, thread, process, note, guessed, partial, yours, missed (files, keys and values it did not find)"),
            o("at", Text, "up to this moment (now)"),
            o("from", Text, "only after this moment. Without a filter the list begins at main, start shows everything"),
            o("last", Num, "number of entries to show, counted from the end"),
            o("clock", Flag, "show the clock of the machine and the time since the line before"),
            LINES,
        ],
        example: "pretend calls s1 --kind file",
    },
    Cmd {
        name: "trace",
        about: "Show what happened in part of the run:
FUNCTION: one call as a tree with arguments and results. check#2 is the second one
ADDRESS with show: values each time it is reached
x:ADDRESS:LENGTH: every read and write of this memory, and what became of the value
program: call tree of everything from main on
steps: single instructions and what they changed
functions: how often each one was called
library: calls into Windows or the C library with arguments, flags and results
expects: what it does with the results: comparisons, strings it looks for
asks: questions without a system call: cpuid, clock, debugger flags, its own code read as data, for drivers also kernel fields, MSRs and ports
exceptions: what was thrown, with type and message (C++, .NET, Go, Windows)
report: one page on what it checked, set up and answered, and what is unused
map: code coverage, and which results kept a path from running
formula:FUNCTION: what one call calculates from its arguments, also in protected code
machine: the byte code of an interpreter as a listing, with its effects
races: memory shared by two threads without ordering, and the result of the opposite order
locks: those taken in opposite orders, and whether a deadlock is possible
sweep or sweep:MODULE: calls and texts of code that never ran, with made-up arguments
diff: where two branches diverge",
        words: &["what"],
        opts: &[
            o("what", Text, "one of the kinds in the description, such as library, 0x401000 or formula:check"),
            AT,
            o("show", List, "args, regs, callers, x:rdi:80, s:rdi or expressions: al, [rbx+rcx]. After -> what the function returned: \"rcx -> ret, x:rdx:16\". For asks, library, expects, map and sweep a filter: rdtsc, Reg*"),
            o("when", Text, "only arrivals where this condition holds"),
            o("depth", Num, "depth of the call tree (2)"),
            o("args", Num, "number of arguments shown for functions without a name (as many as they read), or followed by formula (4)"),
            o("inside", Flag, "include calls inside libraries"),
            o("count", Num, "for steps: number of instructions"),
            o("with", Text, "for diff: the other branch or moment"),
            o("from", Text, "start at this moment. Not for steps, formula and a single call"),
            o("until", Text, "end at this moment. Not for steps, formula, diff and a single call"),
            o("time", Num, "time limit in seconds for each replay (60)"),
            o("clock", Flag, "for library: show the clock of the machine and the time since the call before"),
            o("save", Save, "for steps: write one JSON object per instruction to a local file, with registers, flags and memory. --count without a limit"),
            LINES,
        ],
        example: "pretend trace s1 check --depth 3",
    },
    Cmd {
        name: "origin",
        about: "Show where a value comes from: the instruction that wrote it, and the input it depends on. With to, show where an input ends up.",
        words: &["what"],
        opts: &[
            o("what", Text, "register, memory (u32:0x404000, x:rdi:16), flags or pc. With to also stdin, args, args[1], file:PATH, typed, net, random, time, or a part of them: input[3], args[1][0..7], file:PATH[4..5]"),
            AT,
            o("to", Text, "follow it forward to uses (every calculation, as formulas), compares, outputs, jumps or addresses"),
            o("how", Text, "only one part: writer, input (what it depends on), writes (all writes to it) or formula (from input). places: for compares in protected code, the instructions instead of the formulas"),
            o("steps", Num, "number of writers to go back (12)"),
            o("from", Text, "follow only after this moment"),
            o("until", Text, "follow only up to this moment"),
            o("no_index", Flag, "ignore values that only selected an address"),
            o("time", Num, "time limit in seconds for each replay (60)"),
            LINES,
        ],
        example: "pretend origin s1 stdin --to compares",
    },
    Cmd {
        name: "try",
        about: "Run many variants from one moment on all processor cores, one line per result. Each is a branch that can be inspected afterwards.",
        words: &["at"],
        opts: &[
            AT,
            o("set", List, "what to vary: \"input[0]=0..255\", \"args[1]=0..9999\" (from start), \"eax={1,2,3}\", \"x:rdi={\\\"a\\\",\\\"b\\\"}\", \"eax=random:16\", \"x:rdi=random:16x32\" (16 values of 32 bytes). Several entries are combined"),
            o("until", List, "where each variant stops, as in run"),
            o("hit", Num, "stop at the n-th occurrence (1)"),
            o("when", Text, "stop condition, as in run"),
            o("event", Text, "event to stop after, as in run"),
            o("where", Text, "condition that makes a variant a hit: \"al==[rbx+rcx]\", \"exit 0\", \"printed \\\"ok\\\"\""),
            o("show", List, "expressions to show for each variant: al, s:rdi"),
            o("places", Text, "addresses, separated by commas: show the values of --show at every arrival there, not at the end"),
            o("steps", Num, "compare every value of this many instructions in all variants: which inputs it depends on, also if it exists only in two parts. With a random input and mask it finds what the mask hides. With places, the values there"),
            o("save", Save, "with steps: write the table of all values to a local file as CSV"),
            o("order", Text, "thread schedules to try: 1..20"),
            o("answer", Text, "results to try for the pending call: 0, NAME=0..5"),
            o("net", Bytes, "data the network peer sends now"),
            o("stdin", Bytes, "new standard input"),
            o("files", Files, "files to add or replace, INSIDE=LOCAL"),
            o("limit", Num, "maximum number of instructions per variant"),
            o("time", Num, "time limit in seconds for all variants together (60)"),
            o("keep", Flag, "keep every variant as a branch, even if there are more than 256"),
            LINES,
        ],
        example: "pretend try s1 start --set \"input[0]=32..126\" --until 0x40125a --show al",
    },
    Cmd {
        name: "solve",
        about: "Find an input that reaches a place: a branch that never ran, a crash, a checksum, a key. Needs z3 (pip install z3-solver), except for byte-wise checks and combinations of shifts, xor and CRC.",
        words: &["place"],
        opts: &[
            o("place", Text, "name or address"),
            o("where", Text, "condition that must hold there: \"eax==1\", \"u32:rsp+8 < 5\""),
            o("set", List, "what may change: input, input[3], \"input[0]={65..90,48..57}\", input=\"AAAAAAAA\" (also sets the length), args[1], \"args[1]={48..57}\" (every character), file:PATH, file:PATH[3], net (a server's answer), x:ADDR:8, eax. Default: standard input and arguments, else net"),
            o("at", Text, "moment from which memory and registers in --set are free (now). For input and arguments only its branch matters"),
            o("avoid", Text, "places where a run ends without success, separated by commas"),
            o("time", Num, "time limit in seconds (60)"),
            o("save", Save, "write the last query as SMT-LIB2 to a local file, for any solver"),
            LINES,
        ],
        example: "pretend solve s1 0x40125a",
    },
    Cmd {
        name: "call",
        about: "Call a single function of the program with your own arguments, in a separate branch.",
        words: &["function", "args"],
        opts: &[
            o("function", Text, "name or address"),
            o("args", List, "one word each: numbers, 32.0 (a double) or f32:32, \"text\", L\"text\" (UTF-16) or hex:4142 as pointers, buf:64 for an empty buffer, 0..100 for a range of values, \"fields:u32=40,u16=1..99,x:8\" for a structure with random values"),
            o("at", Text, "moment, as in run. Default: the end of the previous call, or where the last command ended"),
            o("set", List, "memory or files to change before the call: x:0x404000=\"text\", u32:0x404010=5"),
            o("same_as", Text, "compare the result with this Python function, loaded with teach. It gets texts and structures as bytes and returns the result, the content of a buffer, or both"),
            o("random", Num, "number of random calls within the ranges of the arguments, often at their ends"),
            o("seed", Num, "other random values (1)"),
            o("limit", Num, "maximum number of instructions (1 billion)"),
            LINES,
        ],
        example: "pretend call s1 checksum '\"abc\"' 3",
    },
    Cmd {
        name: "lift",
        about: "Recover functions that a protector or obfuscation hides, and compare them with the original. Without a function, list those that look hidden, with the reason. One function gives its code, several a short result for each. 64-bit ARM is only shown, by name or address. See guide clean.",
        words: &["functions"],
        opts: &[
            o("functions", List, "names, addresses, hidden (all that look so) or lifted (all recovered). For another file of the program: sample.dll or sample.dll!hidden"),
            o("at", Text, AT_ABOUT),
            PROCESS,
            o("show", Text, "c (default), ir: value by value, raw: before simplification, asm: the new machine code, blocks"),
            o("check", Num, "also compare N random calls, and search for calls that reach what they miss"),
            o("save", Save, "write the session to a file, and every 30 s the functions that are ready. open can load it, even if the command did not come to its end"),
            o("addresses", Flag, "original addresses before the lines"),
            o("key", List, "places whose value tells copies of the same code apart: rsi, stack-0x10:8, 0x405000:4"),
            o("no_key", List, "places that never do"),
            o("unroll", Num, "how often a loop with constant bounds is repeated instead of kept (1)"),
            o("inside", List, "functions that belong to their caller and are followed"),
            o("target", List, "where an open jump goes: 0x401000=0x401020,0x401080"),
            o("without", List, "simplification passes to leave out"),
            o("constant", List, "memory that counts as constant: 0x405000:0x40"),
            o("assume", Text, "no: memory does not count as constant only because the run never changed it"),
            o("time", Num, "maximum seconds in all. Without it steps are limited, and one function to 10 minutes"),
            o("lines", Num, "maximum lines (120 for code, 40 for a list)"),
        ],
        example: "pretend lift s1 hidden --check 50",
    },
    Cmd {
        name: "name",
        about: "Name a function, a variable, or a value in a recovered function, and give it a type. All other commands use the names, and clean writes them for other tools. Without a target, list them.",
        words: &["target", "name"],
        opts: &[
            o("target", Text, "address or name. check.a1, check.v12 and check.stack_20 mean values in a recovered function, as lift shows them"),
            o("name", Text, "the new name"),
            o("type", Text, "C declaration: \"int (struct key *k)\", \"char *\""),
            o("note", Text, "remark that is written along"),
            o("from", File, "many names, one per line: ADDRESS NAME [TYPE] [# NOTE]"),
            o("types", File, "C declarations: structures, types, and prototypes of functions with a name"),
            o("forget", Flag, "remove the name of the target"),
            PROCESS,
            LINES,
        ],
        example: "pretend name s1 0x401000 check_key --type \"int (const char *key)\"",
    },
    Cmd {
        name: "clean",
        about: "Write the program with the recovered functions in place of the hidden ones, with symbols (PDB or DWARF), scripts for IDA, Ghidra and Binary Ninja and a C header. Each function is compared with the original first, and the new program runs beside the old one. What differs or cannot be compared stays as it is.",
        words: &["functions"],
        opts: &[
            o("functions", List, "names, addresses or files of the program (sample.dll). Default: all recovered functions, or those that look hidden if there are none"),
            o("save", Save, "file to write, the others get its name. New libraries keep theirs, and with FOLDER/ every file does"),
            o("only_names", Flag, "write the names without changing any code. With --save names.py, only the scripts and the header"),
            o("check", Num, "random calls to compare for each function (50), and a search for blocks that they miss. 0 leaves out both"),
            o("covered", Flag, "leave out functions with blocks that no compared call reached, instead of only counting them"),
            o("force", List, "do it all the same, several with a comma. handlers: functions that catch exceptions, the new code does not. address: code that may only be right at the addresses of this run. unchecked: functions without a compared call, and hidden ones in an unpacked program that never ran. known-wrong: functions and programs that did something else than the original"),
            o("last", Flag, "the program made last, for another --save"),
            o("at", Text, AT_ABOUT),
            PROCESS,
            o("time", Num, "maximum seconds, as for lift"),
            LINES,
        ],
        example: "pretend clean s1 --save clean.exe",
    },
    Cmd {
        name: "teach",
        about: "Add rules from a Python file: @syscall, @function, @at, @instruction, @network, @device and @port, and simplify, @clean_pass and @path for recovered functions. A rule that matches the pending call is tested at once, without side effects. Rules apply to this session. Without a file, list them. See guide teach and guide passes.",
        words: &["file"],
        opts: &[
            o("file", File, "Python file. Loading it again replaces its earlier rules"),
            o("source", Text, "source code instead of a file"),
            o("keep", Flag, "apply them to later sessions as well"),
            o("forget", Text, "remove rules by name (NtOpenKey), by file, or all"),
        ],
        example: "pretend teach s1 answer.py",
    },
    Cmd {
        name: "note",
        about: "Name a moment, an address, a buffer or a text for use in other commands. Without a name, list names, guesses and rules.",
        words: &["name", "value"],
        opts: &[
            o("name", Text, "name to set"),
            o("value", Text, "first 0x40125a, now, 0x404000, x:rdi:32, \"text\", or none to remove it"),
            o("at", Text, "the moment to name"),
            o("save", Save, "write the whole session to a file, which open can load again"),
            LINES,
        ],
        example: "pretend note s1 before_check = first 0x40125a",
    },
    Cmd {
        name: "script",
        about: "Run a Python file against the session, for custom loops and searches. session() from the module pretend provides run, look, value, read, try_, call and more. See guide script.",
        words: &["file", "args"],
        opts: &[
            o("file", File, "Python file"),
            o("source", Text, "source code instead of a file"),
            o("args", List, "script arguments"),
            o("time", Num, "time limit in seconds (600)"),
            o("lines", Num, "maximum lines (400)"),
        ],
        example: "pretend script s1 solve.py",
    },
];

pub fn find(name: &str) -> Option<&'static Cmd> {
    CMDS.iter().find(|c| c.name == name)
}

/// The values of a list option: one text, a list of them, or names with values.
pub fn entries(v: &serde_json::Value) -> Vec<String> {
    use serde_json::Value;
    match v {
        Value::Null => vec![],
        Value::String(s) => vec![s.clone()],
        Value::Array(l) => l.iter().flat_map(entries).collect(),
        Value::Object(m) => {
            m.iter().map(|(k, v)| format!("{k}={}", v.as_str().map_or(v.to_string(), String::from))).collect()
        }
        v => vec![v.to_string()],
    }
}

pub fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut left = std::mem::replace(&mut row[0], i + 1);
        for (j, y) in b.iter().enumerate() {
            let new = if x == *y { left } else { 1 + left.min(row[j]).min(row[j + 1]) };
            left = std::mem::replace(&mut row[j + 1], new)
        }
    }
    row[b.len()]
}

pub fn meant(wrong: &str, all: &[&str], before: &str) -> String {
    let dress = |n: &str| if before.is_empty() { n.to_string() } else { n.replace('_', "-") };
    let best = all.iter().map(|n| (distance(wrong, &dress(n)), n)).min();
    best.filter(|(d, n)| *d <= 1 + n.len() / 4)
        .map_or(String::new(), |(_, n)| format!(" Did you mean {before}{}?", dress(n)))
}

impl Cmd {
    /// What to do about an option that `run` only has together with a file.
    pub fn only_with_a_file(&self, k: &str) -> Option<String> {
        let there = self.name == "run" && self.opt(k).is_none() && find("open").unwrap().opt(k).is_some();
        there.then(|| format!("{k} only works while a file is opened: pretend run FILE --{k} ..."))
    }

    pub fn unknown(&self, k: &str) -> String {
        if let Some(t) = self.only_with_a_file(k) {
            return t;
        }
        let mut all: Vec<&str> = self.opts.iter().map(|o| o.name).collect();
        if self.name != "open" {
            all.insert(0, "session")
        }
        format!("{} has no option {k}.{} Options: {}", self.name, meant(k, &all, ""), all.join(", "))
    }

    pub fn check(&self, a: &serde_json::Value) -> Result<(), String> {
        for (k, v) in a.as_object().into_iter().flatten().filter(|x| !x.1.is_null() && x.0 != "session") {
            let Some(o) = self.opts.iter().find(|o| o.name == k) else {
                if self.name == "try" && matches!(k.as_str(), "each" | "values") {
                    continue;
                }
                return Err(self.unknown(k));
            };
            let file = |f: &serde_json::Value| f["path"].is_string() || f["offer"].is_string();
            if o.ty == Ty::Files && !v.as_array().is_some_and(|l| l.iter().all(file)) {
                return Err(format!(
                    "{k} takes a list of files, each with path and b64, not {}",
                    crate::say::short(&v.to_string())
                ));
            }
            let good = match o.ty {
                Ty::Num
                    if o.name == "time"
                        && matches!(self.name, "run" | "trace" | "origin" | "try" | "lift" | "clean") =>
                {
                    v.as_f64().is_some_and(|n| n >= 0.0)
                }
                Ty::Num => v.is_u64(),
                Ty::Flag => v.is_boolean(),
                _ => true,
            };
            if !good {
                return Err(format!(
                    "{k} takes {}, not {v}",
                    if o.ty == Ty::Num { "a number" } else { "true or false" }
                ));
            }
        }
        Ok(())
    }

    /// Programs also give moments and addresses as numbers.
    pub fn worded<'a>(&self, a: &'a serde_json::Value) -> Cow<'a, serde_json::Value> {
        let text = |o: &&Opt| matches!(o.ty, Ty::Text | Ty::List) && a[o.name].is_number();
        let mut a = Cow::Borrowed(a);
        for o in self.opts.iter().filter(text) {
            let t = a[o.name].to_string();
            a.to_mut()[o.name] = t.into()
        }
        a
    }

    pub fn opt(&self, name: &str) -> Option<&'static Opt> {
        let name = name.replace('-', "_");
        let name = match name.as_str() {
            "file" if self.name != "open" && self.name != "teach" && self.name != "script" => "files",
            "input" => "stdin",
            "cond" | "if" | "condition" => "when",
            "n" | "limit_lines" => "lines",
            "arg" => "args",
            "follow" => "to",
            n => n,
        };
        self.opts.iter().find(|o| o.name == name)
    }

    pub fn help(&self) -> String {
        let first =
            ["", " SESSION", " SESSION|FILE"][if self.name == "run" { 2 } else { (self.name != "open") as usize }];
        let mut s = format!(
            "pretend {}{first}{}\n\n{}\n",
            self.name,
            self.words.iter().map(|w| format!(" [{}]", w.to_uppercase())).collect::<String>(),
            self.about
        );
        if self.name == "run" {
            s += "A FILE is opened first, and the options of open are accepted too: pretend run ./program --env A=1 -- --verbose\n"
        }
        s += "\n";
        for o in self.opts {
            s += &format!("  --{:<9} {}\n", o.name.replace('_', "-"), o.about)
        }
        s += &format!("\nexample: {}\n", self.example);
        s
    }
}
