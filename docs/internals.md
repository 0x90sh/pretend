# Internals

## Layout

| Path | Contents |
|---|---|
| `crates/core` | processor: decoders, intermediate representation, interpreter, JIT compiler, guest memory |
| `crates/os` | operating systems around the program: Linux, Windows, the Windows kernel, files, network |
| `crates/session` | sessions, moments, branches, data flow, symbols, and the commands (`table.rs`) |
| `crates/pretend` | command line, background process, container, MCP server |
| `crates/ssa` | functions in static single assignment form: operations, types, text, check, evaluation |
| `crates/form` | formulas, their normal forms, the solver and the brake that stops long work |
| `crates/recover` | machine code to a function, also through interpreters and flattened code; `lower.rs` does it for 64-bit ARM from the operations of the core, and `session/src/clean/other.rs` shows the result |
| `crates/simplify` | passes and rules that make a function short |
| `crates/view` | a function as pseudo code |
| `crates/emit` | a function to machine code with unwind data |
| `crates/image` | new functions in a PE or ELF file with their unwind data, PDB or DWARF with lines, scripts for IDA, Ghidra and Binary Ninja, C header, C declarations |
| `crates/bare` | the processor alone, as a library for Rust, C and Python |
| `crates/keep` | serialization of machine state |
| `crates/text` | disassembly for processors other than x86 |
| `crates/bench` | benchmarks, and lockstep tests of interpreter against JIT |
| `crates/judge` | compares the engine with the host processor |
| `python` | rules and scripts, the `pretend_machine` library, the Unicorn compatibility layer |

## Processor

Guest instructions are lifted to an intermediate representation (`core/src/ir.rs`). The interpreter (`interp.rs`) is the reference implementation. Blocks that run often are compiled with Cranelift (`jit/`).

Invariants:

1. An instruction is either correct or stops the run. Missing instructions return `Out::Unknown`, invalid encodings raise a fault.
2. A fault leaves the state from before the instruction. Everything that can fail comes before the first change of a register. Only `rep` string instructions, gathers and scatters keep partial progress, as on hardware.
3. The JIT never changes behavior. Faults, writes to code and watched addresses leave compiled code with exact state and continue in the interpreter.
4. A run is a function of its inputs. Time is derived from the instruction count: `Cpu::tsc` is the clock with 3 units per nanosecond on every model, and `Cpu::time_stamp` is what x86 programs read, at the speed of the model. No host clock, host randomness or hash order is visible to the guest.
5. Undefined flags follow the processor that `crates/judge` was calibrated on.

Decoded blocks are identified by their bytes rather than their address. Writes invalidate exactly the blocks they touch, so self-modifying code works and data next to code stays fast.

Blocks end in front of a breakpoint. A block that starts at one is compiled as the first of a region, and every jump to it leaves compiled code, so the check happens once per arrival and other code pays nothing. A region remembers the breakpoints inside of it and is compared with the current ones before it runs. A block that is dropped gets epoch 0 and stays allocated until no link leads to it. Regions of more than 250 instructions are first compiled without optimizations, and again with them once their instructions ran often.

AVX-512 (`lift/simd/evex.rs`, `vec/wide.rs`) is a unit of its own behind `Profile::avx512`. One path handles element type, mask, broadcast and rounding for every form, and a kernel per operation does the rest. The upper 256 bits of the registers are allocated when an instruction first writes them, because registers are copied often. Code that watches registers counts these halves as slots `VECS..HALVES`.

Cloning `Mem` creates a snapshot, and pages are copied on the first write.

## Operating systems

Programs use the system libraries of the real system. Pretend implements the interface below them: system calls, the initial process image, exceptions, scheduling.

1. All state lives in `Sys` and is cheap to clone. There are no globals, and no caches that influence results.
2. Nothing of the host is visible: no files, environment, user names or connections.
3. Anything unsupported returns `Out::Unknown` with an explanation. An error code is only returned where the real system would return it.
4. Each result carries its accuracy. `Partial` is for results that hold but omit something the program could notice.
5. System calls are atomic. They validate their arguments first and change state afterwards. A call that has to wait changes nothing and is retried.
6. The program is hostile. Sizes, counts, pointers and file contents are checked before use, and memory is accessed through `cpu.read` and `cpu.write`.
7. A function or closure in which a call continues later is wrapped in `window_step!` or `kernel_step!` (`os/src/step.rs`). A saved state can only name such steps. If the macro is missing, the session is replayed instead of loaded.
8. An image section holds the program that its file had when the section was made (`Image::from`), as in Windows. `Sect::file` is the file to read its code from, `Sect::node` the one that counts as mapped.

System calls are declared in `linux/table.txt` and `windows/table.txt`. The other text files hold facts about the simulated machine: registry, services, COM classes, devices, status codes.

The kernel for drivers lives in `os/src/kernel`. `ROWS` tables map kernel functions to implementations, and everything else runs the original code. Kernel variables that are zero on a healthy system are listed in `quiet.txt`.

## Sessions

A session stores snapshots and the external changes with their instruction counts. Visiting a moment restores the nearest snapshot and replays from there. Results of Python rules are recorded, so a replay never calls Python.

Questions about a whole run watch such a replay (`Observer`). There are three speeds:

- An observer with `BORDERS` only learns where code of one zone hands over to another (`core/src/zones.rs`). Everything inside a zone runs compiled.
- An observer with `SPARSE` only sees operations that touch labels. Compiled code runs as long as it touches no labeled register.
- Any other observer sees every instruction in the interpreter, or with `BLOCKS` the first one and the end of each block.

`survey.rs` records in one replay what `library`, `expects`, `report` and `map` need, and keeps the last two results. Long runs are divided at fixed instruction counts and replayed on several cores. The parts must never depend on the number of cores or on existing snapshots.

`sweep.rs` starts every function of a module in copies of the machine of one moment (`sweep/walk.rs`). Each copy begins with the same memory, clock and random numbers, so the order of the functions does not matter. Only the processor runs there and no operating system: a called function that needs the system is taken back and returns a made-up value. The sides of conditions wait in a list with the state in front of them, those behind the fewest forced conditions first. A forced comparison gets a value with which it really comes out that way, and a number that was checked against the size of a jump table gets each value once.

When memory is scarce (`brake.rs`), idle sessions give back what can be calculated again, running commands thin out their snapshots, and only then does a command stop. If it works on several functions, the one that began first stops before the others. In a container everything that runs there counts, and so does the speed at which memory is used up, because the system ends the engine when the container is full.

A live run keeps a journal of the code that does not come from a file (`core/src/fresh.rs`): the bytes of every such block and the moment of its first execution. Blocks are noted when they are looked up, so running them costs nothing. `unpack.rs` turns the journal into images, layers and the start of the original program by visiting those moments. A live run stops before the first code of a new area and takes a snapshot there, so these visits are cheap. The way back to the data (`whence.rs`) repeats parts of the run and is only followed for the commands that show it.

A command can be about another process than the first one (`session/process.rs`). `program()` answers with that process, and everything that is known about one program (names, recovered functions, surveys, first arrivals) is swapped as a whole, because two processes can have different code at the same address. An image in such a process only counts as its program while a command is about it.

Types inside a machine derive `Keep`, which allows sessions to be saved together with their snapshots.

## Clean functions

`lift`, `name` and `clean` are in `crates/session/src/clean`. One function goes this way:

1. `scene.rs` collects what is known at a moment: memory, imports, relocations, functions, interpreters, and whose code is where. Hidden code is found by what it does: functions without code of their own lead there, an interpreter runs there, or the program wrote it during the run. Names of sections and products are never used. Data of the program that may be written counts as constant only if it was the same since `main` began: in all snapshots, and in a run with few of them at 12 more moments. A section with the main function, an export, a routine that a driver registered or the entry point is never hidden (`own_starts`). The old bytes of a function without code of its own count as hidden code too, because pieces of it are kept there. A scene is about one file of the program, and `subject.rs` decides which one a command means.
2. `seen.rs` follows calls that the run recorded: where jumps went, which memory only hidden code used, and which functions never came back behind their call. Calls in other branches are looked for as well and carry their own scene. `used.rs` notes what recovery read for a function, and the function is kept at another moment or in another branch if all of that is the same there. `differ.rs` compares its constants, and the read-only tables behind its addresses, with those of other branches: the function is followed again with the other values, then without these places as constants, and stays open if neither gives one function for all branches.
3. `world.rs` answers the questions of `recover` from both. `guess.rs` and `abi.rs` say what a called function reads, keeps and returns, from prototypes, given types, format strings, and its own code. Functions of Go have a convention of their own on every system (`session/src/golang.rs`): its registers, those that every function keeps, and the names of the few runtime functions that never come back or that start their caller again. Everything else comes from the code: a function puts exactly its arguments away before it asks for a larger stack. A function never comes back if a call to it is the last instruction before the next function. An answer that is not certain leaves the function open with a reason. `steady/falls.rs` describes the exceptions of the recorded calls: which handlers of the program the system asked, what it gave them and where the program went on. `explore/gates.rs` in `recover` carries that out like an instruction with many steps, at addresses that no code has, so a handler is followed like code of the function. `steady/layers.rs` numbers the contents that code had when it ran, if they are others than at the moment of the scene.
4. `lift.rs` runs `recover`. If a jump stays open, or a loop remains that decides by constant data, `keys.rs` walks through the recorded calls again and notes registers and the function's own stack at the heads of loops. `choose.rs` takes those places as keys whose value always led the same way, the ones that point into constant data and come back first.
   - Recovery is repeated with them, with few steps at first and then more, and a second and third place is tried on top, for a machine inside another one.
   - If none of them helps, the calls are followed twice more: once to count in how many rounds each word in memory is read, and once to look at the words that changed and were read in most rounds, and at the vector registers, also wherever a calculated jump arrives. So the position may also be in a vector, at any depth of the stack or in memory that only hidden code uses, and the handlers need no block in common. If it is somewhere else, the reason of the open jump names that place.
   - A loop in hidden code that moves words on the stack a constant number of times needs no key. An interpreter makes room for itself like this, and `explore/keys.rs` in `recover` keeps the rounds apart, so that the moved words stay known. The size after `simplify` decides, and without a gain the first result stays.
   - Values that the clock goes into are no keys: `explore/steady.rs` in `recover` looks at everything that they are calculated from, also at the conditions on the ways there, and `steady.rs` runs the recorded calls again with other clocks to see whether they change. A random call that crashes later counts for this too. Where no call came to, the code is started by itself at the instruction that reads the clock, with everything that is known there and random numbers for the rest. A value that is only calculated has to pass more: it counts for the target of a jump and not for a condition, and only if every clock leads to its place. Otherwise the clock decides about the way, and one that was not tried may bring another value. `explore/rows.rs` proves conditions that hold for every row of a constant table, whichever row the clock takes.
   - `results.rs` decides what the function returns by what its callers read before they write it. In the run, a value is also followed into the functions that the caller calls next. A register that is left out is named in a note, and the comparison fails if a caller reads it after all.
   - Then follow `simplify`, the passes of the user (`pass.rs`) and names for values. In `simplify`, `states.rs` makes a version of each block for every state of flattened code that arrives there. Ways on which the state is not known keep one version that decides, and `arrive.rs` moves the load of a state in memory to the ways that need it. `prove.rs` asks whether a condition is always the same, and then whether it is so behind the branches that dominate it.
   - Names are found again after a new recovery by the operation, its type and its original address. Results are kept until a type, a rule, an option or the convention of a called function changes. What a time limit ended is done again as soon as there is more time. Every result is also kept as packed bytes (`lift/packed.rs`). They stay when memory is scarce and go into a saved session. What a function was made from is not in them: its scene is made again and must have the same facts, and everything that recovery read must have the same bytes. Otherwise the function is recovered again. In a saved session the bytes are machine code that is trusted, so they only count with a signature, like the snapshots. They are in blocks, and each signature covers the one before, so a file can grow while `lift` works and one that was cut off keeps what came before.
5. `check.rs` compares the original, the recovered function, the simplified one and the new machine code, each in a copy of the machine at the start of a call (`stage.rs`): results, kept registers, memory, and calls with their arguments in order. System calls, the modes of the processor, shared memory and the rights of memory are compared as well. Several functions are compared at the same time. What a comparison needs is taken from the session before, so the answers do not depend on the number of cores.
   - `uses.rs` follows the registers and stack words at a call through the original and notes which bytes the called function uses, and which ones the caller uses after the function came back. The recovered code has to name them. New code that gave the same runs once more with other bytes on the stack below it, so that a value it forgets is not right by chance.
   - Which bytes of a difference do not count is asked of the original alone: `uses.rs` follows what it reads from its stack before anything set it, and a second run has the stack at another place. That second run also tells an address in the frame from a number. In hidden memory only what ordinary code names or the function writes by itself counts. Bits of a result that can depend on a value which the recovered function does not define do not count either, its other bits do (`check/loose.rs`).
   - A difference is reduced to a small input and traced to the first stage that has it. Places that the comparison cannot carry over leave a function unchecked. Registers that the original left alone in every compared call are kept by the new code as well (`settled` in `lift.rs`), because a compiler that sees both functions lets the caller use them. Code that reads a flag before anything sets it is a piece of another function and never counts as the same.
   - For blocks that none of these calls entered, `seek.rs` searches: it follows a call with a formula for everything that its arguments, the memory behind them and data of the program decide (`follow.rs`, see [Formulas](#formulas)), turns the decision around that is nearest to such a block in the recovered function, and makes the call that results. A word that was used as an address and is none gets memory of its own. What counted as constant is never changed, and data of the program is not either if something is only known because all calls did it. Both sides of a branch that became a choice between two values are goals as well, because no block of the simplified function tells them apart. What is found goes through the same comparison. `lift.rs` uses the same search for open jumps, where every new target counts.
6. `make.rs` chooses the functions, collects names for the file and calls `image::make`, once for each file of the program with such functions (`make/files.rs`). Functions that an earlier run replaced are recovered at their new code, and `image` puts the next code there (`make/earlier.rs`). `image::make` follows the code that stays, from the entry point, exports, exception data, addresses in data and known functions, and removes a section only if none of it leads there. Old code of a replaced function that something enters behind its start is kept and followed as well. The new program holds a record of its functions with new code (`image/src/piece/again.rs`), so that a later `clean` puts other code in the same place instead of adding a jump to a jump. The record is only believed where the file confirms it. A function without a compared call is left out. Then `beside.rs` runs the new file in a session of its own, at another address and with the same input, requests and calls made by hand. New libraries take the places of the old ones in the program that loads them, all in the same run. If the two do not do the same, `clean_beside` halves the list of new functions until it has the one that makes the difference, leaves it out and starts again. `beside/did.rs` reads what each run did outside of its process and compares it. What two runs of the old program do differently, on another machine a minute later, does not count. In an unpacked program all hidden functions that stay must have been entered by the run (`all_entered`), because the old code of a function often works only in the packed file.

`simplify/src/memory.rs` turns memory into values: places in the frame, and places with a constant distance from a pointer, such as the registers of an interpreter in a structure. Two unknown pointers can always be the same, so a store through another one ends what is known, and so does a call that may write. Two places are apart if they have the same base and their bytes do not overlap, also with a small index, or if one of them is in memory that has no right to change. A loop with a way out that only depends on memory it does not change itself waits for others, and so does one in which some rounds can come back to the same state while they look at memory of others, as flattened code does: each round reads again, earlier stores stay, and no store moves out of it or of a loop around it.

`simplify/src/mixes.rs` takes steps that lose nothing out of `==` and `!=`, such as an odd factor, a rotation or `x ^ x >> 7`. Everything that only moves and combines bits is solved at once as linear equations over single bits, and nothing happens if a result has more than one value that leads to it.

`show.rs`, and `other.rs` for 64-bit ARM, are the only places that turn a function into text.

## Formulas

`follow.rs` replays a range and keeps a formula (`dag.rs`) for every value that depends on input. `solve` uses it for all paths, the commands for protected code use it along a single path (`follow/path.rs`): once a decision was taken, everything that depends on nothing else becomes a constant. This removes dispatchers, byte code and encrypted storage without knowing any of them.

- `mixed.rs` brings formulas into a normal form, a polynomial over conjunctions of atoms modulo a power of two. Equal normal forms are a proof. The shortest expression for a form is chosen by price, and constants that were seen in an exclusive or are remembered as keys.
- `uses.rs` selects the formulas that lead to a decision or an output, folds rounds of loops (`formula.rs`) and tests them by running the program with other input.
- `trail.rs` records where constants were read from. `machine.rs` finds an interpreter in that record: jumps whose targets come from data that is read step by step in one direction. A table of addresses that is read in order and never again, such as the constructors of a program, is none.
- `listing.rs` lists the interpreted program. Every value that one instruction stores gets a name of its own (`follow/free.rs`).
- `lanes.rs` runs many inputs side by side, aligns their paths and tells which values depend on which input.

A new rule for simplification needs a case in the unit tests of `mixed.rs`, which also compare random formulas with their simplified form on random input.

## Adding a processor

A processor is a module in `core/src/arch`. `riscv.rs` is the shortest complete example.

- `FAMILY` describes the registers, `one` lifts a single instruction, and `functions!` declares helpers for operations that the intermediate representation does not cover.
- Common operations should use plain IR, because only those are compiled and tracked for data flow.
- Loads, stores and other faulting operations come before the first change of a persistent register. Temporaries do not live across instructions.
- Reserved encodings raise a fault. Valid but unsupported ones return `Done::NoRule`.
- Address translation goes into `walk`, exception entry into `handle`.
- Work from the architecture manual and name it at the top of the module. Do not consult the source code of GPL projects.

`tests/other` compares every instruction with Unicorn. Known deviations are recorded in the test together with the reason.

## Tests

| Command | Purpose |
|---|---|
| `cargo test --release --workspace` | unit tests |
| `cargo test --release -p pretend-simplify --test dice` | random functions before and after simplification, `DICE_FROM` and `DICE_COUNT` set the first seed and the number |
| `python tests/session/run.py` | all commands through the command line, Python and MCP |
| `python tests/windows/run.py [name]` | Windows programs, compared with the host |
| `bash tests/linux/run.sh [name]` | Linux programs, compared with the host |
| `python tests/api/run.py` | individual Windows functions, compared with the host |
| `python tests/drivers/run.py [name]` | kernel drivers against expected output |
| `bash tests/other/run.sh NAME` | other processors, compared with Unicorn |
| `cargo run --release -p pretend-judge -- forms` | x86 instructions, compared with the host processor (Linux) |
| `bash tests/bombs/run.sh PRETEND` | programs that exhaust resources |
| `python tests/bombs/full.py [IMAGE]` | the same for the memory of small containers |
| `cargo run --release -p pretend-session --example fuzz` | malformed files, commands and sessions |
| `bash tools/fuzz-text.sh` | the disassembler, with sanitizers |

Linux commands run from Windows through WSL with `bash tools/w.sh COMMAND`, for example `bash tools/w.sh run bash tests/linux/run.sh`. It uses the default distribution, or the one that `PRETEND_WSL` names, which needs Rust and a C compiler of its own. The Windows suites need MSVC, the driver suite needs the WDK, and `tests/windows` and `tests/drivers` use the examples `win` and `drv` of `crates/os` in a release build.

Suites that compare with the host execute their own test programs on it. These programs do not change accounts or settings, and they do not access the network.
