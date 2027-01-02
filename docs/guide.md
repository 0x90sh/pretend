# Pretend guide

Pretend runs a program in an emulator instead of on your machine. Every moment of a run can be revisited, inspected, changed and continued on a new branch.

## Commands

| Command | Purpose |
|---|---|
| `open` | load a program: `pretend open ./a --stdin "abc\n" -- arg1`. Without a file it lists the sessions |
| `run` | continue to an address, function, event, condition or the end |
| `look` | registers, memory, code, strings, windows, expressions |
| `calls` | system calls with arguments and results |
| `trace` | call trees, values at an address, single steps, differences between branches |
| `origin` | what wrote a value, which input it depends on, where an input ends up |
| `try` | many variants from one moment, on all cores |
| `solve` | find an input that reaches a place: a branch that never ran, a crash, a checksum, a key |
| `call` | call a single function with your own arguments |
| `lift` | recover hidden functions as readable code and compare them with the original |
| `name` | give functions, variables, arguments and types a name, for all views and for the new file |
| `clean` | write a new program with the recovered functions, with symbols for a disassembler |
| `teach` | supply a missing system call, function, instruction or network peer in Python |
| `note` | name moments, addresses and buffers |
| `script` | run a Python script against a session |

Start with what the program does:

```
pretend run ./sample.exe                       effects on files, network and processes
pretend trace s1 report                        one-page summary: what it checked, set up and answered, and what is still unused
pretend trace s1 map                           code coverage, and which results kept a path from running
pretend calls s1                               its system calls
pretend calls s1 --kind missed                 files, keys and values it did not find
pretend calls s1 --kind net --clock            with the clock of the machine and the time between events
pretend trace s1 library                       calls into libraries: named arguments, result, error
pretend trace s1 expects                       which results it checks, and which it ignores
pretend trace s1 program                       its main function as a call tree
pretend trace s1 asks                          questions without a system call: debugger, clock, cpuid, kernel fields for drivers
pretend trace s1 exceptions                    exceptions with type, message and location
pretend trace s1 machine                       the byte code of an interpreter inside of the program
pretend trace s1 races                         memory shared by two threads without ordering
pretend trace s1 locks                         locks taken in opposite orders
pretend trace s1 sweep                         calls and texts of all functions, also of those that never ran
pretend look s1 strings:http imports net       strings, imports, network traffic
```

A crash, or a value that is wrong:

```
pretend run ./reader -- broken.pic                  where it crashed, with the call stack
pretend origin s1 rax --at main@2,752,113           what the value is made of, down to the bytes of a file or a packet
pretend origin s1 file:broken.pic --to compares     the other direction: which decisions depend on the file
```

Something the program keeps to itself:

```
pretend look s1 strings:http                        strings in memory, also those that were decrypted at run time
pretend origin s1 x:0x404000:16                     which code produced them
pretend call s1 decode 0x404000 16                  run that code on other data
```

A condition that has to be met, such as a branch that never ran or a check of the input:

```
pretend run ./program --stdin "AAAAAAAAAAAAAAAA"    open it as s1 and run it
pretend origin s1 stdin --to compares               which instructions compare the input, and with what
pretend look s1 code:main                           the code with names, strings and values
pretend try s1 "first check" --set "input[0]=32..126" --until 0x40125a --where "al==[rbx+rcx]"
```

`main` is recognized by how it is called, also in stripped binaries and behind the start-up code of Rust and Go.

`library` knows about 20,000 Windows functions, 63,000 COM methods and 570 C functions with their flags and structures. Repeated calls of one place become one entry, followed by the file names, texts and numbers in which they differ. `--show "Reg*"` filters by name, `--show "*"` adds memory and locking functions and the start-up code of the C runtime. When a result decides something, the last line of `expects` is a command that tries a different result.

The first of these questions replays the run and records what the others need, long runs in parts on several cores.

`program` and `trace FUNCTION` show the calls of the program itself. What happens inside of library calls needs `--inside`.

`report` is the best starting point for an unknown file. It names the files that were looked for and not found, the fixed texts that something was compared with, and the conditions on the answers with their limits. Each line has a call count and the moment of the first call, and guesses are marked. The last part lists callbacks, requests and devices that have not been exercised yet, each with the command that does so.

`map` shows what a run did not do: paths that never ran, with the question, the result and the comparison behind them. Several tests that end in one yes or no are one decision: which passed, which failed, which were not reached, and where both answers lead. If a function asked something and its result closed off a path, but no comparison was visible, as in virtualized code, `map` lists the questions in their order, and the last one is probably the one that decided. Jumps of packers and virtual machines on their own data are not listed. A result is followed for about 3 million instructions, so much later decisions are missing.

`trace s1 steps --count 5000000 --save steps.jsonl` writes one JSON object per instruction for programs, in Python `for x in s.steps(at="first check", count=5000000)`: `at`, `pc`, `thread`, `text`, new values in `regs`, `vectors` and `flags`, and `reads` and `writes` as `[address, length, value]`. An object with `start` gives all registers of a thread.

`trace` and `origin` replay the program: `--time 300` extends the default limit of 60 seconds, `--from` and `--until` select a part. An answer that the limit cut off is called `incomplete` and names the place. After a very long run `origin --how writer` is the quick form: it only goes back from one writer to the one before.

## Moments and branches

- A moment is `BRANCH@COUNT`. `main@48,210` is the state before instruction 48,211 of branch main, and it is always the same.
- Other forms: `now`, `now-1`, `start`, `end`, `t3` (end of branch t3), `first 0x401000`, `last puts`, `check#2` (second arrival), and names set with `note`.
- `trace library` lists the moment at which a call begins, before anything has been written. `"after main@48,210"` is the moment at which that call has returned. This is the one for `--set` and `try`. A kernel function that Pretend plays itself is a single step. `calls` and `trace library` list it with the moment behind that step, and `after` changes nothing there.
- `start` is the beginning of the current branch including the changes it started with. `main@0` is the untouched start.
- `last` refers to the most recently used session.
- Without `--at` a command applies to `now`, where the last `run` stopped. `--until` accepts the same forms.
- A change at the end of a branch continues it. A change at an earlier moment creates a new branch (`t1`, `t2`). Nothing is lost.
- `try` replays everything after its moment for every variant. From `start` that includes about 3 million instructions of start-up code on Windows, so starting at `"first check"` can be hundreds of times faster. Variants of standard input start in main automatically.

## Packed programs and code in memory

Code that the program creates while it runs is found in every run: packed programs, libraries that are mapped by hand, sections and functions that are decrypted, raw code. `run` says what it is, which function wrote it and when it first ran. `trace report`, `trace map` and `look modules` also follow it back to the data it was made from, which repeats parts of the run.

```
pretend run ./packed.exe                          "unpacked  the original program in 2 steps. It starts at 0x1400016b4 ..."
pretend run s1 --at start --until unpacked        the first instruction of the original program
pretend trace s1 report --from unpacked           also library, functions and map: without the packer
pretend look s1 modules                           which functions made the new code, and from which data
pretend look s1 modules:mem1                      sections, imports and origin of an image that exists only in memory
pretend look s1 code:mem1:all                     its first function. mem1+0x17f9, names:mem1! and strings:mem1! work as for a file
pretend look s1 dump:mem1 --save stage2.dll       as a file for a disassembler
```

- `unpacked` is a moment. It is certain if the stack is the same as at the entry point of the file. Otherwise the answer says "likely": some protectors keep the first instructions of the program inside of their own code and jump behind them. The dump does not get these instructions back.
- Everything behind this moment can be repeated without unpacking again: `pretend run s1 --at unpacked --set ...`.
- A program that another process got has a start of its own. `run` says `the original program in process 2004`. `--at "unpacked in 2004"` is that moment, and `unpacked` alone if the first process has none. `dump:2004` is its file. `lift`, `name` and `clean` take it with `--process 2004`. Names and recovered functions are kept for each process, but a saved session has only those of the first one, and `note --save` says so. `clean` cannot run such a program beside the old one, so it refuses one with functions that still run hidden code unless `--force unchecked` is given. Without `--process`, `clean --last` writes the program that was made last, whichever process it is from.
- `look imports` also lists the library functions that the code calls through the packer.
- `dump:` writes the content of the moment when the code first ran, or of `--at`. It rebuilds the headers, the entry point and the import table, turns pointers and calls that lead to a library through other code into imports again, and adds functions that are only decrypted while they run. In Linux programs such calls stay as they are, and the answer names them. Single pointers that the program itself fills later stay empty. The answer lists what is missing, for example places that go on in the code of a protector.
- `report`, `map`, `trace program` and `trace functions` begin behind the packer. `--from start` includes its work, for `trace program` it is `--at start`. Code of a protector that runs later belongs to the program: decisions in it are listed, but its pieces are no functions. `--inside` shows them.
- Code that a runtime such as .NET compiles is not listed.

## Programs with windows

A program with a user interface stops with `waiting for a person`. The answer lists windows, fields, buttons, lists and menus together with the functions that handle them. You supply the input:

```
pretend run s1 --set 'type:101="Ada"' --set 'choose:105="large"' --set click:OK
pretend run s1 --set menu:File/Open                 also key:Ctrl+S, key:Enter, add:101="more", close:
pretend try s1 --set 'type:102={"a","b","c"}' --set click:Check
pretend run s1 --until keycheck.exe+0x1408 --when "u32:rdx==0x111"
```

- Address a control by its ID, its text or its handle (`0x1003a`). `choose:7=12` also moves a slider to 12.
- Several actions in one `run` are performed in order. If one is impossible, the answer says which ones were done.
- Answers show the windows that changed. `pretend look s1 windows` shows all of them.
- `pretend look s1 picture` writes a PNG of all windows, `picture:0x1003a` or `picture:"title"` of one window, `picture:console` of the console. `--at` selects the moment.
- `--set 'registry:HKLM\SOFTWARE\X\Mode="quiet"'` sets a registry value and creates missing keys. `calls s1 --kind missed` lists the keys that a program looks for.
- `--set click:120,40` clicks at a point of that picture, `click:0x1003a@120,40` at a point of a single window.
- Text that a program draws itself is listed under its window, and `click:` accepts it too.
- A program stops once only its timers are running. `pretend run s1` waits longer.
- `pretend call s1 FUNCTION 1 '"text"'` works while the program waits. Every argument is a word of its own, `'L"text"'` is text of 2 bytes per character.

## Starting a program

`pretend open FILE --stdin TEXT --env KEY=1 --host LAB-7 --date "2026-12-24 18:30" -- arg1 arg2`

These options set up the machine. System functions, registry, WMI, environment variables and system files report the same values:

| Option | Meaning |
|---|---|
| `--user anna --host PC-7` | names of the user and the computer |
| `--domain corp.example` | the computer has joined this domain, and the user logs on with an account of it. Its controller is out of reach |
| `--ram 4G` | installed memory, 1G to 128G, not for drivers |
| `--cores 4` | logical processors |
| `--arch alderlake-avx512` | a processor with AVX-512. The default one, a 12th generation Core i5, does not have it, and programs see that in `cpuid` |
| `--date "2026-12-24 18:30"` | clock at the start, in UTC |
| `--uptime 25m` | time since the system started, also `3h` or `12d` |
| `--files 'C:\in\a.txt=a.txt'` | adds a file, or a whole folder with its empty folders. Drives `D:` to `Z:` exist as soon as something is on them. Its date is that of the clock, `=a.txt@2026-11-30` sets another one |
| `--files '\\fs01\docs\a.txt=a.txt'` | fills a network share, which then exists. Other servers cannot be reached |
| `--root FOLDER` | Linux: the root folder of a system with loader and libraries, for a program that needs others than those that are here. On a Linux host the loader in it must be executable |
| `--seed 7` | a different machine, see below |

The following files are added automatically: the manifest and configuration next to the program, imported libraries, libraries it only mentions by name if they match, and files named in its arguments. Firmware binaries find their loader and libraries in the root file system they come from (`rootfs/`). A folder that a Linux program names, such as `$ORIGIN/../lib`, is used unless only a drive or your home folder contains both. Programs installed under `C:/Program Files` see their whole product folder, with contents read on demand, and the libraries their installer placed in System32. Everything else needs `--files`. Later changes do not require another `open`:

```
pretend run s1 --at start --set 'args[1]="other"' --set 'env:KEY="x"' --set 'name:evil.com="10.1.2.3"'
pretend try s1 start --set 'args[1]=1000..2000' --show output
```

- `args="a b"` sets all arguments. `env:KEY=none` removes a variable, `name:HOST=none` makes a host name unknown.
- Windows paths are written without escaping: `args[1]="C:\new\table.txt"`.
- Windows programs run as a standard user unless `--admin` or their manifest says otherwise. A request for elevation at run time is granted and logged. Passwords used for a logon are logged as well.
- On Linux, folders that exist only for an added file belong to the user, so the program can write there.
- `--seed 7` creates a different machine: user, serial numbers, addresses, process numbers, files, and the certificate authority of the simulated servers. The same seed always gives the same machine. This helps when a program looks for a particular machine or rejects the default one.
- A program that was signed after the emulated date fails its own signature check, and `open` warns about it.
- Scripts and documents work too: `.js .jse .vbs .vbe .wsf .bat .cmd .ps1 .hta`, `.lnk`, `.msi` and `.reg` start with the program Windows associates with them. `trace library` then shows the script's own calls: `WScript.Shell.Run("cmd /c ...", 0) = 0`.
- A dynamically linked Linux program needs a loader and libraries. On Linux and in the container they are there. Elsewhere `open` says which files are missing and how to collect them. `PRETEND_SYSROOT=FOLDER` names a root folder, or a folder with the subfolder `linux`, for every program.
- .NET programs need the files of their runtime. `open` says so when they are missing.
- Git Bash on Windows rewrites arguments that begin with a slash into Windows paths, `/tmp/a` as well as a switch like `/run`. Set `MSYS_NO_PATHCONV=1` to prevent that. Arguments behind `--` such as `/run` or `/s` are restored, and a message says so.

## .NET programs

They run on the real runtime, either .NET Framework or modern .NET (pass its folder with `--files`). Methods are addressed by name: `Shop.Start.Unlock` or `Start.Unlock`.

```
pretend look s1 names:Shop                        its methods, and which of them were compiled
pretend look s1 il:Start.Unlock                   IL of a method, "il:Start.*" of a class
pretend run s1 --at start --until Start.Unlock    also if it is not compiled yet
pretend look s1 args                              arguments of the current method, with the fields of objects
pretend look s1 object:rcx                        fields of the object at an address
```

- "never compiled on its own" means that the method did not run or was inlined. `il:` works either way.
- `run` lists exceptions that were caught, and `trace exceptions` shows which method caught each of them.
- `origin file:X --to compares` follows the values themselves. What the input only selected, such as the place of an object, is left out.
- "only in memory" marks an assembly created at run time. `il:` shows what the runtime saw, and says when the file differs.
- Methods of the .NET Framework itself have no names. `--at start --set 'env:COMPLUS_ZapDisable="1"'` provides some, at the cost of speed.

## How a run stops

- `ended`, `crashed`
- `reached`: the requested place. `NEVER REACHED` comes first if the run did not get there
- `unknown thing`: a call or instruction that is not implemented. The run waits before it and nothing has changed. `asked by` names the Windows function the program called, and `trace library --show NAME` shows what it wanted
- `waiting`: for a person, a connection, something that can no longer happen, or a sleep
- `ready`: a library is loaded. `pretend call s1 NAME ARGUMENTS` calls its functions, `pretend run s1` goes on until the library is told that the process ends
- `limit`: 60 s, 10 billion instructions, 2 GB of memory, or 512 MB of files and output (`pretend open --disk MB`). `pretend run` continues, except after the memory limit (`pretend open --memory MB`). `low memory on the host` or `in the container` comes after everything that can be calculated again was freed, and the answer names the session that holds the most

A crash shows the instruction with its values, the address it touched and the call stack. The `next:` line contains the moment of the fault for `pretend origin s1 REGISTER --at MOMENT`, which explains how the value came about. A line such as `ran because of stdin byte 5` names the jump that led there and what it tested.

## Finding your way

```
pretend look s1 callers                           call stack, --thread 6740 for another thread
pretend look s1 code:check:40                     40 instructions, or code:0x401200..0x401260
pretend look s1 code:check:all                    the whole function, code:0x401200:rest from there on
pretend look s1 "regs, x:rsi:32, s:rdi"           several things at once, s:rdi:12 for strings with a length
pretend look s1 ptrs:0x404000:12                  a table of 12 pointers with the texts behind them
pretend trace s1 check --show "arg0, x:rsi:80"    values at every arrival, also args, regs, callers, s:rdi. --at last for one
pretend trace s1 check --show "rcx -> ret, x:rdx:16"   arguments, and after -> the result and memory at the return
```

## Functions without a name

```
pretend look s1 functions                         every known name, and for recognized functions the reason
pretend look s1 code:sha256:all                   recognized names work like any other
pretend trace s1 crc32 --show args                its calls: crc32(data="...", size=48)
```

In programs without symbols, functions are recognized by calling them in a copy of the program: the C library (memory, text, `malloc`, `printf`, `fopen`, `qsort`), `std::string`, checksums, digests, ciphers, Base64 and decompression. This needs no constants or known bytes, so it also finds functions that a protector has hidden. It happens once, with the first command that shows code.

- A plain name such as `strcmp` or `sha256` means that every test call gave the result of the original.
- `like_crc32` stands for a changed version. The list says what differs: another polynomial, start value, number of rounds.
- `like aes?` is only a hint: the function contains constants of AES, but no test call confirmed it. It is shown in this list and nowhere else.
- Several functions of the same kind are numbered: `strlen`, `strlen[2]`.
- For programs treated by a protector, the list names the functions whose body was moved into its code. They are recognized like all others as long as they can be called. `trace` shows their arguments and results, and counts the pieces of the virtual machine instead of listing them.
- Recognized library functions and the runtime of the compiler count as library code. When it is not clear where the runtime begins, everything counts as code of the program. `trace program` shows such calls without their inside, and `origin --to compares` lists them last.

## Code that never ran

```
pretend trace s1 sweep                            every function of the program, as its memory is now
pretend trace s1 sweep --at main@5,000,000        at another moment, for example before keys are wiped
pretend trace s1 sweep:helper.dll --lines 400     another module
pretend trace s1 sweep:check                      one function, by name or address
pretend trace s1 sweep --show "Reg*|http"         only calls and texts that contain this
```

A run shows one path. `sweep` starts every function in a copy of the memory of one moment, follows what executes, and comes back for the side of each condition that did not run. Decrypted texts and calculated call targets appear this way in functions that the run never entered, as long as the keys are in memory at that moment. The session stays as it is.

- The result is what the code can do, and never proof that it happens. Arguments are made up, and `behind 2 forced conditions` means that two conditions were turned around on the way. Such a state may be impossible. Without this remark, made-up arguments alone led there.
- It lists calls out of the module, calculated calls, calls with texts as arguments, and texts that appear on the stack, behind arguments and behind results. Numbers in arguments are not shown, because they can be made up.
- Called functions run up to a limit. One that needs the system, takes too long or fails is left out and returns a made-up pointer to zeros. Memory that does not exist reads as zeros as well. The lines `not seen` count all of this, and name functions that were cut off in a loop.
- Texts that the module holds in the same form are only counted, because `strings` shows them. `--show "*"` lists them, and `--inside` adds the runtime of the compiler.
- Functions come from unwind data, symbols and direct calls. It works for 64-bit x86 programs of Windows and Linux. Thousands of functions can need more than the 60 seconds that it takes at most, `--time 600` extends that.
- For programs, `s.trace("sweep")["functions"]` has all calls and texts with their addresses. `how` is `direct`, `slot` for a fixed place in memory such as an import, `calculated` or `system`, and `forced` counts the conditions.

## Protected code

Virtual machines, flattened functions, junk code and mixed arithmetic change how code looks, but not what happens to the data. These commands show the data and leave out the machinery:

```
pretend origin s1 args[1] --to uses                 every calculation with the input as a formula, loops folded
pretend origin s1 eax --how formula --at MOMENT     how one value was calculated from the input
pretend origin s1 file:plan.bin --to compares       the decisions, also disguised ones, with both sides
pretend trace s1 formula:check                      what one call of a function calculates from its arguments
pretend trace s1 machine                            the program inside of an interpreter as a listing
pretend trace s1 x:0x404080:16                      every access to a table, and what the values were combined with
pretend try s1 start --set 'args[1]={"AAAA","AAAB"}' --places 0x401234,0x401250 --show al
```

- `u32:stdin[4]` is a number of 4 bytes from position 4 on, `rol8(x, 3)` a rotation of 8 bits, `u8(...)` cuts off the higher bits. Without such a mark arithmetic has 32 bits. Letters are results, `a[i-1]` is `a` from the round before, and capital letters are lists of constants shown below. `<` is unsigned, `<s` signed.
- In a program that runs on an interpreter, places have two addresses: the position in its byte code, and the instruction that did the work. Registers that it stores encrypted are shown decrypted.
- Formulas are simplified by rules of arithmetic and then compared with real runs on other input. The line `sure` says how often they were right.
- A formula describes the path of this run. Values read at an address that depends on the input count as constants and are listed under `not seen`.
- `--to compares` changes to this form by itself when the program hides its comparisons. `--how places` lists the instructions instead.
- `--places` shows values at every arrival at an address, for all inputs in one table.
- `pretend try s1 MOMENT --set x:rsi=random:8x16 --set x:rdi=random:6x16 --steps 100000` runs all variants on the same path and tells for every value which of the inputs it depends on. In code that hides a key behind random masks, the values that do not depend on the mask are the interesting ones. It also finds values that exist only in two parts, such as `rax ^ rdx`. Where paths part, they are aligned again. `--places ADDR,ADDR` shows the values at chosen instructions, `--save FILE` writes the whole table, and in Python `s.try_(at, set=[...], steps=N)["rows"]` holds the values of all variants.
- `trace steps` shows memory as well: `[0x404000]:0x5` was read, `[0x404000]=0x5` was written. `flags=cz` names the flags that are set.
- A protected function can be called like any other. `pretend call s1 F "fields:u32=40,u16=1..99" --same-as model --random 1000` compares it with a Python function on random structures, which decides quickly whether a formula is right.
- `x:ADDRESS:LENGTH`, `file:NAME[4..7]` and `args[1][2]` select a part of the data.

## Imports behind a hash

Malware and protected programs often keep hashes in place of the names of their imports, and a function looks up the address for a hash. The hashes may be encrypted as well. `try` calls that function for the whole table at once, so neither has to be understood. The example is [imports.c](examples/imports.c). It exports `resolve` and `table`, in other programs they are addresses.

`trace` shows what the function gets and gives back, and `pretend origin s1 ecx --at "first resolve"` where a hash comes from, here the start of `table`:

```
pretend run ./imports.exe
pretend trace s1 resolve --show "arg0 -> ret"

0x7ff7eff211bc resolve reached 2 times in main
                  arg0  ->  ret
       2,734,536  0xa4128c05  ->  0x7ffbefcabe10
       2,878,967  0x39facea9  ->  0x7ffbefc92bb0
sure: exact for this run
```

The run only needed two of them. The table has more:

```
pretend look s1 x:table:24

s1 main@3,900,912
  0x7ff7eff41000  05 8c 12 a4 a9 ce fa 39 2e dc 45 01 1b f1 fb 96  .......9..E.....
  0x7ff7eff41010  e2 21 fd ea c9 2a 1f 81                          .!...*..
```

At the first instruction of a function `[rsp]` is the address it returns to, so every variant stops with the result in `rax`:

```
pretend try s1 "first resolve" --set "ecx={0xa4128c05,0x39facea9,0x0145dc2e,0x96fbf11b,0xeafd21e2,0x811f2ac9}" --until "[rsp]" --show rax

6 variants from s1 main@2,734,536, all got there, 0.01 s
  shown   rax
  ecx=0x39facea9   0x7ffbefc92bb0      t2@2,888,839
  ecx=0xa4128c05   0x7ffbefcabe10      t1@2,874,936
  ecx=0x811f2ac9   0x7ffbefcc6f70      t6@2,801,316
  ecx=0x145dc2e   0x7ffbefcc7210      t3@2,813,491
  ecx=0xeafd21e2   0x7ffbefcc73a0      t5@2,862,143
  ecx=0x96fbf11b   0x7ffbefcc76f0      t4@3,106,724
sure: all values tried
```

`look` names the four that never ran:

```
pretend look s1 "code:0x7ffbefcc6f70:1, code:0x7ffbefcc7210:1, code:0x7ffbefcc73a0:1, code:0x7ffbefcc76f0:1"

s1 main@3,900,912
   0x7ffbefcc6f70  jmp qword [rel 0x7ffbefcfb288]   ; kernel32.dll!CloseHandle@iat
   0x7ffbefcc7210  jmp qword [rel 0x7ffbefcfb070]   ; kernel32.dll!CreateFileA@iat
   0x7ffbefcc73a0  jmp qword [rel 0x7ffbefcfafb8]   ; kernel32.dll!FlushFileBuffers@iat
   0x7ffbefcc76f0  jmp qword [rel 0x7ffbefcfaf38]   ; kernel32.dll!WriteFile@iat
```

For a long table a script reads the hashes and asks for the names, started with `pretend script s1 names.py`:

```python
from struct import unpack
from pretend import session
s = session()
keys = unpack("<6I", s.read("table", 24))
for v in s.at("first resolve").each("ecx", keys).until("[rsp]").run():
    print(hex(v.tried), v.end().look("rax"))
```

- The moment matters. At `"first resolve"` the key is in place. After the end of the program `pretend call s1 resolve 0x0145dc2e` starts at main, where the key is not made yet, and gives 0. With `--at "first resolve"` it finds the function.
- In 32-bit programs the hash is usually on the stack: `--set "u32:esp+4={...}" --until "[esp]" --show eax`.
- `0` means that no name has this hash, for example because it belongs to another library.

## Clean functions: lift, name, clean

From a protected file to a new one with readable functions:

```
pretend run ./sample.exe --stdin "abc\n"            the recorded run says what the hidden code does
pretend lift s1                                     functions that look hidden, the worst first, with the reason
pretend lift s1 hidden --check 50                   recover all of them, one line for each
pretend lift s1 0x401530                            one function as code, with what is not certain
pretend name s1 0x401530 check --type "int (const char *text)"
pretend lift s1 check --check 50                    with its type, fewer arguments and calculations are left
pretend clean s1 --save clean.exe                   the new program, compared with the old one in a run
```

An answer of `lift`, with a function that ran in an interpreter:

```
1 function: 1 same as the original in all compared calls, 0 not checked, 0 open, 0 failed
  0x7ff7efd81530 sample.exe+0x1530   48,740 -> 72 operations in 1 block   same as the original in 1 call of the run
next: pretend clean s1 --save out.exe
```

- `same as the original` counts compared calls: the first 16 of the run, fewer if they are long, with their registers, memory and calls, and with `--check N` also calls with random arguments. A call counts if the original came back or ended the program, the answer says how many did not, for example `43 of 50 random calls, 7 crash in the original`. It is no proof for other input.
- `up to a call that never came back` stands for a call of the run that an exception left: until then all calls, their arguments and the exception are the same.
- `and 2 calls that a search found, which reached 3 more blocks`: with `--check N`, and in `clean` by default, a search goes on for blocks that no other call entered. It calculates arguments, and memory behind them, that lead there, and these calls are compared as well. It finds more of them if z3 is installed.
- `3 of 20 blocks not reached: 0x7ff7efd81572` means that no compared call took the way that begins there. With `the search for calls ended at its limit` there may still be such a call among those that the search can make. Otherwise it probably takes a call of the run, for example if the way depends on what another function gives back.
- `not checked` means that nothing could be compared, with the reason. `DIFFERS` shows the smallest input found and the step that changed the meaning.
- `call 53 to 0x7ff7effa7100 does not get dl, which is used at 0x7ff7effa7100` is a difference even if everything came out the same by chance, because each called function is also followed through the original, byte by byte. So is a register that the caller uses later and that is no result here. `3 of 12 calls in it not followed to the end` names calls that ran too long for that, so an argument may be missing there.
- `without words that nothing set before` means that the original itself copies leftovers of the stack into memory, for example with the unused part of a short string, or stores something that depends on where its stack is. Only these bytes are left out, a value that the new code forgets is a difference.
- `OPEN` means that a jump could not be followed, with the place and the reason. A run that reaches more of the function often helps, or `--key rsi` (a place that tells copies of the same code apart, such as the position in byte code, also on the stack and several of them: `--key rsi,stack-0x218:8`. `lift` tries the places that decided in the run by itself, also vectors and words in memory, and says which), `--target 0x401234=0x401300,0x401320` and `--unroll N`. `In its calls 8 bytes at rdi+0x10 decided what came next` names a place that recovery does not follow, such as the heap, where no key fits.
- Arithmetic that goes through lookup tables comes back as the plain operation, if that is proven for every input. The order and the size of the tables do not matter.
- Registers that an interpreter keeps in a structure behind a pointer become variables, as those on the stack do. In a loop they are loaded once in front of it and stored once behind it. A call, or an access through another pointer that may lead to the same memory, keeps the loads and stores in place.
- Protected code often checks its own memory: the clock chooses a block, and the code goes on where the sum of that block says. Such a value counts as constant if nothing goes into it but the clock, random numbers and memory that never changed, and if it was the same in all recorded calls. These calls are run again with other clocks, usually 32. If the same instructions also read the stack or memory that changes, a call is run once more with other content there and with other registers. Where no call came to, or where fewer than 4 of the other clocks lead to, that piece of code is started by itself with up to 64 clocks, and the answer says `tried without a run`. The answer names the value, where it is, how often it was seen, and with how many other clocks (JSON: `assumed.checks`, `times` is 0 without a run). `--assume no` leaves such places open.
- An exception that a function raises on purpose (`int3`, `ud2`, a division by zero, an address without memory or code, the trap flag) is followed into the handler of the program that took it in the run. The function goes on where the handler continued, and a note says so. Other handlers for exceptions are not recovered. A function that catches exceptions itself (`__try`, `try` of C++, a handler at `fs:[0]`) gets the answer `the original catches exceptions itself, the new code does not`, and `clean` leaves it out unless `--force handlers` is given. If nothing else under its handler can raise one, it is written, with a note. A function that only has destructors for that case is written, and the answer says that they do not run when an exception goes through it. In a Linux program no exception gets through new code of either kind: the program ends there, and the answer names the function. A handler that a protector registers for its own code does not count, a note names it.
- Code that a function decrypts in itself while it runs is taken as it was when it ran in the recorded calls, with a note. If one place had several contents after the same instruction, the function stays open there.
- `--show ir` shows every operation, `raw` those before the simplification, `asm` the new machine code, `blocks` the way through the function.
- `name` takes functions, addresses (also those of the file if the program was moved), and the names that `lift` shows inside of a function: `FUNCTION.a1`, `FUNCTION.v12`, `FUNCTION.stack_20`. `--types FILE.h` reads C declarations, `--from FILE` many names at once, one per line: `0x401530 check int (const char *text)  # note`.
- A small result such as `bool` is given back as 32 bits, the way compilers do it. If a caller in the run uses more bytes than the type has, they are compared too, and if they are more than that, or the type is `void`, the answer names a type that fits.
- `clean` writes the functions that `lift` recovered, or `--functions A,B`. It says which ones were replaced, which stayed and why. Each one is compared with the original first: with the calls of the run and with 50 random ones (`--check N` for another number). A function is only written if at least one call was compared and all were the same. The first line counts the blocks that no compared call reached, `--covered` leaves such functions out.
- `--force` writes the others all the same and wants to know which ones: `handlers` for functions that catch exceptions themselves, `address` for code or a program that may only be right at the addresses of this run, `unchecked` for functions of which no call could be compared and for an unpacked program in which hidden functions stay that the run never entered, `known-wrong` for functions that gave other results than the original and for a program that did something else than the old one. Several words are possible: `--force handlers,address`.
- A section of the protector goes away only if nothing that stays in the file leads into it, otherwise the answer names the place that needs it.
- Beside the new file are a PDB for Windows programs, scripts for IDA (`NAME.py`), Ghidra (`NAME_ghidra.py`) and Binary Ninja (`NAME_binja.py`), a C header with all names and types, and `NAME.lst`, which names the original instruction behind each part of the new code. The lines in the PDB are those of `NAME.lst`, so a debugger shows it as the source. A Linux program has the same as DWARF in its own sections, unless it brought debug information of its own. New code in it has unwind data, so C++ exceptions, `gdb` and `perf` get through. `--only-names --save names.py` writes only the scripts and the header.
- The new program runs beside the old one before it is written, with the same input, the same requests and the same calls made with `pretend call`: once at another address and once on another machine, where all addresses, random numbers and names are different (another `--seed`). `the new program is only right where the libraries lie as they did now` means that it holds an address of this run, `--force address` writes it all the same. Compared are the output, the end, the final content of changed files and registry values, what went over the network, started processes, and the names of the system calls. What the old program does differently in every run, such as a time in a file, is left out and named. If the old program was stopped by a limit, the answer is marked incomplete. A new library that could not be loaded is never the same, the answer says why as far as its header and the other files show it.
- If the new program does something else, `clean` looks for the functions that cause it. They stay as they are, and the answer names them: `LEFT 0x401c6b   with its new code the new program prints nothing more`. It leaves out up to 12. In an unpacked program the old code of a function often does not work, then it gives up after the first one.
- New code also keeps the registers that the original left alone in all compared calls, even if the calling convention allows changing them. Some callers rely on that.
- Code that uses a flag set by its caller is a piece of another function. `lift` says so, and `clean` leaves it out.
- In a driver `lift` shows how a function turns interrupts off and gives them back: `flags = __readeflags(); _disable(); ... __writeeflags(flags);`. A `popfq` that changes nothing is left out.
- Functions of a Go program (64 bits, Go 1.17 or newer) are shown with the registers of Go for arguments and results, on Windows and Linux. `clean` leaves those out that call other functions, because the runtime of Go looks up callers in tables that do not have new code. For the same reason a program cannot recover from a nil pointer inside of a function that was replaced.
- A function whose new code holds an address of a library, a stack or other memory of this run is left out, the answer names the number. In 32-bit programs any number can look like an address, so only the exact start of a library function counts there. In 64-bit programs numbers below 4 GB do not count, although the first stack can be there. The run on another machine finds the others, if it reaches them.
- On Linux `clean` writes 64-bit and 32-bit x86 programs. If new code calls a library function that the program did not import, the program imports it from then on. That needs a program with a loader, not a static one.
- For 64-bit ARM `lift` shows functions by name or address as pseudo code, with `--show ir`, `raw` and `blocks`, `--target`, `--constant` and `--without`. They are not compared with the original, hidden functions are not looked for, and `clean` cannot write them yet.
- Data that a Windows program filled in while it started and made read only afterwards is no constant, the new code reads it again. In a packed program that only holds for addresses of libraries.
- Hidden code can run a copy of a function without entering it. Then no call of the run compares this function, and `lift hidden --check` names it. `pretend call s1 0x401530 ARGUMENTS` before the next `lift` counts as a call of the run. If such a function stays open or still runs byte code, `lift` and `clean` make up to three calls with random arguments, only to see where it goes, and the answer says so. If none of them comes back, make a call with arguments that fit.
- Calls in other branches count as well, for example after `pretend run s1 --at "first main" --set u32:0x404010=5`. `lift` and `clean` compare a function with them if its code is the same there, and what was recovered stays when you go to another branch or make one more call. If a constant of the function has another value in a branch, the new code reads it. If that is not possible, the function is `OPEN` with both values, and `--constant ADDR:SIZE` takes the one of the branch you are in. The newest 16 branches are looked at, up to 500 million instructions in all.
- `lift` and `clean` count steps, so a busy computer changes no answer, and the clock stops them only after 10 minutes for one function. `--time` sets another limit, in seconds for all functions together.

A library is opened by itself and called by hand, or runs with a program that uses it:

```
pretend run sample.dll
pretend call s1 check '"text"' 4                    calls that reach the hidden functions
pretend lift s1 hidden --check 30
pretend clean s1 --save clean.dll                   the same calls in both files

pretend run host.exe --files sample.dll=sample.dll
pretend lift s1 'sample.dll!hidden' --check 30      sample.dll alone lists what looks hidden in it
pretend clean s1 --functions sample.dll --save clean.dll
```

Without a file name, `lift` is about the file that was opened, and one `lift` works on one file. `clean` writes all files with recovered functions together and runs them together beside the old ones:

```
pretend lift s1 hidden --check 30
pretend lift s1 'sample.dll!hidden' --check 30
pretend clean s1 --save out/                        out/host.exe and out/sample.dll, each with its symbols
```

With `--save clean.exe` the program gets that name and the libraries keep theirs beside it. If a file of a library, or any file of `out/`, exists there already, nothing is written, as it may be an original.

A library or a driver is gone from memory once it was unloaded or refused to start. `lift` and `clean` then name the moments at which it was there, such as `add --at main@2,815,925`.

A new program can be opened and cleaned again. A function with new code gets the next one in its place, whether you name it by its old address or by that of its code. Names of functions stay unless you give others, and the answer counts the functions that keep the code of an earlier `clean`.

A driver needs requests that reach its hidden functions:

```
pretend run sample.sys
pretend run s1 --set 'ioctl:\\.\Sample:0x222004=hex:01020304'
pretend lift s1 hidden --check 30
pretend clean s1 --save clean.sys                   the same requests to both drivers
```

The new driver has a right checksum and no section that is writable and executable, but no valid signature.

## Own rules and passes

Where the built-in recovery or simplification stops, a few lines of Python go on. `pretend teach s1 rules.py` loads them, and the next `lift` does all functions again.

| What `lift` shows | What helps |
|---|---|
| `OPEN`, or an interpreter that is still there | `--key`, `--constant`, `--target`, or a rule with `@path` that says where a jump goes |
| a calculation that is longer than it has to be | `simplify("...", "...")` |
| code that is only simple with knowledge about the program | a pass with `@clean_pass`, which can change every operation and every block |
| an instruction, function or system call that is missing in the run | [Rules: teach](#rules-teach) |

None of them can break a function without notice. A simplification is proven when it is loaded. If there is no proof, it is only used where the numbers in the code give one, and `lift` names it in a note. `trust=True` uses it everywhere. What a pass changes is compared with the version before, with made-up values and with calls of the run. The answer of a `@path` rule counts as true, but the recovered function is compared with the original as always, and `lift` names the rule below the code.

`print` in a rule or pass shows up in the answer of `lift`. The examples here are for [keyed.c](examples/keyed.c), a function in byte code and a table that is encrypted with another key before every call.

### Where a jump goes: @path

Without a rule, options are enough for many functions:

```
pretend lift s1 hidden --check 20                   OPEN names the jump, the reason and places for --key
pretend lift s1 price --key rsi                     copies of the same code stay apart if rsi differs, here the position in the byte code
pretend lift s1 price --constant table:44,key:4     this memory counts as constant, although the program writes it
pretend lift s1 price --target 0x401156=0x40115d,0x401168
```

`--key` and `--constant` together solve the example, as the table and the key always fit together.

A rule can calculate the answer from what is known at the jump:

```python
from pretend import path

@path                                      # every jump that would stay open
def decrypted(j):
    loads = {t: j.now(t) for t in j.target.find("load") if j.now(t) is not None}
    places = [t.place for t in j.target.leaves() if t.op == "join"]
    return j.keys(*places) if places else loads
```

`j.target` is the address that the jump goes to, as a tree of `Term`s: `load(add(0x4011e6, shl(xor(load(0x41c97c), load(0x41c9a4)), 0x2)))`. This rule says that the table and the key are always what they are now. Where the target depends on a place that has several values because ways meet there, it asks to follow each value by itself.

`@path(0x401234)` or `@path("check+0x40")` is asked about one jump only, before anything else is tried there. It is the way to steer a condition, for example if the compiler made a chain of `if` out of a jump table and both ways are possible for the engine. `j.target` is then `select(condition, address, address)`, and the same rule works.

| A rule returns | |
|---|---|
| `0x401300`, `[0x401300, 0x401320]` | the jump goes there and nowhere else |
| `{term: number}`, `{term: [1, 2, 3]}` | this value is always one of these, the targets are calculated from it. Easier to get right than addresses |
| `j.keys("rsi", "stack-0x10:8")` | follow the function again and keep copies apart that have other values there |
| `None` | does not know |

| On a jump `j` | |
|---|---|
| `j.at`, `j.call`, `j.why`, `j.went` | its address, whether it is a call, why it is open, where it went in the run |
| `j.target`, `j["rsi"]`, `j["stack-0x10"]`, `j.places` | the target, what registers and the stack hold, and all places that are known. Distances count from the stack pointer at the start of the function |
| `j.now(term)` | what a `load` finds in memory now, or `None` |
| `j.word(address)`, `j.word(address, 4)`, `j.read(address, 16)` | numbers and bytes from memory |
| `term.op`, `term.args`, `term.const`, `term.type`, `term.place`, `term.at` | an operation as in a pass, or `load`, `start` (from the caller), `join` (ways meet), `out` and `after` (left behind by an instruction or call) |
| `term.find("load", "xor")`, `term.walk()`, `term.leaves()` | parts of it: with these operations, all, those that nothing is known about |

### Change a recovered function: @clean_pass

`pretend lift s1 F --show ir` prints what a pass sees: blocks with parameters, and values that are made once and never change. `v3: i64 = mul v2 v2` is a value with `v.op == "mul"` and `v.args`. Where ways meet, a block has parameters, and every way gives values for them.

```python
from pretend import simplify, clean_pass

simplify("(x | y) - (x & y)", "x ^ y")     # a wrong rule is refused, one without a proof is only used where numbers prove it

def entry(v):
    """The table and the index, if a value is a byte of a table in the program."""
    if v.op == "load" and v.args[0].op == "add":
        index, table = v.args[0].args
        if table.op == "image":
            return table.const, index.args[0] if index.op == "zext" else index

@clean_pass
def inverse_tables(f):                     # back[there[x]] is x
    for v in f.values("load"):
        outer = entry(v)
        inner = outer and entry(outer[1])
        if inner:
            back, there = f.read(outer[0], 16), f.read(inner[0], 16)
            if all(back[there[i]] == i for i in range(16)):
                v.become(v.new("trunc", inner[1], type="i8"))

@clean_pass
def never_taken(f):                        # x*x*x - x is always divisible by 3
    for b in f.blocks:
        if b.end == "if" and b.args[0].op in ("eq", "ne"):
            rest, two = b.args[0].args
            if rest.op == "remu" and rest.args[1].const == 3 and two.const == 2:
                b.choose(b.args[0].op == "ne")
```

With both, `if ((v1 * v1 - 1) * v1 % 3 != 2) return back[there[a1 & 0xf]] * 3 + 1; ...` becomes `return (a1 & 0xf) * 3 + 1;`. The second pass does not look closely at what is divided. Where it is wrong, the comparison finds an input that shows it, and the condition stays.

After the passes the built-in simplification runs again, and then the passes once more, until nothing changes or for four rounds. So a pass does not have to clean up after itself, and can go on with what became visible. It must not undo what the simplification prefers: `x << 1` is written as `x * 2` again.

A pass can also take blocks apart, copy them and lead ways elsewhere. This one makes a version of the code for each value of a number, so that the simplification can work out each of them:

```python
from pretend import clean_pass

@clean_pass
def versions(f):
    for x in f.values("and"):
        if x.args[1].const == 15 and x.block.end == "ret":
            b = x.block
            rest = b.split(b.values[b.values.index(x) + 1])
            b.switch(x, {n: rest.copy() for n in range(16)}, other=rest)
```

| On the function `f` | |
|---|---|
| `f.at`, `f.name`, `f.bits`, `f.word` | address, name, 32 or 64, and the type of an address |
| `f.blocks`, `f.values("add", "sub")`, `f.values()` | all blocks, all values with these operations |
| `f.read(address, 16)` | memory |
| `f.block()` | a new empty block |

| On a value `v` | |
|---|---|
| `v.op`, `v.args`, `v.type`, `v.const`, `v.at` | operation, arguments, type (`i1` to `i64`, `f32`, `f64`, `f80`, `v128` to `v512`), number, address of the instruction. `load` and `store` take a plain address, `load.gs` and `load.fs` add the base of a segment. `const` of `real` and `wide` has their bits |
| `v.block`, `v.users`, `v.walk()`, `v.find("load")` | where it is, what is made of it, what it is made of |
| `v.name = "key"` | a name for all views and for the new file |
| `v.set("xor", a, b)` | another operation in its place |
| `v.become(other)` | the other value, or a number, wherever this one was used |
| `v.new("and", a, 0xff)` | a new value in front of it. `v.new("load", address, type="i32")`, `v.new("store", address, x)`, `v.new("con", const=5, type="i32")`. Without `type` it is that of the arguments. With a value in place of the word its operation is done again: `v.new(call, a, b)`. A number that is stored needs `type=` |
| `v.remove()` | takes it out, also a call or a store. Nothing may use it any more once the pass is done |

| On a block `b` | |
|---|---|
| `b.params`, `b.values`, `b.end`, `b.args` | parameters, values, `jump`, `if`, `switch`, `ret`, `tail`, `stop` or `open`, and what that end uses |
| `b.ways`, `b.to`, `b.into` | the ways out with `way.to`, `way.args` and `way.numbers`, the blocks behind them, and the blocks in front |
| `b.new("add", a, 1)` | a new value at its end |
| `b.param("i32", {block: a, other: 0})` | a new parameter with a value from each block in `b.into` |
| `b.split(v)`, `b.copy()` | everything from `v` on becomes a block of its own, and a second version that nothing leads to yet |
| `way.go(block, a, b)` | leads one way elsewhere |
| `b.jump(x)`, `b.branch(v, x, (y, a))`, `b.switch(v, {1: x, 2: y}, other=z)`, `b.ret(v)`, `b.stop()` | another end. A block with parameters is given together with their values |
| `b.choose(True)` | only this way of a condition is ever taken |

If a block runs in several versions afterwards, later code gets each value from the version that ran. That is done for you.

Operations are `add sub mul divu divs remu rems highu highs and or xor not neg shl shr sar rol ror bswap popcnt clz ctz`, `eq ne ult ule slt sle`, `select`, `zext sext trunc raw`, `load store`, `con stack image real wide` with `const=`, and those with numbers and vectors as `lift --show ir` writes them, for example `fadd` or `each.i32.add`. `lane` takes a part out of a vector, `const=4` is the one that begins at byte 4.

A pass that fails, needs more than 5 s of processor time or 25 s on the clock for a function, or changes what a function does is not used. `lift` says `NOT USED` with the reason, or with an input that shows the difference. If the pass knows something that rules this input out, for example that a flag of the program is always 0, load it with `@clean_pass(trust=True)`. Then only calls decide about it, and `lift` says so below the code.

## Solving for an input

```
pretend solve s1 0x40125a                       an input that reaches this address
pretend solve s1 check+0x40 --where "eax==1"    and satisfies a condition there
pretend solve s1 0x40125a --set 'args[1]="AAAA-BBBB"' --avoid 0x401300
```

`solve` follows the input through the program, inverts one branch after another and runs every candidate. `FOUND` therefore means that the input was executed. The result is a new branch, and the session is positioned at the target.

- It starts from an existing run. Use an input that is as close as possible. The right length helps most, and other lengths are tried as well.
- `--set` selects what may change, with the same ranges as `try`: `input`, `"input[0]={48..57}"`, `"args[1]={48..57}"` for every character, `file:PATH`, `x:rdi:16`, registers. The default is standard input and arguments. Files only change when named.
- For files and long inputs it first changes the bytes behind the last decision, a few at a time, and lists which change got how much further. One or two unknown bytes are enumerated, which also proves that there is no solution.
- If the check sits behind a parser, stop at the check and free the parsed values: `--set "u64:rsp+0x20={1000..9999}"`. Ranges belong here, not in `--where`. Memory and registers are taken from the current moment or from `--at`.
- After `FOUND`, the next `solve` starts from that input. `--at main@0` starts from the original one.
- `NOTHING FOUND` lists the branches that could not be inverted, with reasons. It only proves that no such input exists if it says `sure: exact`.
- It uses z3, which the container has. With `--here`, `pip install z3-solver` provides it. Byte-wise checks and combinations of shifts, xor and CRC work without it. `--save way.smt2` writes the last query for any solver.
- It handles checksums, CRCs, table lookups and small virtual machines well. Cryptographic hashes and ciphers are out of reach, and loops with many paths per character take too many runs.

## Confidence

- `exact`: the same as on a real system
- `partial`: correct, but the program could notice that something is missing
- `yours`: based on a rule or network peer you supplied
- `guessed`: made up because of `--guess`. In that case the absence of behavior proves nothing
- `incomplete`: the answer was cut off by a time limit or a full list, with the place where that happened. It is never called exact, and the `next:` lines go on from there
- `not seen`: what an answer does not cover. A run only shows the path it took

Connections to simulated peers (`--net play`) are counted separately.

## Raw code and devices

```
pretend open code.bin --arch arm64 --base 0x8000    raw code, --entry sets the start address
pretend open board.elf --os none --arch cortex-m4   firmware
pretend open old.exe --arch nehalem                 any program on an older processor model
```

`pretend open --help` lists the architectures, and an invalid `--arch` lists the models. A run stops at anything outside the code: ports, system calls, unmapped memory. Supply an answer or model the device:

```
pretend run s1 --set answer=5                  the result it is waiting for
pretend run s1 --set map:0x20000000:0x10000    map memory
```

```
pretend open station.bin --arch cortex-m4 --base 0x8000000 --svd STM32F405.svd
```

`--svd` reads the register names of the microcontroller from the file of its vendor, so that code, `calls` and errors show `USART2.BRR`, and expressions accept it (`u32:USART2.BRR`). The system registers of Cortex-M have names without it. Memory from `map:` comes in pages of 4096 bytes and hides rules for devices in the same page, which the answer points out.

```python
from pretend import device, port, Registers, Uart, Timer, Flash

Uart(0x40004400, data=0x04, status=0x00, received=0x20, free=0xC0)   # standard input and output
Timer(0x40000000, count=0x24, every=16, limit=0x2C, done={0x10: 1})
clock = Registers(0x40023800, ready={0x00: 0x02020000})             # keeps values, some bits always read as 1

@clock.writes(0x40)
def enabled(m, value): m.say("clocks", hex(value))

@device(0x40013000)                        # 4 KB of registers, or device(address, size)
def uart(m, at, size, value=None):         # value is None for a read
    if value is not None:
        m.output(bytes([value & 255]))

@port(0x60)                                # x86 in and out
def keyboard(m, at, size, value=None):
    return 0x1e
```

Exceptions go to the program's own handlers once it has installed some (all processors except TriCore). `--set interrupt=15`, or `m.interrupt(15)` in a rule, raises an interrupt, which is delivered as soon as the program allows it. The number is the vector on x86, the exception on Cortex-M, the cause on RISC-V, the line (0 to 7) on MIPS, the level on 68k (1 to 7) and SPARC (1 to 15), and the interruption code on s390x. On PowerPC 0 is external, 1 the timer and 2 critical. On ARM 0 is IRQ and 1 is FIQ. Cortex-M includes SysTick, NVIC and SCB (0xE000E000), with one cycle per instruction, and `wfi` advances to the next tick. A `@device` rule at that address replaces them.

## Kernel drivers

```
pretend run driver.sys                                         load it and run DriverEntry
pretend look s1 "drivers, devices, callbacks, irql, timers"    current state
pretend run s1 --set 'ioctl:\\.\Name:0x222004=hex:0100'        a request with a 4,096 byte output buffer, CODE:SIZE for another size
pretend run s1 --set process:notepad.exe                       start a process, end:notepad.exe ends it
pretend run s1 --until "ntoskrnl!ZwOpenKey"                    stop before the next call of a kernel function
pretend run s1 --answer STATUS_NOT_FOUND                       return this value from the call and continue
```

The driver runs in the emulated kernel and never on the host. The public symbol file of the kernel is required, and an error message names the file and its location. See [drivers.md](drivers.md) for details and limitations.

- More events: `read:DEVICE=64`, `write:DEVICE=hex:01`, `release:DEVICE` closes a device, `handle:lsass.exe=0x1fffff` opens a process, `image:version.dll` loads a library, `registry:HKLM\Software\X\Value="text"`, `time:5s` lets time pass, `plug:NAME` adds a device (AddDevice and start), `unload:NAME`, `load:C:\x.sys` loads another driver.
- `--set 'etw:*'` starts a trace session for all loaded drivers, before or after they register their providers. `etw:NAME` listens to one provider (name or GUID) or driver, also to a library of Windows. `pretend calls s1 "Etw*|WmiTrace*"` then shows the events with their data, and those of TraceLogging with the names of their fields.
- To run a program together with a driver, use `pretend open program.exe --files C:\x.sys=x.sys` and then `--set load:C:\x.sys`. A driver loaded before the first instruction behaves like a boot driver and is notified about the program. Some drivers check the path and signature of their callers: set them with `--path` and `--service`.
- A bug check ends the run with its code, parameters, location and a description. Continue from an earlier moment.
- Rules for drivers: `pretend teach s1 answers.py` with `@function("ntoskrnl!Name")`, `@instruction("rdmsr")` or `@instruction("wrmsr")` (register number in `m.ecx`, value in `m.eax` and `m.edx`) and `@port(0xcfc, 4)`. `return PASS` keeps the default.
- `kernel memory _EPROCESS.X` or `nt!Name` as an unknown thing means that a field or variable has no value yet. `--answer` sets it permanently.

## Threads

Threads are scheduled in a fixed order, which can hide bugs. When all of them are blocked, the answer names the owner of each lock and where it was acquired.

- `pretend trace s1 races` lists both locations, both values and the command that lets the other thread go first.
- `pretend trace s1 locks` finds locks taken in opposite orders even if nothing hung, and tests whether a deadlock is possible.
- `pretend try s1 start --order 1..20` tests other schedules. `--set thread=2` switches to a thread.
- Flags read with plain loads are reported even if that is intentional. A fortunate locking order can hide a race, so try other schedules.

## Expressions

For `--when`, `--where`, `--show`, `--set` and `look`:

- registers `rax eax al r8d`, parts of vector registers `ymm1.u32.7 zmm17.f64.0`, masks `k1`, flags `zf cf sf of`, `pc`, numbers `17 0x11 'A'`, names of functions and notes
- memory: `[rdi]` (a full word), `u8: u16: u32: u64:` before an address (`u32:rbp-8`), signed `i8:` to `i64:`, and for `look` and `--set` floating point `f32:` and `f64:`
- a width covers the whole sum behind it: `u32:esp+4+64` reads at `esp+68`. A bracket right behind it ends it: `u32:(esp+4)+64` is the pointer at `esp+4`, plus 64. `u32:(u32:(esp+4)+64)` and `[[esp+4]+64]` read there
- `input[3]`: byte 3 of standard input. `arg0`, `arg1`: arguments at the start of a function
- `+ - * / % & | ^ ~ << >>`, `== != < <= > >=` (unsigned, `<s` for signed), `and or not`

`--expect` of `run` and `--where` of `try` also accept `ended`, `crashed`, `reached`, `exit 0` and `printed "ok"`.

For `--set`: `eax=1`, `zf=0`, `pc=0x401200`, `u32:0x404000=7`, `x:rdi="text"`, `x:rsi=hex:9090`, `xmm0=1.5`, `input="new"`, `input[3]=0x41`, `file:/tmp/a="content"`, `file:a.bin[542]=0xcb`, `file:a.bin=@LOCAL`. `x:ADDR="text"` writes no terminating zero, `"text\0"` does. `try` also accepts ranges `0..255` and lists `{1,2,"abc"}`.

## Network

The real network is never reachable. `--net play` makes every name resolve and answer, `--net ask` stops at every connection, and `@network` in a rule simulates a single peer.

- `call:8080="GET /"` connects to a port the program listens on, `call:8080=""` only connects.
- `net="more"` answers on the latest connection, `net=hex:c7020012` with raw bytes, `net=none` closes it.
- Some programs first query a random name and exit if it resolves. The report points out such names. `--set 'name:*.xyz=none'` removes names, `--set 'name:*=none' --set 'name:evil.com="10.1.2.3"'` leaves only one. Reserved domains such as `.invalid` never resolve.
- Downloads through `URLDownloadToFile`, `InternetOpenUrl` and similar functions are logged with address, size and cache file. Cache and cookies persist for later programs in the same session.
- Local ports refuse connections unless something listens, also with `--net play`. A rule can answer for them: `@network("127.0.0.1:3129")`.
- `pretend solve s1 main+0x1b9 --set net` works out what the other side has to answer so that the program gets to a place: magic number, length and checksum included. It changes the last answer, or makes the first one if the program waits for it. `--set 'net=hex:3143444d'` begins with this one and keeps its length, `--set net:2` means connection 2. [orders.c](examples/orders.c) is an example.
- `pretend origin s1 net --to compares` shows what the bytes of an answer are compared with.
- `pretend look s1 net` shows the traffic.
- TLS is terminated for you: rules and answers work with plain text. If the program rejects the certificate, it uses pinning, and that check has to be located and disabled.

## Rules: teach

A rule is a Python function. `pretend teach s1 answer.py` (`-` reads standard input) tests it on the pending call without side effects, and `pretend run s1` then uses it.

```python
from pretend import syscall, function, at, instruction, network, PASS

@syscall("NtQueryLicenseValue")            # parameter names from the report, or your own
def license_value(m, name, kind, data, size, needed):
    if name.text() != "Kernel-ProductInfo":
        return PASS                        # default behavior
    data.u32 = 48                          # writes 4 bytes through the pointer
    return 0

@function("libc.so.6!rand")                # replaces the function
def rand(m):
    return 4

@at(0x401234, when="eax==0")               # runs before this instruction
def skip_check(m):
    m.eax = 1                              # any register, m.zf, m.pc

@network("evil.com:443")                   # data is b"" on connect
def server(m, host, data):                 # or (m, data)
    return b"HTTP/1.1 200 OK\r\n\r\n" if data else None
```

`@network("caller:8080")` simulates a client. Web requests arrive complete, including the body. `raw=True` leaves TLS untouched.

| On `m` | |
|---|---|
| `m.eax`, `m.zf`, `m.pc`, `m.xmm0` | registers and flags, readable and writable. Vector registers are bytes |
| `m.read(addr, n)`, `m.write(addr, b"..")` | memory. `m.peek` returns what is mapped and never fails |
| `m.at(addr)` | a pointer object like the arguments |
| `m.alloc(n)` | zeroed memory in the program |
| `m.eval("u32:rbp-8")` | an expression as in `look` |
| `m.file("/etc/x")`, `m.write_file(path, b"..")` | files of the program |
| `m.keep["n"] = 1` | state that follows the moment. Ordinary Python variables do not go back in time |
| `m.last_error(5)` | the next value of `GetLastError` |
| `m.say("...")` | a line in the report |
| `m.ENOENT`, `m.STATUS_ACCESS_DENIED` | error codes by name |

Arguments are integers with additional accessors: `.text()`, `.wide()`, `.u8` to `.u64` (readable and writable), `.ptr`, `.signed`, `.read(n)`, `.write(b"..")`. `arg + 8` is an offset pointer. To build a structure:

```python
p = m.alloc(16)
p.u32 = 1
(p + 8).ptr = other
```

A rule returns a number, `None` for 0, or `PASS`.

Rules apply from now on and only to this session. To apply them to the past, run again from an earlier moment. `pretend teach s1` lists the rules, loading the same file again replaces them, `--forget NAME` or `--forget all` removes them, and `--keep` applies them to later sessions as well.

## Scripts

```python
from pretend import session
s = session()                              # the session of `pretend script s1 solve.py`
m = s.at("first check")
for i in range(16):
    v = m.each(f"input[{i}]", range(32, 127)).until("0x40125a", hit=i + 1).where("al==[rbx+rcx]").only()
    m = v.start()                          # the moment right after this change
print(m.run())                             # printable, with fields such as ["at"] and ["state"]
print(m.value("rax"), m.read("rsi", 16), s.look("regs", at="now-1"))
```

Without the command line: `import pretend`, then `s = pretend.open("program", stdin=b"AAAA")`. This needs `pretend` on the path or in `PRETEND_BIN`. `files=` takes `r"C:\in\a.txt=a.txt"` as on the command line, a list of such texts, or a dictionary with the content: `{r"C:\in\a.txt": b"..."}`, with a date `{r"C:\in\a.txt": (b"...", "2026-11-30")}`.

`with pretend.open(...) as s:` closes the session and its connection at the end. Every command takes `save=FILE` as on the command line: `s.look("x:rsi:64", save="key.bin")`, `s.note(save="work.pretend")`.

| On a session `s` | |
|---|---|
| `s.at("first check")` | a moment |
| `s.run("puts", hit=2)`, `s.trace("check")`, `s.call("checksum", "\"abc\"", 3)["ret"]` | every command, with options as keyword arguments. `try` is `try_`. Answers print as text and carry data: `a["at"]`, `a["state"]`, `a["printed"]`, `a["rows"]`, `a["values"]` |
| `s.value("rax")`, `s.read("rsi", 16)` | a number, bytes |
| `s.teach("answer.py")`, `s.teach("from pretend import ...")` | rules from a file or as source code |
| `s.picture()`, `s.picture("title")` | the windows as PNG data |

| On a moment `m` | |
|---|---|
| `m.run(...)`, `m.call(...)`, `m.look(...)`, `m.value(...)`, `m.read(...)` | the same, from that moment |
| `m.set(eax=1)`, `m.set(**{"input[0]": 65})` | the moment after a change |
| `m.each("input[0]", range(256))` | many variants. Chain `.until(place, hit=)`, `.where(condition)`, `.show("eax", "output")`, `.limit(count)` and finish with `.run()` (all), `.only()` (the single match) or `.best(key=...)` |
| a variant `v` | `v.tried`, `v.shown`, `v.state` (result and output), `v.start()`, `v.end()` |

## MCP server

`pretend mcp` exposes the commands as tools with the same options.

- It can only access files below the directory it was started in and below each `--allow FOLDER`. A drive, your home folder or a folder of the system only counts with `--allow`.
- Commands do not write files on the host. The `save` tool does: memory, a file of the program, its output, a picture, a module, the program that `clean` made last (`what=clean`, with `process` for that of another process), or a whole session (`what=session`, which `open` loads again). It never overwrites existing files.
- Rules and scripts run in the container. With `--here` they additionally require `--python`. Without it, rules that an earlier session kept (`teach --keep`) are not loaded either.

## Setup

| You need | On Windows | On Linux |
|---|---|---|
| Rust 1.95 or newer | [rustup](https://rustup.rs) | [rustup](https://rustup.rs) |
| a C compiler | C++ build tools of Visual Studio | gcc or clang |
| Docker, for the container | Docker Desktop | Docker |

- `docker build -t pretend:local .` in the folder with the source code makes the container. It downloads and compiles everything by itself, `--build-arg JOBS=4` uses fewer cores. The container starts by itself. After building a new one, `pretend stop` ends the old one and its sessions.
- Windows programs need the system libraries of a real Windows installation. On a Windows host they are found automatically and only read. For other hosts, `pretend pack` collects them into a single file. They must not be redistributed.
- Drivers also need the public symbol file of the installed `ntoskrnl.exe`. An error message says which one and where to put it.
- Python finds the module with the folder `python` on `PYTHONPATH`. The processor engine alone is a library for Rust, C and Python, in `crates/bare`.

## Known gaps

Tested so far on one PC, with Windows 11 and with Linux in WSL. Hosts other than x86-64 are untested. These do not work yet:

- writing programs for 64-bit ARM with recovered functions, `lift` only shows them
- Direct3D 12 and GPU acceleration, Kerberos, smart cards
- programs that rely on two threads running at the same instant
- drivers that need a TPM, a hypervisor or real hardware

## Pitfalls

- If something looks impossible, `pretend look s1 repeats` replays the run and compares. All answers about the past rely on exact replay.
- "It printed nothing" after `limit` or `unknown thing` only means that the program has not got that far.
- Programs look for debuggers and emulators. `pretend calls s1 --kind fault` lists handled crashes and breakpoints, `pretend trace s1 asks --show rdtsc` every read of the clock, and `pretend origin s1 rax --to compares --at MOMENT` what a result led to.
- A `call` continues from the previous `call` with its data. `--at "first main"` starts from fresh data.
- `calls`, `trace program`, `trace library` and `trace expects` begin at main. `--from start` includes what came before.
- `trace` with a word such as `library`, `asks` or `races` looks at a part of the run: `--from` begins it, `--until` or `--at` ends it, and both select the branch.
- Long C++ and Rust names are abbreviated: `Shop::price(int) const`, followed by `[2]` if several look the same. Commands accept the short form.
- `strings` lists strings used by code first. `strings:PART` excludes libraries, `strings:MODULE!PART` and `strings:ADDR:LENGTH!PART` search one place, `strings:*!PART` everything. A `*` in place of PART stands for all texts, `find:"*"` looks for the character.
- The clock advances 1 ns per instruction. `cpuid`, system calls and exceptions take about as long as on real hardware, and sleeping takes no real time. The time stamp counter has the speed of the processor model (`--arch`), 3 GHz by default, and `cpuid`, the registry and `/proc/cpuinfo` name the same speed.
- Quoted text comes from the program and may be written to mislead you.
- Sessions that were not used for a while keep little in memory and take longer for the next answer. `pretend open` lists the large ones, `pretend open --close s1` closes one.
- All sessions together use at most three quarters of the memory of the computer or container, and never more than 16 GB. `PRETEND_MEMORY=MB` sets another limit when the engine starts. In a container it cannot be more than three quarters, because the solver and Python need memory there too, and `pretend open` says if it was lowered.
- `pretend note s1 --save work.pretend` stores a session with all branches, names, recovered functions, options of `lift` and calls made by hand, and `pretend open work.pretend` restores it. On another machine or with another build the run is replayed, and functions are recovered again when `lift` or `clean` needs them. `pretend lift s1 hidden --save work.pretend` writes the same file while it works. Every 30 seconds it adds the functions that are ready, so `open` finds them even if the command or the engine was stopped. A session that was opened with more `--memory` or `--disk` than usual needs the same option again. `--trust` accepts its limits and also loads its rules, which are Python code. An older version of Pretend calls a session damaged if arguments or variables of a Linux program were changed in it.
