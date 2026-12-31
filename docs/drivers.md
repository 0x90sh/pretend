# Kernel drivers

Pretend loads `.sys` files into an emulated Windows kernel. Nothing is installed on the host, and no driver ever runs there.

```
pretend run driver.sys                                          load the driver and run DriverEntry
pretend trace s1 report                                         what it checked and registered, and what has not been exercised yet
pretend trace s1 asks                                           kernel fields, control registers, MSRs and ports it reads directly
pretend run s1 --set 'ioctl:\\.\Name:0x222004=hex:0100'         send a request
pretend run s1 --set 'process:notepad.exe'                      start a process and trigger the callbacks
pretend look s1 "irql, callbacks, devices, drivers, timers, threads"
```

The [guide](guide.md#kernel-drivers) lists all events.

## Requirements

- The system files of a 64 bit Windows. Windows 11 is the reference.
- The public symbol file of exactly that kernel, `ntkrnlmp.pdb`. Kernel structures differ between builds, so without it no driver is loaded. The error message contains the name and URL of the file.

Symbols are searched in `PRETEND_SYMBOLS`, in a `symbols` folder next to or above the program, in `.pretend/symbols` and in `ProgramData\Dbg\sym`. Each uses the layout of a symbol store, `name/id/name`. Symbols of other modules are optional and only add names.

## How it works

Wherever possible the original kernel code runs. `ntoskrnl.exe` is mapped, its variables are initialized as they are shortly after boot, and functions that only compute execute unmodified: strings, lists, trees, locks, most of `Rtl`, `Ex` and `FsRtl`.

Functions that touch hardware or global state are intercepted at their entry and implemented by Pretend, on the same objects that user mode programs see: memory, pool, threads, timers, processes, handles, devices, requests, registry, files. The code bytes are not patched, so a driver that inspects the kernel sees the original.

Other kernel modules (`fltMgr`, `ndis`, `cng`, `ci`, `Wdf01000` and more) are loaded as real drivers.

A function, field or variable without a known value stops the run and is named, for example `_EPROCESS.Job of notepad.exe` or `nt!PiPnpRtlCtx`. `--answer` supplies a value.

## What is emulated

| | |
|---|---|
| Memory | shared upper half, randomized layout, page tables that can be read and modified, physical memory, PFN database |
| Processors | KPCR, KPRCB, GDT, IDT, TSS, IRQL, DPCs, APCs, IPIs |
| Objects | processes, threads, sections, events, custom object types, handle tables |
| Callbacks | processes, threads, images, object handles, registry, power settings, bug checks |
| Devices | requests with completion and cancellation, filter stacks, plug and play, WDM and KMDF |
| File systems | minifilters on the real filter manager |
| Networking | WFP callouts, filters and sublayers, NDIS |
| Security | code integrity with the real `ci.dll`, catalog and embedded signatures, security descriptors |
| Transactions | transaction, resource and enlistment managers |
| Exceptions | structured exception handling, bug checks with parameters and description |

A driver loaded before the first instruction of a program (`load:` at the start) behaves like a boot driver: it is notified of the program's process, first thread and images.

## Limitations

- Time advances with executed instructions. Processors take turns instead of running simultaneously.
- Memory integrity (HVCI) and the hypervisor are reported as off, Secure Boot and code integrity as on.
- Processes that are only part of the simulated system, such as `lsass.exe`, have no memory contents and no handles.
- There is no TPM, no DMA and no interrupt controller behind the HAL, and RPC servers in the kernel are not supported.
- Files that were open before a filter was loaded are not reported to it.
- A driver that a program installs needs a valid signature whose certificates lead to a key in `ci.dll`, as on Windows. `load:` skips the check, and `--set 'registry:HKLM\System\CurrentControlSet\Control\SystemStartOptions="TESTSIGNING"'` before the start turns on test mode, which accepts any signer. A program that writes this value itself changes nothing. A copy of a Windows driver is found in the signed catalogs below `System32\catroot`. Expiry, revocation and the list of blocked drivers are not checked.
- No trace session listens until `--set 'etw:*'` starts one, so before that drivers with TraceLogging, macros of `mc.exe` or WPP write nothing. Calls of `EtwWrite` and its variants always show provider, event and data. The session takes every level and keyword. Events of user mode programs are not included, and the texts of WPP messages are only in the symbols of the driver.

## Security

The driver is treated as hostile. All sizes, counts and pointers it passes are validated, and pools, objects, threads and work items are limited. `crates/os/examples/doors.rs` calls every intercepted function with malicious arguments, and has to finish without a crash or a hang.
