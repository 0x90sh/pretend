//! The table of system calls and their handlers. Handlers are looked up once by name, see `show`.

use super::err::*;
use super::order::{Order, Words};
use super::{no, ok, on, ret, unknown, Abi, Linux, Out, R};
use crate::machine::{Machine, Wait};
use crate::world::SEC;

pub struct Call {
    pub name: &'static str,
    pub nr: u32,
    /// The kind of call, not of the code: `int 0x80` in 64 bit code is a 32 bit call.
    pub bits: u32,
    pub a: [u64; 6],
    pub old: Option<Wait>,
    pub cut: bool,
}

impl Call {
    pub fn abi(&self, m: &Machine) -> &'static Abi {
        Abi::of(&m.cpu.regs, self.bits)
    }

    pub fn word(&self) -> u64 {
        self.bits as u64 / 8
    }

    pub fn waited(&self) -> &[u64] {
        self.old.as_ref().map_or(&[], |w| &w.what[8..])
    }

    pub fn wait(&self, until: Option<u64>, on: impl Into<String>, what: &[u64]) -> R {
        Ok(Out::Wait(Wait { until, on: on.into().into(), what: what.into() }))
    }

    fn time_word(&self) -> u64 {
        if self.name.ends_with("64") && self.name.contains("time") {
            8
        } else {
            self.word()
        }
    }

    pub fn time(&self, m: &mut Machine, at: u64) -> Result<u64, Out> {
        let w = self.time_word();
        let (s, mut n) = (m.cpu.get_n(at, w as usize)?, m.cpu.get_n(at + w, w as usize)?);
        if self.bits == 32 {
            n &= 0xffff_ffff
        }
        let s = if w == 4 { s as i32 as i64 } else { s as i64 };
        if s < 0 || n >= SEC {
            return Err(Out::Err(EINVAL));
        }
        Ok((s as u64).saturating_mul(SEC).saturating_add(n).min(i64::MAX as u64))
    }

    pub fn write_time(&self, m: &mut Machine, at: u64, ns: u64) -> Result<(), Out> {
        let o = Order::here(m);
        let w = self.time_word();
        let mut b = o.cut(ns / SEC, w as usize).to_vec();
        b.extend(o.cut(ns % SEC, w as usize));
        Ok(m.cpu.write(at, &b)?)
    }

    pub fn deadline(&self, m: &mut Machine, at: u64) -> Result<Option<u64>, Out> {
        if let Some(w) = &self.old {
            return Ok(w.until);
        }
        if at == 0 {
            return Ok(None);
        }
        Ok(Some(m.now().saturating_add(self.time(m, at)?)))
    }

    pub fn limit(&self, new: Option<u64>) -> Option<u64> {
        match self.waited() {
            [on::POLL | on::EPOLL, u64::MAX, ..] => None,
            [on::POLL | on::EPOLL, t, ..] => Some(*t),
            _ => new,
        }
    }

    pub fn pair(&self, i: usize) -> u64 {
        if self.bits == 64 {
            self.a[i]
        } else {
            self.a[i] & 0xffff_ffff | self.a.get(i + 1).unwrap_or(&0) << 32
        }
    }
}

pub type F = fn(&mut Linux, &mut Machine, &Call) -> R;

pub const CWD: u64 = -100i32 as u32 as u64;

#[rustfmt::skip]
pub fn find(name: &str) -> Option<F> {
    let f: F = match name {
        "read" => |l, m, c| l.read(m, c, &[(c.a[1], c.a[2])], None),
        "write" => |l, m, c| l.write(m, c, &[(c.a[1], c.a[2])], None),
        "pread64" => |l, m, c| l.read(m, c, &[(c.a[1], c.a[2])], Some(c.pair(3))),
        "pwrite64" => |l, m, c| l.write(m, c, &[(c.a[1], c.a[2])], Some(c.pair(3))),
        "readv" => |l, m, c| { let v = Linux::parts(m, c, c.a[1], c.a[2])?; l.read(m, c, &v, None) },
        "writev" => |l, m, c| { let v = Linux::parts(m, c, c.a[1], c.a[2])?; l.write(m, c, &v, None) },
        "preadv" | "preadv2" => |l, m, c| l.vector_at(m, c, false),
        "pwritev" | "pwritev2" => |l, m, c| l.vector_at(m, c, true),
        "lseek" => |l, m, c| l.seek(m, c.a[0], c.a[1] as i64, c.a[2]),
        "lseek32" => |l, m, c| l.seek(m, c.a[0], c.a[1] as i32 as i64, c.a[2]),
        "_llseek" => |l, m, c| l.seek_long(m, c),
        "sendfile" | "sendfile32" => |l, m, c| l.sendfile(m, c),
        "splice" => |l, m, c| l.splice(m, c),
        "tee" => |l, m, c| l.tee(m, c),
        "vmsplice" => |l, m, c| l.vmsplice(m, c),
        "copy_file_range" => |l, m, c| l.copy_range(m, c),
        "close" => |l, m, c| if l.close_fd(m, c.a[0] as u32) { ok() } else { no(EBADF) },
        "close_range" => |l, m, c| l.close_range(m, c),
        "dup" => |l, m, c| { let f = l.fd(m, c.a[0])?; ret(l.fd_new(m, f.open, false, 0)? as u64) },
        "dup2" | "dup3" => |l, m, c| l.dup_to(m, c),
        "fcntl" | "fcntl32" => |l, m, c| l.fcntl(m, c),
        "flock" => |l, m, c| l.flock(m, c),
        "ioctl" => |l, m, c| l.ioctl(m, c),
        "pipe" => |l, m, c| { let to = Some(c.a[0]).filter(|_| !c.abi(m).pipe_in_regs()); l.pipe(m, to, 0) },
        "pipe2" => |l, m, c| l.pipe(m, Some(c.a[0]), c.a[1] as u32),
        "fsync" | "fdatasync" | "syncfs" | "sync_file_range" => |l, m, c| l.sync(m, c),
        "sync" => |_, _, _| ok(),
        "fadvise64" | "fadvise64_64" | "readahead" => |l, m, c| l.advise_file(m, c),
        // as on a kernel built without `CONFIG_AIO`, programs fall back to threads
        "io_setup" | "io_destroy" | "io_submit" | "io_cancel" | "io_getevents" | "io_pgetevents" => |_, _, _| no(ENOSYS),
        "io_uring_setup" | "io_uring_enter" | "io_uring_register" => |_, _, _| no(EPERM),

        "open" => |l, m, c| l.open(m, c, CWD, c.a[0], c.a[1] as u32, c.a[2] as u32),
        "openat" => |l, m, c| l.open(m, c, c.a[0], c.a[1], c.a[2] as u32, c.a[3] as u32),
        "openat2" => |l, m, c| l.openat2(m, c),
        "creat" => |l, m, c| l.open(m, c, CWD, c.a[0], 0x241, c.a[1] as u32),
        "stat" => |l, m, c| l.stat(m, c, CWD, c.a[0], c.a[1], 0),
        "lstat" => |l, m, c| l.stat(m, c, CWD, c.a[0], c.a[1], 0x100),
        "newfstatat" => |l, m, c| l.stat(m, c, c.a[0], c.a[1], c.a[2], c.a[3]),
        "fstat" => |l, m, c| l.fstat(m, c, c.a[0], c.a[1]),
        "oldnewstat" | "oldstat" => |l, m, c| l.stat(m, c, CWD, c.a[0], c.a[1], 0),
        "oldnewlstat" | "oldlstat" => |l, m, c| l.stat(m, c, CWD, c.a[0], c.a[1], 0x100),
        "oldnewfstat" | "oldfstat" => |l, m, c| l.fstat(m, c, c.a[0], c.a[1]),
        "statx" => |l, m, c| l.statx(m, c),
        "statfs" => |l, m, c| l.statfs(m, c, c.a[1], c.word()),
        "fstatfs" => |l, m, c| l.fstatfs(m, c, c.a[1], c.word()),
        "statfs64" => |l, m, c| l.statfs(m, c, c.a[2], if c.bits == 64 { 8 } else { 0 }),
        "fstatfs64" => |l, m, c| l.fstatfs(m, c, c.a[2], if c.bits == 64 { 8 } else { 0 }),
        "access" => |l, m, c| l.access(m, CWD, c.a[0], c.a[1], 0),
        "faccessat" => |l, m, c| l.access(m, c.a[0], c.a[1], c.a[2], 0),
        "faccessat2" => |l, m, c| l.access(m, c.a[0], c.a[1], c.a[2], c.a[3]),
        "readlink" => |l, m, c| l.readlink(m, CWD, c.a[0], c.a[1], c.a[2]),
        "readlinkat" => |l, m, c| l.readlink(m, c.a[0], c.a[1], c.a[2], c.a[3]),
        "getcwd" => |l, m, c| l.getcwd(m, c.a[0], c.a[1]),
        "chdir" => |l, m, c| l.chdir(m, c.a[0]),
        "fchdir" => |l, m, c| l.fchdir(m, c.a[0]),
        "chroot" | "pivot_root" => |l, m, c| l.needs_root(m, c),
        "getdents" | "getdents64" => |l, m, c| l.getdents(m, c),
        "readdir" => |l, m, c| l.readdir(m, c),
        "mkdir" => |l, m, c| l.mkdir(m, CWD, c.a[0], c.a[1] as u32),
        "mkdirat" => |l, m, c| l.mkdir(m, c.a[0], c.a[1], c.a[2] as u32),
        "rmdir" => |l, m, c| l.unlink(m, CWD, c.a[0], 0x200),
        "unlink" => |l, m, c| l.unlink(m, CWD, c.a[0], 0),
        "unlinkat" => |l, m, c| l.unlink(m, c.a[0], c.a[1], c.a[2]),
        "rename" => |l, m, c| l.rename(m, CWD, c.a[0], CWD, c.a[1], 0),
        "renameat" => |l, m, c| l.rename(m, c.a[0], c.a[1], c.a[2], c.a[3], 0),
        "renameat2" => |l, m, c| l.rename(m, c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]),
        "link" => |l, m, c| l.link(m, CWD, c.a[0], CWD, c.a[1], 0),
        "linkat" => |l, m, c| l.link(m, c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]),
        "symlink" => |l, m, c| l.symlink(m, c.a[0], CWD, c.a[1]),
        "symlinkat" => |l, m, c| l.symlink(m, c.a[0], c.a[1], c.a[2]),
        "mknod" => |l, m, c| l.mknod(m, CWD, c.a[0], c.a[1] as u32, c.a[2]),
        "mknodat" => |l, m, c| l.mknod(m, c.a[0], c.a[1], c.a[2] as u32, c.a[3]),
        "chmod" => |l, m, c| l.chmod(m, CWD, c.a[0], c.a[1] as u32, 0),
        "fchmodat" => |l, m, c| l.chmod(m, c.a[0], c.a[1], c.a[2] as u32, 0),
        "fchmodat2" => |l, m, c| l.chmod(m, c.a[0], c.a[1], c.a[2] as u32, c.a[3]),
        "fchmod" => |l, m, c| { let id = l.node_of(m, c.a[0])?; l.chmod_node(m, id, c.a[1] as u32) },
        "chown" => |l, m, c| l.chown(m, CWD, c.a[0], c.a[1] as u32, c.a[2] as u32, 0),
        "lchown" => |l, m, c| l.chown(m, CWD, c.a[0], c.a[1] as u32, c.a[2] as u32, 0x100),
        "fchownat" => |l, m, c| l.chown(m, c.a[0], c.a[1], c.a[2] as u32, c.a[3] as u32, c.a[4]),
        "chown16" => |l, m, c| l.chown(m, CWD, c.a[0], short(c.a[1]), short(c.a[2]), 0),
        "lchown16" => |l, m, c| l.chown(m, CWD, c.a[0], short(c.a[1]), short(c.a[2]), 0x100),
        "fchown" => |l, m, c| { let id = l.node_of(m, c.a[0])?; l.chown_node(m, id, c.a[1] as u32, c.a[2] as u32) },
        "fchown16" => |l, m, c| { let id = l.node_of(m, c.a[0])?; l.chown_node(m, id, short(c.a[1]), short(c.a[2])) },
        "umask" => |l, m, c| { let p = l.proc(m); let old = p.umask; p.umask = c.a[0] as u32 & 0o777; ret(old as u64) },
        "utimensat" | "utimensat_time64" => |l, m, c| l.utimens(m, c),
        "utime" | "utimes" | "futimesat" => |l, m, c| l.utimes(m, c),
        "truncate" => |l, m, c| l.truncate(m, c.a[0], c.pair(1)),
        "truncate32" => |l, m, c| l.truncate(m, c.a[0], c.a[1] as i32 as u64),
        "ftruncate" => |l, m, c| l.ftruncate(m, c.a[0], c.pair(1)),
        "ftruncate32" => |l, m, c| l.ftruncate(m, c.a[0], c.a[1] as i32 as u64),
        "fallocate" => |l, m, c| l.fallocate(m, c),
        "setxattr" | "lsetxattr" | "fsetxattr" => |l, m, c| l.setxattr(m, c),
        "getxattr" | "lgetxattr" | "fgetxattr" => |l, m, c| l.getxattr(m, c),
        "listxattr" | "llistxattr" | "flistxattr" => |l, m, c| l.listxattr(m, c),
        "removexattr" | "lremovexattr" | "fremovexattr" => |l, m, c| l.removexattr(m, c),
        "memfd_create" => |l, m, c| l.memfd(m, c.a[0], c.a[1]),
        "inotify_init" => |l, m, _| l.inotify_init(m, 0),
        "inotify_init1" => |l, m, c| l.inotify_init(m, c.a[0] as u32),
        "inotify_add_watch" => |l, m, c| l.inotify_add(m, c),
        "inotify_rm_watch" => |l, m, c| l.inotify_remove(m, c),
        "fanotify_init" | "quotactl" | "quotactl_fd" | "acct" | "swapon" | "swapoff" | "mount" | "umount2" | "reboot"
        | "sethostname" | "setdomainname" | "settimeofday" | "stime" | "clock_settime" | "clock_settime64" | "init_module"
        | "finit_module" | "delete_module" | "kexec_load" | "kexec_file_load" | "iopl" | "ioperm" | "vhangup" | "open_tree"
        | "move_mount" | "fsopen" | "fspick" | "fsmount" | "mount_setattr" | "open_by_handle_at" | "bpf" | "userfaultfd"
            => |l, m, c| l.needs_root(m, c),
        "perf_event_open" => |l, m, _| if l.proc(m).uid[1] == 0 { unknown("performance counters are not supported") } else { no(EACCES) },
        "name_to_handle_at" | "uselib" | "sysfs" | "ustat" | "_sysctl" => |_, _, _| no(ENOSYS),

        "poll" => |l, m, c| l.poll(m, c),
        "ppoll" | "ppoll_time64" => |l, m, c| l.poll(m, c),
        "select" | "pselect6" | "pselect6_time64" | "old_select" => |l, m, c| l.select(m, c),
        "epoll_create" => |l, m, c| if c.a[0] as i32 <= 0 { no(EINVAL) } else { l.epoll_create(m, 0) },
        "epoll_create1" => |l, m, c| l.epoll_create(m, c.a[0] as u32),
        "epoll_ctl" => |l, m, c| l.epoll_ctl(m, c),
        "epoll_wait" | "epoll_pwait" | "epoll_pwait2" => |l, m, c| l.epoll_wait(m, c),
        "eventfd" => |l, m, c| l.eventfd(m, c.a[0] as u32, 0),
        "eventfd2" => |l, m, c| l.eventfd(m, c.a[0] as u32, c.a[1] as u32),
        "signalfd" | "signalfd4" => |l, m, c| l.signalfd(m, c),

        "mmap" => |l, m, c| l.mmap(m, c.a, if c.bits == 64 { c.a[5] } else { c.a[5] << 12 }, c.bits),
        "mmap_bytes" => |l, m, c| l.mmap(m, c.a, c.a[5], c.bits),
        "old_mmap" => |l, m, c| l.old_mmap(m, c),
        "munmap" => |l, m, c| l.munmap(m, c.a[0], c.a[1]),
        "mprotect" => |l, m, c| l.mprotect(m, c.a[0], c.a[1], c.a[2]),
        "pkey_mprotect" => |l, m, c| if c.a[3] as i32 == -1 { l.mprotect(m, c.a[0], c.a[1], c.a[2]) } else { no(EINVAL) },
        "pkey_alloc" => |_, _, _| no(ENOSPC),
        "pkey_free" => |_, _, _| no(EINVAL),
        "mremap" => |l, m, c| l.mremap(m, c),
        "brk" => |l, m, c| l.brk(m, c.a[0]),
        "madvise" => |l, m, c| l.madvise(m, c.a[0], c.a[1], c.a[2]),
        "msync" => |l, m, c| l.msync(m, c),
        "mincore" => |l, m, c| l.mincore(m, c),
        "mlock" | "munlock" | "mlock2" => |l, m, c| l.mlock(m, c),
        "mlockall" | "munlockall" => |_, _, _| ok(),
        "remap_file_pages" => |_, _, _| unknown("mapping the pages of a file in a different order is not supported"),
        "membarrier" => |l, m, c| l.membarrier(m, c),
        "get_mempolicy" => |l, m, c| l.mempolicy(m, c),
        "set_mempolicy" | "mbind" | "set_mempolicy_home_node" => |_, _, _| ok(),
        "shmget" => |l, m, c| l.shmget(m, c.a[0], c.a[1], c.a[2]),
        "shmat" => |l, m, c| l.shmat(m, c.a[0], c.a[1], c.a[2], c.bits),
        "shmdt" => |l, m, c| l.shmdt(m, c.a[0]),
        "shmctl" => |l, m, c| l.shmctl(m, c, c.a[0], c.a[1], c.a[2]),
        "process_vm_readv" => |l, m, c| l.vm_copy(m, c, false),
        "process_vm_writev" => |l, m, c| l.vm_copy(m, c, true),
        "map_shadow_stack" => |_, _, _| no(EOPNOTSUPP),

        "clone" => |l, m, c| l.clone_call(m, c),
        "clone3" => |l, m, c| l.clone3(m, c),
        "fork" => |l, m, c| l.fork(m, c, 17),
        "vfork" => |l, m, c| l.fork(m, c, 0x4100 | 17),
        "execve" => |l, m, c| l.execve(m, c, CWD, c.a[0], c.a[1], c.a[2], 0),
        "execveat" => |l, m, c| l.execve(m, c, c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]),
        "exit" | "exit_group" => |l, m, c| {
            if l.trace_exit(m, c, (c.a[0] as u32 & 255) << 8) {
                return Ok(Out::Set);
            }
            if c.name == "exit" { l.exit_thread(m, c.a[0] as i32) } else { l.exit_group(m, c.a[0] as i32) }
        },
        "wait4" | "waitpid" => |l, m, c| l.wait4(m, c),
        "waitid" => |l, m, c| l.waitid(m, c),
        "getpid" => |_, m, _| ret(m.pid() as u64),
        "gettid" => |_, m, _| ret(m.tid() as u64),
        "getppid" => |l, m, _| ret(l.proc(m).ppid as u64),
        "getpgrp" => |l, m, _| ret(l.proc(m).pgid as u64),
        "getpgid" => |l, m, c| l.group_of(m, c.a[0] as u32, false),
        "getsid" => |l, m, c| l.group_of(m, c.a[0] as u32, true),
        "setpgid" => |l, m, c| l.setpgid(m, c.a[0] as u32, c.a[1] as u32),
        "setsid" => |l, m, _| l.setsid(m),
        "getuid" | "getuid16" => |l, m, _| ret(l.proc(m).uid[0] as u64),
        "geteuid" | "geteuid16" => |l, m, _| ret(l.proc(m).uid[1] as u64),
        "getgid" | "getgid16" => |l, m, _| ret(l.proc(m).gid[0] as u64),
        "getegid" | "getegid16" => |l, m, _| ret(l.proc(m).gid[1] as u64),
        "getresuid" => |l, m, c| { let v = l.proc(m).uid; l.three_ids(m, c, v) },
        "getresgid" => |l, m, c| { let v = l.proc(m).gid; l.three_ids(m, c, v) },
        "setuid" | "setuid16" | "setgid" | "setgid16" | "setreuid" | "setregid" | "setresuid" | "setresgid" | "setfsuid" | "setfsgid"
            => |l, m, c| l.set_ids(m, c),
        "getgroups" => |l, m, c| l.getgroups(m, c.a[0], c.a[1]),
        "setgroups" => |l, m, c| l.setgroups(m, c),
        "capget" => |l, m, c| l.capget(m, c.a[0], c.a[1]),
        "capset" => |l, m, c| l.capset(m, c.a[0], c.a[1]),
        "set_tid_address" => |l, m, c| { l.task(m).clear_tid = c.a[0]; ret(m.tid() as u64) },
        "set_tls" => |_, m, c| { c.abi(m).set_tls(&mut m.cpu.regs, c.a[0]); ok() },
        "get_tls" => |_, m, c| ret(m.cpu.regs.read_slot(super::abi::slot(&m.cpu.regs, c.abi(m).tls)) as u64),
        "cacheflush" | "riscv_flush_icache" => |_, _, _| ok(),
        "riscv_hwprobe" => |_, m, c| Linux::hwprobe(m, c),
        "set_robust_list" => |l, m, c| if c.a[1] != 3 * c.word() { no(EINVAL) } else { l.task(m).robust = c.a[0]; ok() },
        "get_robust_list" => |l, m, c| l.get_robust(m, c),
        "rseq" => |l, m, c| l.rseq(m, c),
        "arch_prctl" => |l, m, c| l.arch_prctl(m, c.a[0], c.a[1]),
        "set_thread_area" => |l, m, c| l.set_thread_area(m, c.a[0]),
        "get_thread_area" => |l, m, c| l.get_thread_area(m, c.a[0]),
        "modify_ldt" => |l, m, c| l.modify_ldt(m, c),
        "prctl" => |l, m, c| l.prctl(m, c),
        "personality" => |l, m, c| l.personality(m, c.a[0] as u32),
        "prlimit64" => |l, m, c| l.prlimit(m, c.a[0] as u32, c.a[1], c.a[2], c.a[3]),
        "getrlimit" | "old_getrlimit" => |l, m, c| l.getrlimit(m, c),
        "setrlimit" => |l, m, c| l.setrlimit(m, c),
        "getrusage" => |l, m, c| l.getrusage(m, c),
        "times" => |l, m, c| l.times(m, c),
        "uname" | "olduname" | "oldolduname" => |l, m, c| l.uname(m, c),
        "sysinfo" => |l, m, c| l.sysinfo(m, c),
        "syslog" => |l, m, c| if c.a[0] == 10 || c.a[0] == 9 || c.a[0] == 3 { no(EPERM) } else { l.needs_root(m, c) },
        "getpriority" => |l, m, c| l.getpriority(m, c),
        "setpriority" => |l, m, c| l.setpriority(m, c),
        "ioprio_get" => |_, _, _| ok(),
        "ioprio_set" => |_, _, _| ok(),
        "sched_yield" => |_, m, _| { m.yield_now(); ok() },
        "sched_getaffinity" => |l, m, c| l.get_affinity(m, c),
        "sched_setaffinity" => |l, m, c| l.set_affinity(m, c),
        "sched_getparam" | "sched_setparam" | "sched_getscheduler" | "sched_setscheduler" | "sched_getattr" | "sched_setattr"
            => |l, m, c| l.scheduler(m, c),
        "sched_get_priority_max" => |_, _, c| match c.a[0] { 1 | 2 => ret(99), 0 | 3 | 5 | 6 => ok(), _ => no(EINVAL) },
        "sched_get_priority_min" => |_, _, c| match c.a[0] { 1 | 2 => ret(1), 0 | 3 | 5 | 6 => ok(), _ => no(EINVAL) },
        "sched_rr_get_interval" | "sched_rr_get_interval_time64" => |l, m, c| l.rr_interval(m, c),
        "getcpu" => |l, m, c| l.getcpu(m, c),
        "unshare" => |l, m, c| l.unshare(m, c.a[0]),
        "setns" => |l, m, c| { l.fd(m, c.a[0])?; no(EPERM) },
        "pidfd_open" => |l, m, c| l.pidfd_open(m, c),
        "pidfd_send_signal" => |l, m, c| l.pidfd_signal(m, c),
        "pidfd_getfd" => |l, m, c| l.pidfd_getfd(m, c),
        "process_madvise" | "process_mrelease" => |_, _, _| no(EPERM),
        "kcmp" => |l, m, c| l.kcmp(m, c),
        "ptrace" => |l, m, c| l.ptrace(m, c),
        "seccomp" => |l, m, c| l.seccomp(m, c.a[0], c.a[1], c.a[2]),
        "landlock_create_ruleset" | "landlock_add_rule" | "landlock_restrict_self" => |_, _, _| no(EOPNOTSUPP),
        "restart_syscall" => |_, _, _| no(EINTR),
        "lookup_dcookie" => |_, _, _| no(ENOSYS),
        "memfd_secret" | "cachestat" | "mseal" => |_, _, _| no(ENOSYS),
        "add_key" | "request_key" | "keyctl" => |l, m, c| l.keys(m, c),

        "rt_sigaction" | "sigaction" => |l, m, c| l.sigaction(m, c),
        "signal" => |l, m, c| l.signal(m, c.a[0], c.a[1]),
        "rt_sigprocmask" | "sigprocmask" => |l, m, c| l.sigprocmask(m, c),
        "sgetmask" => |l, m, c| ret(c.abi(m).facts().signals_to(l.task(m).mask) as u32 as u64),
        "ssetmask" => |l, m, c| {
            let f = c.abi(m).facts();
            let new = f.signals_from(c.a[0] as u32 as u64) & !super::signal::FIRM;
            ret(f.signals_to(std::mem::replace(&mut l.task(m).mask, new)) as u32 as u64)
        },
        "rt_sigpending" | "sigpending" => |l, m, c| l.sigpending(m, c),
        "rt_sigreturn" => |l, m, c| l.sigreturn(m, c.bits, true),
        "sigreturn" => |l, m, _| l.sigreturn(m, 32, false),
        "sigaltstack" => |l, m, c| l.sigaltstack(m, c.a[0], c.a[1], c.bits),
        "rt_sigsuspend" | "sigsuspend" => |l, m, c| l.sigsuspend(m, c),
        "pause" => |_, _, c| c.wait(None, "a signal", &[on::NOTHING]),
        "rt_sigtimedwait" | "rt_sigtimedwait_time64" => |l, m, c| l.sigtimedwait(m, c),
        "kill" => |l, m, c| l.kill(m, c.a[0] as i32, c.a[1]),
        "tkill" => |l, m, c| l.thread_kill(m, None, c.a[0] as u32, c.a[1], None),
        "tgkill" => |l, m, c| l.thread_kill(m, Some(c.a[0] as u32), c.a[1] as u32, c.a[2], None),
        "rt_sigqueueinfo" | "rt_tgsigqueueinfo" => |l, m, c| l.sigqueue(m, c),

        "clock_gettime" | "clock_gettime64" => |l, m, c| l.clock_gettime(m, c),
        "clock_getres" | "clock_getres_time64" => |l, m, c| l.clock_getres(m, c),
        "gettimeofday" => |l, m, c| l.gettimeofday(m, c),
        "time" => |l, m, c| l.time(m, c),
        "nanosleep" => |l, m, c| l.sleep(m, c, 1, false, c.a[0]),
        "clock_nanosleep" | "clock_nanosleep_time64" => |l, m, c| l.sleep(m, c, c.a[0], c.a[1] & 1 != 0, c.a[2]),
        "alarm" => |l, m, c| l.alarm(m, c.a[0]),
        "getitimer" => |l, m, c| l.getitimer(m, c),
        "setitimer" => |l, m, c| l.setitimer(m, c),
        "timer_create" => |l, m, c| l.timer_create(m, c),
        "timer_settime" | "timer_settime64" => |l, m, c| l.timer_settime(m, c),
        "timer_gettime" | "timer_gettime64" => |l, m, c| l.timer_gettime(m, c),
        "timer_getoverrun" => |l, m, c| l.timer_overrun(m, c),
        "timer_delete" => |l, m, c| l.timer_delete(m, c),
        "timerfd_create" => |l, m, c| l.timerfd_create(m, c),
        "timerfd_settime" | "timerfd_settime64" => |l, m, c| l.timerfd_settime(m, c),
        "timerfd_gettime" | "timerfd_gettime64" => |l, m, c| l.timerfd_gettime(m, c),
        "adjtimex" | "clock_adjtime" => |l, m, c| l.adjtime(m, c),

        "futex" | "futex_time64" => |l, m, c| l.futex(m, c),
        "futex_waitv" => |l, m, c| l.futex_waitv(m, c),
        "futex_wake" => |l, m, c| l.futex2_wake(m, c),
        "futex_wait" => |l, m, c| l.futex2_wait(m, c),
        "semget" => |l, m, c| l.semget(m, c.a[0], c.a[1], c.a[2]),
        "semop" | "semtimedop" | "semtimedop_time64" => |l, m, c| l.semop(m, c, c.a[0], c.a[1], c.a[2], if c.name == "semop" { 0 } else { c.a[3] }),
        "semctl" => |l, m, c| l.semctl(m, c, c.a[0], c.a[1], c.a[2], c.a[3]),
        "msgget" => |l, m, c| l.msgget(m, c.a[0], c.a[1]),
        "msgsnd" => |l, m, c| l.msgsnd(m, c, c.a[0], c.a[1], c.a[2], c.a[3]),
        "msgrcv" => |l, m, c| l.msgrcv(m, c, c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]),
        "msgctl" => |l, m, c| l.msgctl(m, c, c.a[0], c.a[1], c.a[2]),
        "ipc" => |l, m, c| l.ipc_call(m, c),
        "mq_open" => |l, m, c| l.mq_open(m, c),
        "mq_unlink" => |l, m, c| l.mq_unlink(m, c.a[0]),
        "mq_timedsend" | "mq_timedsend_time64" => |l, m, c| l.mq_send(m, c),
        "mq_timedreceive" | "mq_timedreceive_time64" => |l, m, c| l.mq_receive(m, c),
        "mq_notify" => |l, m, c| l.mq_notify(m, c),
        "mq_getsetattr" => |l, m, c| l.mq_getsetattr(m, c),

        "socket" => |l, m, c| l.socket(m, c.a[0], c.a[1], c.a[2]),
        "socketpair" => |l, m, c| l.socketpair(m, c.a[0], c.a[1], c.a[2], c.a[3]),
        "bind" => |l, m, c| l.bind(m, c.a[0], c.a[1], c.a[2]),
        "listen" => |l, m, c| l.listen(m, c.a[0], c.a[1]),
        "accept" => |l, m, c| l.accept(m, c, c.a[0], c.a[1], c.a[2], 0),
        "accept4" => |l, m, c| l.accept(m, c, c.a[0], c.a[1], c.a[2], c.a[3]),
        "connect" => |l, m, c| l.connect(m, c, c.a[0], c.a[1], c.a[2]),
        "sendto" => |l, m, c| l.sendto(m, c, c.a),
        "send" => |l, m, c| l.sendto(m, c, [c.a[0], c.a[1], c.a[2], c.a[3], 0, 0]),
        "recv" => |l, m, c| l.recvfrom(m, c, [c.a[0], c.a[1], c.a[2], c.a[3], 0, 0]),
        "recvfrom" => |l, m, c| l.recvfrom(m, c, c.a),
        "sendmsg" => |l, m, c| l.sendmsg(m, c, c.a[0], c.a[1], c.a[2]),
        "recvmsg" => |l, m, c| l.recvmsg(m, c, c.a[0], c.a[1], c.a[2]),
        "sendmmsg" => |l, m, c| l.sendmmsg(m, c),
        "recvmmsg" | "recvmmsg_time64" => |l, m, c| l.recvmmsg(m, c),
        "shutdown" => |l, m, c| l.shutdown(m, c.a[0], c.a[1]),
        "getsockname" => |l, m, c| l.sockname(m, c.a[0], c.a[1], c.a[2], false),
        "getpeername" => |l, m, c| l.sockname(m, c.a[0], c.a[1], c.a[2], true),
        "setsockopt" => |l, m, c| l.setsockopt(m, c, c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]),
        "getsockopt" => |l, m, c| l.getsockopt(m, c, c.a[0], c.a[1], c.a[2], c.a[3], c.a[4]),
        "socketcall" => |l, m, c| l.socketcall(m, c),

        "getrandom" => |l, m, c| l.getrandom(m, c),
        _ => return None,
    };
    Some(f)
}

fn short(v: u64) -> u32 {
    if v as u16 == u16::MAX {
        u32::MAX
    } else {
        v as u16 as u32
    }
}

impl Linux {
    pub(super) fn needs_root(&mut self, m: &mut Machine, c: &Call) -> R {
        if self.proc(m).uid[1] == 0 {
            return unknown(format!("{} as root is not supported", c.name));
        }
        // these look up the directory before they check privileges
        if let Some(at) = match c.name {
            "mount" => Some(c.a[1]),
            "umount2" => Some(c.a[0]),
            _ => None,
        } {
            self.walk_at(m, CWD, at, true)?.there()?;
        }
        no(EPERM)
    }

    pub(super) fn can_go(&mut self, m: &mut Machine, i: usize) -> bool {
        let t = &m.sys.threads[i];
        let (tid, Some(w)) = (t.id, t.wait.clone()) else { return true };
        match w.what.get(8..) {
            Some([on::FUTEX | on::FUTEXES, woken, ..]) => *woken != 0,
            Some([on::POLL, _, _, list @ ..]) => list.chunks(2).any(|p| match self.opens.get(p[0] as u32) {
                Some(o) => self.events(m, o, tid) & p[1] as u32 != 0,
                None => true,
            }),
            Some([on::EPOLL, _, open]) => self.opens.get(*open as u32).is_none_or(|o| self.events(m, o, tid) & 1 != 0),
            Some([on::CHILD]) => self.child_ready(m, tid, &w.what),
            Some([on::SIGNAL, set]) => self.has_signal(tid, *set),
            Some([on::VFORK, child]) => {
                !self.procs.get(&(*child as u32)).is_some_and(|p| p.borrowed && p.gone.is_none())
            }
            Some([on::CALL, ..]) => true,
            Some([on::CHANGE, seen]) => *seen != self.changes,
            Some([on::PARTNER, pipe, who, seen]) => {
                m.sys.world.pipes.get(*pipe as u32).is_none_or(|p| p.came[*who as usize - 1] != *seen)
            }
            _ => false,
        }
    }

    pub(super) fn changed(&mut self, m: &mut Machine) {
        self.changes += 1;
        m.yield_now()
    }

    pub(super) fn look_again(&mut self, m: &mut Machine) {
        let now = m.now();
        for t in m.sys.threads.iter_mut().filter(|t| !t.dead) {
            if let Some(w) = t.wait.as_mut().filter(|w| matches!(w.what.get(8), Some(&(on::POLL | on::EPOLL)))) {
                w.until = Some(now)
            }
        }
        m.yield_now()
    }

    pub(super) fn turn_number(&mut self) -> u64 {
        self.order += 1;
        self.order
    }
}
