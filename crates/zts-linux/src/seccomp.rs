//! seccomp user-notify: the filter installed by `zts-init` inside the sandbox
//! and the supervisor-side monitor that answers the notifications.
//!
//! Monitored: `socket`, `connect`, `execve`, `execveat`, `io_uring_setup`
//! (and `socketcall` for i386). `io_uring_enter/register` always fail with
//! EPERM. Foreign syscall ABIs (x32, unknown arches) kill the process.
//!
//! Fail-closed: when the listener fd is closed (supervisor died, monitor
//! thread ended, fault injection), the kernel fails every notified syscall
//! with ENOSYS, and the supervisor's policy turns `MonitorLost` into
//! freeze/kill.
//!
//! Note: `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is subject to TOCTOU on pointer
//! arguments, so this layer is *telemetry and gating*, not containment.
//! Containment comes from namespaces (offline netns, mount isolation).

use std::path::Path;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use zts_core::monitor::{AddressFamily, BehaviorEvent, BehaviorMonitor, EventSink, AF_INET, AF_INET6, AF_UNIX};
use zts_core::policy::PolicyEngine;

use crate::sys::{cvt, poll_one};

// --- kernel ABI -----------------------------------------------------------

pub const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_uint = 1 << 3;
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

pub const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xc050_2100;
pub const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xc018_2101;
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;

pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<SeccompNotif>() == 80);
const _: () = assert!(std::mem::size_of::<SeccompNotifResp>() == 24);

// --- syscall tables ---------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watched {
    Socket,
    Connect,
    Execve,
    Execveat,
    IoUringSetup,
    SocketCall,
}

pub struct ArchTable {
    pub audit_arch: u32,
    pub watched: &'static [(u32, Watched)],
    pub denied: &'static [u32],
    pub reject_x32: bool,
}

pub const X86_64: ArchTable = ArchTable {
    audit_arch: AUDIT_ARCH_X86_64,
    watched: &[
        (41, Watched::Socket),
        (42, Watched::Connect),
        (59, Watched::Execve),
        (322, Watched::Execveat),
        (425, Watched::IoUringSetup),
    ],
    denied: &[426, 427],
    reject_x32: true,
};

pub const I386: ArchTable = ArchTable {
    audit_arch: AUDIT_ARCH_I386,
    watched: &[
        (102, Watched::SocketCall),
        (359, Watched::Socket),
        (362, Watched::Connect),
        (11, Watched::Execve),
        (358, Watched::Execveat),
        (425, Watched::IoUringSetup),
    ],
    denied: &[426, 427],
    reject_x32: false,
};

pub const AARCH64: ArchTable = ArchTable {
    audit_arch: AUDIT_ARCH_AARCH64,
    watched: &[
        (198, Watched::Socket),
        (203, Watched::Connect),
        (221, Watched::Execve),
        (281, Watched::Execveat),
        (425, Watched::IoUringSetup),
    ],
    denied: &[426, 427],
    reject_x32: false,
};

/// Tables for the ABIs a process on this host can use.
pub fn host_tables() -> &'static [ArchTable] {
    #[cfg(target_arch = "x86_64")]
    {
        &[X86_64, I386]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[AARCH64]
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        &[]
    }
}

pub fn classify(arch: u32, nr: i32) -> Option<Watched> {
    host_tables()
        .iter()
        .find(|t| t.audit_arch == arch)
        .and_then(|t| t.watched.iter().find(|(n, _)| *n as i32 == nr).map(|(_, w)| *w))
}

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter { code, jt: 0, jf: 0, k }
}
fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Build the BPF program. Layout per arch block:
/// `JEQ arch ? next : skip-block`, `LD nr`, [x32 check], then for each
/// syscall `JEQ nr ? next : skip-one`, `RET action`, and finally `RET ALLOW`.
/// Anything matching no block hits the trailing `RET KILL_PROCESS`.
pub fn build_filter(tables: &[ArchTable]) -> Vec<SockFilter> {
    let mut prog = vec![stmt(BPF_LD_W_ABS, OFF_ARCH)];
    for t in tables {
        let mut block = vec![stmt(BPF_LD_W_ABS, OFF_NR)];
        if t.reject_x32 {
            block.push(jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1));
            block.push(stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
        }
        for (nr, _) in t.watched {
            block.push(jump(BPF_JMP_JEQ_K, *nr, 0, 1));
            block.push(stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF));
        }
        for nr in t.denied {
            block.push(jump(BPF_JMP_JEQ_K, *nr, 0, 1));
            block.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | libc::EPERM as u32));
        }
        block.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        assert!(block.len() < 256, "BPF jump offset overflow");
        // Re-load the arch before each comparison (the block clobbers A).
        prog.push(stmt(BPF_LD_W_ABS, OFF_ARCH));
        prog.push(jump(BPF_JMP_JEQ_K, t.audit_arch, 0, block.len() as u8));
        prog.extend(block);
    }
    prog.push(stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    prog
}

/// Install the filter on the calling thread (with `NO_NEW_PRIVS` and TSYNC
/// semantics not needed: `zts-init` is single-threaded) and return the
/// listener fd. Called by `zts-init` inside the sandbox.
pub fn install_notify_filter() -> io::Result<OwnedFd> {
    let prog = build_filter(host_tables());
    if prog.len() <= 2 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "no seccomp table for this architecture"));
    }
    cvt(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    let fprog = SockFprog { len: prog.len() as libc::c_ushort, filter: prog.as_ptr() };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const SockFprog,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = fd as RawFd;
    // Listener must never leak into the sandboxed program.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// --- supervisor side ------------------------------------------------------

fn notif_recv(fd: RawFd) -> io::Result<SeccompNotif> {
    let mut n = SeccompNotif::default();
    cvt(unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &mut n as *mut SeccompNotif) })?;
    Ok(n)
}

fn notif_id_valid(fd: RawFd, id: u64) -> bool {
    let mut id = id;
    unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id as *mut u64) == 0 }
}

fn notif_send(fd: RawFd, resp: &SeccompNotifResp) -> io::Result<()> {
    let mut r = *resp;
    cvt(unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &mut r as *mut SeccompNotifResp) }).map(|_| ())
}

fn read_mem(pid: u32, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    if addr == 0 || buf.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }
    let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: buf.len() };
    let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Read a NUL-terminated string (≤ 4096 bytes), page by page.
fn read_cstr(pid: u32, addr: u64) -> Option<String> {
    let mut out = Vec::new();
    let mut cur = addr;
    while out.len() < 4096 {
        let to_page_end = 4096 - (cur as usize % 4096);
        let mut chunk = vec![0u8; to_page_end.min(4096 - out.len())];
        let n = read_mem(pid, cur, &mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        if let Some(z) = chunk[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..z]);
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        out.extend_from_slice(&chunk[..n]);
        cur += n as u64;
    }
    Some(String::from_utf8_lossy(&out).into_owned() + "…")
}

/// Parse a sockaddr (as bytes). Returns (family, printable address, loopback).
pub fn parse_sockaddr(b: &[u8]) -> (i32, Option<String>, bool) {
    if b.len() < 2 {
        return (-1, None, false);
    }
    let family = u16::from_ne_bytes([b[0], b[1]]) as i32;
    match family {
        AF_INET if b.len() >= 8 => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            let ip = std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            (family, Some(format!("{ip}:{port}")), ip.is_loopback())
        }
        AF_INET6 if b.len() >= 24 => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[8..24]);
            let ip = std::net::Ipv6Addr::from(a);
            let lo = ip.is_loopback() || ip.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false);
            (family, Some(format!("[{ip}]:{port}")), lo)
        }
        AF_UNIX => {
            let path = &b[2..];
            let printable = if path.first() == Some(&0) {
                format!("@{}", String::from_utf8_lossy(&path[1..]).trim_end_matches('\0'))
            } else {
                let end = path.iter().position(|&c| c == 0).unwrap_or(path.len());
                String::from_utf8_lossy(&path[..end]).into_owned()
            };
            (family, Some(printable), true)
        }
        _ => (family, None, false),
    }
}

/// Turn a notification into a behaviour event (None = not interesting / unreadable).
pub fn decode(n: &SeccompNotif) -> Option<BehaviorEvent> {
    let pid = n.pid;
    let a = n.data.args;
    match classify(n.data.arch, n.data.nr)? {
        Watched::Execve => Some(BehaviorEvent::Exec { pid, path: read_cstr(pid, a[0]).unwrap_or_else(|| "<unreadable>".into()) }),
        Watched::Execveat => Some(BehaviorEvent::Exec { pid, path: read_cstr(pid, a[1]).unwrap_or_else(|| "<unreadable>".into()) }),
        Watched::Socket => Some(BehaviorEvent::Socket { pid, family: AddressFamily::from_linux(a[0] as i32), sock_type: a[1] as i32 }),
        Watched::Connect => Some(connect_event(pid, a[1], a[2])),
        Watched::IoUringSetup => Some(BehaviorEvent::IoUring { pid, browser_engine: browser_engine(Path::new("/proc"), pid) }),
        Watched::SocketCall => {
            // i386 socketcall(call, unsigned long *args): args are 32-bit.
            let mut raw = [0u8; 12];
            let ok = read_mem(pid, a[1], &mut raw).map(|n| n == 12).unwrap_or(false);
            let arg = |i: usize| u32::from_ne_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
            match a[0] {
                1 if ok => Some(BehaviorEvent::Socket { pid, family: AddressFamily::from_linux(arg(0) as i32), sock_type: arg(1) as i32 }),
                3 if ok => Some(connect_event(pid, arg(1), arg(2))),
                1 | 3 => Some(BehaviorEvent::Socket { pid, family: AddressFamily::Unknown, sock_type: -1 }),
                _ => None,
            }
        }
    }
}

/// Files that Electron and NW.js keep next to their program.
pub(crate) const BROWSER_ENGINE_FILES: [&str; 2] = ["chrome_100_percent.pak", "nw_100_percent.pak"];

/// Whether the program of process `pid` is Chromium's engine: Electron's and NW.js' own files lie next to it.
fn browser_engine(proc: &Path, pid: u32) -> bool {
    let of = proc.join(pid.to_string());
    let Ok(program) = std::fs::read_link(of.join("exe")) else { return false };
    let Some(folder) = program.parent().and_then(|folder| folder.strip_prefix("/").ok()) else { return false };
    BROWSER_ENGINE_FILES.iter().any(|file| std::fs::symlink_metadata(of.join("root").join(folder).join(file)).is_ok_and(|m| m.is_file()))
}

fn connect_event(pid: u32, addr: u64, len: u64) -> BehaviorEvent {
    let mut buf = vec![0u8; (len as usize).clamp(2, 128)];
    match read_mem(pid, addr, &mut buf) {
        Ok(n) => {
            let (family, addr, loopback) = parse_sockaddr(&buf[..n]);
            BehaviorEvent::Connect { pid, family: AddressFamily::from_linux(family), addr, loopback }
        }
        Err(_) => BehaviorEvent::Connect { pid, family: AddressFamily::Unknown, addr: None, loopback: false },
    }
}

/// Supervisor-side monitor owning the listener fd.
pub struct SeccompMonitor {
    fd: Option<OwnedFd>,
    policy: PolicyEngine,
    /// Fault injection (lab only): close the listener after this long.
    drop_after: Option<Duration>,
}

impl SeccompMonitor {
    pub fn new(fd: OwnedFd, policy: PolicyEngine) -> Self {
        SeccompMonitor { fd: Some(fd), policy, drop_after: None }
    }

    #[cfg(feature = "test-hooks")]
    pub fn with_fault_after(mut self, d: Option<Duration>) -> Self {
        self.drop_after = d;
        self
    }
}

impl BehaviorMonitor for SeccompMonitor {
    fn name(&self) -> &str {
        "seccomp"
    }

    fn run(&mut self, sink: &EventSink) -> Result<(), String> {
        let started = Instant::now();
        loop {
            if sink.should_stop() {
                return Ok(());
            }
            if let Some(d) = self.drop_after {
                if started.elapsed() >= d {
                    self.fd = None; // closes the listener: kernel now fails notified syscalls
                    return Err("listener closed by fault injection (test hook)".into());
                }
            }
            let fd = self.fd.as_ref().ok_or("listener missing")?;
            let rev = poll_one(fd, libc::POLLIN, Duration::from_millis(100)).map_err(|e| format!("poll: {e}"))?;
            if rev & libc::POLLIN != 0 {
                let raw = fd.as_raw_fd();
                let n = match notif_recv(raw) {
                    Ok(n) => n,
                    // Target died between poll and recv, or a signal: harmless.
                    Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::EINTR)) => continue,
                    Err(e) => return Err(format!("SECCOMP_IOCTL_NOTIF_RECV: {e}")),
                };
                let ev = decode(&n);
                // Memory was read from the target; make sure it is still the same request.
                if !notif_id_valid(raw, n.id) {
                    continue;
                }
                let deny = match &ev {
                    Some(ev) => self.policy.decide(ev).deny_syscall,
                    // Watched syscall we could not decode: allow (telemetry gap, not containment).
                    None => false,
                };
                let resp = if deny {
                    SeccompNotifResp { id: n.id, val: 0, error: -libc::EPERM, flags: 0 }
                } else {
                    SeccompNotifResp { id: n.id, val: 0, error: 0, flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE }
                };
                match notif_send(raw, &resp) {
                    Ok(()) => {}
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(e) => return Err(format!("SECCOMP_IOCTL_NOTIF_SEND: {e}")),
                }
                if let Some(ev) = ev {
                    if !sink.emit(ev) {
                        return Ok(());
                    }
                }
            } else if rev & (libc::POLLHUP | libc::POLLERR) != 0 {
                // No task uses the filter any more: the sandbox is gone.
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read through the process's own root, because the program may have unpacked itself where only it can see (AppImage).
    #[test]
    fn a_browser_engine_is_known_by_the_files_next_to_the_program() {
        let proc = std::env::temp_dir().join(format!("zts-proc-{}", std::process::id()));
        let root = proc.join("7/root");
        std::fs::create_dir_all(root.join("app/game")).unwrap();
        std::os::unix::fs::symlink("/app/game/Game", proc.join("7/exe")).unwrap();
        assert!(!browser_engine(&proc, 7));
        std::fs::write(root.join("app/nw_100_percent.pak"), b"").unwrap();
        assert!(!browser_engine(&proc, 7), "not next to it");
        std::fs::write(root.join("app/game/nw_100_percent.pak"), b"").unwrap();
        assert!(browser_engine(&proc, 7));
        assert!(!browser_engine(&proc, 8), "a process that cannot be looked at is no exception");
        std::fs::remove_dir_all(&proc).unwrap();
    }

    #[test]
    fn filter_shape() {
        let p = build_filter(&[X86_64, I386]);
        assert_eq!(p.last().unwrap().k, SECCOMP_RET_KILL_PROCESS);
        let notif = p.iter().filter(|i| i.code == BPF_RET_K && i.k == SECCOMP_RET_USER_NOTIF).count();
        assert_eq!(notif, X86_64.watched.len() + I386.watched.len());
        // Every arch-mismatch jump lands exactly on the next arch block's first instruction.
        for (i, ins) in p.iter().enumerate() {
            if ins.code == BPF_JMP_JEQ_K && (ins.k == AUDIT_ARCH_X86_64 || ins.k == AUDIT_ARCH_I386) {
                let target = i + 1 + ins.jf as usize;
                let t = &p[target];
                assert!(
                    (t.code == BPF_LD_W_ABS && t.k == OFF_ARCH) || (t.code == BPF_RET_K && t.k == SECCOMP_RET_KILL_PROCESS),
                    "bad jump at {i}"
                );
            }
        }
        assert!(p.len() < 4096);
    }

    /// Small BPF interpreter so the program's verdicts are tested, not just its shape.
    fn run(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
        let mut a = 0u32;
        let mut pc = 0usize;
        loop {
            let i = prog[pc];
            match i.code {
                BPF_LD_W_ABS => a = if i.k == OFF_ARCH { arch } else { nr },
                BPF_JMP_JEQ_K => {
                    pc += if a == i.k { i.jt as usize } else { i.jf as usize };
                }
                BPF_JMP_JGE_K => {
                    pc += if a >= i.k { i.jt as usize } else { i.jf as usize };
                }
                BPF_RET_K => return i.k,
                c => panic!("unknown opcode {c:#x}"),
            }
            pc += 1;
        }
    }

    #[test]
    fn filter_verdicts() {
        let p = build_filter(&[X86_64, I386]);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 41), SECCOMP_RET_USER_NOTIF); // socket
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 59), SECCOMP_RET_USER_NOTIF); // execve
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 425), SECCOMP_RET_USER_NOTIF); // io_uring_setup
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 426), SECCOMP_RET_ERRNO | libc::EPERM as u32);
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, 0), SECCOMP_RET_ALLOW); // read
        assert_eq!(run(&p, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 41), SECCOMP_RET_KILL_PROCESS);
        assert_eq!(run(&p, AUDIT_ARCH_I386, 102), SECCOMP_RET_USER_NOTIF); // socketcall
        assert_eq!(run(&p, AUDIT_ARCH_I386, 11), SECCOMP_RET_USER_NOTIF); // execve
        assert_eq!(run(&p, AUDIT_ARCH_I386, 3), SECCOMP_RET_ALLOW);
        assert_eq!(run(&p, AUDIT_ARCH_AARCH64, 0), SECCOMP_RET_KILL_PROCESS);
    }

    #[test]
    fn sockaddr_parsing() {
        let mut v4 = vec![0u8; 16];
        v4[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[1, 1, 1, 1]);
        assert_eq!(parse_sockaddr(&v4), (AF_INET, Some("1.1.1.1:443".into()), false));
        v4[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert!(parse_sockaddr(&v4).2);

        let mut v6 = vec![0u8; 28];
        v6[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
        v6[23] = 1; // ::1
        assert!(parse_sockaddr(&v6).2);

        let mut un = (AF_UNIX as u16).to_ne_bytes().to_vec();
        un.extend_from_slice(b"\0abstract");
        assert_eq!(parse_sockaddr(&un).1.as_deref(), Some("@abstract"));
    }

    #[test]
    fn classify_by_arch() {
        assert_eq!(classify(AUDIT_ARCH_X86_64, 42), Some(Watched::Connect));
        assert_eq!(classify(AUDIT_ARCH_X86_64, 0), None);
        assert_eq!(classify(0xdead, 42), None);
    }
}
