//! cgroup v2 subtree control: freeze / thaw / kill with verification.
//!
//! Freeze is only reported successful once `cgroup.events` says `frozen 1`;
//! kill only once it says `populated 0`. Callers escalate on failure.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zts_core::profile::SizeLimit;

use crate::backend::INIT_IN_SANDBOX;

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const NAME_PREFIX: &str = "zts-";
/// How long an app that was asked to end may take. (`zts-init` gives up a little earlier.)
pub const ENDS_WITHIN: Duration = Duration::from_secs(6);
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupEvents {
    pub populated: bool,
    pub frozen: bool,
}

pub fn parse_events(s: &str) -> CgroupEvents {
    let mut ev = CgroupEvents::default();
    for line in s.lines() {
        let mut it = line.split_whitespace();
        match (it.next(), it.next()) {
            (Some("populated"), Some(v)) => ev.populated = v == "1",
            (Some("frozen"), Some(v)) => ev.frozen = v == "1",
            _ => {}
        }
    }
    ev
}

/// Our own cgroup directory, from `/proc/self/cgroup` (`0::/path`).
pub fn own_cgroup_dir() -> io::Result<PathBuf> {
    let s = fs::read_to_string("/proc/self/cgroup")?;
    parse_proc_cgroup(&s)
        .map(|rel| Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/')))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "no cgroup v2 entry in /proc/self/cgroup (cgroup v1/hybrid is not supported)",
            )
        })
}

pub fn parse_proc_cgroup(s: &str) -> Option<String> {
    s.lines().find_map(|l| l.strip_prefix("0::").map(|p| p.to_string()))
}

pub fn is_cgroup2_mounted() -> bool {
    let c = match crate::sys::cstring(Path::new(CGROUP_ROOT)) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == CGROUP2_SUPER_MAGIC }
}

/// How long a group may stay busy ([`while_busy`]).
const BUSY: Duration = Duration::from_secs(2);

/// `ask`, again while the kernel says "busy", for `limit` at most. A thread that has ended (one that checked the
/// files, a moment ago) is still counted in its group until the kernel has put it away.
fn while_busy(limit: Duration, mut ask: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    loop {
        match ask() {
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            answer => return answer,
        }
    }
}

fn enable_limit_controllers(parent: &Path, memory: bool, pids: bool) -> io::Result<()> {
    let control = parent.join("cgroup.subtree_control");
    let enabled = fs::read_to_string(&control)?;
    let available = fs::read_to_string(parent.join("cgroup.controllers"))?;
    let requested: Vec<_> = [("memory", "+memory", memory), ("pids", "+pids", pids)]
        .into_iter()
        .filter(|(name, _, wanted)| {
            *wanted && available.split_whitespace().any(|item| item == *name)
                && !enabled.split_whitespace().any(|item| item == *name)
        })
        .map(|(_, command, _)| command)
        .collect();
    if requested.is_empty() {
        return Ok(());
    }

    let direct = fs::read_to_string(parent.join("cgroup.procs"))?;
    if !direct.trim().is_empty() {
        // A populated domain cannot distribute these controllers. Only move
        // this supervisor, and leave a shared caller cgroup alone.
        if direct.trim() != std::process::id().to_string() {
            return Err(io::Error::other("delegated cgroup contains other processes"));
        }
        let supervisor = parent.join("supervisor");
        fs::create_dir(&supervisor)?;
        if let Err(error) = fs::write(supervisor.join("cgroup.procs"), "0") {
            let _ = fs::remove_dir(&supervisor);
            return Err(error);
        }
        // The transient scope owns this leaf until the supervisor exits.
    }
    let wanted = requested.join(" ");
    while_busy(BUSY, || fs::write(&control, &wanted))
}

#[derive(Debug, Clone)]
pub struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    /// Wrap an existing cgroup directory. Refuses paths that are not a
    /// `zts-*` directory below the cgroup root, so a tampered instance record
    /// cannot make us freeze or kill arbitrary cgroups.
    pub fn existing(path: impl Into<PathBuf>) -> io::Result<Cgroup> {
        let path = path.into();
        Self::check_name(&path, Path::new(CGROUP_ROOT))?;
        Ok(Cgroup { path })
    }

    /// For tests: a cgroup-like directory under an arbitrary root.
    pub fn existing_under(root: &Path, path: impl Into<PathBuf>) -> io::Result<Cgroup> {
        let path = path.into();
        Self::check_name(&path, root)?;
        Ok(Cgroup { path })
    }

    fn check_name(path: &Path, root: &Path) -> io::Result<()> {
        let ok = path.starts_with(root)
            && path.components().all(|c| !matches!(c, std::path::Component::ParentDir))
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with(NAME_PREFIX))
                .unwrap_or(false);
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a zts cgroup", path.display()),
            ))
        }
    }

    /// Create `parent/zts-<id>`.
    pub fn create(parent: &Path, id: &str) -> io::Result<Cgroup> {
        let path = parent.join(format!("{NAME_PREFIX}{id}"));
        fs::create_dir(&path)?;
        Ok(Cgroup { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn events(&self) -> io::Result<CgroupEvents> {
        Ok(parse_events(&fs::read_to_string(self.path.join("cgroup.events"))?))
    }

    /// The command line of each process in it. One that ends meanwhile is left out.
    pub fn command_lines(&self) -> Vec<Vec<String>> {
        let line = |pid: &str| fs::read(format!("/proc/{}/cmdline", pid.parse::<u32>().ok()?)).ok();
        // (Wine fills the place of what it took out with zeros.)
        let words = |line: Vec<u8>| line.split(|b| *b == 0).filter(|w| !w.is_empty()).map(|w| String::from_utf8_lossy(w).into_owned()).collect::<Vec<_>>();
        fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_default().lines().filter_map(line).map(words).filter(|w| !w.is_empty()).collect()
    }

    /// Open `cgroup.procs` for writing; a forked child writes "0" to it to
    /// join the cgroup before exec (async-signal-safe: just `write(2)`).
    pub fn procs_file(&self) -> io::Result<File> {
        OpenOptions::new().write(true).open(self.path.join("cgroup.procs"))
    }

    fn write(&self, file: &str, value: &str) -> io::Result<()> {
        fs::write(self.path.join(file), value)
    }

    fn wait_until(&self, timeout: Duration, pred: impl Fn(CgroupEvents) -> bool) -> io::Result<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.events() {
                Ok(ev) if pred(ev) => return Ok(true),
                Ok(_) => {}
                // Directory vanished: nothing left inside.
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(pred(CgroupEvents::default())),
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Freeze and verify `frozen 1` (an empty cgroup counts as frozen).
    pub fn freeze(&self, timeout: Duration) -> io::Result<()> {
        self.write("cgroup.freeze", "1")?;
        if self.wait_until(timeout, |e| e.frozen || !e.populated)? {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::TimedOut, "cgroup did not report `frozen 1`"))
        }
    }

    /// Thaw and verify `frozen 0`.
    pub fn thaw(&self, timeout: Duration) -> io::Result<()> {
        self.write("cgroup.freeze", "0")?;
        if self.wait_until(timeout, |e| !e.frozen)? {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::TimedOut, "cgroup did not report `frozen 0`"))
        }
    }

    /// Tells `zts-init` in it to end the app. That lets Wine save its registry and a Linux program its game, and takes no
    /// longer than [`ENDS_WITHIN`]; who asks has to end what is left then. `false`: nobody was told (frozen, or no
    /// `zts-init` in it any more).
    pub fn ask_to_end(&self) -> bool {
        if !self.events().is_ok_and(|e| e.populated && !e.frozen) {
            return false;
        }
        let is_init = |pid: &str| fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|line| line.split(|b| *b == 0).next() == Some(INIT_IN_SANDBOX.as_bytes()));
        let members = || fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_default();
        let mut told = false;
        for pid in members().lines().filter(|pid| is_init(pid)) {
            let Ok(number) = pid.parse::<libc::pid_t>() else { continue };
            // SAFETY: plain system calls; the descriptor is owned from here on.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, number, 0) };
            if fd < 0 {
                continue;
            }
            let process = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
            // (The number may have gone to another process since it was read; the descriptor stays with this one.)
            if members().lines().any(|p| p == pid) {
                told |= unsafe { libc::syscall(libc::SYS_pidfd_send_signal, process.as_raw_fd(), libc::SIGTERM, std::ptr::null::<libc::siginfo_t>(), 0) } == 0;
            }
        }
        told
    }

    /// [`Cgroup::ask_to_end`], and waits until nothing is left in it. Not an error if something is.
    pub fn end_gently(&self) {
        if self.ask_to_end() {
            let _ = self.wait_until(ENDS_WITHIN, |e| !e.populated || e.frozen);
        }
    }

    /// SIGKILL everything in the subtree (`cgroup.kill`) and verify `populated 0`.
    pub fn kill(&self, timeout: Duration) -> io::Result<()> {
        match self.write("cgroup.kill", "1") {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound && !self.path.exists() => return Ok(()),
            Err(e) => return Err(e),
        }
        if self.wait_until(timeout, |e| !e.populated)? {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::TimedOut, "cgroup still `populated 1` after cgroup.kill"))
        }
    }

    /// [`Cgroup::kill`], repeated up to `attempts` times until the kernel confirms `populated 0`. `cgroup.kill`
    /// ends frozen tasks too, so nothing is thawed first: a thaw before a confirmed kill would let a frozen
    /// title run again in between.
    pub fn kill_confirmed(&self, attempts: usize, each: Duration) -> io::Result<()> {
        let attempts = attempts.max(1);
        let mut last = None;
        for _ in 0..attempts {
            match self.kill(each) {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
        }
        let e = last.expect("at least one attempt");
        Err(io::Error::new(e.kind(), format!("{e} ({attempts} attempts)")))
    }

    pub fn remove(&self) -> io::Result<()> {
        match fs::remove_dir(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    /// Try to enable memory/pids controllers on the parent and set limits.
    /// Returns warnings for anything not applied (limits are best effort;
    /// freeze/kill do not need controllers).
    pub fn apply_limits(&self, memory: Option<SizeLimit>, pids: Option<u32>) -> Vec<String> {
        let mut warn = Vec::new();
        if memory.is_none() && pids.is_none() {
            return warn;
        }
        let preparation = self.path.parent()
            .and_then(|parent| enable_limit_controllers(parent, memory.is_some(), pids.is_some()).err());
        let hint = match preparation {
            Some(error) => format!("controller setup: {error}; use a dedicated delegated scope"),
            None => "use a scope with the required controllers delegated".into(),
        };
        if let Some(m) = memory {
            let v = match m {
                SizeLimit::Max => "max".to_string(),
                SizeLimit::Bytes(b) => b.to_string(),
            };
            if let Err(e) = self.write("memory.max", &v) {
                warn.push(format!("memory.max not applied ({e}); {hint}"));
            }
        }
        if let Some(p) = pids {
            if let Err(e) = self.write("pids.max", &p.to_string()) {
                warn.push(format!("pids.max not applied ({e}); {hint}"));
            }
        }
        warn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_that_is_busy_for_a_moment_is_asked_again() {
        let busy = || io::Error::from_raw_os_error(libc::EBUSY);
        let mut tries = 0;
        let ok = while_busy(Duration::from_secs(5), || {
            tries += 1;
            if tries < 4 { Err(busy()) } else { Ok(()) }
        });
        assert!(ok.is_ok(), "{ok:?}");
        assert_eq!(tries, 4);

        let start = Instant::now();
        let still = while_busy(Duration::from_millis(50), || Err(busy())).unwrap_err();
        assert_eq!(still.raw_os_error(), Some(libc::EBUSY));
        assert!(start.elapsed() < Duration::from_secs(5));

        let mut tries = 0;
        let other = while_busy(Duration::from_secs(5), || {
            tries += 1;
            Err(io::Error::from_raw_os_error(libc::EACCES))
        });
        assert_eq!(other.unwrap_err().raw_os_error(), Some(libc::EACCES));
        assert_eq!(tries, 1, "any other error is told at once");
    }

    #[test]
    fn events_parsing() {
        let e = parse_events("populated 1\nfrozen 0\n");
        assert!(e.populated && !e.frozen);
        let e = parse_events("populated 0\nfrozen 1\n");
        assert!(!e.populated && e.frozen);
    }

    #[test]
    fn proc_cgroup_parsing() {
        assert_eq!(parse_proc_cgroup("0::/user.slice/x.scope\n").as_deref(), Some("/user.slice/x.scope"));
        assert_eq!(parse_proc_cgroup("12:pids:/x\n"), None);
    }

    #[test]
    fn refuses_foreign_cgroups() {
        assert!(Cgroup::existing("/sys/fs/cgroup/user.slice").is_err());
        assert!(Cgroup::existing("/sys/fs/cgroup/a/../zts-x").is_err());
        assert!(Cgroup::existing("/tmp/zts-x").is_err());
        assert!(Cgroup::existing("/sys/fs/cgroup/user.slice/zts-abc").is_ok());
    }

    #[test]
    fn the_command_lines_of_what_runs_in_it() {
        let root = std::env::temp_dir().join(format!("zts-cg-{}", zts_core::canary::random_token()));
        fs::create_dir_all(&root).unwrap();
        let cg = Cgroup::create(&root, "t1").unwrap();
        assert!(cg.command_lines().is_empty(), "one that is gone runs nothing");
        // (No process has the second number.)
        fs::write(cg.path().join("cgroup.procs"), format!("{}\n4194305\n", std::process::id())).unwrap();
        assert_eq!(cg.command_lines(), [std::env::args().filter(|a| !a.is_empty()).collect::<Vec<_>>()]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// Simulated cgroupfs: a helper thread plays the kernel and updates
    /// `cgroup.events` when control files are written.
    #[test]
    fn freeze_thaw_kill_wait_for_kernel_confirmation() {
        let root = std::env::temp_dir().join(format!("zts-cg-{}", zts_core::canary::random_token()));
        fs::create_dir_all(&root).unwrap();
        let cg = Cgroup::create(&root, "t1").unwrap();
        fs::write(cg.path().join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        fs::write(cg.path().join("cgroup.freeze"), "0").unwrap();
        fs::write(cg.path().join("cgroup.kill"), "").unwrap();
        let cg = Cgroup::existing_under(&root, cg.path().to_path_buf()).unwrap();

        // Nobody updates events → freeze must time out, not lie.
        assert!(cg.freeze(Duration::from_millis(50)).is_err());

        let p = cg.path().to_path_buf();
        let kernel = std::thread::spawn(move || {
            for _ in 0..500 {
                let freeze = fs::read_to_string(p.join("cgroup.freeze")).unwrap_or_default();
                let kill = fs::read_to_string(p.join("cgroup.kill")).unwrap_or_default();
                let populated = if kill.trim() == "1" { 0 } else { 1 };
                let frozen = if freeze.trim() == "1" && populated == 1 { 1 } else { 0 };
                // In one step, like the kernel: a file that is being written reads as empty for a moment.
                fs::write(p.join("next"), format!("populated {populated}\nfrozen {frozen}\n")).unwrap();
                fs::rename(p.join("next"), p.join("cgroup.events")).unwrap();
                if populated == 0 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        cg.freeze(Duration::from_secs(2)).unwrap();
        assert!(cg.events().unwrap().frozen);
        cg.thaw(Duration::from_secs(2)).unwrap();
        assert!(!cg.events().unwrap().frozen);
        cg.kill(Duration::from_secs(2)).unwrap();
        assert!(!cg.events().unwrap().populated);
        kernel.join().unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
