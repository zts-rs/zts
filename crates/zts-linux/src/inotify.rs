//! inotify watcher for canaries and persistence locations.
//!
//! inotify is inode-based, so accesses from inside the sandbox's mount
//! namespace to the bind-mounted home are seen by this host-side watcher.
//! A queue overflow means events were lost → reported as monitor loss.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use zts_core::canary::{registry_run_entries, PersistenceKind, PersistenceSpec, PlantedCanary};
use zts_core::monitor::{BehaviorEvent, BehaviorMonitor, EventSink};

use crate::sys::{cstring, cvt, poll_one};

const CANARY_MASK: u32 = libc::IN_OPEN
    | libc::IN_ACCESS
    | libc::IN_MODIFY
    | libc::IN_ATTRIB
    | libc::IN_CLOSE_WRITE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;
const DIR_MASK: u32 = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE;
const FILE_MASK: u32 = libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_ATTRIB | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
const PARENT_MASK: u32 = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE;
const HIVE_MASK: u32 = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO;
/// A watched folder itself was moved or deleted: its watch no longer covers the path.
const SELF_MASK: u32 = libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
/// A hive is read whole; a bigger one cannot be checked (and is reported as such).
const HIVE_READ_LIMIT: u64 = 64 << 20;

#[derive(Debug, Clone)]
enum Target {
    Canary { id: String, path: PathBuf },
    PersistDir { id: String, path: PathBuf },
    PersistFile { id: String, path: PathBuf },
    /// Parent dir watch, reacting only to `name` (rc file replaced, or hive rewritten).
    Named { id: String, dir: PathBuf, name: String, hive: bool },
    /// A folder between the home and a persistence location: only its own move or delete matters.
    Ancestor { dir: PathBuf },
}

impl Target {
    /// The folder a folder watch is on; `None` for a file watch.
    fn folder(&self) -> Option<&Path> {
        match self {
            Target::PersistDir { path, .. } => Some(path),
            Target::Named { dir, .. } | Target::Ancestor { dir } => Some(dir),
            Target::Canary { .. } | Target::PersistFile { .. } => None,
        }
    }

    /// Does this persistence watch cover `dir` or something below it? Canary watches are never dropped.
    fn below(&self, dir: &Path) -> bool {
        match self {
            Target::PersistFile { path, .. } => path.starts_with(dir),
            Target::Canary { .. } => false,
            t => t.folder().is_some_and(|f| f.starts_with(dir)),
        }
    }
}

pub struct InotifyMonitor {
    fd: OwnedFd,
    targets: HashMap<i32, Vec<Target>>,
    /// Run/RunOnce entries already present per hive file.
    hive_baseline: HashMap<PathBuf, BTreeSet<String>>,
    /// The home the persistence locations are under, and the locations, so that a location whose folder (or a
    /// folder above it) is moved or deleted can be watched again by its path.
    home: PathBuf,
    persistence: Vec<(PersistenceSpec, PathBuf)>,
}

/// The folder a persistence location is watched through: itself for a folder, its parent otherwise.
fn watched_folder(spec: &PersistenceSpec, path: &Path) -> PathBuf {
    match spec.kind {
        PersistenceKind::Dir => path.to_path_buf(),
        PersistenceKind::File | PersistenceKind::RegistryHive => path.parent().map(Path::to_path_buf).unwrap_or_default(),
    }
}

/// Read a hive without following a link, without blocking (a FIFO is refused, not read) and never more than
/// `limit` bytes; bytes that are not UTF-8 are replaced, so a value written next to them is still seen.
/// `None` = there is no such file.
fn read_bounded(path: &Path, limit: u64) -> io::Result<Option<String>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"));
    }
    let too_big = || io::Error::new(io::ErrorKind::InvalidData, format!("larger than {limit} bytes"));
    if meta.len() > limit {
        return Err(too_big());
    }
    let mut buf = Vec::new();
    f.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(too_big());
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn run_entries(text: Option<String>) -> BTreeSet<String> {
    text.map(|s| registry_run_entries(&s).into_iter().collect()).unwrap_or_default()
}

fn mask_name(mask: u32) -> &'static str {
    if mask & libc::IN_OPEN != 0 {
        "open"
    } else if mask & libc::IN_ACCESS != 0 {
        "read"
    } else if mask & (libc::IN_MODIFY | libc::IN_CLOSE_WRITE) != 0 {
        "write"
    } else if mask & libc::IN_ATTRIB != 0 {
        "attrib"
    } else if mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 {
        "delete_or_move"
    } else if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
        "create"
    } else {
        "other"
    }
}

impl InotifyMonitor {
    pub fn new() -> io::Result<Self> {
        let fd = cvt(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?;
        Ok(InotifyMonitor { fd: unsafe { OwnedFd::from_raw_fd(fd) }, targets: HashMap::new(), hive_baseline: HashMap::new(), home: PathBuf::new(), persistence: Vec::new() })
    }

    fn add(&mut self, path: &Path, mask: u32, t: Target) -> io::Result<()> {
        let c = cstring(path)?;
        let wd = cvt(unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), mask | libc::IN_MASK_ADD | libc::IN_DONT_FOLLOW) })
            .map_err(|e| io::Error::new(e.kind(), format!("inotify watch {}: {e}", path.display())))?;
        self.targets.entry(wd).or_default().push(t);
        Ok(())
    }

    /// Watch planted canaries (call *after* planting).
    pub fn watch_canaries(&mut self, canaries: &[PlantedCanary]) -> io::Result<()> {
        for c in canaries {
            self.add(&c.path, CANARY_MASK, Target::Canary { id: c.id.clone(), path: c.path.clone() })?;
        }
        Ok(())
    }

    /// Watch the persistence locations below `home`, and every folder between `home` and them, so that a
    /// location whose folder is moved or deleted is reported and watched again by its path.
    pub fn watch_persistence(&mut self, home: &Path, specs: &[(PersistenceSpec, PathBuf)]) -> io::Result<()> {
        self.home = home.to_path_buf();
        self.persistence.extend(specs.iter().cloned());
        for (spec, path) in specs {
            self.arm(spec, path, false)?;
        }
        self.arm_ancestors(None)
    }

    /// Watch one persistence location by its path. `catch_up` (watching it again after a folder on its path was
    /// replaced): also report what is already there, since anything written before the new watch went unseen.
    fn arm(&mut self, spec: &PersistenceSpec, path: &Path, catch_up: bool) -> io::Result<Vec<BehaviorEvent>> {
        let id = spec.id.to_string();
        let name = path.file_name().and_then(OsStr::to_str).unwrap_or_default().to_string();
        let folder = watched_folder(spec, path);
        let mut out = Vec::new();
        match spec.kind {
            PersistenceKind::Dir => {
                self.add(path, DIR_MASK | SELF_MASK | libc::IN_ONLYDIR, Target::PersistDir { id: id.clone(), path: path.to_path_buf() })?;
                if catch_up {
                    for entry in std::fs::read_dir(path)? {
                        out.push(BehaviorEvent::PersistenceWrite { path: entry?.path().display().to_string(), location: id.clone() });
                    }
                }
            }
            PersistenceKind::File => {
                self.add(&folder, PARENT_MASK | SELF_MASK | libc::IN_ONLYDIR, Target::Named { id: id.clone(), dir: folder.clone(), name, hive: false })?;
                match self.add(path, FILE_MASK, Target::PersistFile { id: id.clone(), path: path.to_path_buf() }) {
                    Ok(()) if catch_up => out.push(BehaviorEvent::PersistenceWrite { path: path.display().to_string(), location: id }),
                    Ok(()) => {}
                    // Watching again: a file that is not there yet is seen through its folder when it appears.
                    Err(e) if catch_up && e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            PersistenceKind::RegistryHive => {
                if catch_up {
                    self.add(&folder, HIVE_MASK | SELF_MASK | libc::IN_ONLYDIR, Target::Named { id: id.clone(), dir: folder.clone(), name, hive: true })?;
                    out.extend(self.check_hive(&id, path));
                } else {
                    let base = run_entries(read_bounded(path, HIVE_READ_LIMIT).map_err(|e| io::Error::new(e.kind(), format!("hive {}: {e}", path.display())))?);
                    self.hive_baseline.insert(path.to_path_buf(), base);
                    self.add(&folder, HIVE_MASK | SELF_MASK | libc::IN_ONLYDIR, Target::Named { id, dir: folder.clone(), name, hive: true })?;
                }
            }
        }
        Ok(out)
    }

    /// Watch every folder between the home and a persistence location (only those at or below `under`, if given).
    /// `IN_ONLYDIR | IN_DONT_FOLLOW`: a folder replaced by a link is refused, not watched through (that would
    /// watch wherever the link points on the host, not what the sandbox writes to). The folders are added from
    /// the top down, so a deeper one is never reached through a link above it.
    fn arm_ancestors(&mut self, under: Option<&Path>) -> io::Result<()> {
        let mut dirs = BTreeSet::new();
        for (spec, path) in &self.persistence {
            let folder = watched_folder(spec, path);
            let mut a = folder.parent();
            while let Some(d) = a {
                if d == self.home || !d.starts_with(&self.home) {
                    break;
                }
                dirs.insert(d.to_path_buf());
                a = d.parent();
            }
        }
        for d in dirs {
            if under.is_none_or(|u| d.starts_with(u)) {
                self.add(&d, SELF_MASK | libc::IN_ONLYDIR, Target::Ancestor { dir: d.clone() })?;
            }
        }
        Ok(())
    }

    /// `dir` (a watched persistence folder or a folder above one) was moved or deleted: every watch at or below it
    /// follows the old folder now. Drop them, report each location on that path, and watch it again by its path,
    /// reporting what is already there. A location that cannot be watched again is a monitor loss.
    fn rearm(&mut self, dir: &Path) -> Result<Vec<BehaviorEvent>, String> {
        let wds: Vec<i32> = self.targets.keys().copied().collect();
        for wd in wds {
            let ts = self.targets.get_mut(&wd).expect("listed above");
            ts.retain(|t| !t.below(dir));
            if ts.is_empty() {
                self.targets.remove(&wd);
                // SAFETY: plain syscall on our own descriptor; a watch the kernel already dropped fails harmlessly.
                unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
            }
        }
        let affected: Vec<(PersistenceSpec, PathBuf)> = self.persistence.iter().filter(|(s, p)| watched_folder(s, p).starts_with(dir)).cloned().collect();
        let mut out = Vec::new();
        for (spec, path) in affected {
            out.push(BehaviorEvent::PersistenceWrite { path: dir.display().to_string(), location: format!("{}: a folder on its path was moved or deleted ({})", spec.id, dir.display()) });
            let again = self
                .arm(&spec, &path, true)
                .map_err(|e| format!("persistence location {} ({}): a folder on its path was moved or deleted and it cannot be watched again: {e}", spec.id, path.display()))?;
            out.extend(again);
        }
        self.arm_ancestors(Some(dir)).map_err(|e| format!("a folder above the persistence locations ({}) was moved or deleted and cannot be watched again: {e}", dir.display()))?;
        Ok(out)
    }

    /// Compare a hive's Run/RunOnce values with what was there before; one that cannot be read safely is reported.
    fn check_hive(&mut self, id: &str, path: &Path) -> Option<BehaviorEvent> {
        let now = match read_bounded(path, HIVE_READ_LIMIT) {
            Ok(text) => run_entries(text),
            Err(e) => {
                return Some(BehaviorEvent::PersistenceWrite { path: path.display().to_string(), location: format!("{id}: the hive cannot be checked ({e})") });
            }
        };
        let base = self.hive_baseline.entry(path.to_path_buf()).or_default();
        let new: Vec<String> = now.difference(base).cloned().collect();
        *base = now;
        if new.is_empty() {
            None
        } else {
            Some(BehaviorEvent::PersistenceWrite { path: path.display().to_string(), location: format!("{id}: {}", new.join("; ")) })
        }
    }

    /// Drain pending events into behaviour events. Err = events were lost.
    pub fn drain(&mut self) -> Result<Vec<BehaviorEvent>, String> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(libc::EAGAIN) => Ok(out),
                    Some(libc::EINTR) => continue,
                    _ => Err(format!("inotify read: {e}")),
                };
            }
            if n == 0 {
                return Ok(out);
            }
            let n = n as usize;
            let mut off = 0usize;
            let hdr = std::mem::size_of::<libc::inotify_event>();
            while off + hdr <= n {
                let ev: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
                let name_bytes = &buf[off + hdr..off + hdr + ev.len as usize];
                let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
                let name = OsStr::from_bytes(&name_bytes[..end]).to_string_lossy().into_owned();
                off += hdr + ev.len as usize;
                if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                    return Err("inotify queue overflow: events were lost".into());
                }
                let targets = self.targets.get(&ev.wd).cloned().unwrap_or_default();
                // A watched folder that was moved or deleted (or whose watch the kernel dropped): its path is no
                // longer covered. A file watch's own move or delete is an ordinary event below.
                if ev.mask & (SELF_MASK | libc::IN_IGNORED) != 0 {
                    if let Some(dir) = targets.iter().find_map(Target::folder).map(Path::to_path_buf) {
                        out.extend(self.rearm(&dir)?);
                        continue;
                    }
                }
                if ev.mask & libc::IN_IGNORED != 0 {
                    continue;
                }
                for t in targets {
                    if let Some(e) = self.translate(&t, ev.mask, &name) {
                        out.push(e);
                    }
                }
            }
        }
    }

    fn translate(&mut self, t: &Target, mask: u32, name: &str) -> Option<BehaviorEvent> {
        match t {
            Target::Canary { id, path } => Some(BehaviorEvent::CanaryAccess {
                path: path.display().to_string(),
                canary: id.clone(),
                access: mask_name(mask).into(),
            }),
            Target::PersistDir { id, path } => {
                if name.is_empty() {
                    return None;
                }
                Some(BehaviorEvent::PersistenceWrite { path: path.join(name).display().to_string(), location: id.clone() })
            }
            Target::PersistFile { id, path } => Some(BehaviorEvent::PersistenceWrite { path: path.display().to_string(), location: id.clone() }),
            Target::Named { id, dir, name: want, hive } => {
                if name != want {
                    return None;
                }
                let path = dir.join(want);
                if !hive {
                    return Some(BehaviorEvent::PersistenceWrite { path: path.display().to_string(), location: id.clone() });
                }
                self.check_hive(id, &path)
            }
            Target::Ancestor { .. } => None,
        }
    }
}

impl BehaviorMonitor for InotifyMonitor {
    fn name(&self) -> &str {
        "inotify"
    }

    fn run(&mut self, sink: &EventSink) -> Result<(), String> {
        loop {
            if sink.should_stop() {
                // Final drain so nothing that happened just before exit is missed.
                for e in self.drain()? {
                    sink.emit(e);
                }
                return Ok(());
            }
            let rev = poll_one(&self.fd, libc::POLLIN, Duration::from_millis(100)).map_err(|e| format!("poll: {e}"))?;
            if rev & libc::POLLIN != 0 {
                for e in self.drain()? {
                    if !sink.emit(e) {
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zts_core::canary::CanaryCatalog;
    use zts_core::profile::AppKind;

    #[test]
    fn sees_canary_reads_and_persistence_writes() {
        let home = std::env::temp_dir().join(format!("zts-ino-{}", zts_core::canary::random_token()));
        fs::create_dir_all(&home).unwrap();
        let cat = CanaryCatalog::standard();
        let canaries = cat.plant(&home, AppKind::Windows, "t").unwrap();
        let pers = cat.prepare_persistence(&home, AppKind::Windows).unwrap();
        // (planting raises no events once the watches are there)
        let mut m = quiet_monitor(|m| {
            m.watch_canaries(&canaries).unwrap();
            m.watch_persistence(&home, &pers).unwrap();
        });

        let _ = fs::read(home.join(".ssh/id_ed25519")).unwrap();
        fs::write(home.join(".config/autostart/evil.desktop"), b"[Desktop Entry]").unwrap();
        fs::write(home.join(".bashrc"), b"echo pwned").unwrap();
        // Wine-style hive rewrite via rename, adding a Run value.
        let hive = home.join(".wine/user.reg");
        fs::write(home.join(".wine/user.reg.tmp"), "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1\n\"x\"=\"c:\\\\x.exe\"\n").unwrap();
        fs::rename(home.join(".wine/user.reg.tmp"), &hive).unwrap();
        // Rewriting the hive without new Run entries is not an alert.
        fs::write(home.join(".wine/system.reg"), "[Software\\\\Wine] 1\n").unwrap();

        let evs = m.drain().unwrap();
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::CanaryAccess { canary, .. } if canary == "ssh-key")), "{evs:?}");
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { location, .. } if location == "xdg-autostart")), "{evs:?}");
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { location, .. } if location == "bashrc")), "{evs:?}");
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { location, .. } if location.starts_with("win-registry-user"))), "{evs:?}");
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { location, .. } if location.starts_with("win-registry-system"))), "{evs:?}");
        fs::remove_dir_all(&home).unwrap();
    }

    /// A Windows home with every persistence location watched, and the monitor.
    fn watched_home(tag: &str) -> (PathBuf, InotifyMonitor) {
        let home = std::env::temp_dir().join(format!("zts-ino-{tag}-{}", zts_core::canary::random_token()));
        fs::create_dir_all(&home).unwrap();
        let pers = CanaryCatalog::standard().prepare_persistence(&home, AppKind::Windows).unwrap();
        let m = quiet_monitor(|m| m.watch_persistence(&home, &pers).unwrap());
        (home, m)
    }

    /// A monitor with the watches that `watch` adds and nothing to report yet. A program that another test starts holds
    /// this process's open files for a moment, and a file that was just planted counts as written when that ends: then
    /// it is tried again.
    fn quiet_monitor(watch: impl Fn(&mut InotifyMonitor)) -> InotifyMonitor {
        for _ in 0..50 {
            let mut m = InotifyMonitor::new().unwrap();
            watch(&mut m);
            if m.drain().unwrap().is_empty() {
                return m;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the watched files keep changing");
    }

    /// `drain` on another thread, so a read that blocks fails the test instead of hanging it.
    fn drain_within(m: InotifyMonitor, secs: u64) -> (InotifyMonitor, Result<Vec<BehaviorEvent>, String>) {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut m = m;
            let r = m.drain();
            let _ = tx.send((m, r));
        });
        rx.recv_timeout(Duration::from_secs(secs)).expect("drain blocked")
    }

    fn location_of(evs: &[BehaviorEvent], prefix: &str) -> Option<String> {
        evs.iter().find_map(|e| match e {
            BehaviorEvent::PersistenceWrite { location, .. } if location.starts_with(prefix) => Some(location.clone()),
            _ => None,
        })
    }

    #[test]
    fn a_hive_replaced_by_a_fifo_is_reported_and_never_read() {
        // A blocking read of a FIFO would stop the monitor for good: the hive is opened non-blocking, without
        // following a link, and only a regular file is read.
        let (home, m) = watched_home("fifo");
        let tmp = home.join(".wine/user.reg.fifo");
        let c = crate::sys::cstring(&tmp).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        fs::rename(&tmp, home.join(".wine/user.reg")).unwrap();
        let (_m, r) = drain_within(m, 5);
        let evs = r.unwrap();
        let loc = location_of(&evs, "win-registry-user").unwrap_or_else(|| panic!("{evs:?}"));
        assert!(loc.contains("cannot be checked"), "{loc}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_hive_with_bytes_that_are_not_utf8_still_shows_its_new_run_entry() {
        let (home, mut m) = watched_home("utf8");
        let mut body = b"[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1\n\"x\"=\"c:\\\\x.exe\"\n".to_vec();
        body.extend_from_slice(b"[Software\\\\Other] 1\n\"y\"=\"\xff\xfe\"\n");
        fs::write(home.join(".wine/user.reg"), body).unwrap();
        let evs = m.drain().unwrap();
        assert!(location_of(&evs, "win-registry-user").is_some_and(|l| l.contains("x.exe")), "{evs:?}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_hive_over_the_read_limit_is_not_read() {
        let dir = std::env::temp_dir().join(format!("zts-ino-big-{}", zts_core::canary::random_token()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("user.reg"), b"0123456789A").unwrap();
        assert!(read_bounded(&dir.join("user.reg"), 10).is_err());
        assert_eq!(read_bounded(&dir.join("user.reg"), 11).unwrap().as_deref(), Some("0123456789A"));
        assert_eq!(read_bounded(&dir.join("absent.reg"), 11).unwrap(), None);
        std::os::unix::fs::symlink(dir.join("user.reg"), dir.join("link.reg")).unwrap();
        assert!(read_bounded(&dir.join("link.reg"), 11).is_err(), "a link is not followed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_persistence_folder_moved_away_is_reported_and_its_replacement_is_watched() {
        let (home, mut m) = watched_home("moved");
        fs::rename(home.join(".config/autostart"), home.join(".config/autostart.old")).unwrap();
        fs::create_dir(home.join(".config/autostart")).unwrap();
        let evs = m.drain().unwrap();
        assert!(location_of(&evs, "xdg-autostart").is_some_and(|l| l.contains("moved or deleted")), "{evs:?}");
        fs::write(home.join(".config/autostart/evil.desktop"), b"[Desktop Entry]").unwrap();
        let evs = m.drain().unwrap();
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { path, .. } if path.ends_with("autostart/evil.desktop"))), "{evs:?}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_moved_ancestor_is_reported_and_what_is_already_in_its_replacement_is_seen() {
        // `.config` itself is not a persistence location, but moving it orphans every watch below it.
        let (home, mut m) = watched_home("ancestor");
        fs::rename(home.join(".config"), home.join(".config.old")).unwrap();
        fs::create_dir_all(home.join(".config/autostart")).unwrap();
        fs::create_dir_all(home.join(".config/systemd/user")).unwrap();
        fs::create_dir_all(home.join(".config/environment.d")).unwrap();
        fs::write(home.join(".config/autostart/evil.desktop"), b"[Desktop Entry]").unwrap();
        let evs = m.drain().unwrap();
        assert!(location_of(&evs, "xdg-autostart").is_some(), "{evs:?}");
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { path, .. } if path.ends_with("autostart/evil.desktop"))), "{evs:?}");
        fs::write(home.join(".config/systemd/user/evil.service"), b"[Service]").unwrap();
        let evs = m.drain().unwrap();
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { path, .. } if path.ends_with("user/evil.service"))), "{evs:?}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_hive_folder_replaced_with_a_new_hive_shows_its_run_entry() {
        let (home, mut m) = watched_home("wine");
        fs::rename(home.join(".wine"), home.join(".wine.old")).unwrap();
        // Both Startup folders below `.wine` went with it; the new prefix has them again.
        CanaryCatalog::standard().prepare_persistence(&home, AppKind::Windows).unwrap();
        fs::write(home.join(".wine/user.reg"), "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1\n\"x\"=\"c:\\\\x.exe\"\n").unwrap();
        let evs = m.drain().unwrap();
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::PersistenceWrite { location, .. } if location.starts_with("win-registry-user") && location.contains("x.exe"))), "{evs:?}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_folder_replaced_by_a_link_is_not_watched_through_the_link() {
        // `.config` becomes a link to a folder with the same layout: a watch through it would watch the link's
        // target on the host, not what the sandbox writes to.
        let (home, mut m) = watched_home("link");
        let elsewhere = home.join("elsewhere");
        fs::create_dir_all(elsewhere.join("autostart")).unwrap();
        fs::create_dir_all(elsewhere.join("systemd/user")).unwrap();
        fs::create_dir_all(elsewhere.join("environment.d")).unwrap();
        fs::rename(home.join(".config"), home.join(".config.old")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".config")).unwrap();
        let e = m.drain().expect_err("a location reached through a link cannot be watched again");
        assert!(e.contains("cannot be watched again") && e.contains(".config"), "{e}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_persistence_folder_deleted_for_good_is_a_monitor_loss() {
        let (home, mut m) = watched_home("deleted");
        fs::remove_dir(home.join(".config/autostart")).unwrap();
        let e = m.drain().expect_err("an unwatchable location is a monitor loss");
        assert!(e.contains("xdg-autostart") && e.contains("cannot be watched again"), "{e}");
        fs::remove_dir_all(&home).unwrap();
    }
}
