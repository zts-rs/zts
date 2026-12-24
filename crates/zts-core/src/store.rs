//! On-disk layout of added apps and running instances.
//!
//! Two layouts share one API.
//!
//! **Split** (Linux; `ZTS_HOME=<dir>` puts all three under one directory):
//! ```text
//! <data>/apps/<name>/profile.toml   validated profile
//! <data>/apps/<name>/manifest.json  hashes of every file under files/
//! <data>/apps/<name>/files/         the app (read-only copy; /app in the sandbox)
//! <data>/apps/<name>/mods/<mod>/    mod files (hashed in profile.toml)
//! <data>/apps/<name>/home/          the sandbox's private, writable $HOME
//! <data>/locks/change-<name>.lock   serializes add/remove/add-mod (and a run's use) of one name
//! <state>/alerts.jsonl             append-only hash-chained alert log
//! <runtime>/instances/<id>.json     running sandboxes (for resume / kill)
//! ```
//!
//! **Windows** (`%SystemDrive%\zts\<user SID>` or `ZTS_HOME`), outside every
//! user profile. Everything a boxed title must never see is under `private\`;
//! titles get random 16-hex ids so listing `apps\` reveals only how many there are:
//! ```text
//! <root>\private\state\alerts.jsonl
//! <root>\private\run\instances\<id>.json
//! <root>\private\titles\<name>\profile.toml, manifest.json, tid
//! <root>\private\runtimes\
//! <root>\private\store.lock          shared per running instance, exclusive for add/remove
//! <root>\apps\<tid>\app\files\       game files (read-only in the box)
//! <root>\apps\<tid>\app\mods\<mod>\  mods (read-only in the box)
//! <root>\apps\<tid>\home\            private home (saves, decoys)
//! ```
//! Only zts writes under `apps\`, and only while holding the store lock
//! exclusively, which is impossible while any instance runs.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::alert::{create_private_dir, create_private_dir_with, AlertLog};
use crate::private::PrivateCreate;
use crate::error::{Result, ZtsError};
use crate::hash::sha256_file;
use crate::preflight::{Manifest, ManifestEntry, Verified};
use crate::profile::{validate_import_path, validate_name, AppKind, ModEntry, Profile};

#[derive(Debug, Clone)]
enum Layout {
    Split { data: PathBuf, state: PathBuf, runtime: PathBuf },
    Windows { root: PathBuf },
}

#[derive(Debug, Clone)]
pub struct Store {
    layout: Layout,
    /// Creates this store's new private files and folders with their final
    /// access list (Windows, a store opened for modification); per store, so
    /// no other store in the process can change it.
    creator: Option<std::sync::Arc<dyn PrivateCreate>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceRecord {
    pub id: String,
    pub app: String,
    pub backend: String,
    /// Supervisor (zts) pid.
    pub supervisor_pid: u32,
    /// Backend-specific control handle (Linux: cgroup directory;
    /// Windows: `sbie:zts_<tid>|job:zts_<tid>_<n>`).
    pub control: String,
    pub started_ms: u64,
    /// Supervisor process creation time (Windows FILETIME), so a reused PID is
    /// never mistaken for the supervisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_started: Option<u64>,
}

/// Directory names allowed at the top of a Windows store root.
pub const WIN_PRIVATE: &str = "private";
pub const WIN_APPS: &str = "apps";
/// Entries allowed in `apps\<tid>\`.
pub const WIN_TITLE_ENTRIES: [&str; 2] = ["app", "home"];
/// Entries allowed in `apps\<tid>\app\`.
pub const WIN_APP_ENTRIES: [&str; 2] = ["files", "mods"];

/// A random 16-hex title id.
pub fn new_title_id() -> String {
    crate::canary::random_token()[..16].to_string()
}

/// `[0-9a-f]{16}`
pub fn is_title_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A held store lock (shared for a running instance, exclusive for add/remove).
/// Released on drop, and by the OS if the process dies.
#[derive(Debug)]
pub struct StoreLock {
    _file: Option<File>,
}

impl Store {
    pub fn from_env() -> Result<Store> {
        if let Some(h) = std::env::var_os("ZTS_HOME") {
            let h = PathBuf::from(h);
            if !h.is_absolute() {
                return Err(ZtsError::Usage("ZTS_HOME must be an absolute path".into()));
            }
            return Ok(Store::under(&h));
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| ZtsError::Usage("HOME is not set".into()))?;
        let xdg = |var: &str, fallback: &str| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(fallback))
        };
        let data = xdg("XDG_DATA_HOME", ".local/share").join("zts");
        let state = xdg("XDG_STATE_HOME", ".local/state").join("zts");
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("zts"))
            .unwrap_or_else(|| state.join("run"));
        Ok(Store { layout: Layout::Split { data, state, runtime }, creator: None })
    }

    /// Split layout with data, state and runtime under one directory.
    pub fn under(root: &Path) -> Store {
        Store { layout: Layout::Split { data: root.join("data"), state: root.join("state"), runtime: root.join("run") }, creator: None }
    }

    /// Windows layout rooted at `root`. The caller (the Windows backend) is
    /// responsible for choosing and checking the root (ownership, volume, chain).
    pub fn windows(root: &Path) -> Store {
        Store { layout: Layout::Windows { root: root.to_path_buf() }, creator: None }
    }

    /// This store with `creator` making its new private files and folders.
    pub fn with_private_creator(mut self, creator: Option<std::sync::Arc<dyn PrivateCreate>>) -> Store {
        self.creator = creator;
        self
    }

    /// The Windows store root (tests, which build their own paths under it).
    #[doc(hidden)]
    pub fn root_for_test(&self) -> PathBuf {
        match &self.layout {
            Layout::Windows { root } => root.clone(),
            Layout::Split { data, .. } => data.clone(),
        }
    }

    #[cfg(test)]
    fn private_dir_for_test(&self) -> PathBuf {
        match &self.layout {
            Layout::Windows { root } => root.join("private").join("x").join("y"),
            Layout::Split { state, .. } => state.join("private"),
        }
    }

    fn pc(&self) -> Option<&dyn PrivateCreate> {
        self.creator.as_deref()
    }

    /// The store's alert log, created (through the store's creator) if missing.
    pub fn open_alert_log(&self) -> Result<AlertLog> {
        AlertLog::open_with(self.alert_log_path(), self.creator.clone())
    }

    /// The store's alert log if it exists; nothing is created.
    pub fn open_existing_alert_log(&self) -> Result<Option<AlertLog>> {
        AlertLog::open_existing(self.alert_log_path())
    }

    /// Create a new private file (empty) through the store's creator, if it owns
    /// the path (so the file is born with its final access list), else do nothing.
    /// An existing file is fine.
    pub fn precreate_private_file(&self, p: &Path) -> Result<()> {
        match crate::private::create_file(self.pc(), p) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(ZtsError::io(format!("creating {}", p.display()), e)),
        }
    }

    /// Write `data` to `p` atomically (temp file + rename); a path the store's
    /// creator owns is created with its final access list.
    pub fn write_private_file(&self, p: &Path, data: &[u8]) -> Result<()> {
        atomic_write_with(self.pc(), p, data)
    }

    /// Create `dir` and its missing parents; the private ones get their final list.
    pub fn create_private_dirs(&self, dir: &Path) -> Result<()> {
        create_private_dir_with(self.pc(), dir)
    }

    /// Create a new file at `p` (never an existing one) through the store's
    /// creator if it owns the path; the file is returned open for writing.
    pub fn create_new_private_file(&self, p: &Path) -> io::Result<File> {
        let mut o = OpenOptions::new();
        match crate::private::create_file(self.pc(), p)? {
            true => o.write(true).truncate(true),
            false => o.write(true).create_new(true),
        };
        o.open(p)
    }

    /// The store root of the Windows layout.
    pub fn windows_root(&self) -> Option<&Path> {
        match &self.layout {
            Layout::Windows { root } => Some(root),
            Layout::Split { .. } => None,
        }
    }

    fn win(&self) -> Option<&Path> {
        self.windows_root()
    }

    pub fn private_dir(&self) -> Option<PathBuf> {
        self.win().map(|r| r.join(WIN_PRIVATE))
    }

    pub fn apps_root(&self) -> PathBuf {
        match &self.layout {
            Layout::Split { data, .. } => data.join("apps"),
            Layout::Windows { root } => root.join(WIN_APPS),
        }
    }

    fn titles_dir(&self) -> Option<PathBuf> {
        self.private_dir().map(|p| p.join("titles"))
    }

    fn title_dir(&self, name: &str) -> Result<PathBuf> {
        validate_name(name).map_err(|e| ZtsError::Usage(format!("app name: {e}")))?;
        Ok(self.titles_dir().expect("windows layout").join(name))
    }

    /// The random id of a title (Windows layout).
    pub fn title_id(&self, name: &str) -> Result<String> {
        let p = self.title_dir(name)?.join("tid");
        let tid = match fs::read_to_string(&p) {
            Ok(s) => s.trim().to_string(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(ZtsError::NotFound(format!("app {name:?} (try `zts list`)")))
            }
            Err(e) => return Err(ZtsError::io(format!("reading {}", p.display()), e)),
        };
        if !is_title_id(&tid) {
            return Err(ZtsError::Validation(vec![format!("{}: not a title id", p.display())]));
        }
        Ok(tid)
    }

    /// name → tid for every complete title (Windows layout; empty for Split).
    pub fn title_map(&self) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        let Some(dir) = self.titles_dir() else { return Ok(map) };
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(map),
            Err(e) => return Err(ZtsError::io(format!("reading {}", dir.display()), e)),
        };
        for e in rd {
            let e = e.map_err(|e| ZtsError::io("reading titles", e))?;
            if !e.path().join("tid").exists() {
                continue;
            }
            let name = e.file_name().into_string().ok().filter(|n| validate_name(n).is_ok());
            let Some(name) = name else {
                return Err(ZtsError::Validation(vec![format!(
                    "{} holds a title id but its name is not a valid title name (lowercase letters, digits, `-`, `_`). Windows can reach it under the valid spelling, so it could share an id with another title. Nothing was changed; delete that folder or restore the store from a backup",
                    e.path().display()
                )]));
            };
            let tid = self.title_id(&name)?;
            // One id is one box and one app folder: two titles on it would share their saves, and removing
            // either would delete the other's data. Refuse the store until one record is mended by hand.
            if let Some((other, _)) = map.iter().find(|(_, t)| **t == tid) {
                let (first, second) = if *other < name { (other.as_str(), name.as_str()) } else { (name.as_str(), other.as_str()) };
                return Err(ZtsError::Validation(vec![format!(
                    "titles {first:?} and {second:?} both have the id {tid}: they would share one box and one app folder. Nothing was changed; delete the private\\titles\\<name> folder of the copy that should not exist, or restore the store from a backup"
                )]));
            }
            map.insert(name, tid);
        }
        Ok(map)
    }

    pub fn app_dir(&self, name: &str) -> Result<PathBuf> {
        validate_name(name).map_err(|e| ZtsError::Usage(format!("app name: {e}")))?;
        match &self.layout {
            Layout::Split { data, .. } => Ok(data.join("apps").join(name)),
            Layout::Windows { root } => Ok(root.join(WIN_APPS).join(self.title_id(name)?)),
        }
    }
    pub fn files_dir(&self, name: &str) -> Result<PathBuf> {
        match &self.layout {
            Layout::Split { .. } => Ok(self.app_dir(name)?.join("files")),
            Layout::Windows { .. } => Ok(self.app_dir(name)?.join("app").join("files")),
        }
    }
    pub fn mods_dir(&self, name: &str) -> Result<PathBuf> {
        match &self.layout {
            Layout::Split { .. } => Ok(self.app_dir(name)?.join("mods")),
            Layout::Windows { .. } => Ok(self.app_dir(name)?.join("app").join("mods")),
        }
    }
    pub fn home_dir(&self, name: &str) -> Result<PathBuf> {
        Ok(self.app_dir(name)?.join("home"))
    }
    pub fn profile_path(&self, name: &str) -> Result<PathBuf> {
        match &self.layout {
            Layout::Split { .. } => Ok(self.app_dir(name)?.join("profile.toml")),
            Layout::Windows { .. } => Ok(self.title_dir(name)?.join("profile.toml")),
        }
    }
    pub fn manifest_path(&self, name: &str) -> Result<PathBuf> {
        match &self.layout {
            Layout::Split { .. } => Ok(self.app_dir(name)?.join("manifest.json")),
            Layout::Windows { .. } => Ok(self.title_dir(name)?.join("manifest.json")),
        }
    }
    /// Private per-title state that is never visible to the box (Windows layout).
    pub fn title_state_dir(&self, name: &str) -> Result<PathBuf> {
        match &self.layout {
            Layout::Split { .. } => self.app_dir(name),
            Layout::Windows { .. } => self.title_dir(name),
        }
    }
    pub fn alert_log_path(&self) -> PathBuf {
        match &self.layout {
            Layout::Split { state, .. } => state.join("alerts.jsonl"),
            Layout::Windows { root } => root.join(WIN_PRIVATE).join("state").join("alerts.jsonl"),
        }
    }
    pub fn instances_dir(&self) -> PathBuf {
        match &self.layout {
            Layout::Split { runtime, .. } => runtime.join("instances"),
            Layout::Windows { root } => root.join(WIN_PRIVATE).join("run").join("instances"),
        }
    }

    fn lock_path(&self) -> Option<PathBuf> {
        self.private_dir().map(|p| p.join("store.lock"))
    }

    fn open_lock(&self) -> Result<Option<File>> {
        let Some(p) = self.lock_path() else { return Ok(None) };
        create_private_dir_with(self.pc(), p.parent().expect("has parent"))?;
        self.precreate_private_file(&p)?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .map_err(|e| ZtsError::io(format!("opening {}", p.display()), e))?;
        Ok(Some(f))
    }

    /// Shared lock held for the whole life of a running instance (Windows
    /// layout; a no-op for Split). Fails while an add/remove is in progress.
    pub fn lock_for_run(&self) -> Result<StoreLock> {
        let Some(f) = self.open_lock()? else { return Ok(StoreLock { _file: None }) };
        match f.try_lock_shared() {
            Ok(()) => Ok(StoreLock { _file: Some(f) }),
            Err(fs::TryLockError::WouldBlock) => {
                Err(ZtsError::Usage("the zts store is being changed (zts add/remove in progress); try again".into()))
            }
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io("locking the zts store", e)),
        }
    }

    /// For a look at the store's layout that changes nothing (`zts doctor`): `None` while an add or a remove holds the
    /// store, whose half-made folders are no fault. Otherwise a shared lock, so none can start before the look ends.
    /// Unlike the other locks it creates no file: without one, nobody holds it.
    pub fn lock_for_look(&self) -> Result<Option<StoreLock>> {
        let Some(p) = self.lock_path() else { return Ok(Some(StoreLock { _file: None })) };
        let f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(StoreLock { _file: None })),
            Err(e) => return Err(ZtsError::io(format!("opening {}", p.display()), e)),
        };
        match f.try_lock_shared() {
            Ok(()) => Ok(Some(StoreLock { _file: Some(f) })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io("locking the zts store", e)),
        }
    }

    /// Exclusive per-title lock, taken before a launch first touches the title (its box, or on Linux its home:
    /// canaries, persistence baselines, the Wine prefix) and held until the supervisor ends, so two launches of
    /// one title can never both rewrite its settings or re-plant and re-baseline under each other. On the Linux
    /// layout the file is `<data>/locks/run-<name>.lock`. Released by the OS if the process dies.
    pub fn lock_title(&self, name: &str) -> Result<StoreLock> {
        let busy = format!("{name} is already starting or running (one running instance per title)");
        let Layout::Split { data, .. } = &self.layout else { return self.lock_title_file(name, "title", &busy) };
        validate_name(name).map_err(|e| ZtsError::Usage(format!("app name: {e}")))?;
        let locks = data.join("locks");
        create_private_dir_with(self.pc(), &locks)?;
        let p = locks.join(format!("run-{name}.lock"));
        self.precreate_private_file(&p)?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .map_err(|e| ZtsError::io(format!("opening {}", p.display()), e))?;
        match f.try_lock() {
            Ok(()) => Ok(StoreLock { _file: Some(f) }),
            Err(fs::TryLockError::WouldBlock) => Err(ZtsError::Usage(busy)),
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io(format!("locking title {name}"), e)),
        }
    }

    /// Exclusive per-title *control* lock (Windows layout; a no-op for Split).
    /// A launch holds it from its start until its instance record is written; a
    /// standalone `zts kill` holds it for the whole kill. So a kill never
    /// overlaps a launch's startup (journal check, box settings, box start) and
    /// a launch never starts while a kill is acting on the title's box.
    pub fn lock_title_control(&self, name: &str) -> Result<StoreLock> {
        self.lock_title_file(name, "control", &format!("{name} has a launch starting or a kill running (retry in a moment)"))
    }

    /// [`Store::lock_title_control`], retried until `timeout` has passed (a kill or
    /// a launch's startup holds it only briefly). `Err` = still busy or unlockable.
    pub fn lock_title_control_wait(&self, name: &str, timeout: std::time::Duration) -> Result<StoreLock> {
        let start = std::time::Instant::now();
        loop {
            match self.lock_title_control(name) {
                Err(ZtsError::Usage(_)) if start.elapsed() < timeout => std::thread::sleep(std::time::Duration::from_millis(20)),
                r => return r,
            }
        }
    }

    fn lock_title_file(&self, name: &str, kind: &str, busy: &str) -> Result<StoreLock> {
        let Some(private) = self.private_dir() else { return Ok(StoreLock { _file: None }) };
        let tid = self.title_id(name)?;
        let dir = private.join("run");
        create_private_dir_with(self.pc(), &dir)?;
        let p = dir.join(format!("{kind}-{tid}.lock"));
        self.precreate_private_file(&p)?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .map_err(|e| ZtsError::io(format!("opening {}", p.display()), e))?;
        match f.try_lock() {
            Ok(()) => Ok(StoreLock { _file: Some(f) }),
            Err(fs::TryLockError::WouldBlock) => Err(ZtsError::Usage(busy.to_string())),
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io(format!("locking title {name}"), e)),
        }
    }

    /// Exclusive lock for anything that creates, renames or deletes under
    /// `apps\` (Windows layout; a no-op for Split). Refused while any instance
    /// runs; the error names the instances that hold the lock.
    pub fn lock_exclusive(&self) -> Result<StoreLock> {
        let Some(f) = self.open_lock()? else { return Ok(StoreLock { _file: None }) };
        match f.try_lock() {
            Ok(()) => {
                // The lock is held only by a supervisor that lives. A title whose supervisor was killed runs on until
                // its watchdog (or `zts kill`) ends it, with box rules written for the layout it started with: while
                // its record exists, nothing may add or remove a title.
                let lock = StoreLock { _file: Some(f) };
                let recorded = self.recorded_instance_ids()?;
                if !recorded.is_empty() {
                    // `zts kill <id>` finds its record through the readable ones. A record that cannot be read (or
                    // does not name itself) is out of its reach: it is named by file, with the way out.
                    let readable: Vec<String> = self.list_instances().unwrap_or_default().into_iter().map(|r| r.id).collect();
                    let (killable, unreadable): (Vec<&String>, Vec<&String>) = recorded.iter().partition(|id| readable.contains(id));
                    let mut parts = Vec::new();
                    if !killable.is_empty() {
                        let ids: Vec<&str> = killable.iter().map(|s| s.as_str()).collect();
                        parts.push(format!(
                            "{} (its supervisor may be gone while its title still runs; `zts kill <id>` first)",
                            ids.join(", ")
                        ));
                    }
                    if !unreadable.is_empty() {
                        let files: Vec<String> = unreadable.iter().map(|id| self.instances_dir().join(format!("{id}.json")).display().to_string()).collect();
                        parts.push(format!(
                            "{} (it cannot be read, or does not name itself, so `zts kill` cannot act on it: once you have checked that no title of this store runs, delete the file by hand)",
                            files.join(", ")
                        ));
                    }
                    return Err(ZtsError::Usage(format!("refused while an instance is recorded: {}", parts.join("; "))));
                }
                Ok(lock)
            }
            Err(fs::TryLockError::WouldBlock) => {
                let holders: Vec<String> = self
                    .list_instances()
                    .unwrap_or_default()
                    .iter()
                    .map(|i| format!("{} (app {}, supervisor pid {})", i.id, i.app, i.supervisor_pid))
                    .collect();
                let who = if holders.is_empty() {
                    "another zts process (no instance record yet)".to_string()
                } else {
                    holders.join(", ")
                };
                Err(ZtsError::Usage(format!(
                    "refused while any title is running: the zts store is locked by {who}; stop it (or `zts kill`) first"
                )))
            }
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io("locking the zts store", e)),
        }
    }

    /// Exclusive lock for a change of ONE title's presence in the store: `add`, `add-mod`, `remove`. On the
    /// Windows layout it is the store-wide exclusive lock (also refused while anything runs). On the Linux layout
    /// it is a lock on the title's name, so two changes of one name never overlap (a remove that has passed its
    /// checks cannot then delete what an add put under the same name in the meantime) while other names and
    /// running apps stay free. The lock file lives under the DATA folder, with what it protects: a runtime folder
    /// depends on the shell (`XDG_RUNTIME_DIR` set, unset or different), and two shells that see one data folder
    /// through two runtime folders would otherwise each hold "the" lock.
    fn lock_change(&self, name: &str) -> Result<StoreLock> {
        let Layout::Split { .. } = &self.layout else { return self.lock_exclusive() };
        let f = self.open_change_lock(name)?;
        match f.try_lock() {
            Ok(()) => Ok(StoreLock { _file: Some(f) }),
            Err(fs::TryLockError::WouldBlock) => Err(ZtsError::Usage(format!(
                "another zts add or remove of {name:?} is in progress, or {name:?} is in use by a run (a launch holds it from reading the profile until it ends); try again"
            ))),
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io(format!("locking {name}"), e)),
        }
    }

    /// The USE lock of one title: held by a launch from before it reads the profile until it ends, so that no
    /// remove (and no add of the same name after one) can swap the title between the preflight and the start.
    /// Shared: any number of runs of one name hold it together, while `add`, `add-mod` and `remove` of that name
    /// are refused. On the Windows layout it is the store's shared lock ([`Store::lock_for_run`]), which the
    /// exclusive lock of an add or remove already waits for. A dry run changes nothing and takes none.
    pub fn lock_use(&self, name: &str) -> Result<StoreLock> {
        let Layout::Split { .. } = &self.layout else { return self.lock_for_run() };
        let f = self.open_change_lock(name)?;
        match f.try_lock_shared() {
            Ok(()) => Ok(StoreLock { _file: Some(f) }),
            Err(fs::TryLockError::WouldBlock) => Err(ZtsError::Usage(format!("an add or remove of {name:?} is in progress; try again"))),
            Err(fs::TryLockError::Error(e)) => Err(ZtsError::io(format!("locking {name}"), e)),
        }
    }

    /// Linux layout: the file that serializes changes and use of one name, under the data folder.
    fn open_change_lock(&self, name: &str) -> Result<File> {
        let Layout::Split { data, .. } = &self.layout else { unreachable!("only the Linux layout has per-name locks") };
        validate_name(name).map_err(|e| ZtsError::Usage(format!("app name: {e}")))?;
        let locks = data.join("locks");
        create_private_dir_with(self.pc(), &locks)?;
        let p = locks.join(format!("change-{name}.lock"));
        self.precreate_private_file(&p)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .map_err(|e| ZtsError::io(format!("opening {}", p.display()), e))
    }

    /// Windows layout: refuses while an earlier `zts remove` of this title stopped halfway (the marker it wrote
    /// before it released the box). The launch calls this again once it holds the store lock, because the profile
    /// it was started from may have been read before a remove began.
    pub fn ensure_not_removing(&self, name: &str) -> Result<()> {
        if self.win().is_some() && self.title_dir(name)?.join(REMOVING_MARKER).exists() {
            return Err(ZtsError::Usage(format!(
                "app {name:?} is being removed: an earlier `zts remove` stopped halfway and its box may already be released. Run `zts remove {name} --yes` again to finish"
            )));
        }
        Ok(())
    }

    pub fn load_profile(&self, name: &str) -> Result<Profile> {
        self.ensure_not_removing(name)?;
        let p = self.profile_path(name)?;
        if !p.exists() {
            return Err(ZtsError::NotFound(format!("app {name:?} (try `zts list`)")));
        }
        let prof = Profile::load(&p)?;
        if prof.app.name != name {
            return Err(ZtsError::Validation(vec![format!(
                "profile in {} names app {:?}",
                p.display(),
                prof.app.name
            )]));
        }
        Ok(prof)
    }

    pub fn save_profile(&self, profile: &Profile) -> Result<()> {
        let path = self.profile_path(&profile.app.name)?;
        let s = profile.to_toml_string()?;
        atomic_write_with(self.pc(), &path, s.as_bytes())
    }

    pub fn load_manifest(&self, name: &str) -> Result<Option<Manifest>> {
        let p = self.manifest_path(name)?;
        if p.exists() {
            Manifest::load(&p).map(Some)
        } else {
            Ok(None)
        }
    }

    fn verified_path(&self, name: &str) -> Result<PathBuf> {
        Ok(self.title_state_dir(name)?.join("verified.json"))
    }

    /// What the last passed check of the title's files saw, if it was kept.
    pub fn load_verified(&self, name: &str) -> Option<Verified> {
        Verified::load(&self.verified_path(name).ok()?)
    }

    pub fn save_verified(&self, name: &str, verified: &Verified) -> Result<()> {
        verified.save_with(self.pc(), &self.verified_path(name)?)
    }

    pub fn list_apps(&self) -> Result<Vec<String>> {
        if self.win().is_some() {
            return Ok(self.title_map()?.into_keys().collect());
        }
        let dir = self.apps_root();
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(ZtsError::io(format!("reading {}", dir.display()), e)),
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| validate_name(n).is_ok())
            .collect();
        names.sort();
        Ok(names)
    }

    /// Copy `source` (a file or a directory) into the store as app `name`.
    /// `executable` is relative to `source` when it is a directory; for a
    /// single file it defaults to the file name.
    pub fn add_app(&self, name: &str, source: &Path, executable: Option<&str>, kind: AppKind) -> Result<Profile> {
        self.add_app_opts(name, source, executable, kind, false)
    }

    /// [`Store::add_app`] with the title's mode: `silent` is written into its profile in the same step that
    /// creates it (`zts add --silent`), so the title never exists in a half-set state.
    pub fn add_app_opts(&self, name: &str, source: &Path, executable: Option<&str>, kind: AppKind, silent: bool) -> Result<Profile> {
        validate_name(name).map_err(|e| ZtsError::Usage(format!("app name: {e}")))?;
        let src_meta = fs::symlink_metadata(source)
            .map_err(|e| ZtsError::io(format!("reading {}", source.display()), e))?;
        let exe_rel = match (src_meta.is_dir(), executable) {
            (true, Some(e)) => e.to_string(),
            (true, None) => return Err(ZtsError::Usage("--exe <relative path> is required when adding a directory".into())),
            (false, Some(e)) => e.to_string(),
            (false, None) => source
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ZtsError::Usage("source file name is not UTF-8".into()))?
                .to_string(),
        };
        // Judged before anything in the store is created or locked: the name is what the copy is joined with.
        validate_import_path(&exe_rel).map_err(|e| ZtsError::Validation(vec![format!("--exe: {e}")]))?;
        if !src_meta.is_dir() && exe_rel.contains('/') {
            return Err(ZtsError::Validation(vec![format!("--exe: {exe_rel:?}: a single file is added under one file name, without folders")]));
        }
        let _lock = self.lock_change(name)?;
        self.sweep_tombstones(name);

        // Where the pieces go: (title state dir, files, mods, home, staging root to
        // delete on failure, final rename).
        let (meta_dir, app_dir, cleanup, finalise): (PathBuf, PathBuf, Vec<PathBuf>, Option<(PathBuf, PathBuf)>) =
            match &self.layout {
                Layout::Split { data, .. } => {
                    let app_dir = data.join("apps").join(name);
                    if app_dir.exists() {
                        return Err(ZtsError::AlreadyExists(app_dir));
                    }
                    create_private_dir_with(self.pc(), &data.join("apps"))?;
                    let staging = data.join("apps").join(format!(".{name}.staging-{}", std::process::id()));
                    if staging.exists() {
                        remove_tree(&staging)?;
                    }
                    (staging.clone(), staging.clone(), vec![staging.clone()], Some((staging, app_dir)))
                }
                Layout::Windows { root } => {
                    let title = self.title_dir(name)?;
                    if title.exists() {
                        return Err(ZtsError::AlreadyExists(title));
                    }
                    let existing: Vec<String> = self.title_map()?.into_values().collect();
                    let tid = loop {
                        let t = new_title_id();
                        if !existing.contains(&t) && !root.join(WIN_APPS).join(&t).exists() {
                            break t;
                        }
                    };
                    create_private_dir_with(self.pc(), &root.join(WIN_APPS))?;
                    let app_dir = root.join(WIN_APPS).join(&tid);
                    (title.clone(), app_dir.clone(), vec![app_dir, title], None)
                }
            };
        let (files, mods, home) = match &self.layout {
            Layout::Split { .. } => (app_dir.join("files"), app_dir.join("mods"), app_dir.join("home")),
            Layout::Windows { .. } => (app_dir.join("app").join("files"), app_dir.join("app").join("mods"), app_dir.join("home")),
        };
        let result = (|| {
            create_private_dir_with(self.pc(), &meta_dir)?;
            create_private_dir_with(self.pc(), &app_dir)?;
            if src_meta.is_dir() {
                copy_tree(source, &files)?;
            } else if src_meta.is_file() {
                create_private_dir_with(self.pc(), &files)?;
                copy_file(source, &files.join(&exe_rel))?;
            } else {
                return Err(ZtsError::Usage(format!("{} is not a regular file or directory", source.display())));
            }
            let exe = files.join(&exe_rel);
            if !fs::symlink_metadata(&exe).map(|m| m.is_file()).unwrap_or(false) {
                return Err(ZtsError::NotFound(format!("executable {exe_rel:?} inside {}", source.display())));
            }
            #[cfg(unix)]
            if kind == AppKind::Linux {
                make_programs_runnable(&files, &exe)?;
            }
            // One read of every file: the entry point's hash is the one in the manifest.
            let manifest = Manifest::generate(&files)?;
            let sha = match manifest.files.get(&exe_rel) {
                Some(ManifestEntry::File { sha256, .. }) => sha256.clone(),
                _ => sha256_file(&exe).map_err(|e| ZtsError::io("hashing executable", e))?,
            };
            let mut profile = Profile::new(name, kind, &exe_rel, &sha);
            profile.policy.silent = silent;
            profile.validate()?;
            manifest.save_with(self.pc(), &meta_dir.join("manifest.json"))?;
            atomic_write_with(self.pc(), &meta_dir.join("profile.toml"), profile.to_toml_string()?.as_bytes())?;
            create_private_dir_with(self.pc(), &home)?;
            create_private_dir_with(self.pc(), &mods)?;
            make_read_only(&files)?;
            if let Layout::Windows { .. } = &self.layout {
                // The tid file is the commit point: a title without it does not exist.
                let tid = app_dir.file_name().and_then(|n| n.to_str()).expect("tid dir name");
                atomic_write_with(self.pc(), &meta_dir.join("tid"), tid.as_bytes())?;
            }
            Ok(profile)
        })();
        match result {
            Ok(p) => {
                if let Some((from, to)) = finalise {
                    fs::rename(&from, &to).map_err(|e| ZtsError::io("finalising app directory", e))?;
                }
                Ok(p)
            }
            Err(e) => {
                for c in cleanup {
                    let _ = remove_tree(&c);
                }
                Err(e)
            }
        }
    }

    pub fn add_mod(&self, app: &str, mod_name: &str, file: &Path) -> Result<Profile> {
        let _lock = self.lock_change(app)?;
        let mut profile = self.load_profile(app)?;
        validate_name(mod_name).map_err(|e| ZtsError::Usage(format!("mod name: {e}")))?;
        if profile.mods.iter().any(|m| m.name == mod_name) {
            return Err(ZtsError::AlreadyExists(self.mods_dir(app)?.join(mod_name)));
        }
        let meta = fs::symlink_metadata(file).map_err(|e| ZtsError::io(format!("reading {}", file.display()), e))?;
        if !meta.is_file() {
            return Err(ZtsError::Usage("a mod must be a single regular file (archive or plugin)".into()));
        }
        let fname = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ZtsError::Usage("mod file name is not UTF-8".into()))?
            .to_string();
        validate_import_path(&fname).map_err(|e| ZtsError::Usage(format!("mod file name: {e}")))?;
        let dir = self.mods_dir(app)?.join(mod_name);
        create_private_dir_with(self.pc(), &dir)?;
        let dest = dir.join(&fname);
        copy_file(file, &dest)?;
        let sha = sha256_file(&dest).map_err(|e| ZtsError::io("hashing mod", e))?;
        make_read_only(&dest)?;
        profile.mods.push(ModEntry { name: mod_name.to_string(), path: fname, sha256: sha });
        if let Err(e) = self.save_profile(&profile) {
            let _ = remove_tree(&dir);
            return Err(e);
        }
        Ok(profile)
    }

    /// Remember the program a run starts instead of the added file (`None`: the added file again). The caller has
    /// checked that the program is in the title's box; every launch checks it again.
    pub fn set_program(&self, app: &str, program: Option<&str>) -> Result<Profile> {
        self.change_profile(app, |p| p.app.program = program.map(str::to_string))
    }

    /// Changes the stored profile of a title. A result that is not a valid profile is refused and nothing is written.
    pub fn change_profile(&self, app: &str, change: impl FnOnce(&mut Profile)) -> Result<Profile> {
        let _lock = self.lock_change(app)?;
        let mut profile = self.load_profile(app)?;
        change(&mut profile);
        self.save_profile(&profile)?;
        Ok(profile)
    }

    pub fn remove_app(&self, name: &str) -> Result<()> {
        self.remove_app_with(name, &|| Ok(()))
    }

    /// [`Store::remove_app`], asking `release` first: the place for a backend to take back what it keeps
    /// outside the store for this title (the Windows box section in `Sandboxie.ini`). It runs under the
    /// exclusive store lock, after the checks that nothing runs, and while the title is still complete (its
    /// id readable). An error refuses the remove and leaves the title exactly as it was, so it can be
    /// retried; the title's files go only after `release` has succeeded.
    pub fn remove_app_with(&self, name: &str, release: &dyn Fn() -> Result<()>) -> Result<()> {
        let _lock = self.lock_change(name)?;
        self.sweep_tombstones(name);
        if self.win().is_some() {
            // A title folder with no id: an earlier remove that got as far as deleting the id (the last step
            // before the folder), a remove by an older zts that stopped between its steps, or an add that was
            // cut off before it wrote the id. The id is the only key to `apps\<id>`, so the folder is deleted
            // only when nothing under `apps\` is left that belongs to no title: that is the evidence that the
            // app files are gone too. Otherwise the leftover is named and nothing is deleted. This comes before
            // the profile is looked for: the profile may be among what was already deleted. (An add that failed
            // cleanly removes its own folder, so this is never a title being built.)
            let title = self.title_dir(name)?;
            if title.exists() && !title.join("tid").exists() {
                let orphans = self.orphan_app_dirs()?;
                if !orphans.is_empty() {
                    return Err(ZtsError::Validation(vec![format!(
                        "the title folder of {name:?} has no id, and {} under apps\\ belong{} to no title: they may be this title's files, which cannot be found without its id. Nothing was deleted. Check them, delete what is not wanted by hand (the audit lists them as `is not a title in private\\titles`), then run `zts remove {name} --yes` again",
                        orphans.iter().map(|o| format!("apps\\{o}")).collect::<Vec<_>>().join(", "),
                        if orphans.len() == 1 { "s" } else { "" }
                    )]));
                }
                return remove_tree(&title);
            }
        }
        if !self.profile_path(name)?.exists() {
            return Err(ZtsError::NotFound(format!("app {name:?}")));
        }
        if self.win().is_some() {
            // Before anything is released or deleted: a title that shares its id with another is not removable.
            self.title_map()?;
        }
        for inst in self.list_instances()? {
            if inst.app == name {
                return Err(ZtsError::Usage(format!("app {name:?} has a running instance {}; kill it first", inst.id)));
            }
        }
        match &self.layout {
            Layout::Split { data, .. } => {
                release().map_err(|e| match e {
                    ZtsError::NothingChanged(refusal) => *refusal,
                    e => e,
                })?;
                // The app leaves the store in ONE step (a rename), so the name is free the moment it is taken
                // out and a retry never meets a half-deleted app; then the old files are deleted. A delete that
                // stops halfway leaves the renamed folder, named in the error and swept by the next add/remove.
                let tomb = data.join("apps").join(format!(".{name}.removed-{}", std::process::id()));
                fs::rename(self.app_dir(name)?, &tomb).map_err(|e| ZtsError::io(format!("taking app {name:?} out of the store"), e))?;
                remove_tree(&tomb).map_err(|e| {
                    ZtsError::Sandbox(format!("app {name:?} is removed from the store, but its old files could not all be deleted ({e}); they are in {}: delete that folder by hand", tomb.display()))
                })
            }
            Layout::Windows { .. } => {
                let app_dir = self.app_dir(name)?;
                let title = self.title_dir(name)?;
                // The marker goes FIRST, before the box is released: from here the title may be half taken
                // apart, and the marker makes every use of the profile refuse (see `ensure_not_removing`, also
                // checked by a launch under the store lock) until this remove has finished, so a title whose box
                // is gone and whose saves are half deleted is never started by accident, and a crash right after
                // the release leaves the marker, not a title that looks whole. A release that refuses takes the
                // marker back (unless an earlier attempt had already left it) ONLY when it says that nothing was
                // changed ([`ZtsError::NothingChanged`]: the refusal came before its first change). Any other error
                // may have changed the box settings, reloaded or half read them back, so the marker stays and the
                // error says how to finish.
                let marker = title.join(REMOVING_MARKER);
                let had_marker = marker.exists();
                atomic_write_with(self.pc(), &marker, b"zts remove started; run it again to finish\n")?;
                if let Err(e) = release() {
                    return Err(match e {
                        ZtsError::NothingChanged(refusal) => {
                            // The marker that was only just written goes again. If it cannot be deleted (a file
                            // is held open, or it is no longer a plain file) the title stays blocked, and the
                            // error says so instead of leaving later launches to say "being removed" unexplained.
                            match if had_marker { Ok(()) } else { fs::remove_file(&marker) } {
                                Ok(()) => *refusal,
                                Err(e) if e.kind() == io::ErrorKind::NotFound => *refusal,
                                Err(e) => ZtsError::Sandbox(format!(
                                    "{refusal}; nothing was changed, but the \"{REMOVING_MARKER}\" marker {} could not be taken back ({e}), so the title stays blocked as being removed: delete that file by hand, or run `zts remove {name} --yes` again",
                                    marker.display()
                                )),
                            }
                        }
                        e => ZtsError::Sandbox(format!(
                            "{e}; the release may already have changed the box settings, so the title stays marked as being removed (nothing starts it meanwhile): run `zts remove {name} --yes` again to finish"
                        )),
                    });
                }
                // The files first, the id after them: a delete Windows refuses halfway (a file something still
                // has open) leaves a title whose id is still readable, so `zts remove` can be run again. The
                // box was already released; releasing it twice is a no-op.
                remove_tree(&app_dir)?;
                fs::remove_file(title.join("tid")).map_err(|e| ZtsError::io("removing title id", e))?;
                remove_tree(&title)
            }
        }
    }

    /// Linux layout: delete what an earlier remove of `name` renamed out of the store and could not finish deleting.
    fn sweep_tombstones(&self, name: &str) {
        let Layout::Split { data, .. } = &self.layout else { return };
        let prefix = format!(".{name}.removed-");
        let Ok(rd) = fs::read_dir(data.join("apps")) else { return };
        for e in rd.filter_map(|e| e.ok()) {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = remove_tree(&e.path());
            }
        }
    }

    /// Windows layout: the names under `apps\` that no complete title owns.
    fn orphan_app_dirs(&self) -> Result<Vec<String>> {
        let ids: std::collections::BTreeSet<String> = self.title_map()?.into_values().collect();
        let apps = self.apps_root();
        let rd = match fs::read_dir(&apps) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(ZtsError::io(format!("reading {}", apps.display()), e)),
        };
        let mut orphans = Vec::new();
        for e in rd {
            let n = e.map_err(|e| ZtsError::io(format!("reading {}", apps.display()), e))?.file_name().to_string_lossy().into_owned();
            if !ids.contains(&n) {
                orphans.push(n);
            }
        }
        orphans.sort();
        Ok(orphans)
    }

    pub fn write_instance(&self, rec: &InstanceRecord) -> Result<PathBuf> {
        create_private_dir_with(self.pc(), &self.instances_dir())?;
        let p = self.instances_dir().join(format!("{}.json", rec.id));
        atomic_write_with(self.pc(), &p, serde_json::to_string_pretty(rec).expect("serializes").as_bytes())?;
        Ok(p)
    }

    /// Read an exact record when controlling an instance. Only a missing path means it is absent.
    pub fn read_instance(&self, id: &str) -> Result<Option<InstanceRecord>> {
        validate_name(id).map_err(|e| ZtsError::Usage(format!("instance id: {e}")))?;
        let path = self.instances_dir().join(format!("{id}.json"));
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ZtsError::io(format!("checking {}", path.display()), e)),
            Ok(meta) if !meta.is_file() => return Err(ZtsError::Validation(vec![format!("{}: not a regular instance record", path.display())])),
            Ok(_) => {}
        }
        let bytes = fs::read(&path).map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?;
        let record: InstanceRecord = serde_json::from_slice(&bytes).map_err(|e| ZtsError::Validation(vec![format!("parsing {}: {e}", path.display())]))?;
        if record.id != id {
            return Err(ZtsError::Validation(vec![format!("{}: instance record names a different instance", path.display())]));
        }
        Ok(Some(record))
    }

    pub fn remove_instance(&self, id: &str) {
        let _ = self.remove_instance_checked(id);
    }

    /// Remove a record and confirm its path is gone before reusing its resources.
    pub fn remove_instance_checked(&self, id: &str) -> Result<()> {
        validate_name(id).map_err(|e| ZtsError::Usage(format!("instance id: {e}")))?;
        let path = self.instances_dir().join(format!("{id}.json"));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(ZtsError::io(format!("removing {}", path.display()), e)),
        }
        // Windows can report a successful deletion while the file is still delete-pending.
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ZtsError::io(format!("confirming deletion of {}", path.display()), e)),
            Ok(_) => Err(ZtsError::Sandbox(format!("instance record {} still exists after deletion", path.display()))),
        }
    }

    /// The ids of every canonical record file (`<id>.json`) in the instances folder, readable or not: a record the
    /// store cannot parse still means "something may be running". Leftover `<id>.tmp-<pid>` files are not records.
    fn recorded_instance_ids(&self) -> Result<Vec<String>> {
        let rd = match fs::read_dir(self.instances_dir()) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(ZtsError::io("reading instances", e)),
        };
        let mut ids = Vec::new();
        for e in rd {
            let e = e.map_err(|e| ZtsError::io("reading instances", e))?;
            if let Some(id) = e.file_name().to_str().and_then(|n| n.strip_suffix(".json")) {
                ids.push(id.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn list_instances(&self) -> Result<Vec<InstanceRecord>> {
        let rd = match fs::read_dir(self.instances_dir()) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(ZtsError::io("reading instances", e)),
        };
        let mut v = Vec::new();
        for e in rd.flatten() {
            // Only `<id>.json`, and only when it names itself: an atomic write's leftover `<id>.tmp-<pid>` holds a
            // whole record that was never put in place.
            let name = e.file_name();
            let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".json")) else { continue };
            if let Ok(s) = fs::read_to_string(e.path()) {
                if let Ok(r) = serde_json::from_str::<InstanceRecord>(&s) {
                    if r.id == stem {
                        v.push(r);
                    }
                }
            }
        }
        v.sort_by_key(|record| record.started_ms);
        Ok(v)
    }

    /// Find an instance by id, or the single instance of an app.
    pub fn find_instance(&self, id_or_app: &str) -> Result<InstanceRecord> {
        let all = self.list_instances()?;
        if let Some(r) = all.iter().find(|r| r.id == id_or_app) {
            return Ok(r.clone());
        }
        let of_app: Vec<_> = all.into_iter().filter(|r| r.app == id_or_app).collect();
        match of_app.len() {
            0 => Err(ZtsError::NotFound(format!("running instance {id_or_app:?}"))),
            1 => Ok(of_app.into_iter().next().unwrap()),
            n => Err(ZtsError::Usage(format!("{n} instances of {id_or_app:?} are running; pass an instance id"))),
        }
    }
}

pub(crate) fn atomic_write_with(creator: Option<&dyn PrivateCreate>, path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        use std::io::Write;
        let mut o = fs::OpenOptions::new();
        // A hook-created temp file (private paths on Windows) is born with its
        // final access list and is then written; otherwise it is created here.
        match crate::private::create_file(creator, &tmp) {
            Ok(true) => o.write(true).truncate(true),
            Ok(false) => o.write(true).create_new(true),
            Err(e) => return Err(ZtsError::io(format!("creating {}", tmp.display()), e)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| ZtsError::io(format!("creating {}", tmp.display()), e))?;
        f.write_all(data).and_then(|_| f.sync_all()).map_err(|e| ZtsError::io("writing", e))?;
    }
    fs::rename(&tmp, path).map_err(|e| ZtsError::io(format!("replacing {}", path.display()), e))
}

/// Copy one file to a NEW name: the destination is created exclusively (`create_new`), so whatever is already at
/// `dst` (a file, or a link to somewhere else) refuses the copy instead of being written through. The source's
/// permission bits are kept on unix (a Linux program stays executable).
fn copy_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(p) = dst.parent() {
        create_private_dir(p)?;
    }
    let what = |e| ZtsError::io(format!("copying {} to {}", src.display(), dst.display()), e);
    let mut from = fs::File::open(src).map_err(what)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(from.metadata().map_err(what)?.permissions().mode() & 0o777);
    }
    let mut to = opts.open(dst).map_err(what)?;
    // On Unix the kernel copies (or shares) the file; elsewhere a big buffer keeps a big installer quick.
    #[cfg(unix)]
    io::copy(&mut from, &mut to).map_err(what)?;
    #[cfg(not(unix))]
    {
        use io::Write;
        let mut to = io::BufWriter::with_capacity(1 << 20, &mut to);
        io::copy(&mut from, &mut to).map_err(what)?;
        to.flush().map_err(what)?;
    }
    to.sync_all().map_err(what)
}

/// Copy a directory tree without following symlinks; special files are refused.
fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    create_private_dir(dst)?;
    let rd = fs::read_dir(src).map_err(|e| ZtsError::io(format!("reading {}", src.display()), e))?;
    for entry in rd {
        let entry = entry.map_err(|e| ZtsError::io("reading dir entry", e))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| ZtsError::io("stat", e))?;
        if ft.is_symlink() {
            let target = fs::read_link(&from).map_err(|e| ZtsError::io("readlink", e))?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &to).map_err(|e| ZtsError::io("creating symlink", e))?;
            #[cfg(not(unix))]
            return Err(ZtsError::Unsupported(format!("symlink {}", target.display())));
        } else if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else if ft.is_file() {
            fs::copy(&from, &to).map_err(|e| ZtsError::io(format!("copying {}", from.display()), e))?;
        } else {
            return Err(ZtsError::Usage(format!("refusing special file {}", from.display())));
        }
    }
    Ok(())
}

/// Give the right to run to the copied programs that lack it: `exe`, and every file that starts like a Linux program or
/// a script. A browser saves files without it, and an archive made on Windows does not hold it.
#[cfg(unix)]
fn make_programs_runnable(path: &Path, exe: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let what = |e| ZtsError::io(format!("making {} runnable", path.display()), e);
    let meta = fs::symlink_metadata(path).map_err(what)?;
    if meta.is_dir() {
        for e in fs::read_dir(path).map_err(what)? {
            make_programs_runnable(&e.map_err(what)?.path(), exe)?;
        }
    } else if meta.is_file() && meta.permissions().mode() & 0o100 == 0 {
        let mut head = Vec::new();
        io::Read::read_to_end(&mut io::Read::take(fs::File::open(path).map_err(what)?, 4), &mut head).map_err(what)?;
        if path == exe || head == b"\x7fELF" || head.starts_with(b"#!") {
            fs::set_permissions(path, fs::Permissions::from_mode((meta.permissions().mode() & 0o777) | 0o111)).map_err(what)?;
        }
    }
    Ok(())
}

/// Clear write bits on regular files (dirs stay writable so `remove` works).
fn make_read_only(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| ZtsError::io("stat", e))?;
    if meta.is_dir() {
        for e in fs::read_dir(path).map_err(|e| ZtsError::io("reading dir", e))? {
            make_read_only(&e.map_err(|e| ZtsError::io("dir entry", e))?.path())?;
        }
    } else if meta.is_file() {
        let mut perm = meta.permissions();
        perm.set_readonly(true);
        fs::set_permissions(path, perm).map_err(|e| ZtsError::io("chmod", e))?;
    }
    Ok(())
}

/// Delete a folder and everything in it. A folder that is already gone is not a failure: a retried remove must
/// not stop on the step an earlier attempt completed.
fn remove_tree(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other.map_err(|e| ZtsError::io(format!("removing {}", path.display()), e)),
    }
}

/// Written into a Windows title's folder once `zts remove` has started taking it apart.
const REMOVING_MARKER: &str = "removing";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::random_token;

    #[test]
    fn add_list_mod_remove() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("data")).unwrap();
        fs::write(src.join("game.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(src.join("data/level.dat"), b"lvl").unwrap();
        let store = Store::under(&root.join("zts"));

        let p = store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();
        assert_eq!(p.app.sha256, crate::hash::sha256_bytes(b"#!/bin/sh\necho hi\n"));
        assert_eq!(store.list_apps().unwrap(), vec!["demo"]);
        assert!(matches!(store.add_app("demo", &src, Some("game.sh"), AppKind::Linux), Err(ZtsError::AlreadyExists(_))));
        assert!(store.add_app("x", &src, Some("../etc/passwd"), AppKind::Linux).is_err());
        assert!(store.add_app("y", &src, Some("missing"), AppKind::Linux).is_err());
        assert_eq!(store.list_apps().unwrap(), vec!["demo"], "failed adds leave nothing behind");

        let m = store.load_manifest("demo").unwrap().unwrap();
        assert!(m.verify(&store.files_dir("demo").unwrap()).unwrap().is_empty());

        fs::write(root.join("mod.zip"), b"zipdata").unwrap();
        let p = store.add_mod("demo", "hd-textures", &root.join("mod.zip")).unwrap();
        assert_eq!(p.mods.len(), 1);
        assert_eq!(store.load_profile("demo").unwrap().mods[0].name, "hd-textures");
        assert!(store.add_mod("demo", "hd-textures", &root.join("mod.zip")).is_err());

        store.remove_app("demo").unwrap();
        assert!(store.list_apps().unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn bad_names_rejected() {
        let store = Store::under(Path::new("/nonexistent"));
        assert!(store.app_dir("../x").is_err());
        assert!(store.app_dir("A").is_err());
    }

    #[test]
    fn an_entry_point_windows_would_read_as_another_place_is_refused_before_anything_is_created() {
        // On Windows `Path::join` replaces the base for a drive-relative name (`C:x`), `name:stream` names an
        // alternate data stream and `CON` is a device. The same rules hold on every OS, before any file is made.
        let root = std::env::temp_dir().join(format!("zts-store-winrel-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("game.sh"), b"x").unwrap();
        let store = Store::under(&root.join("zts"));
        for bad in ["C:game.exe", "c:sub/game.exe", "game.exe:evil", "sub/x:y/game.exe", "CON", "data/nul.txt", "Game.exe.", "Game.exe ", "a<b.exe", "a|b", "a\"b"] {
            let r = store.add_app("t", &src, Some(bad), AppKind::Linux);
            assert!(matches!(r, Err(ZtsError::Validation(_))), "{bad:?}: {r:?}");
        }
        assert!(!root.join("zts").exists(), "a refused add touches nothing in the store");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A browser saves a download without the right to run, and a zip made on Windows has no such bit to keep.
    #[cfg(unix)]
    #[test]
    fn a_linux_program_can_run_even_if_the_download_lost_that_right() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("zts-store-exec-{}", random_token()));
        let src = root.join("game");
        fs::create_dir_all(src.join("bin")).unwrap();
        for (name, body) in [("start", &b"run me"[..]), ("bin/game.x86_64", b"\x7fELF\x02"), ("bin/helper.sh", b"#!/bin/sh\n"), ("data.pak", b"PK"), ("empty", b"")] {
            fs::write(src.join(name), body).unwrap();
            fs::set_permissions(src.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        let runs = |app: &str, f: &str| fs::metadata(store.files_dir(app).unwrap().join(f)).unwrap().permissions().mode() & 0o111 != 0;
        store.add_app("g", &src, Some("start"), AppKind::Linux).unwrap();
        for (f, want) in [("start", true), ("bin/game.x86_64", true), ("bin/helper.sh", true), ("data.pak", false), ("empty", false)] {
            assert_eq!(runs("g", f), want, "{f}");
        }
        let manifest = store.load_manifest("g").unwrap().unwrap();
        assert_eq!(manifest.verify(&store.files_dir("g").unwrap()).unwrap(), Vec::<String>::new());
        store.add_app("one", &src.join("start"), None, AppKind::Linux).unwrap();
        assert!(runs("one", "start"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_single_file_goes_in_under_one_validated_name() {
        let root = std::env::temp_dir().join(format!("zts-store-single-{}", random_token()));
        fs::create_dir_all(&root).unwrap();
        let exe = root.join("game.sh");
        fs::write(&exe, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        for bad in ["sub/game.sh", "C:game.sh", "game.sh:s"] {
            let r = store.add_app("t", &exe, Some(bad), AppKind::Linux);
            assert!(matches!(r, Err(ZtsError::Validation(_))), "{bad:?}: {r:?}");
        }
        store.add_app("t", &exe, Some("renamed.sh"), AppKind::Linux).unwrap();
        assert!(store.files_dir("t").unwrap().join("renamed.sh").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.files_dir("t").unwrap().join("renamed.sh")).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111, "the program stays executable: {mode:o}");
        }
        store.remove_app("t").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_copied_file_never_goes_through_something_already_at_its_destination() {
        let root = std::env::temp_dir().join(format!("zts-store-copynew-{}", random_token()));
        fs::create_dir_all(root.join("dest")).unwrap();
        fs::write(root.join("src.bin"), b"new").unwrap();
        fs::write(root.join("outside"), b"keep").unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join("dest").join("game.bin")).unwrap();
        assert!(copy_file(&root.join("src.bin"), &root.join("dest").join("game.bin")).is_err());
        assert_eq!(fs::read(root.join("outside")).unwrap(), b"keep", "the link's target is untouched");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_mod_file_name_windows_would_read_as_another_place_is_refused() {
        let root = std::env::temp_dir().join(format!("zts-store-modname-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("game.sh"), b"x").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("t", &src, Some("game.sh"), AppKind::Linux).unwrap();
        for bad in ["aux.zip", "m.zip:s", "m.zip."] {
            fs::write(root.join(bad), b"zip").unwrap();
            assert!(store.add_mod("t", "m", &root.join(bad)).is_err(), "{bad:?}");
        }
        assert!(store.load_profile("t").unwrap().mods.is_empty());
        store.remove_app("t").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    fn win_store() -> (PathBuf, PathBuf, Store) {
        let root = std::env::temp_dir().join(format!("zts-winstore-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("data")).unwrap();
        fs::write(src.join("Game.exe"), b"MZ-not-really").unwrap();
        fs::write(src.join("data/level.dat"), b"lvl").unwrap();
        let store = Store::windows(&root.join("zts"));
        (root, src, store)
    }

    #[test]
    fn private_objects_are_created_through_the_platform_hook() {
        use crate::private::testing::Recorder;
        let (_root, src, store) = win_store();
        let rec = std::sync::Arc::new(Recorder::default());
        let store = store.with_private_creator(Some(rec.clone()));
        store.add_app("mygame", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let r = InstanceRecord { id: "mygame-1".into(), app: "mygame".into(), backend: "windows".into(), supervisor_pid: 1, control: String::new(), started_ms: 1, supervisor_started: None };
        store.write_instance(&r).unwrap();
        let _run = store.lock_for_run().unwrap();
        let _title = store.lock_title("mygame").unwrap();
        store.open_alert_log().unwrap();

        let calls = rec.calls.lock().unwrap().clone();
        let tid = store.title_id("mygame").unwrap();
        for want in ["dir private", "dir titles", "dir state", "dir instances", "file tid.tmp", "file profile.tmp", "file manifest.tmp", "file store.lock", "file alerts.jsonl"] {
            assert!(calls.iter().any(|c| c.starts_with(want)), "{want} not created through the hook: {calls:?}");
        }
        assert!(calls.iter().any(|c| c.starts_with("file mygame-1.tmp")), "the instance record's temp file: {calls:?}");
        assert!(calls.contains(&format!("file title-{tid}.lock")), "{calls:?}");
        // Nothing outside private\ goes through it, and the content is intact.
        assert!(calls.iter().all(|c| !c.contains("Game.exe")), "{calls:?}");
        assert_eq!(store.list_instances().unwrap(), vec![r]);
        assert!(store.load_profile("mygame").is_ok());
    }

    #[test]
    fn a_stores_creator_belongs_to_that_store_alone() {
        use crate::private::testing::Recorder;
        let (_root, src, a) = win_store();
        let rec_a = std::sync::Arc::new(Recorder::default());
        let a = a.with_private_creator(Some(rec_a.clone()));
        // Store B (a second store in the same process, no creator: read-only).
        let b = Store::windows(&std::env::temp_dir().join(format!("zts-winstore-b-{}", random_token())));
        // B's writes never reach A's creator ...
        b.create_private_dirs(&b.private_dir_for_test()).unwrap();
        assert!(rec_a.calls.lock().unwrap().is_empty(), "{:?}", rec_a.calls.lock().unwrap());
        // ... and opening B did not take A's creator away.
        a.add_app("mygame", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert!(!rec_a.calls.lock().unwrap().is_empty(), "A still creates through its own creator");
        let b_calls = b.private_dir_for_test();
        assert!(b_calls.is_dir());
    }

    #[test]
    fn readers_create_nothing_and_a_missing_alert_log_stays_missing() {
        use crate::private::testing::Recorder;
        let (_root, src, store) = win_store();
        store.add_app("mygame", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let log = store.alert_log_path();
        assert!(!log.exists());
        let rec = std::sync::Arc::new(Recorder::default());
        let ro = store.clone().with_private_creator(None);
        assert_eq!(ro.list_apps().unwrap(), vec!["mygame".to_string()]);
        ro.load_profile("mygame").unwrap();
        ro.list_instances().unwrap();
        assert!(ro.open_existing_alert_log().unwrap().is_none());
        assert!(!log.exists(), "reading alerts did not create alerts.jsonl");
        assert!(rec.calls.lock().unwrap().is_empty());
        // Once a log exists, the reader opens it.
        store.open_alert_log().unwrap();
        assert!(ro.open_existing_alert_log().unwrap().is_some());
    }

    fn running(store: &Store, id: &str, app: &str) -> StoreLock {
        let lock = store.lock_for_run().unwrap();
        store
            .write_instance(&InstanceRecord {
                id: id.into(),
                app: app.into(),
                backend: "windows".into(),
                supervisor_pid: 4242,
                control: String::new(),
                started_ms: 1,
                supervisor_started: None,
            })
            .unwrap();
        lock
    }

    #[test]
    fn windows_layout_keeps_private_and_apps_apart() {
        let (root, src, store) = win_store();
        store.add_app("mygame", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let sroot = root.join("zts");
        let mut top: Vec<String> = fs::read_dir(&sroot).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        top.sort();
        assert_eq!(top, ["apps", "private"]);
        let tid = store.title_id("mygame").unwrap();
        assert!(is_title_id(&tid), "{tid}");
        assert_eq!(store.title_map().unwrap().get("mygame"), Some(&tid));
        assert_eq!(store.app_dir("mygame").unwrap(), sroot.join("apps").join(&tid));
        assert_eq!(store.files_dir("mygame").unwrap(), sroot.join("apps").join(&tid).join("app").join("files"));
        assert_eq!(store.mods_dir("mygame").unwrap(), sroot.join("apps").join(&tid).join("app").join("mods"));
        assert_eq!(store.home_dir("mygame").unwrap(), sroot.join("apps").join(&tid).join("home"));
        assert_eq!(store.profile_path("mygame").unwrap(), sroot.join("private/titles/mygame/profile.toml"));
        assert_eq!(store.manifest_path("mygame").unwrap(), sroot.join("private/titles/mygame/manifest.json"));
        assert_eq!(store.alert_log_path(), sroot.join("private/state/alerts.jsonl"));
        assert_eq!(store.instances_dir(), sroot.join("private/run/instances"));
        assert_eq!(store.list_apps().unwrap(), vec!["mygame"]);
        let mut per_title: Vec<String> = fs::read_dir(sroot.join("apps").join(&tid)).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        per_title.sort();
        assert_eq!(per_title, ["app", "home"]);
        // The title name appears nowhere under apps\.
        fn walk(d: &Path, name: &str) {
            for e in fs::read_dir(d).unwrap() {
                let e = e.unwrap();
                assert!(!e.file_name().to_string_lossy().contains(name), "{:?}", e.path());
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), name);
                }
            }
        }
        walk(&sroot.join("apps"), "mygame");
        assert!(store.load_manifest("mygame").unwrap().unwrap().verify(&store.files_dir("mygame").unwrap()).unwrap().is_empty());

        // Titles get distinct random ids.
        store.add_app("other", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert_ne!(store.title_id("other").unwrap(), tid);
        assert!(matches!(store.add_app("other", &src, Some("Game.exe"), AppKind::Windows), Err(ZtsError::AlreadyExists(_))));
        assert!(store.add_app("bad", &src, Some("missing.exe"), AppKind::Windows).is_err());
        assert_eq!(store.title_map().unwrap().len(), 2, "a failed add leaves nothing behind");
        assert_eq!(fs::read_dir(sroot.join("apps")).unwrap().count(), 2);

        store.remove_app("other").unwrap();
        assert_eq!(store.list_apps().unwrap(), vec!["mygame"]);
        assert_eq!(fs::read_dir(sroot.join("apps")).unwrap().count(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    /// `zts remove` gives the backend a chance to take back what it keeps outside the store (the Windows box
    /// section) while the title is still complete, under the exclusive store lock and only once nothing runs.
    #[test]
    fn remove_app_with_releases_the_title_first_and_a_refusal_keeps_it_whole() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid = store.title_id("a").unwrap();
        let calls = std::cell::RefCell::new(Vec::<String>::new());

        // The hook sees the title as it is (its id still readable) and may refuse: nothing is dropped.
        let e = store
            .remove_app_with("a", &|| {
                calls.borrow_mut().push(store.title_id("a")?);
                Err(ZtsError::Sandbox("the box is held".into()))
            })
            .unwrap_err()
            .to_string();
        assert!(e.contains("the box is held"), "{e}");
        assert_eq!(*calls.borrow(), std::slice::from_ref(&tid));
        assert_eq!(store.title_id("a").unwrap(), tid, "a refused release leaves the title id");
        assert!(store.app_dir("a").unwrap().exists() && store.profile_path("a").unwrap().exists(), "and its files");
        assert_eq!(store.list_apps().unwrap(), vec!["a"]);

        // A running instance is refused before the hook is asked.
        calls.borrow_mut().clear();
        let run = running(&store, "a-1234abcd", "a");
        assert!(store.remove_app_with("a", &|| { calls.borrow_mut().push("asked".into()); Ok(()) }).is_err());
        assert!(calls.borrow().is_empty(), "no release while an instance exists: {:?}", calls.borrow());
        drop(run);
        store.remove_instance("a-1234abcd");

        // An unknown title is refused before the hook as well.
        assert!(matches!(store.remove_app_with("ghost", &|| { calls.borrow_mut().push("asked".into()); Ok(()) }), Err(ZtsError::NotFound(_))));
        assert!(calls.borrow().is_empty());

        // Released once, then removed; `remove_app` itself asks nothing.
        store.remove_app_with("a", &|| { calls.borrow_mut().push("asked".into()); Ok(()) }).unwrap();
        assert_eq!(*calls.borrow(), ["asked"]);
        assert!(store.list_apps().unwrap().is_empty());
        assert!(!root.join("zts").join("apps").join(&tid).exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Two titles that name the same id share one box and one app folder. Removing either would delete the
    /// other's data, so a store in that state is refused everywhere the ids are read, and nothing is deleted.
    #[test]
    fn two_titles_with_one_id_are_refused_and_a_remove_deletes_nothing() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.add_app("b", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid_a = store.title_id("a").unwrap();
        let tid_b = store.title_id("b").unwrap();
        // A partial restore: b's record now points at a's id.
        fs::write(root.join("zts/private/titles/b/tid"), tid_a.as_bytes()).unwrap();

        let e = store.title_map().unwrap_err().to_string();
        assert!(e.contains("\"a\"") && e.contains("\"b\"") && e.contains(&tid_a), "names both titles and the id: {e}");
        assert!(store.list_apps().is_err(), "a listing does not hide it");

        let asked = std::cell::Cell::new(false);
        for name in ["a", "b"] {
            let e = store.remove_app_with(name, &|| { asked.set(true); Ok(()) }).unwrap_err().to_string();
            assert!(e.contains(&tid_a), "{name}: {e}");
        }
        assert!(!asked.get(), "the backend is not asked to release a shared box");
        assert!(root.join("zts/apps").join(&tid_a).exists(), "a's data is still there");
        assert!(root.join("zts/private/titles/a").exists() && root.join("zts/private/titles/b").exists());

        // Mending the record (b gets its own id back) makes the store usable again.
        fs::write(root.join("zts/private/titles/b/tid"), tid_b.as_bytes()).unwrap();
        assert_eq!(store.list_apps().unwrap(), vec!["a", "b"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// The remove is a series of steps and any of them can be the one that stops: the retry must pick up from
    /// whatever is left, with no step failing only because an earlier one already did its work.
    #[test]
    fn a_retried_remove_finishes_from_every_state_a_halfway_one_can_leave() {
        let (root, src, store) = win_store();
        let titles = root.join("zts/private/titles");
        let asked = std::cell::Cell::new(0);
        let release = || { asked.set(asked.get() + 1); Ok(()) };

        // (1) The app folder is already gone, the id is not: the folder's absence is not a failure.
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid = store.title_id("a").unwrap();
        fs::remove_dir_all(root.join("zts/apps").join(&tid)).unwrap();
        store.remove_app_with("a", &release).unwrap();
        assert!(!titles.join("a").exists() && store.list_apps().unwrap().is_empty());

        // (2) The id and the profile are gone but other files of the title folder are not (the last delete stopped
        // on a locked file): the remove still finishes, though there is no profile to find the title by.
        store.add_app("b", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid = store.title_id("b").unwrap();
        fs::remove_dir_all(root.join("zts/apps").join(&tid)).unwrap();
        fs::remove_file(titles.join("b/tid")).unwrap();
        fs::remove_file(titles.join("b/profile.toml")).unwrap();
        assert!(titles.join("b/manifest.json").exists());
        asked.set(0);
        store.remove_app_with("b", &release).unwrap();
        assert!(!titles.join("b").exists(), "the leftover folder is removed");
        assert_eq!(asked.get(), 0, "no id, nothing to release");
        // A name that never existed is still not found.
        assert!(matches!(store.remove_app_with("ghost", &release), Err(ZtsError::NotFound(_))));
        fs::remove_dir_all(&root).unwrap();
    }

    /// A remove that fails halfway (Windows refuses to delete a file something still has open) leaves a title
    /// the next `zts remove` can finish: its id stays readable until its files are gone, and a title folder
    /// whose files are already gone (no id left) is cleaned up by the next remove instead of blocking the name.
    #[cfg(unix)]
    #[test]
    fn a_remove_that_fails_halfway_can_be_retried_to_the_end() {
        use std::os::unix::fs::PermissionsExt;
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid = store.title_id("a").unwrap();
        let asked = std::cell::Cell::new(0);
        let release = || { asked.set(asked.get() + 1); Ok(()) };

        // Something in the title's home cannot be deleted.
        let stuck = store.home_dir("a").unwrap().join("stuck");
        fs::create_dir_all(&stuck).unwrap();
        fs::write(stuck.join("save.dat"), b"x").unwrap();
        fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::remove_file(stuck.join("save.dat")).is_ok() {
            // Running as a user the mode does not bind (root): the failure cannot be produced here.
            fs::set_permissions(&stuck, fs::Permissions::from_mode(0o700)).unwrap();
            fs::remove_dir_all(&root).unwrap();
            return;
        }
        assert!(store.remove_app_with("a", &release).is_err(), "the delete failed");
        assert_eq!(asked.get(), 1);
        assert_eq!(store.title_id("a").unwrap(), tid, "the id is still readable, so the remove can be retried");
        assert_eq!(store.list_apps().unwrap(), vec!["a"]);
        // The box was released, so the title must not be started again until the remove is finished: a durable
        // marker makes every use of the profile refuse and say what to do.
        let e = store.load_profile("a").unwrap_err().to_string();
        assert!(e.contains("being removed") && e.contains("zts remove a --yes"), "{e}");

        fs::set_permissions(&stuck, fs::Permissions::from_mode(0o700)).unwrap();
        store.remove_app_with("a", &release).unwrap();
        assert_eq!(asked.get(), 2, "the retry releases again (taking back a section that is gone is a no-op)");
        assert!(store.list_apps().unwrap().is_empty());
        assert!(!root.join("zts/apps").join(&tid).exists() && !root.join("zts/private/titles/a").exists());
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();

        // The other half: the files are gone but the title folder is not (no `tid`, a profile left behind).
        let title = root.join("zts/private/titles/a");
        let tid = store.title_id("a").unwrap();
        fs::remove_dir_all(root.join("zts/apps").join(&tid)).unwrap();
        fs::remove_file(title.join("tid")).unwrap();
        assert!(matches!(store.add_app("a", &src, Some("Game.exe"), AppKind::Windows), Err(ZtsError::AlreadyExists(_))), "the name is blocked");
        asked.set(0);
        store.remove_app_with("a", &release).unwrap();
        assert_eq!(asked.get(), 0, "no id, nothing to release");
        assert!(!title.exists());
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Windows reads `titles\b` and `titles\B` as one folder. A folder whose NAME is not a valid title name but
    /// which holds a title id is therefore not something to skip: it can be reached under the valid spelling, and
    /// it could share an id the duplicate check never saw.
    #[test]
    fn a_title_folder_with_an_invalid_name_but_an_id_is_refused_not_skipped() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid_a = store.title_id("a").unwrap();
        let titles = root.join("zts/private/titles");
        // A stray folder with no id (nothing to mistake for a title) is still passed over.
        fs::create_dir_all(titles.join("Stray")).unwrap();
        assert_eq!(store.title_map().unwrap().len(), 1);
        // The same folder with an id in it is a title record under a name that could be another title's twin.
        fs::write(titles.join("Stray/tid"), tid_a.as_bytes()).unwrap();
        let e = store.title_map().unwrap_err().to_string();
        assert!(e.contains("Stray") && e.contains("not a valid title name"), "{e}");
        assert!(store.remove_app_with("a", &|| Ok(())).is_err(), "no remove while the store holds it");
        assert!(root.join("zts/apps").join(&tid_a).exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// The marker is written BEFORE the box is released (so a crash right after the release leaves the marker, not a
    /// title that looks whole), a release that refuses takes it back, and every use of the profile refuses while it
    /// stands. No file permissions are involved, so this runs everywhere (also as root).
    #[test]
    fn the_removing_marker_is_written_before_the_release_and_blocks_the_title_until_the_remove_ends() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let marker = root.join("zts/private/titles/a").join(REMOVING_MARKER);

        // Written first: the release hook already sees it, and the title refuses meanwhile.
        let seen = std::cell::RefCell::new(Vec::<String>::new());
        let _ = store.remove_app_with("a", &|| {
            seen.borrow_mut().push(format!("marker={} load={}", marker.exists(), store.load_profile("a").is_err()));
            Err(ZtsError::NothingChanged(Box::new(ZtsError::Sandbox("the box is held".into()))))
        });
        assert_eq!(*seen.borrow(), ["marker=true load=true"], "the marker is there when the box is released");
        // A refusal that says nothing was changed takes it back: the title is exactly as it was, and the caller
        // sees the refusal itself, not the wrapper.
        assert!(!marker.exists(), "a refused release leaves no marker");
        assert!(store.load_profile("a").is_ok() && store.ensure_not_removing("a").is_ok());
        let e = store.remove_app_with("a", &|| Err(ZtsError::NothingChanged(Box::new(ZtsError::Usage("a process is left".into()))))).unwrap_err();
        assert!(matches!(e, ZtsError::Usage(_)), "{e:?}");
        assert_eq!(e.exit_code(), crate::EX_USAGE);

        // An error that does not say so may have changed things already (the box settings, the reload, their
        // read-back): the marker stays, the title refuses, and the error says how to finish.
        let e = store.remove_app_with("a", &|| Err(ZtsError::Sandbox("the reload failed".into()))).unwrap_err().to_string();
        assert!(marker.exists(), "an uncertain release keeps the marker");
        assert!(e.contains("the reload failed") && e.contains("zts remove a --yes"), "{e}");
        assert!(store.load_profile("a").is_err());
        fs::remove_file(&marker).unwrap();

        // A marker an earlier attempt left stays when this attempt's release refuses too.
        fs::write(&marker, b"zts remove started\n").unwrap();
        assert!(store.remove_app_with("a", &|| Err(ZtsError::Sandbox("still held".into()))).is_err());
        assert!(marker.exists(), "the earlier attempt's marker is not taken back by a later refusal");
        let e = store.ensure_not_removing("a").unwrap_err().to_string();
        assert!(e.contains("being removed") && e.contains("zts remove a --yes"), "{e}");
        assert!(store.load_profile("a").unwrap_err().to_string().contains("being removed"));

        // Only the same remove, run again, ends it.
        store.remove_app_with("a", &|| Ok(())).unwrap();
        assert!(!root.join("zts/private/titles/a").exists() && store.list_apps().unwrap().is_empty());
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert!(store.load_profile("a").is_ok(), "a new title of that name starts without a marker");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A refusal that changed nothing takes the marker back. If the marker cannot be deleted (something holds it,
    /// or it is not the file it was), the title stays blocked, and the error must say so and say what to do: the
    /// refusal alone would send the user to retry, and every retry would meet "being removed" with no explanation.
    #[test]
    fn a_marker_that_cannot_be_taken_back_is_named_in_the_error() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        // Built one component at a time: the error prints the path the store built, with the separators of the platform,
        // and `join("zts/private/...")` would keep the forward slashes on Windows, so the text could never match there
        // (found by the first Windows run of this test).
        let marker = root.join("zts").join("private").join("titles").join("a").join(REMOVING_MARKER);
        let e = store
            .remove_app_with("a", &|| {
                // the marker is replaced by something deleting it as a file cannot remove
                fs::remove_file(&marker).unwrap();
                fs::create_dir(&marker).unwrap();
                fs::write(marker.join("held"), b"x").unwrap();
                Err(ZtsError::NothingChanged(Box::new(ZtsError::Sandbox("the box is held".into()))))
            })
            .unwrap_err()
            .to_string();
        assert!(e.contains("the box is held"), "the refusal itself is still said: {e}");
        assert!(e.contains("could not be taken back") && e.contains(&marker.display().to_string()), "the stuck marker is named: {e}");
        assert!(e.contains("zts remove a --yes"), "and how to go on: {e}");
        assert!(store.load_profile("a").unwrap_err().to_string().contains("being removed"), "the title is still blocked, as the error says");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A title folder with no id is deleted only when nothing under `apps\` is left that belongs to no title: that
    /// is the evidence that its app files are gone. Otherwise (an older zts stopped between its steps, or an add was
    /// cut off) the leftovers are named and nothing is deleted.
    #[test]
    fn a_title_folder_with_no_id_is_deleted_only_when_no_app_folder_is_left_without_a_title() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let tid = store.title_id("a").unwrap();
        let title = root.join("zts/private/titles/a");
        // The id is gone, the app folder is not (a remove of the older order, cut between its two steps).
        fs::remove_file(title.join("tid")).unwrap();
        let asked = std::cell::Cell::new(false);
        let e = store.remove_app_with("a", &|| { asked.set(true); Ok(()) }).unwrap_err().to_string();
        assert!(e.contains(&format!("apps\\{tid}")) && e.contains("Nothing was deleted"), "{e}");
        assert!(title.exists() && root.join("zts/apps").join(&tid).join("home").exists(), "nothing was deleted");
        assert!(!asked.get());
        // The user deletes the orphan after checking it: now the remove ends.
        fs::remove_dir_all(root.join("zts/apps").join(&tid)).unwrap();
        store.remove_app_with("a", &|| Ok(())).unwrap();
        assert!(!title.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Linux layout: a change of one name (add, add-mod, remove) is serialized by a lock on that name, other names
    /// and running apps stay free, and a remove takes the app out of the store in one step: the name is free at once
    /// (an add can follow immediately) and what a failed delete leaves behind is swept by the next change.
    #[test]
    fn linux_changes_of_one_name_are_serialized_and_a_remove_frees_the_name_in_one_step() {
        let root = std::env::temp_dir().join(format!("zts-split-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("a", &src, Some("game.sh"), AppKind::Linux).unwrap();
        store.add_app("b", &src, Some("game.sh"), AppKind::Linux).unwrap();

        {
            let _held = store.lock_change("a").unwrap();
            // Another add/remove/add-mod of the SAME name is refused while it is held ...
            let e = store.remove_app("a").unwrap_err().to_string();
            assert!(e.contains("in progress"), "{e}");
            assert!(store.add_app("a", &src, Some("game.sh"), AppKind::Linux).is_err());
            assert!(store.add_mod("a", "m", &src.join("game.sh")).is_err());
            assert!(store.app_dir("a").unwrap().exists(), "the refused remove deleted nothing");
            // ... another name is not.
            store.remove_app("b").unwrap();
        }
        // A tombstone an earlier, failed delete left is swept by the next change of that name.
        let tomb = root.join("zts/data/apps/.a.removed-99999");
        fs::create_dir_all(tomb.join("home")).unwrap();
        fs::write(tomb.join("home/save.dat"), b"x").unwrap();
        assert_eq!(store.list_apps().unwrap(), vec!["a"], "a tombstone is not an app");
        store.remove_app("a").unwrap();
        assert!(!tomb.exists(), "swept");
        assert!(store.list_apps().unwrap().is_empty());
        // The name is free at once, with no half-deleted folder in the way.
        store.add_app("a", &src, Some("game.sh"), AppKind::Linux).unwrap();
        assert_eq!(store.list_apps().unwrap(), vec!["a"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// Two shells can see one data folder through different runtime folders (one has `XDG_RUNTIME_DIR`, one has
    /// not, or a different one): the lock that serializes changes of one name has to live with the data it
    /// protects, or those two shells would both pass it.
    #[test]
    fn the_change_lock_of_a_name_lives_with_the_data_not_in_the_runtime_folder() {
        let root = std::env::temp_dir().join(format!("zts-split-lock-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let data = root.join("data");
        let with_runtime = |runtime: &str| Store { layout: Layout::Split { data: data.clone(), state: root.join("state"), runtime: root.join(runtime) }, creator: None };
        let (shell_a, shell_b) = (with_runtime("run-a"), with_runtime("run-b"));
        shell_a.add_app("a", &src, Some("game.sh"), AppKind::Linux).unwrap();

        let held = shell_a.lock_change("a").unwrap();
        let e = shell_b.remove_app("a").unwrap_err().to_string();
        assert!(e.contains("in progress"), "a shell with another runtime folder passed the lock: {e}");
        assert!(shell_b.add_mod("a", "m", &src.join("game.sh")).is_err());
        assert!(shell_b.app_dir("a").unwrap().exists(), "nothing was deleted");
        assert!(!root.join("run-a").join("change-a.lock").exists() && !root.join("run-b").join("change-a.lock").exists(), "no lock file in a runtime folder");
        drop(held);
        shell_b.remove_app("a").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// A launch holds the title's USE lock from before it reads the profile until it ends. A remove (or an add of the
    /// same name after one) cannot then swap the title between the preflight and the start: both are refused while
    /// the use lock is held, other names stay free, and any number of runs of one name share it.
    #[test]
    fn linux_a_run_holds_the_use_lock_of_its_name_against_remove_and_add_mod() {
        let root = std::env::temp_dir().join(format!("zts-split-use-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("a", &src, Some("game.sh"), AppKind::Linux).unwrap();
        store.add_app("b", &src, Some("game.sh"), AppKind::Linux).unwrap();

        let run1 = store.lock_use("a").unwrap();
        let run2 = store.lock_use("a").expect("runs of one name share the use lock");
        let e = store.remove_app("a").unwrap_err().to_string();
        assert!(e.contains("in use") || e.contains("running"), "{e}");
        assert!(store.add_mod("a", "m", &src.join("game.sh")).is_err());
        assert!(store.app_dir("a").unwrap().exists(), "the refused remove deleted nothing");
        store.remove_app("b").expect("another name is free");
        drop(run1);
        assert!(store.remove_app("a").is_err(), "one run still holds it");
        drop(run2);
        store.remove_app("a").unwrap();

        // The other way round: while a change of the name is in progress, a run cannot start.
        store.add_app("a", &src, Some("game.sh"), AppKind::Linux).unwrap();
        let held = store.lock_change("a").unwrap();
        let e = store.lock_use("a").unwrap_err().to_string();
        assert!(e.contains("in progress"), "{e}");
        drop(held);
        store.lock_use("a").unwrap();
        assert!(store.lock_use("../x").is_err(), "a name that is not valid is refused");
        fs::remove_dir_all(&root).unwrap();
    }

    /// Windows layout: the use lock is the store's shared lock, the one `remove` needs exclusively.
    #[test]
    fn windows_the_use_lock_is_the_shared_store_lock() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let used = store.lock_use("a").unwrap();
        let e = store.remove_app("a").unwrap_err().to_string();
        assert!(e.contains("refused while"), "{e}");
        drop(used);
        store.remove_app("a").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn store_lock_refuses_add_and_remove_while_running() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.add_app("b", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let run_a = running(&store, "a-1234abcd", "a");
        // Running instances don't block each other.
        let run_b = running(&store, "b-1234abcd", "b");

        let e = store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap_err().to_string();
        assert!(e.contains("a-1234abcd") && e.contains("b-1234abcd") && e.contains("4242"), "{e}");
        assert!(store.remove_app("b").is_err());
        fs::write(root.join("mod.zip"), b"zip").unwrap();
        assert!(store.add_mod("a", "m", &root.join("mod.zip")).is_err());
        assert!(!store.title_map().unwrap().contains_key("c"));

        drop(run_a);
        assert!(store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).is_err(), "b still holds the lock");
        drop(run_b);
        store.remove_instance("a-1234abcd");
        store.remove_instance("b-1234abcd");
        store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.add_mod("a", "m", &root.join("mod.zip")).unwrap();
        store.remove_app("b").unwrap();

        // While an add holds the exclusive lock, a run is refused and a look says why it may see half of it.
        let excl = store.lock_exclusive().unwrap();
        assert!(store.lock_for_run().is_err());
        assert!(store.lock_for_look().unwrap().is_none());
        drop(excl);
        let run = store.lock_for_run().unwrap();
        let look = store.lock_for_look().unwrap().expect("a run does not change the store's layout");
        assert!(store.lock_exclusive().is_err());
        drop((run, look));
        // A look creates nothing: without a lock file nobody can be changing the store.
        let lock_file = store.lock_path().unwrap();
        fs::remove_file(&lock_file).unwrap();
        assert!(store.lock_for_look().unwrap().is_some());
        assert!(!lock_file.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    fn an_instance(id: &str, app: &str) -> InstanceRecord {
        InstanceRecord { id: id.into(), app: app.into(), backend: "windows".into(), supervisor_pid: 1, control: String::new(), started_ms: 1, supervisor_started: None }
    }

    /// An atomic write leaves `<id>.tmp-<pid>` if its writer dies between the write and the rename. That file holds a
    /// whole record, but it is not the record: a kill, a launch's stale-record check and the watchdog all ask "is this
    /// instance still recorded?", and a leftover must never answer yes.
    #[test]
    fn a_leftover_temp_file_is_not_an_instance_record() {
        let (_root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let rec = an_instance("a-1234abcd", "a");
        let canonical = store.write_instance(&rec).unwrap();
        let leftover = canonical.with_file_name("a-1234abcd.tmp-4242");
        fs::copy(&canonical, &leftover).unwrap();
        assert_eq!(store.list_instances().unwrap(), vec![rec.clone()], "a temp copy beside the record must not count twice");
        store.remove_instance_checked("a-1234abcd").unwrap();
        assert!(store.list_instances().unwrap().is_empty(), "the temp copy outlived the record and still answers");
        assert!(store.find_instance("a-1234abcd").is_err());
    }

    /// `zts add` / `zts mod` / `zts remove` are refused while the lock is held, but the lock is only held by a
    /// supervisor that lives. A title whose supervisor was killed keeps running until its watchdog (or `zts kill`) ends
    /// it, and its box rules were written without any title added meanwhile: while an instance is recorded, the layout
    /// does not change, whoever holds the lock.
    #[test]
    fn a_recorded_instance_blocks_a_layout_change_even_with_nobody_holding_the_lock() {
        let (_root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.add_app("b", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.write_instance(&an_instance("a-1234abcd", "a")).unwrap();
        // No `lock_for_run` is held: the supervisor of a-1234abcd is gone.
        let e = store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap_err().to_string();
        assert!(e.contains("a-1234abcd") && e.contains("zts kill"), "{e}");
        assert!(store.add_mod("b", "m", &src.join("Game.exe")).is_err(), "a mod changes the layout too");
        assert!(store.remove_app("b").is_err(), "so does removing another app");
        assert!(!store.list_apps().unwrap().contains(&"c".to_string()), "nothing was created");
        // Its record gone (killed), the change goes through.
        store.remove_instance_checked("a-1234abcd").unwrap();
        store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap();
    }

    /// A record the store cannot read is still a record: it blocks a layout change instead of being skipped.
    #[test]
    fn an_unreadable_instance_record_blocks_a_layout_change_too() {
        let (_root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        fs::create_dir_all(store.instances_dir()).unwrap();
        fs::write(store.instances_dir().join("x-1.json"), b"not json").unwrap();
        assert!(store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).is_err());
    }

    /// `zts kill <id>` finds its record through the readable ones, so a record it cannot parse is out of its reach:
    /// the refusal must not send the user to a command that answers "not found". It names the file instead.
    #[test]
    fn the_refusal_for_an_unreadable_record_names_the_file_and_not_zts_kill() {
        let (_root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        fs::create_dir_all(store.instances_dir()).unwrap();
        let bad = store.instances_dir().join("x-1.json");
        fs::write(&bad, b"not json").unwrap();
        let e = store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap_err().to_string();
        assert!(e.contains(&bad.display().to_string()), "the file is named: {e}");
        assert!(e.contains("by hand"), "the way out is said: {e}");
        assert!(!e.contains("zts kill <id>") && !e.contains("zts kill x-1"), "no pointer to a command that cannot find it: {e}");
        // After the file is gone the change goes through.
        fs::remove_file(&bad).unwrap();
        store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap();
    }

    /// A record the store can read is what `zts kill <id>` acts on: that is the way out, and no file is to be deleted.
    #[test]
    fn the_refusal_for_a_readable_record_points_to_zts_kill() {
        let (_root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.write_instance(&an_instance("a-1234abcd", "a")).unwrap();
        let e = store.add_app("c", &src, Some("Game.exe"), AppKind::Windows).unwrap_err().to_string();
        assert!(e.contains("a-1234abcd") && e.contains("zts kill"), "{e}");
        assert!(!e.contains("by hand"), "{e}");
    }

    #[test]
    fn title_lock_admits_one_launch_per_title() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.add_app("b", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let a = store.lock_title("a").unwrap();
        let e = store.lock_title("a").unwrap_err().to_string();
        assert!(e.contains("already starting or running"), "{e}");
        // Other titles are not blocked.
        let b = store.lock_title("b").unwrap();
        drop(a);
        let _a2 = store.lock_title("a").unwrap();
        drop(b);
        assert!(store.lock_title("nope").is_err(), "unknown title");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn on_the_linux_layout_one_title_runs_once_at_a_time() {
        // Runs of one Linux title share its home (canaries, persistence baselines, the Wine prefix): a second run
        // would re-plant and re-baseline under the first. The title lock is exclusive per name, as on Windows.
        let root = std::env::temp_dir().join(format!("zts-exec-lock-{}", crate::canary::random_token()));
        let store = Store::under(&root.join("zts"));
        let a = store.lock_title("a").unwrap();
        let e = store.lock_title("a").unwrap_err().to_string();
        assert!(e.contains("already starting or running"), "{e}");
        let b = store.lock_title("b").unwrap();
        drop(a);
        let _a2 = store.lock_title("a").unwrap();
        drop(b);
        // The use lock (shared) and the title lock are separate: a run holds both.
        let _use = store.lock_use("a").unwrap();
        assert!(store.lock_title("../x").is_err(), "a name is validated before it becomes a file name");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn title_ids() {
        assert!(is_title_id("0123456789abcdef"));
        assert!(!is_title_id("0123456789ABCDEF"));
        assert!(!is_title_id("0123456789abcde"));
        assert!(!is_title_id("mygame"));
        assert_ne!(new_title_id(), new_title_id());
        assert!(is_title_id(&new_title_id()));
    }

    #[test]
    fn the_chosen_program_is_kept_in_the_profile_and_can_be_taken_back() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("setup.exe"), b"MZ").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("setup.exe"), AppKind::Windows).unwrap();
        let program = "C:\\Program Files\\Game\\game.exe";
        store.set_program("demo", Some(program)).unwrap();
        let p = store.load_profile("demo").unwrap();
        assert_eq!((p.app.program.as_deref(), p.app.executable.as_str()), (Some(program), "setup.exe"));
        assert!(store.set_program("demo", Some("game.exe")).is_err());
        assert_eq!(store.load_profile("demo").unwrap().app.program.as_deref(), Some(program), "a refused choice changes nothing");
        store.set_program("demo", None).unwrap();
        assert_eq!(store.load_profile("demo").unwrap().app.program, None);
        fs::remove_dir_all(&root).unwrap();
    }
}
