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

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::alert::{create_private_dir, create_private_dir_with, AlertLog};
use crate::private::PrivateCreate;
use crate::error::{Result, ZtsError};
use crate::hash::sha256_file;
use crate::preflight::{Manifest, ManifestEntry, Verified};
use crate::programs;
use crate::profile::{validate_import_path, validate_name, validate_relative_path, AppKind, ModEntry, Profile};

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
    /// Hears how far an add is ([`Store::with_progress`]).
    progress: Option<Listener>,
}

/// What a long add is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Taking an archive apart; the sizes are percent.
    Unpacking,
    Copying,
    /// Reading every byte of the copy, for the hashes a launch compares.
    Checking,
}

/// Is told the step, the bytes that are done and how many there are in all.
#[derive(Clone)]
struct Listener(std::sync::Arc<dyn Fn(Step, u64, u64) + Send + Sync>);

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listener")
    }
}

/// How far one step of an add is.
struct Progress<'a> {
    listener: Option<&'a Listener>,
    step: Step,
    total: u64,
    done: std::sync::atomic::AtomicU64,
}

impl Progress<'_> {
    fn add(&self, bytes: u64) {
        let done = self.done.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed) + bytes;
        if let Some(Listener(tell)) = self.listener {
            // (A source that grows while it is copied is no more than whole.)
            tell(self.step, done.min(self.total), self.total);
        }
    }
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
/// Where archives are taken apart; it is there only while something is in it.
pub const WIN_UNPACKED: &str = "unpacked";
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

/// A program among the added files of a title ([`Store::added_program`]).
#[derive(Debug, Clone)]
pub struct AddedProgram {
    path: String,
    sha256: String,
}

impl AddedProgram {
    /// Makes it what `profile` starts. The arguments of the profile were given for the program before it.
    pub fn put_into(self, profile: &mut Profile) {
        profile.app.program = None;
        if profile.app.executable != self.path {
            (profile.app.executable, profile.app.sha256) = (self.path, self.sha256);
            profile.app.args.clear();
        }
        profile.app.once_is_enough();
    }

    pub fn path(&self) -> &str {
        &self.path
    }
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
        Ok(Store { layout: Layout::Split { data, state, runtime }, creator: None, progress: None })
    }

    /// Split layout with data, state and runtime under one directory.
    pub fn under(root: &Path) -> Store {
        Store { layout: Layout::Split { data: root.join("data"), state: root.join("state"), runtime: root.join("run") }, creator: None, progress: None }
    }

    /// Windows layout rooted at `root`. The caller (the Windows backend) is
    /// responsible for choosing and checking the root (ownership, volume, chain).
    pub fn windows(root: &Path) -> Store {
        Store { layout: Layout::Windows { root: root.to_path_buf() }, creator: None, progress: None }
    }

    /// This store with `tell` hearing how far an add is: the step, the bytes that are done, and how many there are.
    pub fn with_progress(mut self, tell: impl Fn(Step, u64, u64) + Send + Sync + 'static) -> Store {
        self.progress = Some(Listener(std::sync::Arc::new(tell)));
        self
    }

    fn progress(&self, step: Step, total: u64) -> Progress<'_> {
        Progress { listener: self.progress.as_ref(), step, total, done: Default::default() }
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

    pub(crate) fn pc(&self) -> Option<&dyn PrivateCreate> {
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

    /// The user's DXVK and VKD3D-Proton (see [`crate::dxvk`]).
    pub fn dxvk_dir(&self) -> PathBuf {
        match &self.layout {
            Layout::Split { data, .. } => data.join("dxvk"),
            Layout::Windows { root } => root.join("dxvk"),
        }
    }

    /// Where archives are taken apart before they are added.
    pub fn unpacked_dir(&self) -> PathBuf {
        match &self.layout {
            Layout::Split { data, .. } => data.join("unpacked"),
            Layout::Windows { root } => root.join(WIN_UNPACKED),
        }
    }

    pub fn tell(&self, step: Step, done: u64, total: u64) {
        if let Some(listener) = &self.progress {
            (listener.0)(step, done, total);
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
    /// Linux layout: where a title's changes to its own app folder are kept ([`crate::profile::AppChanges::Keep`]): its new
    /// and changed files are in `files` below it. (On Windows the title's Sandboxie box keeps them.)
    pub fn changes_dir(&self, name: &str) -> Result<PathBuf> {
        Ok(self.app_dir(name)?.join("changes"))
    }

    /// Gives the stored files of a title the write right that an older zts took from them: a file without it could not be
    /// changed in the title's own layer either. The contents stay as they are.
    pub fn unlock_files(&self, name: &str) -> Result<()> {
        set_read_only(&self.files_dir(name)?, false)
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

    /// Whether a title can be added now, asked before the long work that an archive is.
    pub fn may_add(&self) -> Result<()> {
        match self.layout {
            Layout::Split { .. } => Ok(()),
            _ => self.lock_exclusive().map(drop),
        }
    }

    /// Exclusive lock for a change of ONE title's presence in the store: `add`, `add-mod`, `remove`. On the
    /// Windows layout it is the store-wide exclusive lock (also refused while anything runs). On the Linux layout
    /// it is a lock on the title's name, so two changes of one name never overlap (a remove that has passed its
    /// checks cannot then delete what an add put under the same name in the meantime) while other names and
    /// running apps stay free. The lock file lives under the DATA folder, with what it protects: a runtime folder
    /// depends on the shell (`XDG_RUNTIME_DIR` set, unset or different), and two shells that see one data folder
    /// through two runtime folders would otherwise each hold "the" lock.
    pub(crate) fn lock_change(&self, name: &str) -> Result<StoreLock> {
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

    /// Runs `change`, which changes what is in the sandbox of `name`, while no run of it is going or can start.
    pub fn while_it_does_not_run<T>(&self, name: &str, change: impl FnOnce() -> Result<T>) -> Result<T> {
        let _use = self.lock_use(name)?;
        let _title = self.lock_title(name)?;
        self.no_run_recorded(name)?;
        change()
    }

    /// Refuses while a run of `name` is recorded, also one whose zts is gone.
    pub(crate) fn no_run_recorded(&self, name: &str) -> Result<()> {
        for id in self.recorded_instance_ids()? {
            // (A record that cannot be read may be one of this app.)
            if self.read_instance(&id).map_or(true, |r| r.is_some_and(|r| r.app == name)) {
                return Err(ZtsError::Usage(format!("{name} may still be running; end it first with `zts kill {id}`")));
            }
        }
        Ok(())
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
        Ok(self.title_state_dir(name)?.join(VERIFIED_FILE))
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
        self.add_app_parts(name, source, &[], executable, kind, silent)
    }

    /// [`Store::add_app_opts`] for a single file that needs some of its neighbours: `parts` are the names of files next
    /// to `source` that are copied with it (the archives of an installer that lies in a downloads folder).
    pub fn add_app_parts(&self, name: &str, source: &Path, parts: &[String], executable: Option<&str>, kind: AppKind, silent: bool) -> Result<Profile> {
        validate_name(name).map_err(|e| ZtsError::Usage(format!("app name: {e}")))?;
        let behind = behind_link(source)?;
        let source = behind.as_deref().unwrap_or(source);
        let src_meta = fs::symlink_metadata(source)
            .map_err(|e| ZtsError::io(format!("reading {}", source.display()), e))?;
        let exe_rel = match (src_meta.is_dir(), executable) {
            (true, Some(e)) => crate::programs::inside(e, kind),
            (true, None) => return Err(ZtsError::Usage("--exe <relative path> is required when adding a directory".into())),
            (false, Some(e)) => crate::programs::inside(e, kind),
            (false, None) => source
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ZtsError::Usage("source file name is not UTF-8".into()))?
                .to_string(),
        };
        // Judged before anything in the store is created or locked: the name is what the copy is joined with.
        // (Only Linux itself reads the name of a Linux app's program.)
        let judge = if cfg!(unix) && kind == AppKind::Linux { validate_relative_path } else { validate_import_path };
        judge(&exe_rel).map_err(|e| ZtsError::Validation(vec![format!("--exe: {e}")]))?;
        if !src_meta.is_dir() && exe_rel.contains('/') {
            return Err(ZtsError::Validation(vec![format!("--exe: {}: a single file is added under one file name, without folders", crate::quoted(exe_rel))]));
        }
        if src_meta.is_dir() && !parts.is_empty() {
            return Err(ZtsError::Usage("--with goes with a single file; a folder is added with everything in it".into()));
        }
        let mut names = vec![exe_rel.to_lowercase()];
        for part in parts {
            let refused = |why: String| ZtsError::Validation(vec![format!("--with: {}: {why}", crate::quoted(part))]);
            validate_import_path(part).map_err(refused)?;
            if part.contains('/') || names.contains(&part.to_lowercase()) {
                return Err(refused("must be the name of another file next to the added one, given once".into()));
            }
            let there = source.with_file_name(part);
            if !fs::symlink_metadata(&there).map_err(|e| ZtsError::io(format!("reading {}", there.display()), e))?.is_file() {
                return Err(refused("is not a regular file".into()));
            }
            names.push(part.to_lowercase());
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
        let unpacked = self.unpacked_place(source).filter(|_| src_meta.is_dir() && (cfg!(unix) || !has_links(source)));
        let mut moved = false;
        let result = (|| {
            create_private_dir_with(self.pc(), &meta_dir)?;
            if let Layout::Windows { .. } = &self.layout {
                // From here to the id below this is an add that can be cut off: `tidy` finds its files by this.
                atomic_write_with(self.pc(), &meta_dir.join(ADDING_MARKER), tid_of(&app_dir).as_bytes())?;
            }
            create_private_dir_with(self.pc(), &app_dir)?;
            let mut need = size_of(source)?;
            for part in parts {
                need += size_of(&source.with_file_name(part))?;
            }
            // What zts has just unpacked itself is moved. (It lies on the same drive; if not, it is copied.)
            if unpacked.is_some() {
                create_private_dir_with(self.pc(), files.parent().expect("lies in the app's folder"))?;
                moved = fs::rename(source, &files).is_ok();
            }
            if !moved && !crate::disk::copies_share_data(&app_dir) {
                room_for(need, crate::disk::free_space(&app_dir))?;
            }
            let copied = self.progress(Step::Copying, need);
            let mut made = HashMap::new();
            if moved {
                copied.add(need);
            } else if src_meta.is_dir() {
                #[cfg(unix)]
                let made_now = copy_tree(source, &files, &copied)?;
                #[cfg(not(unix))]
                let made_now = copy_tree_following(source, &files, &copied)?;
                made = made_now;
            } else if src_meta.is_file() {
                create_private_dir_with(self.pc(), &files)?;
                copy_file(source, &files.join(&exe_rel), &copied)?;
                for part in parts {
                    copy_file(&source.with_file_name(part), &files.join(part), &copied)?;
                }
            } else {
                return Err(ZtsError::Usage(format!("{} is not a regular file or directory", source.display())));
            }
            let exe = files.join(&exe_rel);
            if !fs::symlink_metadata(&exe).map(|m| m.is_file()).unwrap_or(false) {
                return Err(ZtsError::NotFound(format!("executable {} inside {}", crate::quoted(exe_rel), source.display())));
            }
            #[cfg(unix)]
            if kind == AppKind::Linux {
                make_programs_runnable(&files, &exe)?;
            }
            // A file from a disc (or an older copy of zts's) is read-only at its source. (A copy that zts writes itself is
            // not, and this look at every file costs seconds on Windows.)
            if cfg!(unix) {
                set_read_only(&files, false)?;
            }
            if let Some(label) = crate::disk::disc_label(source).filter(|_| kind == AppKind::Windows) {
                crate::disc::note_label(&files, &label).map_err(|e| ZtsError::io("noting what the disc is called", e))?;
            }
            // One read of every file: the entry point's hash is the one in the manifest, and the first check of the new
            // app knows what was read here.
            if need > WORTH_A_PAUSE {
                // Files that were written this moment would be read once more by that check.
                std::thread::sleep(crate::preflight::SETTLED + std::time::Duration::from_millis(200));
            }
            let checked = self.progress(Step::Checking, need);
            let (manifest, seen) = Manifest::generate_telling(&files, &made, &|bytes| checked.add(bytes))?;
            if kind == AppKind::Windows {
                starts_an_app(&exe_rel)?;
            }
            let sha = match manifest.files.get(&exe_rel) {
                Some(ManifestEntry::File { sha256, .. }) => sha256.clone(),
                _ => sha256_file(&exe).map_err(|e| ZtsError::io("hashing executable", e))?,
            };
            let mut profile = Profile::new(name, kind, &exe_rel, &sha);
            profile.policy.silent = silent;
            profile.validate()?;
            manifest.save_with(self.pc(), &meta_dir.join("manifest.json"))?;
            seen.save_with(self.pc(), &meta_dir.join(VERIFIED_FILE))?;
            atomic_write_with(self.pc(), &meta_dir.join("profile.toml"), profile.to_toml_string()?.as_bytes())?;
            create_private_dir_with(self.pc(), &home)?;
            create_private_dir_with(self.pc(), &mods)?;
            if let Layout::Windows { .. } = &self.layout {
                // The tid file is the commit point: a title without it does not exist.
                atomic_write_with(self.pc(), &meta_dir.join("tid"), tid_of(&app_dir).as_bytes())?;
                let _ = fs::remove_file(meta_dir.join(ADDING_MARKER));
            }
            Ok(profile)
        })();
        match result {
            Ok(p) => {
                if let Some((from, to)) = finalise {
                    fs::rename(&from, &to).map_err(|e| ZtsError::io("finalising app directory", e))?;
                }
                if let Some(place) = unpacked {
                    let _ = remove_title_tree(&place);
                    let _ = fs::remove_dir(self.unpacked_dir());
                }
                Ok(p)
            }
            Err(e) => {
                if moved {
                    // The next try needs them.
                    let _ = fs::rename(&files, source);
                }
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
        copy_file(file, &dest, &self.progress(Step::Copying, meta.len()))?;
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
        program.map_or(Ok(()), starts_an_app)?;
        self.change_profile(app, |p| p.app.start_program(program.map(str::to_string)))
    }

    /// The added files whose place in zts's store is too long for most Windows programs (260 characters and more), relative
    /// to the app folder. zts itself copies and checks them; a program that opens them by their whole path does not find
    /// them. None in the Linux layout.
    pub fn too_long_paths(&self, app: &str) -> Result<Vec<String>> {
        const LONGEST: usize = 259;
        if self.windows_root().is_none() {
            return Ok(Vec::new());
        }
        let before = self.files_dir(app)?.to_string_lossy().encode_utf16().count() + 1;
        let files = self.load_manifest(app)?.map(|m| m.files).unwrap_or_default();
        Ok(files.into_iter().filter(|(path, entry)| matches!(entry, ManifestEntry::File { .. }) && before + path.encode_utf16().count() > LONGEST).map(|(path, _)| path).collect())
    }

    /// The folders and archives among the added files that look like something to put over the app's own files (an update, a
    /// patch, a mod in the same download), relative to the app folder: what lies next to its program or further out. Next to
    /// a program that is no installer lie the app's own folders, too: of those the ones that hold a file which another place
    /// has as well.
    pub fn added_extras(&self, app: &str) -> Result<Vec<String>> {
        use std::collections::BTreeMap;
        const MOST: usize = 200;
        let exe = self.load_profile(app)?.app.executable;
        let manifest = self.load_manifest(app)?.ok_or_else(|| ZtsError::NotFound(format!("the manifest of {app:?}")))?;
        let to_program: Vec<&str> = exe.split('/').collect();
        let program = to_program[to_program.len() - 1];
        let mut everywhere: HashMap<String, usize> = HashMap::new();
        let mut found: BTreeMap<String, HashMap<String, usize>> = BTreeMap::new();
        for (path, _) in manifest.files.iter().filter(|(_, entry)| matches!(entry, ManifestEntry::File { .. })) {
            let names: Vec<&str> = path.split('/').collect();
            let name = names[names.len() - 1].to_lowercase();
            *everywhere.entry(name.clone()).or_default() += 1;
            let shared = names.iter().zip(&to_program).take_while(|(a, b)| a == b).count();
            let is_folder = shared + 1 < names.len();
            if shared < names.len() && (is_folder || (crate::archive::is_archive(names[shared]) && !programs::is_installer_part(program, names[shared]))) {
                *found.entry(names[..=shared].join("/")).or_default().entry(name).or_default() += 1;
            }
        }
        let installs = programs::is_installer_name(program);
        let offered = |(path, inside): (String, HashMap<String, usize>)| (installs || crate::archive::is_archive(&path) || inside.iter().any(|(name, n)| everywhere[name] > *n)).then_some(path);
        Ok(found.into_iter().filter_map(offered).take(MOST).collect())
    }

    /// The drivers for Windows itself among the added files of this title ([`crate::needs::drivers`]).
    pub fn added_drivers(&self, app: &str) -> Result<Vec<String>> {
        if self.load_profile(app)?.app.kind != AppKind::Windows {
            return Ok(Vec::new());
        }
        Ok(crate::needs::drivers(&self.files_dir(app)?, self.added_files(app)?.iter().map(String::as_str)))
    }

    /// The files that were added with the title, relative to its app folder, with `/`.
    pub(crate) fn added_files(&self, app: &str) -> Result<Vec<String>> {
        let manifest = self.load_manifest(app)?.ok_or_else(|| ZtsError::NotFound(format!("the manifest of {app:?}")))?;
        Ok(manifest.files.into_iter().filter(|(_, entry)| matches!(entry, ManifestEntry::File { .. })).map(|(path, _)| path).collect())
    }

    /// What the added files of this title hold that its system can start, relative to the app folder: the likeliest game
    /// first, what only comes with games (uninstallers, runtimes, crash reporters) last.
    pub fn added_programs(&self, app: &str) -> Result<Vec<String>> {
        let kind = self.load_profile(app)?.app.kind;
        let files = self.files_dir(app)?;
        let manifest = self.load_manifest(app)?.ok_or_else(|| ZtsError::NotFound(format!("the manifest of {app:?}")))?;
        let name_of = |path: &str| path.rsplit('/').next().unwrap_or_default().to_string();
        let mut found: Vec<String> = manifest
            .files
            .iter()
            .filter(|(path, entry)| {
                matches!(entry, ManifestEntry::File { .. })
                    && match kind {
                        AppKind::Windows => programs::windows_file(&name_of(path)).is_some(),
                        AppKind::Linux => programs::starts_on_linux(&files.join(path)),
                    }
            })
            // (`best_first` reads whole paths, as an app sees them.)
            .map(|(path, _)| match kind {
                AppKind::Windows => format!("C:\\{}", path.replace('/', "\\")),
                AppKind::Linux => format!("/{path}"),
            })
            .collect();
        found = programs::best_first(found, app);
        let mut found: Vec<String> = match kind {
            AppKind::Windows => found.iter().map(|p| p[3..].replace('\\', "/")).collect(),
            AppKind::Linux => found.iter().map(|p| p[1..].to_string()).collect(),
        };
        found.sort_by_key(|path| {
            let name = name_of(path);
            let game = match kind {
                AppKind::Windows => programs::is_program_name(&name) || programs::windows_file(&name) == Some(programs::WindowsFile::Script) || programs::is_installer_name(&name),
                AppKind::Linux => programs::is_linux_program_name(&name),
            };
            !game || path.split('/').any(programs::is_skipped_folder)
        });
        Ok(found)
    }

    /// The added files of a Windows title that hold entries for the registry ([`programs::is_registry_file`]).
    pub fn added_registry_files(&self, app: &str) -> Result<Vec<String>> {
        if self.load_profile(app)?.app.kind != AppKind::Windows {
            return Ok(Vec::new());
        }
        let mut files = self.added_files(app)?;
        files.retain(|path| programs::is_registry_file(path));
        Ok(files)
    }

    /// Makes another program of the added files the one that a run starts.
    pub fn set_added_program(&self, app: &str, program: &str) -> Result<Profile> {
        starts_an_app(program)?;
        let start = self.added_program(app, program)?;
        self.change_profile(app, |p| start.put_into(p))
    }

    /// Another program of the added files, for a run to start. Its hash comes from the manifest, so the check before each
    /// launch holds for it as it did for the first.
    pub fn added_program(&self, app: &str, program: &str) -> Result<AddedProgram> {
        let program = crate::programs::inside(program, self.load_profile(app)?.app.kind);
        if !self.added_programs(app)?.contains(&program) && !self.added_registry_files(app)?.contains(&program) {
            return Err(ZtsError::Usage(format!("{} is not a program in the added files of {app:?} (see `zts programs {app}`)", crate::quoted(program))));
        }
        match self.load_manifest(app)?.and_then(|m| m.files.get(&program).cloned()) {
            Some(ManifestEntry::File { sha256, .. }) => Ok(AddedProgram { path: program, sha256 }),
            _ => Err(ZtsError::NotFound(format!("{} in the manifest of {app:?}", crate::quoted(program)))),
        }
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
                remove_title_tree(&tomb).map_err(|e| {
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

    /// Takes away what an add left that was cut off (the computer went off, zts was ended): a copy that may fill the disk,
    /// and on Windows a folder that belongs to no title, which refuses every launch. An add that still runs is left
    /// alone: it holds the lock that is taken here. What may hold somebody's saves is left alone too. This is
    /// housekeeping: whatever fails is tried again the next time.
    pub fn tidy(&self) {
        self.tidy_old_unpacked();
        match &self.layout {
            Layout::Split { .. } => self.tidy_staging(),
            Layout::Windows { .. } => {
                if !self.look_for_cut_off_adds() {
                    return;
                }
                if let Ok(_lock) = self.lock_exclusive() {
                    self.tidy_titles();
                }
            }
        }
    }

    fn tidy_staging(&self) {
        for e in fs::read_dir(self.apps_root()).into_iter().flatten().flatten() {
            let folder = e.file_name().to_string_lossy().into_owned();
            let Some((name, _)) = folder.strip_prefix('.').and_then(|n| n.split_once(".staging-")) else { continue };
            if let Ok(_lock) = self.lock_change(name) {
                let _ = remove_title_tree(&e.path());
            }
        }
    }

    /// Whether there may be something for [`Store::tidy_titles`], without a lock and without writing.
    fn look_for_cut_off_adds(&self) -> bool {
        self.orphan_app_dirs().is_ok_and(|o| !o.is_empty()) || !self.folders_without_id().is_empty()
    }

    /// Windows layout: the title folders that hold no id.
    fn folders_without_id(&self) -> Vec<PathBuf> {
        let titles = self.titles_dir().and_then(|t| fs::read_dir(t).ok());
        titles.into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir() && !p.join("tid").exists()).collect()
    }

    /// Windows layout, with the store's exclusive lock held.
    fn tidy_titles(&self) {
        // Without a list of the titles nothing is known to belong to none.
        let Ok(known) = self.title_map() else { return };
        let apps = self.apps_root();
        for folder in self.folders_without_id() {
            let Ok(tid) = fs::read_to_string(folder.join(ADDING_MARKER)) else { continue };
            let theirs = known.values().any(|t| *t == tid);
            if is_title_id(&tid) && !theirs && remove_tree(&apps.join(&tid)).is_err() {
                continue;
            }
            let _ = remove_tree(&folder);
        }
        // An older zts left no mark. The home is made after everything was copied, so a folder without one (or with an
        // empty one) was never played.
        for tid in self.orphan_app_dirs().unwrap_or_default() {
            let played = fs::read_dir(apps.join(&tid).join("home")).is_ok_and(|mut home| home.next().is_some());
            if is_title_id(&tid) && !played {
                let _ = remove_tree(&apps.join(&tid));
            }
        }
        if self.orphan_app_dirs().is_ok_and(|o| o.iter().all(|t| !is_title_id(t))) {
            for folder in self.folders_without_id() {
                let only_from_an_add = fs::read_dir(&folder).is_ok_and(|mut d| d.all(|e| e.is_ok_and(|e| ["manifest.json", "profile.toml", VERIFIED_FILE].iter().any(|f| e.file_name() == *f))));
                if only_from_an_add {
                    let _ = remove_tree(&folder);
                }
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
                let _ = remove_title_tree(&e.path());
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

/// What copying `path` (a file, or a folder with everything below it) takes, in bytes.
fn size_of(path: &Path) -> Result<u64> {
    let what = |e| ZtsError::io(format!("reading {}", path.display()), e);
    let meta = fs::symlink_metadata(path).map_err(what)?;
    if !meta.is_dir() {
        return Ok(if meta.is_file() { meta.len() } else { 0 });
    }
    let mut sum = 0;
    for entry in fs::read_dir(path).map_err(what)? {
        // (What the folder says of its entries is enough here, and on Windows it opens no file.)
        let entry = entry.map_err(what)?;
        let meta = entry.metadata().map_err(what)?;
        sum += if meta.is_dir() { size_of(&entry.path())? } else if meta.is_file() { meta.len() } else { 0 };
    }
    Ok(sum)
}

/// Refuses an app of `need` bytes for a drive with `free` bytes: what is left must still hold saves and settings.
pub(crate) fn room_for(need: u64, free: Option<u64>) -> Result<()> {
    const LEFT_OVER: u64 = 200_000_000;
    match free {
        Some(free) if need.saturating_add(LEFT_OVER) > free => {
            let full = io::Error::from_raw_os_error(if cfg!(windows) { 112 } else { 28 });
            Err(ZtsError::io(format!("zts's copy of this app needs {}, and {} are free on its drive", crate::disk::readable_size(need), crate::disk::readable_size(free)), full))
        }
        _ => Ok(()),
    }
}

/// Copy one file to a NEW name: the destination is created exclusively (`create_new`), so whatever is already at
/// `dst` (a file, or a link to somewhere else) refuses the copy instead of being written through. The source's
/// permission bits are kept on unix (a Linux program stays executable).
fn copy_file(src: &Path, dst: &Path, copied: &Progress<'_>) -> Result<()> {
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
    copy_bytes(&mut from, &mut to, copied).map_err(what)?;
    keep_date(&from, &to);
    to.sync_all().map_err(what)
}

/// Gives the copy `to` the date of the last change of `from`: some games load their files in that order. One to come, or
/// from before 1970, is left out (a check would read such a file each time), and so is one that the drive refuses.
pub(crate) fn keep_date(from: &fs::File, to: &fs::File) {
    if let Some(date) = from.metadata().and_then(|m| m.modified()).ok().filter(|d| (std::time::UNIX_EPOCH..std::time::SystemTime::now()).contains(d)) {
        let _ = to.set_modified(date);
    }
}

/// [`copy_file`] that hashes what it writes, so that nothing has to read the copy: Windows' virus scanner looks at a new
/// file each time it is opened. The mark of a download, which keeps .NET from loading a library, stays behind.
#[cfg_attr(unix, allow(dead_code))]
fn copy_hashing(src: &Path, dst: &Path, copied: &Progress<'_>) -> Result<String> {
    struct Tee<'a>(&'a fs::File, &'a fs::File);
    impl io::Read for Tee<'_> {
        fn read(&mut self, piece: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(piece)?;
            io::Write::write_all(&mut self.1, &piece[..n])?;
            Ok(n)
        }
    }
    let what = |e| ZtsError::io(format!("copying {} to {}", src.display(), dst.display()), e);
    let from = fs::File::open(src).map_err(what)?;
    let to = fs::File::create_new(dst).map_err(what)?;
    let hash = crate::hash::sha256_telling(Tee(&from, &to), &|bytes| copied.add(bytes)).map_err(what)?;
    keep_date(&from, &to);
    if to.metadata().map_err(what)?.len() > COPIED_AT_ONCE {
        to.sync_all().map_err(what)?;
    }
    Ok(hash)
}

/// Copies what is left of `from`, a piece at a time.
fn copy_bytes(from: &mut fs::File, to: &mut fs::File, copied: &Progress<'_>) -> io::Result<()> {
    // On Unix the kernel copies (or shares) each piece; elsewhere a big buffer keeps a big file quick.
    #[cfg(unix)]
    const PIECE: u64 = 64 << 20;
    #[cfg(not(unix))]
    const PIECE: u64 = 8 << 20;
    #[cfg(unix)]
    let mut to = to;
    #[cfg(not(unix))]
    let mut to = io::BufWriter::with_capacity(1 << 20, to);
    loop {
        let n = io::copy(&mut io::Read::take(&mut *from, PIECE), &mut to)?;
        if n == 0 {
            #[cfg(not(unix))]
            io::Write::flush(&mut to)?;
            return Ok(());
        }
        copied.add(n);
    }
}

/// Files up to this size are copied by the system in one step; a larger one would look as if nothing happened.
const COPIED_AT_ONCE: u64 = 64 << 20;

/// One file of a folder: a small one as the system copies files, a big one so that it can be told how far it is. Answers
/// its hash if that was at hand.
fn copy_plain(src: &Path, dst: &Path, big: bool, copied: &Progress<'_>) -> Result<Option<String>> {
    if cfg!(windows) {
        return copy_hashing(src, dst, copied).map(Some);
    }
    if big {
        return copy_file(src, dst, copied).map(|()| None);
    }
    let what = |e| ZtsError::io(format!("copying {}", src.display()), e);
    copied.add(fs::copy(src, dst).map_err(what)?);
    // (The owner may change the dates of a file that is open for reading only, as one from a disc is.)
    if let (Ok(from), Ok(to)) = (fs::File::open(src), fs::File::open(dst)) {
        keep_date(&from, &to);
    }
    Ok(None)
}

/// Files to copy: from where, to where.
type Copies = Vec<(PathBuf, PathBuf)>;

/// Copies `files`, a few at a time but only one big one (a hard disk would only move back and forth between two), and
/// answers the hashes that were at hand.
fn copy_all(files: &Copies, copied: &Progress<'_>) -> Result<HashMap<PathBuf, String>> {
    let one_big = std::sync::Mutex::new(());
    let made = crate::preflight::each(files, |(src, dst)| {
        let size = fs::symlink_metadata(src).map_err(|e| ZtsError::io(format!("copying {}", src.display()), e))?.len();
        let _turn = (size > COPIED_AT_ONCE).then(|| one_big.lock().expect("no worker panics"));
        copy_plain(src, dst, size > COPIED_AT_ONCE, copied)
    })?;
    Ok(files.iter().zip(made).filter_map(|((_, dst), hash)| Some((dst.clone(), hash?))).collect())
}

/// Copy a directory tree; special files are refused. A link stays the link it is. (On Windows links are followed, see
/// [`copy_tree_following`].)
#[cfg(unix)]
fn copy_tree(src: &Path, dst: &Path, copied: &Progress<'_>) -> Result<HashMap<PathBuf, String>> {
    let mut files = Vec::new();
    copy_folders(src, dst, &mut files, None)?;
    copy_all(&files, copied)
}

/// Whether there is a link anywhere in `dir` (or something that cannot be read).
fn has_links(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |all| all.into_iter().any(|e| e.and_then(|e| Ok((e.file_type()?, e.path()))).map_or(true, |(t, path)| t.is_symlink() || (t.is_dir() && has_links(&path)))))
}

/// Where `path` leads when it is a link itself (a symbolic link, or a junction of Windows); `None` when it is not one.
/// For a path the user chose: many keep their games on another drive and a link where they were.
pub fn behind_link(path: &Path) -> Result<Option<PathBuf>> {
    let reading = |p: &Path| fs::symlink_metadata(p).map_err(|e| ZtsError::io(format!("reading {}", p.display()), e));
    if !reading(path)?.is_symlink() {
        return Ok(None);
    }
    let link_to = |to: &Path, why: &str| format!("{} is a link to {}, {why}", path.display(), to.display());
    let mut at = path.to_path_buf();
    for _ in 0..16 {
        let to = fs::read_link(&at).map_err(|e| ZtsError::io(format!("reading {}", at.display()), e))?;
        // (Looking at a network path is already a request to that computer.)
        let to = if cfg!(windows) { on_a_drive(&to).ok_or_else(|| ZtsError::Unsupported(link_to(&to, "which is not on a drive of this PC. Add the app from there itself")))? } else { to };
        at = at.parent().map(|folder| folder.join(&to)).unwrap_or(to);
        match fs::symlink_metadata(&at) {
            Ok(meta) if meta.is_symlink() => {}
            Ok(_) => return Ok(Some(at)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ZtsError::NotFound(link_to(&at, "which is not there. If it is on another drive, connect that first")));
            }
            Err(e) => return Err(ZtsError::io(format!("reading {}", at.display()), e)),
        }
    }
    Err(ZtsError::Unsupported(link_to(&at, "and that to another link, without an end")))
}

/// The target of a Windows link without the prefix `\\\\?\\`; `None` for one on another computer or a device.
fn on_a_drive(target: &Path) -> Option<PathBuf> {
    let text = target.to_str()?;
    let text = text.strip_prefix(r"\\?\").filter(|rest| rest.as_bytes().get(1) == Some(&b':')).unwrap_or(text);
    (!text.starts_with(r"\\")).then(|| PathBuf::from(text))
}

/// [`copy_tree`] that puts what a link points to in its place. Only administrators make symbolic links on Windows, and
/// the box would not follow a junction to where the files were. A link out of the folder is refused: it could pull
/// anything of the user's into the sandbox.
#[cfg_attr(unix, allow(dead_code))]
fn copy_tree_following(src: &Path, dst: &Path, copied: &Progress<'_>) -> Result<HashMap<PathBuf, String>> {
    let mut files = Vec::new();
    copy_folders(src, dst, &mut files, Some(&mut Links { root: src, left: Vec::new() }))?;
    copy_all(&files, copied)
}

/// What following links needs to know.
struct Links<'a> {
    /// The added folder.
    root: &'a Path,
    /// The folders that hold the links which led to where the copy is now, so that it never comes back to one of them.
    left: Vec<PathBuf>,
}

/// Makes the folders and the links of the copy, and puts the files in `files`.
fn copy_folders(src: &Path, dst: &Path, files: &mut Copies, mut links: Option<&mut Links<'_>>) -> Result<()> {
    create_private_dir(dst)?;
    let rd = fs::read_dir(src).map_err(|e| ZtsError::io(format!("reading {}", src.display()), e))?;
    for entry in rd {
        let entry = entry.map_err(|e| ZtsError::io("reading dir entry", e))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| ZtsError::io("stat", e))?;
        if ft.is_symlink() {
            match links.as_deref_mut() {
                Some(links) => copy_link(&from, &to, files, links)?,
                None => copy_as_link(&from, &to)?,
            }
        } else if ft.is_dir() {
            copy_folders(&from, &to, files, links.as_deref_mut())?;
        } else if ft.is_file() {
            files.push((from, to));
        } else {
            return Err(ZtsError::Usage(format!("refusing special file {}", from.display())));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn copy_as_link(from: &Path, to: &Path) -> Result<()> {
    let target = fs::read_link(from).map_err(|e| ZtsError::io("readlink", e))?;
    std::os::unix::fs::symlink(&target, to).map_err(|e| ZtsError::io("creating symlink", e))
}

#[cfg(not(unix))]
fn copy_as_link(from: &Path, _: &Path) -> Result<()> {
    Err(ZtsError::Unsupported(format!("{} is a link", from.display())))
}

/// What the link `from` points to, copied to `to`.
fn copy_link(from: &Path, to: &Path, files: &mut Copies, links: &mut Links<'_>) -> Result<()> {
    let what = |e| ZtsError::io(format!("following the link {}", from.display()), e);
    let refused = |why: &str| {
        let target = fs::read_link(from).map(|t| t.display().to_string()).unwrap_or_default();
        ZtsError::Usage(format!("{} is a link to {target}, which {why}. Put the real file or folder in its place, or delete the link, and add the app again", from.display()))
    };
    let real = match fs::canonicalize(from) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(refused("does not exist")),
        real => real.map_err(what)?,
    };
    if !real.starts_with(fs::canonicalize(links.root).map_err(what)?) {
        return Err(refused("is outside the added folder"));
    }
    let here = fs::canonicalize(from.parent().unwrap_or(links.root)).map_err(what)?;
    if links.left.iter().chain([&here]).any(|folder| folder.starts_with(&real)) {
        return Err(refused("is a folder it is in"));
    }
    if !real.is_dir() {
        files.push((real, to.to_path_buf()));
        return Ok(());
    }
    links.left.push(here);
    let done = copy_folders(&real, to, files, Some(links));
    links.left.pop();
    done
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
    set_read_only(path, true)
}

/// Take the write right from every regular file at or below `path`, or give it (to the owner) where it is missing.
fn set_read_only(path: &Path, on: bool) -> Result<()> {
    let what = |e| ZtsError::io(format!("changing the rights of {}", path.display()), e);
    let meta = fs::symlink_metadata(path).map_err(what)?;
    if meta.is_dir() {
        for e in fs::read_dir(path).map_err(what)? {
            set_read_only(&e.map_err(what)?.path(), on)?;
        }
    } else if meta.is_file() {
        let mut perm = meta.permissions();
        #[cfg(unix)]
        let locked = std::os::unix::fs::PermissionsExt::mode(&perm) & 0o200 == 0;
        #[cfg(not(unix))]
        let locked = perm.readonly();
        if locked == on {
            return Ok(());
        }
        #[cfg(unix)]
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, if on { meta_mode(&meta) & !0o222 } else { meta_mode(&meta) | 0o200 });
        #[cfg(not(unix))]
        perm.set_readonly(on);
        fs::set_permissions(path, perm).map_err(what)?;
    }
    Ok(())
}

#[cfg(unix)]
fn meta_mode(meta: &fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777
}

/// Delete a folder and everything in it. A folder that is already gone is not a failure: a retried remove must
/// not stop on the step an earlier attempt completed.
fn remove_tree(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other.map_err(|e| ZtsError::io(format!("removing {}", path.display()), e)),
    }
}

/// [`remove_tree`] for a Linux title: a sandboxed app can take its owner's rights from a folder it made, and overlayfs does
/// that to its work folder. They go back first.
pub(crate) fn remove_title_tree(path: &Path) -> Result<()> {
    #[cfg(unix)]
    open_folders(path);
    remove_tree(path)
}

/// Give the owner all rights to `dir` and every folder below it. Links are not followed; what fails shows in the delete.
#[cfg(unix)]
fn open_folders(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        open_folders(&e.path());
    }
}

/// Reading an app of this size takes longer than letting its files settle.
const WORTH_A_PAUSE: u64 = 4_000_000_000;

/// Refuses what can be handed to Windows once, but is nothing that Play could start.
fn starts_an_app(program: &str) -> Result<()> {
    if programs::is_registry_file(program) {
        return Err(ZtsError::Usage(format!("{} holds entries for the registry and is no program: import it with `zts run <app> --once <file>`", crate::quoted(program))));
    }
    Ok(())
}

/// The id of a Windows title from its folder under `apps\`.
fn tid_of(app_dir: &Path) -> &str {
    app_dir.file_name().and_then(|n| n.to_str()).expect("tid dir name")
}

/// What the last passed check of a title's files saw ([`Verified`]).
const VERIFIED_FILE: &str = "verified.json";

/// In a Windows title's folder while `zts add` is still copying: the id its files are under.
const ADDING_MARKER: &str = "adding";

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
        // alternate data stream and `CON` is a device. The same rules hold for a Windows app on every OS, before any
        // file is made.
        let root = std::env::temp_dir().join(format!("zts-store-winrel-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("game.sh"), b"x").unwrap();
        let store = Store::under(&root.join("zts"));
        for bad in ["C:game.exe", "c:sub/game.exe", "game.exe:evil", "sub/x:y/game.exe", "CON", "data/nul.txt", "Game.exe.", "Game.exe ", "a<b.exe", "a|b", "a\"b"] {
            for kind in if cfg!(windows) { vec![AppKind::Windows, AppKind::Linux] } else { vec![AppKind::Windows] } {
                let r = store.add_app("t", &src, Some(bad), kind);
                assert!(matches!(r, Err(ZtsError::Validation(_))), "{bad:?}: {r:?}");
            }
        }
        assert!(!root.join("zts").exists(), "a refused add touches nothing in the store");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A game's program is often called like the game, and Linux has no rules of Windows for that.
    #[cfg(unix)]
    #[test]
    fn a_linux_program_may_have_any_name_linux_allows() {
        let root = std::env::temp_dir().join(format!("zts-store-names-{}", random_token()));
        let src = root.join("src");
        let store = Store::under(&root.join("zts"));
        for (n, exe) in ["Space Game: Part 2.x86_64", "Act 1: \"Home\"/play <now>.sh", "aux", "Wait."].into_iter().enumerate() {
            fs::create_dir_all(src.join(exe).parent().unwrap()).unwrap();
            fs::write(src.join(exe), b"#!/bin/sh\n").unwrap();
            let name = format!("g{n}");
            store.add_app(&name, &src, Some(exe), AppKind::Linux).unwrap();
            assert_eq!(store.load_profile(&name).unwrap().app.executable, exe);
            store.add_app(&format!("f{n}"), &src.join(exe), None, AppKind::Linux).unwrap();
        }
        assert!(store.add_app("out", &src, Some("../src/aux"), AppKind::Linux).is_err());
        assert!(store.add_app("abs", &src, Some("/bin/sh"), AppKind::Linux).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    /// The sandbox decides what an app may change, not the mode of the stored copy: a file without the write right could not
    /// be changed in the app's own layer either. A store of an older zts holds files without it.
    #[test]
    fn the_stored_files_can_be_changed_in_the_apps_own_layer() {
        let root = std::env::temp_dir().join(format!("zts-store-writable-{}", random_token()));
        let src = root.join("game");
        fs::create_dir_all(src.join("data")).unwrap();
        for f in ["game.sh", "data/settings.ini"] {
            fs::write(src.join(f), b"#!/bin/sh\n").unwrap();
            let mut perm = fs::metadata(src.join(f)).unwrap().permissions();
            perm.set_readonly(true);
            fs::set_permissions(src.join(f), perm).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("g", &src, Some("game.sh"), AppKind::Linux).unwrap();
        let files = store.files_dir("g").unwrap();
        let locked = |f: &str| fs::metadata(files.join(f)).unwrap().permissions().readonly();
        assert!(!locked("game.sh") && !locked("data/settings.ini"), "a file from a disc is read-only at its source");

        make_read_only(&files).unwrap();
        assert!(locked("data/settings.ini"));
        store.unlock_files("g").unwrap();
        assert!(!locked("game.sh") && !locked("data/settings.ini"));
        store.remove_app("g").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// An app can take its own rights away from a folder it made (the file system of its layer does that too).
    #[cfg(unix)]
    #[test]
    fn remove_deletes_folders_that_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("zts-store-unreadable-{}", random_token()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("g", &root.join("game.sh"), None, AppKind::Linux).unwrap();
        let changes = store.changes_dir("g").unwrap();
        fs::create_dir_all(changes.join("work/work/deep")).unwrap();
        fs::write(changes.join("work/work/deep/f"), b"x").unwrap();
        for d in ["work/work/deep", "work/work"] {
            fs::set_permissions(changes.join(d), fs::Permissions::from_mode(0o0)).unwrap();
        }
        store.remove_app("g").unwrap();
        assert!(!changes.exists());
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
        // (The last two would be plain names on Linux, for a Linux app.)
        for (bad, kind) in [("sub/game.sh", AppKind::Linux), ("sub/game.exe", AppKind::Windows), ("C:game.exe", AppKind::Windows), ("game.exe:s", AppKind::Windows)] {
            let r = store.add_app("t", &exe, Some(bad), kind);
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

    /// An installer from a folder that holds other things too: only its own data files come along, next to it. Without
    /// them it starts and then fails to unpack.
    #[test]
    fn an_installer_is_added_with_its_data_files_and_nothing_else() {
        let root = std::env::temp_dir().join(format!("zts-store-parts-{}", random_token()));
        fs::create_dir_all(root.join("folder.bin")).unwrap();
        for (f, body) in [("setup.exe", "MZ"), ("fg-01.bin", "one"), ("fg-02.bin", "two"), ("private notes.txt", "mine")] {
            fs::write(root.join(f), body).unwrap();
        }
        let exe = root.join("setup.exe");
        let store = Store::under(&root.join("zts"));
        let add = |name: &str, parts: &[&str]| store.add_app_parts(name, &exe, &parts.iter().map(|p| p.to_string()).collect::<Vec<_>>(), None, AppKind::Windows, false);

        add("game", &["fg-01.bin", "fg-02.bin"]).unwrap();
        let files = store.files_dir("game").unwrap();
        let mut copied: Vec<String> = fs::read_dir(&files).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        copied.sort();
        assert_eq!(copied, ["fg-01.bin", "fg-02.bin", "setup.exe"]);
        assert_eq!(fs::read(files.join("fg-02.bin")).unwrap(), b"two");
        assert_eq!(store.load_profile("game").unwrap().app.executable, "setup.exe");
        assert_eq!(store.load_manifest("game").unwrap().unwrap().files.len(), 3, "the data files are checked before each launch too");

        // Only plain files that lie next to it, named once.
        for bad in [&["../secret"][..], &["sub/a.bin"], &["missing.bin"], &["folder.bin"], &["SETUP.EXE"], &["fg-01.bin", "FG-01.bin"], &[""]] {
            assert!(add("bad", bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", root.join("fg-03.bin")).unwrap();
            assert!(add("bad", &["fg-03.bin"]).is_err(), "a link");
        }
        let parts = ["fg-01.bin".to_string()];
        assert!(store.add_app_parts("bad", &root, &parts, Some("setup.exe"), AppKind::Windows, false).is_err(), "a folder brings its own files");
        assert_eq!(store.list_apps().unwrap(), ["game"], "a refused add leaves nothing behind");
        store.remove_app("game").unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    /// Windows writes paths with `\\`, and its shells complete a typed one to `.\\bin\\Game.exe`.
    #[test]
    fn a_program_is_named_the_way_windows_writes_paths() {
        let dir = std::env::temp_dir().join(format!("zts-inside-{}", random_token()));
        let src = dir.join("src");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::write(src.join("bin/Game.exe"), b"MZ").unwrap();
        fs::write(src.join("bin/Other.exe"), b"MZ").unwrap();
        fs::write(src.join("run"), b"\x7fELF").unwrap();
        for store in [Store::under(&dir.join("split")), Store::windows(&dir.join("win"))] {
            let profile = store.add_app("demo", &src, Some(".\\bin\\Game.exe"), AppKind::Windows).unwrap();
            assert_eq!(profile.app.executable, "bin/Game.exe");
            assert_eq!(store.set_added_program("demo", "bin\\Other.exe").unwrap().app.executable, "bin/Other.exe");
            for bad in ["..\\src\\run", "\\bin\\Game.exe", "bin\\\\Game.exe", ".\\"] {
                assert!(store.add_app("bad", &src, Some(bad), AppKind::Windows).is_err(), "{bad}");
            }
        }
        let store = Store::under(&dir.join("split"));
        assert_eq!(store.add_app("lin", &src, Some("./run"), AppKind::Linux).unwrap().app.executable, "run");
        assert!(store.add_app("lin2", &src, Some("bin\\Game.exe"), AppKind::Linux).is_err(), "a letter like any other there");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A game of 100 GB is not copied for ten minutes to say then that the drive is full.
    #[test]
    fn an_app_that_does_not_fit_is_refused_before_anything_is_copied() {
        let full = |need, free| room_for(need, free).err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(full(5_000_000_000, Some(9_000_000_000)), "");
        assert_eq!(full(5_000_000_000, None), "", "a drive that does not say how much room it has is tried");
        let e = full(45_200_000_000, Some(12_000_000_000));
        assert!(e.contains("45.2 GB") && e.contains("12.0 GB"), "{e}");
        assert!(e.contains(if cfg!(windows) { "(os error 112)" } else { "(os error 28)" }), "the launcher knows a full disk by it: {e}");
        // A drive with no room to spare is no good either: the app still writes its saves.
        assert!(!full(5_000_000_000, Some(5_000_000_001)).is_empty());

        let src = std::env::temp_dir().join(format!("zts-store-size-{}", random_token()));
        fs::create_dir_all(src.join("data/deep")).unwrap();
        fs::write(src.join("Game.exe"), vec![0; 1000]).unwrap();
        fs::write(src.join("data/deep/a.pak"), vec![0; 2345]).unwrap();
        assert_eq!(size_of(&src).unwrap(), 3345);
        assert_eq!(size_of(&src.join("Game.exe")).unwrap(), 1000);
        let _ = fs::remove_dir_all(&src);
    }

    /// Bethesda's games load their add-ons in the order of the files' dates.
    #[test]
    fn a_copied_file_keeps_the_date_it_was_last_changed() {
        let root = std::env::temp_dir().join(format!("zts-store-dates-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("Data")).unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_300_000_000);
        for file in ["game.sh", "Data/Master.esm"] {
            fs::write(src.join(file), b"#!/bin/sh\n").unwrap();
            fs::File::options().write(true).open(src.join(file)).unwrap().set_modified(old).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("folder", &src, Some("game.sh"), AppKind::Linux).unwrap();
        store.add_app("file", &src.join("game.sh"), None, AppKind::Linux).unwrap();
        for (app, file) in [("folder", "game.sh"), ("folder", "Data/Master.esm"), ("file", "game.sh")] {
            let copy = store.files_dir(app).unwrap().join(file);
            assert_eq!(fs::metadata(&copy).unwrap().modified().unwrap(), old, "{app}: {file}");
        }
        // A date to come would make every later check read the file again.
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(900_000);
        fs::File::options().write(true).open(src.join("game.sh")).unwrap().set_modified(later).unwrap();
        store.add_app("later", &src, Some("game.sh"), AppKind::Linux).unwrap();
        assert!(fs::metadata(store.files_dir("later").unwrap().join("game.sh")).unwrap().modified().unwrap() < later);
        let _ = fs::remove_dir_all(&root);
    }

    /// Windows' virus scanner looks at a new file each time it is opened: a folder of 30,000 files took three minutes.
    #[test]
    fn a_copy_that_was_hashed_as_it_was_made_is_not_read_again() {
        let root = std::env::temp_dir().join(format!("zts-store-hashed-{}", random_token()));
        fs::create_dir_all(root.join("app")).unwrap();
        let big: Vec<u8> = (0..3_000_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
        fs::write(root.join("big"), &big).unwrap();
        fs::write(root.join("empty"), b"").unwrap();
        let progress = Progress { listener: None, step: Step::Copying, total: 0, done: 0.into() };
        let mut made = std::collections::HashMap::new();
        for file in ["big", "empty"] {
            let to = root.join("app").join(file);
            let hash = copy_hashing(&root.join(file), &to, &progress).unwrap();
            assert_eq!(hash, sha256_file(&to).unwrap());
            assert!(copy_hashing(&root.join(file), &to, &progress).is_err(), "never over something that is there");
            made.insert(to, hash);
        }
        assert_eq!(fs::read(root.join("app/big")).unwrap(), big);
        assert_eq!(progress.done.into_inner(), 3_000_000);
        let read = std::sync::atomic::AtomicU64::new(0);
        let count = |n| {
            read.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        };
        let (with, _) = Manifest::generate_telling(&root.join("app"), &made, &count).unwrap();
        assert_eq!(read.load(std::sync::atomic::Ordering::Relaxed), 3_000_000, "the listener still hears of every byte");
        assert_eq!(with, Manifest::generate(&root.join("app")).unwrap());
        // (Shown by a hash that is not the file's.)
        made.insert(root.join("app/big"), "known".into());
        let (with, _) = Manifest::generate_telling(&root.join("app"), &made, &count).unwrap();
        assert!(matches!(&with.files["big"], ManifestEntry::File { sha256, .. } if sha256 == "known"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_copied_file_never_goes_through_something_already_at_its_destination() {
        let root = std::env::temp_dir().join(format!("zts-store-copynew-{}", random_token()));
        fs::create_dir_all(root.join("dest")).unwrap();
        fs::write(root.join("src.bin"), b"new").unwrap();
        fs::write(root.join("outside"), b"keep").unwrap();
        let link = |to: &Path, at: &Path| {
            #[cfg(unix)]
            std::os::unix::fs::symlink(to, at).unwrap();
            #[cfg(windows)] // a symbolic link needs rights that a normal account does not have
            fs::hard_link(to, at).unwrap();
        };
        link(&root.join("outside"), &root.join("dest").join("game.bin"));
        assert!(copy_file(&root.join("src.bin"), &root.join("dest").join("game.bin"), &Store::under(&root).progress(Step::Copying, 0)).is_err());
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

    /// The computer went off (or zts was ended) in the middle of `zts add`: what it had copied is taken away, on Linux by
    /// whoever gets the lock that the add held, so one that still runs is left alone.
    #[test]
    #[cfg(unix)]
    fn what_a_cut_off_add_left_is_taken_away_and_a_running_one_is_not() {
        let (root, src, _) = win_store();
        fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("linux"));
        store.add_app("kept", &src, Some("game.sh"), AppKind::Linux).unwrap();
        let apps = store.apps_root();
        for half in [".demo.staging-1", ".busy.staging-2", ".not a name.staging-3"] {
            fs::create_dir_all(apps.join(half).join("files")).unwrap();
            fs::write(apps.join(half).join("files/data.pak"), b"half").unwrap();
        }
        let busy = store.lock_change("busy").unwrap();
        store.tidy();
        assert!(!apps.join(".demo.staging-1").exists());
        assert!(apps.join(".busy.staging-2").exists() && apps.join(".not a name.staging-3").exists());
        drop(busy);
        store.tidy();
        assert!(!apps.join(".busy.staging-2").exists());
        assert_eq!(store.list_apps().unwrap(), ["kept"]);
        assert!(store.files_dir("kept").unwrap().join("game.sh").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// On Windows a cut-off add used to refuse every launch (an app folder that belongs to no title) and its own name.
    #[test]
    fn a_cut_off_add_blocks_neither_its_name_nor_the_other_titles() {
        let (root, src, store) = win_store();
        store.add_app("kept", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let (apps, titles) = (store.apps_root(), store.titles_dir().unwrap());
        let half = apps.join("0123456789abcdef");
        let cut_off = |marked: bool| {
            fs::create_dir_all(half.join("app/files")).unwrap();
            fs::write(half.join("app/files/data.pak"), b"half").unwrap();
            fs::create_dir_all(titles.join("demo")).unwrap();
            fs::write(titles.join("demo/manifest.json"), b"{}").unwrap();
            if marked {
                fs::write(titles.join("demo/adding"), b"0123456789abcdef").unwrap();
            }
        };
        cut_off(true);
        let run = store.lock_for_run().unwrap();
        store.tidy();
        assert!(half.exists(), "not while the store is in use");
        drop(run);
        store.tidy();
        assert!(!half.exists() && !titles.join("demo").exists());

        // zts 0.1.2 left no mark: a folder without saves that belongs to no title is an unfinished copy.
        cut_off(false);
        store.tidy();
        assert!(!half.exists() && !titles.join("demo").exists());

        // Somebody's saves, a title that lost its id, and something that is not zts's are left for the user to judge.
        let saves = apps.join("fedcba9876543210");
        fs::create_dir_all(saves.join("home")).unwrap();
        fs::write(saves.join("home/save"), b"level 9").unwrap();
        fs::create_dir_all(apps.join("notes")).unwrap();
        cut_off(false);
        store.tidy();
        assert!(!half.exists() && titles.join("demo").exists());
        assert!(saves.join("home/save").exists() && apps.join("notes").exists() && store.app_dir("kept").unwrap().exists());
        // A mark cannot name a folder that is a title's.
        fs::write(titles.join("demo/adding"), store.title_id("kept").unwrap()).unwrap();
        store.tidy();
        assert!(store.app_dir("kept").unwrap().exists() && !titles.join("demo").exists());
        store.add_app("demo", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert_eq!(store.list_apps().unwrap(), ["demo", "kept"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A game of 80 GB is copied for minutes: how far it is can be shown.
    #[test]
    fn an_add_tells_how_far_it_is() {
        let (root, src, store) = win_store();
        fs::write(src.join("data.pak"), vec![7u8; 5_000_000]).unwrap();
        let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let heard = told.clone();
        let store = store.with_progress(move |step, done, total| heard.lock().unwrap().push((step, done, total)));
        store.add_app("demo", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let told = told.lock().unwrap();
        let size = size_of(&src).unwrap();
        for step in [Step::Copying, Step::Checking] {
            let of: Vec<_> = told.iter().filter(|(s, _, _)| *s == step).collect();
            assert!(of.iter().all(|(_, done, total)| done <= total && *total == size), "{of:?}");
            assert_eq!(of.last().unwrap().1, size, "{step:?}");
        }
        drop(told);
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
        let with_runtime = |runtime: &str| Store { layout: Layout::Split { data: data.clone(), state: root.join("state"), runtime: root.join(runtime) }, creator: None, progress: None };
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

        let e = store.may_add().unwrap_err().to_string();
        assert!(e.contains("refused while"), "said before an archive is unpacked for it: {e}");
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
        store.may_add().unwrap();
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

    /// Files are put into the folder of an app that does not run and cannot start meanwhile; the other titles may run.
    #[test]
    fn an_app_is_changed_only_while_it_does_not_run() {
        let (root, src, store) = win_store();
        store.add_app("a", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        store.add_app("b", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let _b = running(&store, "b-1234abcd", "b");
        let answer = store.while_it_does_not_run("a", || {
            assert!(store.lock_title("a").is_err(), "a launch of it waits outside");
            Ok(7)
        });
        assert_eq!(answer.unwrap(), 7);
        let started = store.lock_title("a").unwrap();
        assert!(store.while_it_does_not_run("a", || Ok(())).unwrap_err().to_string().contains("running"));
        drop(started);
        // zts was killed and what it watched may still run.
        let a = running(&store, "a-1234abcd", "a");
        drop(a);
        let e = store.while_it_does_not_run("a", || Ok(())).unwrap_err().to_string();
        assert!(e.contains("zts kill a-1234abcd"), "{e}");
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

    /// What a game is started with (`-windowed`, `-dx11`) is for that program: another one could take it for something else.
    #[test]
    fn launch_options_belong_to_the_program_they_were_given_for() {
        let (root, src, store) = win_store();
        store.add_app("demo", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let give = |arg: &str| store.change_profile("demo", |p| p.app.set_started_args(vec![arg.into()])).unwrap().app;
        assert_eq!(give("/for-the-setup").args, ["/for-the-setup"]);
        store.set_program("demo", Some("C:\\G\\game.exe")).unwrap();
        assert!(store.load_profile("demo").unwrap().app.started_args().is_empty());
        assert_eq!(give("-windowed").started_args(), &["-windowed"]);
        // Chosen again, it keeps them; the added file has its own; another program starts without any.
        assert_eq!(store.set_program("demo", Some("C:\\G\\game.exe")).unwrap().app.started_args(), &["-windowed"]);
        assert_eq!(store.set_program("demo", None).unwrap().app.started_args(), &["/for-the-setup"]);
        assert!(store.set_program("demo", Some("C:\\G\\tool.exe")).unwrap().app.started_args().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_driver_among_the_added_files_is_found() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("Crack")).unwrap();
        fs::write(src.join("Game.exe"), "MZ game").unwrap();
        fs::write(src.join("Crack/hv.sys"), crate::needs::sample::driver(true)).unwrap();
        fs::write(src.join("pagefile.sys"), "no driver").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert_eq!(store.added_drivers("demo").unwrap(), ["Crack/hv.sys"]);
        fs::remove_dir_all(root).unwrap();
    }

    /// The wrong program picked at Add (a settings tool, a server) is changed without adding gigabytes again. What can be
    /// picked comes from the files as they were added, and the picked one is pinned by its hash like the first one was.
    #[test]
    fn another_program_of_the_added_folder_can_be_the_one_that_starts() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(src.join("_CommonRedist")).unwrap();
        for (file, body) in [("config.exe", "MZ config"), ("bin/Demo.exe", "MZ game"), ("_CommonRedist/vcredist_x64.exe", "MZ redist"), ("readme.txt", "text"), ("run.sh", "#!/bin/sh")] {
            fs::write(src.join(file), body).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("config.exe"), AppKind::Windows).unwrap();
        store.change_profile("demo", |p| p.app.args = vec!["--of-the-first".into()]).unwrap();
        store.set_program("demo", Some("C:\\Games\\game.exe")).unwrap();
        assert_eq!(store.added_programs("demo").unwrap(), ["bin/Demo.exe", "config.exe", "_CommonRedist/vcredist_x64.exe"], "the game first, what only comes with it last");
        store.set_added_program("demo", "bin/Demo.exe").unwrap();
        let p = store.load_profile("demo").unwrap();
        assert_eq!((p.app.executable.as_str(), p.app.program, p.app.args), ("bin/Demo.exe", None, vec![]));
        assert_eq!(p.app.sha256, crate::hash::sha256_bytes(b"MZ game"));
        for bad in ["readme.txt", "run.sh", "nothing.exe", "../demo/config.exe", "BIN/demo.exe"] {
            assert!(store.set_added_program("demo", bad).is_err(), "{bad}");
        }
        assert_eq!(store.load_profile("demo").unwrap().app.executable, "bin/Demo.exe", "a refused choice changes nothing");
        // the one that is set already is no change: its arguments stay
        store.change_profile("demo", |p| p.app.args = vec!["--mine".into()]).unwrap();
        store.set_added_program("demo", "bin/Demo.exe").unwrap();
        assert_eq!(store.load_profile("demo").unwrap().app.args, ["--mine"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A download often brings an update or a patch next to its setup.exe: the launcher offers those folders by name.
    #[test]
    fn what_lies_next_to_the_program_of_a_download_is_offered() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let store = Store::under(&root.join("zts"));
        let extras = |name: &str, exe: &str, files: &[&str]| {
            let src = root.join(name);
            for file in files {
                fs::create_dir_all(src.join(file).parent().unwrap()).unwrap();
                fs::write(src.join(file), "x").unwrap();
            }
            store.add_app(name, &src, Some(exe), AppKind::Windows).unwrap();
            store.added_extras(name).unwrap()
        };
        assert_eq!(extras("setup", "setup.exe", &["setup.exe", "setup-1.bin", "readme.txt", "Update 2/update.exe", "Fix/a/b.dll", "mods.zip"]), ["Fix", "Update 2", "mods.zip"]);
        // The setup can lie deeper than the notes of the download.
        assert_eq!(extras("scene", "disc/setup.exe", &["notes.nfo", "disc/setup.exe", "disc/Fix/game.exe", "Extras/song.ogg"]), ["Extras", "disc/Fix"]);
        // An app that needs no installation: its own folders are no answer, one with another copy of its files is.
        assert_eq!(extras("wrapped", "Game v1/Game/game.exe", &["Game v1/Game/game.exe", "Game v1/Game/data/a.pak", "Game v1/Game/Fix/GAME.exe", "Game v1/Fix 2/game.exe", "Game v1/Notes/x.txt"]), ["Game v1/Fix 2", "Game v1/Game/Fix"]);
        assert_eq!(extras("alone", "bin/game.exe", &["bin/game.exe"]), [""; 0]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_linux_folder_offers_what_linux_can_start() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("lib")).unwrap();
        for (file, body) in [("demo.x86_64", &b"\x7fELF...."[..]), ("server", b"\x7fELF...."), ("lib/libfoo.so.1", b"\x7fELF...."), ("play.sh", b"#!/bin/sh\n"), ("notes", b"just text"), ("game.exe", b"MZ")] {
            fs::write(src.join(file), body).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("server"), AppKind::Linux).unwrap();
        assert_eq!(store.added_programs("demo").unwrap(), ["play.sh", "demo.x86_64", "server"]);
        store.set_added_program("demo", "demo.x86_64").unwrap();
        let file = store.files_dir("demo").unwrap().join("demo.x86_64");
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&fs::metadata(file).unwrap().permissions()) & 0o100, 0o100, "it can be started");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_windows_link_leads_to_a_drive_of_this_pc_or_nowhere() {
        let to = |text: &str| on_a_drive(Path::new(text)).map(|p| p.to_str().unwrap().to_string());
        for (target, is) in [(r"D:\Games\One", r"D:\Games\One"), (r"\\?\D:\Games\One", r"D:\Games\One"), (r"..\One", r"..\One")] {
            assert_eq!(to(target).as_deref(), Some(is));
        }
        for target in [r"\\server\games", r"\\?\UNC\server\games", r"\\?\Volume{0}\", r"\\.\pipe\x"] {
            assert_eq!(to(target), None, "{target}");
        }
    }

    /// People keep their games on another drive and leave a link where they were: the added path is a link itself. What
    /// it leads to is added, and the caller can tell which place that is.
    #[test]
    fn a_link_that_was_chosen_itself_is_added_as_what_it_leads_to() {
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let store = Store::under(&root.join("zts"));
        let real = root.join("other drive/Game");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("game.exe"), b"MZ game").unwrap();
        let link = root.join("Game");
        #[cfg(unix)]
        let link_to = |to: &Path, at: &Path| std::os::unix::fs::symlink(to, at).unwrap();
        #[cfg(windows)] // a junction: a symbolic link needs rights that a normal account does not have
        let link_to = |to: &Path, at: &Path| {
            let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(at).arg(to).output().unwrap();
            assert!(made.status.success(), "{made:?}");
        };
        link_to(&real, &link);
        assert_eq!(behind_link(&real).unwrap(), None);
        assert_eq!(behind_link(&real.join("game.exe")).unwrap(), None);
        assert_eq!(behind_link(&link).unwrap().unwrap(), real);
        link_to(&link, &root.join("again"));
        assert_eq!(behind_link(&root.join("again")).unwrap().unwrap(), real, "a link to a link");

        store.add_app("game", &link, Some("game.exe"), AppKind::Windows).unwrap();
        let files = store.files_dir("game").unwrap();
        assert!(!fs::symlink_metadata(&files).unwrap().is_symlink());
        assert_eq!(fs::read(files.join("game.exe")).unwrap(), b"MZ game");
        #[cfg(unix)]
        {
            link_to(Path::new("other drive/Game/game.exe"), &root.join("start-game"));
            store.add_app("single", &root.join("start-game"), None, AppKind::Windows).unwrap();
            assert_eq!(store.load_profile("single").unwrap().app.executable, "game.exe", "the name of the real file");
            link_to(&root.join("round"), &root.join("round"));
            let e = behind_link(&root.join("round")).unwrap_err().to_string();
            assert!(e.contains("link") && e.contains("round"), "{e}");
        }

        fs::rename(&real, root.join("moved")).unwrap();
        let e = store.add_app("gone", &link, Some("game.exe"), AppKind::Windows).unwrap_err().to_string();
        assert!(e.contains("is a link to") && e.contains("not there"), "{e}");
        assert!(!store.list_apps().unwrap().contains(&"gone".to_string()));
        fs::remove_dir_all(&root).ok();
    }

    /// A link inside a game folder: a copy without links (Windows makes them only for administrators) has what it points
    /// to in its place. One that leads out of the folder could pull anything of the user's into the sandbox, and one that
    /// leads back to a folder it lies in has no end: both are refused by name.
    #[cfg(unix)]
    #[test]
    fn links_in_an_added_folder_are_followed_only_inside_it() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("zts-store-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(src.join("data/maps")).unwrap();
        fs::create_dir_all(root.join("private")).unwrap();
        fs::write(src.join("data/maps/one.map"), b"map").unwrap();
        fs::write(root.join("private/secret"), b"secret").unwrap();
        symlink("data/maps", src.join("maps")).unwrap();
        symlink(src.join("data/maps/one.map"), src.join("first.map")).unwrap();
        let copy = |to: &str| copy_tree_following(&src, &root.join(to), &Progress { listener: None, step: Step::Copying, total: 0, done: 0.into() });
        copy("a").unwrap();
        for file in ["maps/one.map", "first.map", "data/maps/one.map"] {
            assert_eq!(fs::read(root.join("a").join(file)).unwrap(), b"map", "{file}");
            assert!(!fs::symlink_metadata(root.join("a").join(file)).unwrap().is_symlink());
        }
        assert!(!fs::symlink_metadata(root.join("a/maps")).unwrap().is_symlink());
        for (n, target, says) in [(1, "../../private", "outside the added folder"), (2, "/etc/passwd", "outside the added folder"), (3, "..", "outside the added folder"), (4, "data", "a folder it is in"), (5, "nothing", "does not exist")] {
            let link = src.join("data/link");
            symlink(if n == 4 { src.join("data") } else { PathBuf::from(if n == 3 { "../.." } else { target }) }, &link).unwrap();
            let e = copy(&format!("b{n}")).unwrap_err().to_string();
            assert!(e.contains(says) && e.contains("link"), "{target}: {e}");
            fs::remove_file(&link).unwrap();
        }
        // two links that lead to each other's folder
        fs::create_dir_all(src.join("x")).unwrap();
        fs::create_dir_all(src.join("y")).unwrap();
        symlink("../y", src.join("x/to-y")).unwrap();
        symlink("../x", src.join("y/to-x")).unwrap();
        assert!(copy("c").unwrap_err().to_string().contains("a folder it is in"));
        fs::remove_dir_all(&root).unwrap();
    }

    /// Most Windows programs open no path of 260 characters or more, and zts's copy lies deeper than the original did.
    #[test]
    fn a_path_that_became_too_long_for_windows_programs_is_found() {
        let (root, src, store) = win_store();
        store.add_app("fine", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert_eq!(store.too_long_paths("fine").unwrap(), Vec::<String>::new());
        let files = store.files_dir("fine").unwrap();
        let room = 259 - files.as_os_str().len() - 1;
        let deep = |len: usize| format!("{}/{}", "d".repeat(100), "f".repeat(len - 101));
        fs::create_dir_all(src.join("d".repeat(100))).unwrap();
        fs::write(src.join(deep(room)), b"x").unwrap();
        fs::write(src.join(deep(room + 1)), b"x").unwrap();
        store.add_app("deep", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert_eq!(store.too_long_paths("deep").unwrap(), [deep(room + 1)]);
        // Linux has no such limit
        let split = Store::under(&root.join("linux"));
        split.add_app("deep", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        assert_eq!(split.too_long_paths("deep").unwrap(), Vec::<String>::new());
        fs::remove_dir_all(&root).unwrap();
    }
}
