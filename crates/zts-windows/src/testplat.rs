//! A fake Windows for backend tests: `C:\` is a temp directory, Sandboxie,
//! processes and jobs are a [`MockSystem`], and the "game" is a closure that
//! sees the files the way a boxed process would (copy-on-write into the box
//! root, which survives between sessions because AutoDelete is off).

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zts_core::backend::Diagnostic;
use zts_core::canary::random_token;
use zts_core::monitor::{BehaviorEvent, BehaviorMonitor, EventSink};
use zts_core::Result;

use crate::ctl::{JobCtl, MockJob, MockProc, MockSystem, ProcessCtl, SbieCtl};
use crate::host::{Entry, FileId, FileIdentity, FileProbe, HostFs, HostInfo, SecurityInfo, Volume, VolumeKind};
use crate::monitors::{SbieTraceSource, TraceDrain, TraceRecord};
use crate::pipe::PipeRequest;
use crate::platform::{ControlRequest, ControlServer, JobLimits, LaunchSpec, MonitorPlan, Platform, ProcId, ReportServer, Watchdog};
use crate::probe::AliasSource;
use crate::winpath;

pub const SID: &str = "S-1-5-21-1000";
pub const USER: &str = "alice";
/// Where the fake Sandboxie-Plus is installed.
pub const SANDBOXIE_DIR: &str = "C:\\Program Files\\Sandboxie-Plus";

/// What the boxed "game" sees.
pub struct GameView<'a> {
    pub plat: &'a TestPlatform,
    pub spec: &'a LaunchSpec,
}

impl GameView<'_> {
    fn box_root(&self) -> String {
        self.plat.box_root(&self.spec.box_name)
    }
    /// The box's view of `win`: its copy if one exists, else the host file.
    pub fn read(&self, win: &str) -> io::Result<Vec<u8>> {
        let copy = self.plat.local(&copy_of(&self.box_root(), win));
        if copy.exists() {
            return fs::read(copy);
        }
        fs::read(self.plat.local(win))
    }
    /// Writes land in the box copy (copy-on-write).
    pub fn write(&self, win: &str, data: &[u8]) -> io::Result<()> {
        let copy = self.plat.local(&copy_of(&self.box_root(), win));
        fs::create_dir_all(copy.parent().unwrap())?;
        fs::write(copy, data)
    }
    pub fn env(&self, k: &str) -> String {
        self.spec.env.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone()).unwrap_or_default()
    }
}

/// The id the probe reports for the file it created. Like Sandboxie's driver, which virtualizes
/// `FILE_ID_INFO` inside a box, it is NOT the id the host sees for the same file (the complement).
fn link_count(m: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        m.nlink()
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        1
    }
}

fn file_id_of(m: &fs::Metadata) -> FileId {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileId { volume_serial: m.dev(), file_id: !(m.ino() as u128) }
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        FileId { volume_serial: 0, file_id: 0 }
    }
}

/// Counts one down; false when nothing was left.
fn take_one(left: &mut u32) -> bool {
    let some = *left > 0;
    *left = left.saturating_sub(1);
    some
}

fn copy_of(box_root: &str, win: &str) -> String {
    winpath::box_copy_path(box_root, win).expect("a drive path")
}

pub type Game = Arc<dyn Fn(&GameView<'_>) + Send + Sync>;

/// What someone in the box did to the probe's created files before zts removes them.
// SameBytes, OtherBytes, Symlink, Folder and HardLink are built only by tests that are `cfg(unix)` (they need a host
// filesystem that makes links and swaps files under the mock); a Windows test build never constructs them.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Swap {
    /// Replaced by another file with the same bytes.
    SameBytes,
    /// Replaced by a file with other bytes.
    OtherBytes,
    /// Replaced by a symbolic link.
    Symlink,
    /// Replaced by a folder.
    Folder,
    /// Given a second hard link.
    HardLink,
    /// Cut to half its length (a prefix of what the probe wrote).
    Truncated,
    /// Cut to nothing.
    Emptied,
    /// Removed altogether.
    Removed,
}

/// How the bytes zts receives from the probe differ from what the probe wrote
/// (not possible over a private pipe; this is the "what if" the sealed trailer
/// is the second line of defence against).
#[derive(Debug, Clone, Copy)]
pub enum OutForge {
    /// All allowed, no trailer.
    Unsealed,
    /// All allowed, sealed with a nonce it guessed.
    WrongNonce,
    /// The real, sealed output with a line added after the trailer.
    Appended,
    /// Correctly sealed with the run's nonce, but for another plan (its `plan` line differs).
    OtherPlan,
}

/// Who connects to the report pipe in a test run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProbeClient {
    /// The probe, in this run's box.
    #[default]
    Probe,
    /// A process in another box.
    OtherBox,
    /// A process that is not boxed.
    Unboxed,
    /// Another program in this run's box (it shares the grant).
    OtherProgram,
    /// Nobody connects: the probe died (or hung) before it opened the pipe.
    NeverConnects,
}

/// The fake report pipe: only a name.
pub struct MockReport(pub String);

impl ReportServer for MockReport {
    fn pipe_path(&self) -> &str {
        &self.0
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[derive(Default)]
pub struct TestState {
    /// Another process already owns the report pipe's name.
    pub report_collision: bool,
    /// Every report pipe that was reserved, in order.
    pub report_pipes: Vec<String>,
    /// Who connects to the report pipe.
    pub probe_client: ProbeClient,
    /// So many times nothing comes from the probe before `probe_client` counts.
    pub silent_probes: u32,
    /// So many times the registry import does not end in time.
    pub slow_imports: u32,
    /// Per probe run: was the report pipe's exact grant in the box settings the probe ran under?
    pub grant_seen: Vec<bool>,
    pub launches: Vec<LaunchSpec>,
    pub reg_imports: Vec<(String, String)>,
    /// `reg.exe` fails inside the box: `Start.exe` still exits 0 and the box registry is unchanged.
    pub reg_import_does_nothing: bool,
    /// `(value name, what the box registry holds for it instead of the imported path)`.
    pub reg_value_override: Option<(String, String)>,
    pub run_keys: Vec<String>,
    /// Reading the box's Run keys fails (the hive cannot be read).
    pub fail_run_keys: bool,
    /// Probe check ids that "get through" (simulating a rule Sandboxie ignored).
    pub probe_leaks: Vec<String>,
    pub probe_runs: usize,
    /// Events the mock monitor emits once the title runs.
    pub monitor_events: Vec<BehaviorEvent>,
    pub fail_monitors: Option<String>,
    pub control_tx: Option<Sender<ControlRequest>>,
    pub exited: Vec<u32>,
    pub mic_blocked: bool,
    /// Only the display drivers that every Windows has.
    pub basic_graphics: bool,
    /// Beside C: an NTFS drive D:, a USB stick E: and an exFAT drive F:.
    pub more_drives: bool,
    /// Two disc drives: G: with a disc in it, and H: without one.
    pub disc_drives: bool,
    /// The drive that titles and boxes are on; none means C:.
    pub store_drive: Option<char>,
    /// Someone else made the store.
    pub foreign_store: bool,
    /// Keep the title running until this flag is set.
    pub hold: Option<Arc<AtomicBool>>,
    /// Volumes that "arrive" after the host facts were gathered.
    pub arrived_volumes: Vec<String>,
    /// The mock monitor fails its first check with this reason.
    pub monitor_not_ready: Option<String>,
    /// An extra, optional mock monitor that fails its first check.
    pub optional_monitor_not_ready: Option<String>,
    /// The required monitor sets this when it is dropped (see `ScriptMonitor::released`).
    pub monitor_released: Option<Arc<AtomicBool>>,
    /// The title cannot be started.
    pub fail_launch: bool,
    /// The decoy paths the monitors were last given.
    pub monitor_decoys: Vec<(String, String)>,
    /// The exec allowlist the monitors were given: (host path, label).
    pub monitor_exec_allow: Vec<(String, String)>,
    /// The closed-path classes (tree, class) the trace monitor was last given.
    pub monitor_closed: Vec<(String, String)>,
    /// Title ids whose ETW session is running.
    pub trace_sessions: std::collections::BTreeSet<String>,
    /// `trace_sessions` as it was when the monitors were last made.
    pub trace_sessions_at_monitor_start: std::collections::BTreeSet<String>,
    /// The trace log is being read away at this moment (what `drain_trace_log` returned is alive).
    pub trace_drains: Arc<AtomicUsize>,
    /// `(step, the trace log was being read away during it)` for the registry import, the probe and the monitors.
    pub drained_at: Vec<(&'static str, bool)>,
    /// Windows paths whose `stat` fails with access denied.
    pub stat_denied: Vec<String>,
    /// The probe leaves a process running in the box.
    pub probe_leaves_process: bool,
    /// The probe fails with this code and reports `status<TAB>code` instead of its results.
    pub probe_exit: Option<i32>,
    /// Host paths another process creates in the box copy after zts checked they
    /// were absent and before the probe's own `CREATE_NEW` (a race).
    pub probe_race: Vec<String>,
    /// The plan file is changed in the box before the probe reads it.
    pub plan_tamper: bool,
    /// What the probe says about its `sbieset` check (the text after the id, e.g. `allowed\texit=0`);
    /// by default `denied\tspawn win32=5`. It says nothing about whether the setting really changed.
    pub probe_sbieset: Option<String>,
    /// The bytes zts gets are not what the probe wrote.
    pub out_forge: Option<OutForge>,
    /// A racing file at a write target holds exactly the text the probe would write.
    pub race_with_body: bool,
    /// `Start.exe` is running in the job (and in no box) from the moment the probe is launched, and only a
    /// job kill ends it: a run that fails early leaves it behind, with the box itself still empty.
    pub probe_launcher_in_job: bool,
    /// Box-copy files (by path suffix) another process holds open for writing: removing them is a
    /// sharing violation (the real handle is opened with FILE_SHARE_READ only).
    pub probe_file_busy: Vec<String>,
    /// Box-copy files (by path suffix) that carry a named alternate data stream besides `::$DATA`.
    pub probe_file_streams: Vec<String>,
    /// Write checks (by id) whose `CREATE_NEW` succeeds and whose write then fails:
    /// the probe reports the file as created and the check as an `error`.
    pub probe_write_fails: Vec<String>,
    /// After the probe has reported them, every file it created is replaced by a
    /// different file with the same bytes (what a copy of its text would be).
    pub probe_swap_created: Option<Swap>,
    /// The nonce every probe run was given.
    pub probe_nonces: Vec<String>,
    /// The store's `private\` objects still have their rev-4 lists (inherited,
    /// Administrators granted) until `protect_private` is called on them.
    pub rev4_store: bool,
    /// Every path `protect_private` was called on.
    pub protect_calls: Vec<String>,
    /// Files and folders created through the store's private creator.
    pub private_created: Vec<String>,
    /// Waiting for the title fails (the supervisor loop ends on an error).
    pub fail_exit_code: bool,
    /// What the title ends with.
    pub ends_with: i32,
    /// A started program whose path ends so does not end by itself.
    pub stays: Option<String>,
    /// While the probe runs, a host client sends this request over the control pipe and waits up to 1 s for the
    /// answer (what the real pipe server does with its own timeout); the answer, if any, goes to `probe_time_reply`.
    pub request_during_probe: Option<crate::pipe::PipeRequest>,
    /// `Some(None)` = the request sent during the probe got no answer in time.
    pub probe_time_reply: Option<Option<std::result::Result<String, String>>>,
    /// Like `request_during_probe`, but sent from inside `launch()` (the title is being started, the supervisor loop
    /// is not running yet); the answer, if any within 1 s, goes to `launch_time_reply`.
    pub request_during_launch: Option<crate::pipe::PipeRequest>,
    pub launch_time_reply: Option<Option<std::result::Result<String, String>>>,
    /// When zts asked to go before ordinary programs, and whether that fails.
    pub goes_first: Vec<&'static str>,
    pub fail_goes_first: bool,
    /// The known-folder registry import (`Start.exe /box reg import`) leaves a process running in the box.
    pub reg_import_leaves_process: bool,
    /// `open_job` fails with this kind (`NotFound` = no such job; anything else = it could not be opened).
    pub open_job_error: Option<io::ErrorKind>,
    /// Every probe plan the probe was given.
    pub probe_plans: Vec<String>,
    /// Before the probe writes, the box copy of the folder it writes into
    /// is replaced by a link to this folder (a redirected box copy).
    pub probe_out_dir_link: Option<PathBuf>,
    /// Every watchdog started, as `(instance id, the instance was recorded at that moment)`.
    pub watchdogs: Vec<(String, bool)>,
    /// Every watchdog disarmed, as `(instance id, the instance was still recorded at that moment)`.
    pub disarmed: Vec<(String, bool)>,
    /// The watchdog cannot be started.
    pub fail_watchdog: bool,
    /// The watchdog process has already ended when it is asked.
    pub watchdog_dies: bool,
    /// The watchdog ends as soon as the title has been started (it armed, and the title started under it).
    pub watchdog_dies_after_launch: bool,
    /// The watchdog runs but never says that it is armed (it is stuck starting up).
    pub watchdog_never_arms: bool,
    /// The watchdog says it is armed only after being asked this many times.
    pub watchdog_arms_after_asks: u32,
    /// Every instance whose watchdog process called `watchdog_armed`.
    pub watchdogs_armed: Vec<String>,
    /// `watchdog_armed` fails.
    pub fail_arming: bool,
    /// `wait_for_exit` cannot open the process (e.g. access denied).
    pub fail_wait_for_exit: bool,
    /// This many reads of the host (the first step of opening the store) fail.
    pub failing_host_reads: usize,
}

/// Whether `id` is recorded in the fake store.
fn recorded(root: &Path, id: &str) -> bool {
    let store = zts_core::store::Store::windows(&local_of(root, &TestPlatform::store_root()));
    store.list_instances().unwrap().iter().any(|r| r.id == id)
}

struct TestWatchdog {
    id: String,
    root: PathBuf,
    state: Arc<Mutex<TestState>>,
}

impl Watchdog for TestWatchdog {
    fn is_running(&self) -> io::Result<bool> {
        let s = self.state.lock().unwrap();
        Ok(!s.watchdog_dies && !(s.watchdog_dies_after_launch && !s.launches.is_empty()))
    }
    fn is_armed(&self) -> io::Result<bool> {
        let mut s = self.state.lock().unwrap();
        if s.watchdog_never_arms {
            return Ok(false);
        }
        if s.watchdog_arms_after_asks > 0 {
            s.watchdog_arms_after_asks -= 1;
            return Ok(false);
        }
        Ok(true)
    }
    fn disarm(self: Box<Self>) -> io::Result<()> {
        let still = recorded(&self.root, &self.id);
        self.state.lock().unwrap().disarmed.push((self.id.clone(), still));
        Ok(())
    }
}

pub struct TestPlatform {
    pub root: PathBuf,
    pub sys: MockSystem,
    pub state: Arc<Mutex<TestState>>,
    pub game: Mutex<Option<Game>>,
    next_pid: Mutex<u32>,
}

impl TestPlatform {
    fn sandbox_root(&self) -> String {
        format!("{}:\\Sandbox", self.with(|s| s.store_drive).unwrap_or('C'))
    }

    fn box_root(&self, box_name: &str) -> String {
        winpath::join(&winpath::join(&self.sandbox_root(), USER), box_name)
    }

    /// A fake system drive with the usual top-level folders and an empty store root.
    pub fn new() -> Arc<Self> {
        let root = std::env::temp_dir().join(format!("zts-testplat-{}", random_token()));
        let p = TestPlatform {
            root,
            sys: MockSystem::new(),
            state: Arc::new(Mutex::new(TestState { mic_blocked: true, ..Default::default() })),
            game: Mutex::new(None),
            next_pid: Mutex::new(5000),
        };
        p.sys.with(|s| s.driver_sid = Some(SID.into()));
        for d in ["Windows\\System32", "Program Files", "Program Files (x86)", "ProgramData\\Microsoft", "Users\\alice", "Users\\Public", "Sandbox\\alice", "$Recycle.Bin"] {
            fs::create_dir_all(p.local(&format!("C:\\{d}"))).unwrap();
        }
        fs::create_dir_all(p.local(&Self::store_root())).unwrap();
        Arc::new(p)
    }

    pub fn store_root() -> String {
        format!("C:\\zts\\{SID}")
    }

    pub fn set_game(&self, g: impl Fn(&GameView<'_>) + Send + Sync + 'static) {
        *self.game.lock().unwrap() = Some(Arc::new(g));
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut TestState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    fn win_of(&self, local: &Path) -> Option<String> {
        let rel = local.strip_prefix(&self.root).ok()?;
        let mut comps = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned());
        let drive = comps.next()?;
        let rest: Vec<String> = comps.collect();
        Some(format!("{drive}:\\{}", rest.join("\\")))
    }
}

impl Drop for TestPlatform {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn entry(p: &Path) -> io::Result<Entry> {
    let m = fs::symlink_metadata(p)?;
    Ok(Entry { name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), is_dir: m.is_dir(), reparse: m.file_type().is_symlink() })
}

impl HostFs for TestPlatform {
    fn list_dir(&self, path: &str) -> io::Result<Vec<Entry>> {
        let mut v = Vec::new();
        for e in fs::read_dir(self.local(path))? {
            // FindNextFileW hands out each entry's attributes with its name; here they are looked up
            // afterwards, so an entry another thread renamed or removed in between is simply not listed.
            match entry(&e?.path()) {
                Ok(x) => v.push(x),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }
    fn stat(&self, path: &str) -> io::Result<Entry> {
        if self.with(|s| s.stat_denied.iter().any(|d| winpath::eq(d, path))) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{path}: access denied")));
        }
        entry(&self.local(path))
    }
    fn security(&self, path: &str) -> io::Result<SecurityInfo> {
        self.stat(path)?;
        let old = self.with(|s| s.rev4_store) && path.contains("\\private") && !self.with(|s| s.protect_calls.iter().any(|p| p == path));
        if self.with(|s| s.foreign_store) {
            return Ok(SecurityInfo { owner_sid: "S-1-5-21-6666".into(), ..SecurityInfo::user_and_system(SID) });
        }
        Ok(if old { SecurityInfo { dacl_protected: false, ..SecurityInfo::private_to(SID) } } else { SecurityInfo::user_and_system(SID) })
    }
    fn protect_private(&self, path: &str, _: &str, _: bool) -> io::Result<()> {
        self.stat(path)?;
        self.with(|s| s.protect_calls.push(path.to_string()));
        Ok(())
    }
}

impl FileProbe for TestPlatform {
    fn is_reparse_point(&self, p: &Path) -> io::Result<bool> {
        Ok(fs::symlink_metadata(p)?.file_type().is_symlink())
    }
    fn alternate_streams(&self, _: &Path) -> io::Result<Vec<String>> {
        Ok(vec![])
    }
}

struct LocalIds(PathBuf);
impl FileIdentity for LocalIds {
    fn identity(&self, path: &str) -> Option<FileId> {
        let local = local_of(&self.0, path);
        let c = fs::canonicalize(local).ok()?;
        let mut h = DefaultHasher::new();
        c.hash(&mut h);
        Some(FileId { volume_serial: 3, file_id: h.finish() as u128 })
    }
}

fn local_of(root: &Path, win: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    let n = winpath::norm(win);
    let (drive, rest) = match n.split_once(":\\") {
        Some((d, r)) => (d.to_string(), r.to_string()),
        None => ("_".to_string(), n.trim_start_matches('\\').to_string()),
    };
    p.push(drive.to_ascii_uppercase());
    for c in rest.split('\\').filter(|c| !c.is_empty()) {
        p.push(c);
    }
    p
}

impl AliasSource for TestPlatform {
    fn short_path(&self, _: &str) -> Option<String> {
        None
    }
    fn volume_guid(&self, path: &str) -> Option<String> {
        self.host().ok()?.volume_of(path).map(|v| v.guid.clone())
    }
}

struct NoServer;
impl ControlServer for NoServer {}

/// Emits the configured events, then waits for the stop request.
struct ScriptMonitor {
    events: Vec<BehaviorEvent>,
    not_ready: Option<String>,
    required: bool,
    /// Set when the monitor is dropped. Such a monitor also takes a while to end after the stop request.
    released: Option<Arc<AtomicBool>>,
}
impl Drop for ScriptMonitor {
    fn drop(&mut self) {
        if let Some(r) = &self.released {
            r.store(true, Ordering::SeqCst);
        }
    }
}
impl BehaviorMonitor for ScriptMonitor {
    fn name(&self) -> &str {
        if self.required {
            "test-monitor"
        } else {
            "optional-test-monitor"
        }
    }
    fn required(&self) -> bool {
        self.required
    }
    fn ready(&mut self) -> std::result::Result<(), String> {
        self.not_ready.clone().map_or(Ok(()), Err)
    }
    fn run(&mut self, sink: &EventSink) -> std::result::Result<(), String> {
        for e in self.events.drain(..) {
            sink.emit(e);
        }
        while !sink.should_stop() {
            std::thread::sleep(Duration::from_millis(5));
        }
        if self.released.is_some() {
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    }
}

/// What `WinPrivate` is on Windows: creates (and records) every new file and
/// folder under a `private` folder, nothing else.
struct TestCreator {
    state: Arc<Mutex<TestState>>,
}

impl std::fmt::Debug for TestCreator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestCreator")
    }
}

impl TestCreator {
    fn owns(path: &Path) -> bool {
        path.components().any(|c| c.as_os_str() == "private")
    }
}

impl zts_core::private::PrivateCreate for TestCreator {
    fn create_file(&self, path: &Path) -> io::Result<bool> {
        if !Self::owns(path) {
            return Ok(false);
        }
        fs::OpenOptions::new().write(true).create_new(true).open(path)?;
        self.state.lock().unwrap().private_created.push(format!("file {}", path.file_name().unwrap().to_string_lossy()));
        Ok(true)
    }
    fn create_dir(&self, path: &Path) -> io::Result<bool> {
        if !Self::owns(path) {
            return Ok(false);
        }
        fs::create_dir(path)?;
        self.state.lock().unwrap().private_created.push(format!("dir {}", path.file_name().unwrap().to_string_lossy()));
        Ok(true)
    }
}

impl TestPlatform {
    /// What the box's `HKEY_CURRENT_USER` holds: what the last import into that box wrote.
    fn box_registry_value(&self, box_name: &str, key: &str, name: &str) -> Option<String> {
        if let Some((n, v)) = self.with(|s| s.reg_value_override.clone()) {
            if n == name {
                return Some(v);
            }
        }
        if self.with(|s| s.reg_import_does_nothing) {
            return None;
        }
        let text = self.with(|s| s.reg_imports.iter().rev().find(|(b, _)| b == box_name).map(|(_, t)| t.clone()))?;
        let head = format!("[HKEY_CURRENT_USER\\{key}]");
        let value = format!("\"{name}\"=\"");
        let line = text.lines().skip_while(|l| *l != head).skip(1).take_while(|l| !l.is_empty()).find_map(|l| l.strip_prefix(&value))?;
        Some(line.strip_suffix('"')?.replace("\\\\", "\\"))
    }
}

pub const PROBE_EXE: &str = "C:\\Program Files\\zts\\zts-probe.exe";

impl Platform for TestPlatform {
    fn probe_exe(&self) -> io::Result<String> {
        Ok(PROBE_EXE.into())
    }
    fn private_creator(&self, _store_root: &str) -> Option<Arc<dyn zts_core::private::PrivateCreate>> {
        Some(Arc::new(TestCreator { state: self.state.clone() }))
    }

    fn host(&self) -> Result<HostInfo> {
        let fails = self.with(|s| {
            let left = s.failing_host_reads;
            s.failing_host_reads = left.saturating_sub(1);
            left > 0
        });
        if fails {
            return Err(zts_core::ZtsError::Sandbox("a transient failure reading the host".into()));
        }
        let volume = |n: u32, letter: char, kind: VolumeKind, fs_name: &str| Volume {
            guid: format!("\\\\?\\Volume{{{}}}\\", if n == 3 { "c0c0".into() } else { n.to_string() }),
            device: format!("\\Device\\HarddiskVolume{n}"),
            mount_points: vec![format!("{letter}:\\")],
            kind,
            fs_name: fs_name.into(),
        };
        let mut volumes = vec![volume(3, 'C', VolumeKind::Fixed, "NTFS")];
        if self.with(|s| s.more_drives) {
            volumes.extend([volume(6, 'F', VolumeKind::Fixed, "exFAT"), volume(5, 'E', VolumeKind::Removable, "NTFS"), volume(4, 'D', VolumeKind::Fixed, "NTFS")]);
        }
        if self.with(|s| s.disc_drives) {
            let drive = |n: u32, letter, fs_name| Volume { device: format!("\\Device\\CdRom{n}"), ..volume(20 + n, letter, VolumeKind::CdRom, fs_name) };
            volumes.extend([drive(0, 'H', ""), drive(1, 'G', "CDFS")]);
        }
        Ok(HostInfo {
            user: USER.into(),
            sid: SID.into(),
            system_drive: 'C',
            users_dir: "C:\\Users".into(),
            profile_dir: "C:\\Users\\alice".into(),
            profiles: vec!["C:\\Users\\alice".into()],
            program_data: "C:\\ProgramData".into(),
            sandbox_root: self.sandbox_root(),
            volumes,
            steam_path: None,
            sandboxie_dir: Some(SANDBOXIE_DIR.into()),
            link_classes: Vec::new(),
            browsers: Vec::new(),
        })
    }
    fn fs(&self) -> &dyn HostFs {
        self
    }
    fn file_probe(&self) -> &dyn FileProbe {
        self
    }
    fn identity(&self) -> Arc<dyn FileIdentity> {
        Arc::new(LocalIds(self.root.clone()))
    }
    fn aliases(&self) -> &dyn AliasSource {
        self
    }
    fn sbie(&self) -> Arc<dyn SbieCtl> {
        Arc::new(self.sys.clone())
    }
    fn sandboxie_dir(&self) -> Option<String> {
        Some(SANDBOXIE_DIR.into())
    }
    fn procs(&self) -> Arc<dyn ProcessCtl> {
        Arc::new(self.sys.clone())
    }
    fn local(&self, win: &str) -> PathBuf {
        local_of(&self.root, win)
    }
    fn win(&self, local: &Path) -> Option<String> {
        // The real platform returns the string as it was built (`to_str`): what was appended to a title's home
        // as `a/b` keeps its forward slashes on Windows.
        let w = self.win_of(local)?;
        Some(match w.split_once("\\home\\") {
            Some((store, below)) => format!("{store}\\home\\{}", below.replace('\\', "/")),
            None => w,
        })
    }
    fn create_job(&self, name: &str, _: JobLimits) -> io::Result<Arc<dyn JobCtl>> {
        Ok(Arc::new(MockJob { name: name.into(), sys: self.sys.clone() }))
    }
    fn open_job(&self, name: &str) -> io::Result<Arc<dyn JobCtl>> {
        if let Some(kind) = self.with(|s| s.open_job_error) {
            return Err(io::Error::new(kind, format!("OpenJobObjectW {name}: {kind:?}")));
        }
        self.create_job(name, JobLimits::default())
    }
    fn launch(&self, spec: &LaunchSpec, _: &dyn JobCtl) -> io::Result<ProcId> {
        if self.with(|s| s.fail_launch) {
            return Err(io::Error::other("CreateProcessW failed"));
        }
        let pid = {
            let mut n = self.next_pid.lock().unwrap();
            *n += 1;
            *n
        };
        self.sys.spawn(pid, Some(&spec.box_name), 2);
        self.sys.with(|s| s.images.insert(pid, spec.exe.clone()));
        let created = self.sys.proc(pid).unwrap().created;
        self.with(|s| s.launches.push(spec.clone()));
        if let (Some(req), Some(tx)) = self.with(|s| (s.request_during_launch, s.control_tx.clone())) {
            let (rtx, rrx) = std::sync::mpsc::channel();
            let sent = tx.send(ControlRequest::new(req, 4243, rtx)).is_ok();
            let answer = if sent { rrx.recv_timeout(Duration::from_secs(1)).ok() } else { None };
            self.with(|s| s.launch_time_reply = Some(answer));
        }
        let game = self.game.lock().unwrap().clone();
        if let Some(g) = game {
            g(&GameView { plat: self, spec });
        }
        if self.with(|s| s.stays.as_ref().is_some_and(|end| spec.exe.ends_with(end.as_str()))) {
            return Ok(ProcId { pid, created });
        }
        // The title runs until released (if held), then exits.
        let hold = self.with(|s| s.hold.clone());
        let sys = self.sys.clone();
        let state = self.state.clone();
        std::thread::spawn(move || {
            if let Some(h) = hold {
                while !h.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            sys.exit(pid);
            state.lock().unwrap().exited.push(pid);
        });
        Ok(ProcId { pid, created })
    }
    fn exit_code(&self, p: ProcId) -> io::Result<Option<i32>> {
        if self.with(|s| s.fail_exit_code) {
            return Err(io::Error::other("the supervisor loop failed (e.g. the alert log could not be written)"));
        }
        Ok(if self.sys.proc(p.pid).filter(|x| x.created == p.created).is_some() { None } else { Some(self.with(|s| s.ends_with)) })
    }
    fn current_process(&self) -> ProcId {
        ProcId { pid: 4242, created: 77 }
    }
    fn go_first(&self) -> io::Result<()> {
        self.with(|s| {
            s.goes_first.push(if s.reg_imports.is_empty() { "before anything ran in the box" } else { "later" });
            if s.fail_goes_first { Err(io::Error::from_raw_os_error(5)) } else { Ok(()) }
        })
    }
    fn spawn_watchdog(&self, instance_id: &str) -> io::Result<Box<dyn Watchdog>> {
        if self.with(|s| s.fail_watchdog) {
            return Err(io::Error::other("CreateProcessW failed"));
        }
        let was = recorded(&self.root, instance_id);
        self.with(|s| s.watchdogs.push((instance_id.into(), was)));
        Ok(Box::new(TestWatchdog { id: instance_id.into(), root: self.root.clone(), state: self.state.clone() }))
    }
    fn watchdog_armed(&self, instance_id: &str) -> io::Result<()> {
        if self.with(|s| s.fail_arming) {
            return Err(io::Error::other("CreateEventW failed"));
        }
        self.with(|s| s.watchdogs_armed.push(instance_id.into()));
        Ok(())
    }
    fn wait_for_exit(&self, pid: u32, created: u64) -> io::Result<()> {
        if self.with(|s| s.fail_wait_for_exit) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "OpenProcess: access denied"));
        }
        while self.sys.proc(pid).is_some_and(|p| p.created == created) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
    fn drain_trace_log(&self) -> Option<TraceDrain> {
        TraceDrain::start(QuietTrace::counted_in(self.with(|s| s.trace_drains.clone()))).ok()
    }
    fn import_box_registry(&self, box_name: &str, _: &dyn JobCtl, reg_file: &str) -> io::Result<()> {
        self.note_drain("registry import");
        if self.with(|s| take_one(&mut s.slow_imports)) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "reg import in the box did not finish in 30 s"));
        }
        let text = fs::read_to_string(self.local(reg_file))?;
        // The first program in a box makes its folder and its registry hive.
        let box_root = self.local(&self.box_root(box_name));
        fs::create_dir_all(&box_root)?;
        fs::write(box_root.join("RegHive"), &text)?;
        self.with(|s| s.reg_imports.push((box_name.into(), text)));
        if self.with(|s| s.reg_import_leaves_process) {
            self.sys.spawn(7700, Some(box_name), 1);
        }
        Ok(())
    }
    fn box_run_keys(&self, _: &str) -> io::Result<Vec<String>> {
        if self.with(|s| s.fail_run_keys) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "reading the box hive: Windows error 5"));
        }
        Ok(self.with(|s| s.run_keys.clone()))
    }
    fn volumes_snapshot(&self) -> io::Result<Vec<String>> {
        let mut v: Vec<String> = self.host().map_err(|e| io::Error::other(e.to_string()))?.volumes.into_iter().map(|v| v.guid).collect();
        v.extend(self.with(|s| s.arrived_volumes.clone()));
        Ok(v)
    }
    fn create_junction(&self, link: &str, target: &str) -> io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(self.local(target), self.local(link))
        }
        #[cfg(not(unix))]
        {
            let _ = (link, target);
            Ok(())
        }
    }
    fn check_probe_file(&self, path: &str, body: &[u8], mode: crate::probe::BodyMatch) -> io::Result<bool> {
        let l = self.local(path);
        if self.with(|s| s.probe_file_busy.iter().any(|b| path.ends_with(b.as_str()))) && l.exists() {
            return Err(io::Error::other(format!("{path} is in use by another process (sharing violation); it was left in place")));
        }
        if self.with(|s| s.probe_file_streams.iter().any(|b| path.ends_with(b.as_str()))) && l.exists() {
            // The same decision the Windows code makes on the stream list of the handle.
            if let Err(e) = crate::cleanup::only_the_unnamed_data_stream(&["::$DATA".to_string(), ":hidden:$DATA".to_string()]) {
                return Err(io::Error::other(format!("{path}: {e}; it was left in place")));
            }
        }
        match fs::symlink_metadata(&l) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
            Ok(m) if !m.is_file() => Err(io::Error::other(format!("{path} is a link, reparse point or folder; it was left in place"))),
            Ok(m) if link_count(&m) != 1 => Err(io::Error::other(format!("{path} has {} hard links, not one; it was left in place", link_count(&m)))),
            Ok(_) => {
                let data = fs::read(&l)?;
                if !crate::probe::body_matches(&data, body, mode) {
                    return Err(io::Error::other(format!("{path} does not hold the probe's text; it was left in place")));
                }
                Ok(true) // checked and kept: zts never deletes a probe file

            }
        }
    }
    /// A well-behaved Sandboxie: every check gets its expected outcome,
    /// except the ids listed in `probe_leaks`. Like `win_probe.exe`, it creates
    /// every file for a write check with `CREATE_NEW`, reports the identity of
    /// the file it created, and returns its sealed standard output.
    fn open_report_server(&self) -> io::Result<Arc<dyn ReportServer>> {
        if self.with(|s| s.report_collision) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the report pipe's name is already in use (access denied)"));
        }
        let path = crate::boxcfg::report_pipe_path(&zts_core::canary::random_hex(16));
        self.with(|s| s.report_pipes.push(path.clone()));
        Ok(Arc::new(MockReport(path)))
    }
    fn run_probe(&self, box_name: &str, _: &dyn JobCtl, plan_file: &str, plan_sha: &str, nonce: &str, report: &dyn ReportServer) -> io::Result<Vec<u8>> {
        self.note_drain("probe");
        // The box can open the report pipe only if its settings hold exactly that grant.
        let grant = crate::boxcfg::report_pipe_grant(report.pipe_path()).map_err(io::Error::other)?;
        let granted = self.sys.with(|s| s.written.as_ref().is_some_and(|w| w.values("OpenPipePath").any(|v| v == grant)));
        self.with(|s| s.grant_seen.push(granted));
        if !granted {
            return Err(io::Error::new(io::ErrorKind::NotFound, "the probe could not open the report pipe (the box has no OpenPipePath for it)"));
        }
        if let (Some(req), Some(tx)) = self.with(|s| (s.request_during_probe, s.control_tx.clone())) {
            let (rtx, rrx) = std::sync::mpsc::channel();
            let sent = tx.send(ControlRequest::new(req, 4243, rtx)).is_ok();
            let answer = if sent { rrx.recv_timeout(Duration::from_secs(1)).ok() } else { None };
            self.with(|s| s.probe_time_reply = Some(answer));
        }
        if self.with(|s| s.probe_launcher_in_job) {
            self.sys.with(|s| {
                s.procs.insert(7778, MockProc { created: 2, box_name: None, threads: vec![0], in_job: true, leaky: false });
            });
        }
        let probe_exe = PROBE_EXE;
        let client = match self.with(|s| if take_one(&mut s.silent_probes) { ProbeClient::NeverConnects } else { s.probe_client }) {
            ProbeClient::NeverConnects => return Err(io::Error::new(io::ErrorKind::NotConnected, "the probe never connected to the report pipe")),
            ProbeClient::Probe => crate::probe::PipeClient { pid: 4242, box_name: Some(box_name.into()), image: Some(probe_exe.into()) },
            ProbeClient::OtherBox => crate::probe::PipeClient { pid: 4242, box_name: Some("zts_other".into()), image: Some(probe_exe.into()) },
            ProbeClient::Unboxed => crate::probe::PipeClient { pid: 4242, box_name: None, image: Some(probe_exe.into()) },
            ProbeClient::OtherProgram => crate::probe::PipeClient { pid: 4242, box_name: Some(box_name.into()), image: Some("C:\\Windows\\System32\\cmd.exe".into()) },
        };
        crate::probe::check_client(&client, box_name, probe_exe).map_err(io::Error::other)?;
        // Someone in the box rewrites the plan file between zts writing it and the probe reading it.
        if self.with(|s| s.plan_tamper) {
            let mut text = fs::read_to_string(self.local(plan_file))?;
            text.push_str("sneaky\tread\tC:\\Windows\\win.ini\n");
            fs::write(self.local(plan_file), text)?;
        }
        let plan = fs::read_to_string(self.local(plan_file))?;
        // Like the probe: the plan is read once and must hash to what zts passed, before any check runs.
        if crate::probe::plan_hash(&plan) != plan_sha {
            self.with(|s| s.probe_runs += 1);
            // Like the probe: it reports the failure over the pipe (the exit code never reaches zts).
            return Ok(crate::probe::seal("status\t65\n", nonce).into_bytes());
        }
        let (leaks, race, race_body, write_fails) = self.with(|s| {
            s.probe_runs += 1;
            s.probe_plans.push(plan.clone());
            s.probe_nonces.push(nonce.to_string());
            (s.probe_leaks.clone(), s.probe_race.clone(), s.race_with_body, s.probe_write_fails.clone())
        });
        let box_root = self.box_root(box_name);
        // Racers: another process creates a file at a write target (the target
        // names end in a random tag, so tests name a suffix) after zts looked.
        // With `race_with_body` it holds exactly the text this probe would write:
        // the probe still cannot create the file, and says so.
        for l in plan.lines() {
            let mut it = l.splitn(3, '\t');
            let (Some(id), Some(_), Some(t)) = (it.next(), it.next(), it.next()) else { continue };
            if race.iter().any(|r| t.ends_with(r.as_str())) {
                let c = self.local(&copy_of(&box_root, t));
                fs::create_dir_all(c.parent().unwrap())?;
                if c.exists() {
                    // Another spelling of a target a racer already created: the first plan line wins.
                    continue;
                }
                if race_body {
                    fs::write(c, crate::probe::write_body(id))?;
                } else {
                    fs::write(c, b"somebody else's file")?;
                }
            }
        }
        // The folder the probe writes into (the title's home: where the plan is).
        let copy = self.local(&copy_of(&box_root, plan_file));
        let dir = copy.parent().unwrap();
        if let Some(target) = self.with(|s| s.probe_out_dir_link.clone()) {
            fs::create_dir_all(dir.parent().unwrap())?;
            if dir.exists() {
                fs::remove_dir_all(dir)?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, dir)?;
            #[cfg(not(unix))]
            let _ = &target; // links are only made on unix; the folder is created below
        }
        fs::create_dir_all(dir)?;
        if self.with(|s| s.probe_leaves_process) {
            self.sys.with(|s| {
                s.procs.insert(7777, MockProc { created: 1, box_name: Some(box_name.into()), threads: vec![0], in_job: true, leaky: false });
            });
        }
        let mut body = crate::probe::plan_line(plan_sha);
        let mut created: Vec<PathBuf> = Vec::new();
        for line in plan.lines() {
            let mut it = line.splitn(3, '\t');
            let (id, op, target) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            if op == "sbieset" {
                // The forms `win_probe.c` documents: an SbieIni that could not be started for lack of access,
                // or (when the plan "leaks") one that ran and exited 0.
                let default = if leaks.iter().any(|l| l == id) { "allowed\texit=0" } else { "denied\tspawn win32=5" };
                let says = self.with(|s| s.probe_sbieset.clone()).unwrap_or_else(|| default.to_string());
                body.push_str(&format!("{id}\t{says}\n"));
                continue;
            }
            if op == "regget" {
                let (key, name) = target.rsplit_once('\\').unwrap_or(("", target));
                match self.box_registry_value(box_name, key, name) {
                    Some(v) => body.push_str(&format!("{id}\tallowed\t{}\n", crate::probe::encode_data(&v))),
                    None => body.push_str(&format!("{id}\terror\twin32=2\n")),
                }
                continue;
            }
            let must_succeed = id.ends_with("own-exe") || id.ends_with("own-home");
            if !(must_succeed || leaks.iter().any(|l| l == id)) {
                body.push_str(&format!("{id}\tdenied\t5\n"));
                continue;
            }
            if op == "write" {
                let c = self.local(&copy_of(&box_root, target));
                fs::create_dir_all(c.parent().unwrap())?;
                match fs::OpenOptions::new().write(true).create_new(true).open(&c) {
                    Ok(mut w) => {
                        // Like the probe: the identity comes from the CREATE_NEW handle, before the write.
                        body.push_str(&crate::probe::created_line(id, file_id_of(&w.metadata()?)));
                        created.push(c);
                        if write_fails.iter().any(|f| f == id) {
                            body.push_str(&format!("{id}\terror\tcreated but not written (win32=112)\n"));
                            continue;
                        }
                        io::Write::write_all(&mut w, &crate::probe::write_body(id))?
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        body.push_str(&format!("{id}\terror\tfile already exists, left untouched\n"));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            body.push_str(&format!("{id}\tallowed\n"));
        }
        body.push_str(crate::probe::REPORT_END_OK);
        let sealed = crate::probe::seal(&body, nonce);
        if let Some(swap) = self.with(|s| s.probe_swap_created) {
            // What is at each created path when zts comes to delete it (someone in the box changed it).
            for c in &created {
                let bytes = fs::read(c)?;
                let other = c.with_file_name("swapped-in.tmp");
                match swap {
                    Swap::SameBytes => {
                        fs::write(&other, bytes)?;
                        fs::rename(&other, c)?;
                    }
                    Swap::OtherBytes => {
                        fs::write(&other, b"not the probe's text")?;
                        fs::rename(&other, c)?;
                    }
                    Swap::Folder => {
                        fs::remove_file(c)?;
                        fs::create_dir(c)?;
                    }
                    Swap::Truncated => fs::write(c, &bytes[..bytes.len() / 2])?,
                    Swap::Emptied => fs::write(c, b"")?,
                    Swap::Removed => fs::remove_file(c)?,
                    #[cfg(unix)]
                    Swap::Symlink => {
                        fs::write(&other, bytes)?;
                        fs::remove_file(c)?;
                        std::os::unix::fs::symlink(&other, c)?;
                    }
                    #[cfg(unix)]
                    Swap::HardLink => {
                        fs::hard_link(c, c.with_file_name("another-name-for-it"))?;
                    }
                    #[cfg(not(unix))]
                    Swap::Symlink | Swap::HardLink => {}
                }
            }
        }
        let text = match self.with(|s| s.out_forge) {
            None => sealed,
            Some(kind) => {
                let forged: String = plan.lines().map(|l| format!("{}\tallowed\n", l.split('\t').next().unwrap())).collect::<String>() + crate::probe::REPORT_END_OK;
                match kind {
                    OutForge::Unsealed => forged,
                    OutForge::WrongNonce => crate::probe::seal(&forged, "ffffffffffffffffffffffffffffffff"),
                    OutForge::Appended => format!("{sealed}extra\tallowed\n"),
                    OutForge::OtherPlan => crate::probe::seal(&body.replacen(&crate::probe::plan_line(plan_sha), &crate::probe::plan_line(&"0".repeat(64)), 1), nonce),
                }
            }
        };
        match self.with(|s| s.probe_exit) {
            // A probe that failed after it had its pipe says so as the report's only line.
            Some(code) => Ok(crate::probe::seal(&format!("status\t{code}\n"), nonce).into_bytes()),
            None => Ok(text.into_bytes()),
        }
    }
    fn desktop_microphone_blocked(&self) -> bool {
        self.with(|s| s.mic_blocked)
    }
    fn display_drivers(&self) -> Vec<String> {
        let own = if self.with(|s| s.basic_graphics) { "Microsoft" } else { "NVIDIA" };
        vec!["Microsoft".into(), own.into()]
    }
    fn trace_session_running(&self, tid: &str) -> io::Result<bool> {
        Ok(self.with(|s| s.trace_sessions.contains(tid)))
    }
    fn stop_trace_session(&self, tid: &str) -> io::Result<()> {
        self.with(|s| s.trace_sessions.remove(tid));
        Ok(())
    }
    fn monitors(&self, plan: &MonitorPlan) -> std::result::Result<Vec<Box<dyn BehaviorMonitor>>, String> {
        self.note_drain("monitors");
        self.with(|s| {
            s.monitor_decoys = plan.decoys.clone();
            s.monitor_exec_allow = plan.exec_allow.clone();
            s.monitor_closed = plan.trace.closed.clone();
            s.trace_sessions_at_monitor_start = s.trace_sessions.clone();
        });
        if let Some(e) = self.with(|s| s.fail_monitors.clone()) {
            return Err(e);
        }
        let (events, not_ready, opt, released) = self.with(|s| (s.monitor_events.clone(), s.monitor_not_ready.clone(), s.optional_monitor_not_ready.clone(), s.monitor_released.clone()));
        let mut v: Vec<Box<dyn BehaviorMonitor>> = vec![Box::new(ScriptMonitor { events, not_ready, required: true, released })];
        if let Some(why) = opt {
            v.push(Box::new(ScriptMonitor { events: vec![], not_ready: Some(why), required: false, released: None }));
        }
        Ok(v)
    }
    fn serve_control(&self, _: &str, tx: Sender<ControlRequest>) -> io::Result<Box<dyn ControlServer>> {
        self.with(|s| s.control_tx = Some(tx));
        Ok(Box::new(NoServer))
    }
    fn pipe_request(&self, _: &str, _: PipeRequest) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::NotFound, "no supervisor in tests"))
    }
    fn diagnostics(&self) -> Vec<Diagnostic> {
        vec![Diagnostic { check: "test platform".into(), ok: true, required: true, detail: "fake".into() }]
    }
}

/// An empty trace log that counts itself while somebody reads it.
struct QuietTrace(Arc<AtomicUsize>);
impl QuietTrace {
    fn counted_in(n: Arc<AtomicUsize>) -> Self {
        n.fetch_add(1, Ordering::SeqCst);
        QuietTrace(n)
    }
}
impl Drop for QuietTrace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl SbieTraceSource for QuietTrace {
    fn enable(&mut self) -> std::result::Result<(), String> {
        Ok(())
    }
    fn next_record(&mut self, _: Duration) -> std::result::Result<Option<TraceRecord>, String> {
        std::thread::sleep(Duration::from_millis(1));
        Ok(None)
    }
}

impl TestPlatform {
    fn note_drain(&self, step: &'static str) {
        self.with(|s| {
            let on = s.trace_drains.load(Ordering::SeqCst) > 0;
            s.drained_at.push((step, on));
        });
    }

    /// Every Windows path under the fake drive (for "nothing left behind" checks).
    pub fn all_files(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if fs::symlink_metadata(&p).map(|m| m.is_dir()).unwrap_or(false) {
                        walk(&p, out);
                    } else {
                        out.push(p);
                    }
                }
            }
        }
        let mut v = Vec::new();
        walk(&self.root, &mut v);
        v.iter().filter_map(|p| self.win_of(p)).collect()
    }
}
