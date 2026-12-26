//! The Sandboxie-Plus backend: one box per title, generated rules
//! audited against what the driver applies, a probe that proves them before
//! every launch, monitors that fail closed, and a supervisor that alone
//! freezes and resumes.

use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zts_core::alert::{AlertLog, NewAlert};
use zts_core::backend::{Diagnostic, LaunchOutcome, LaunchPlan, LaunchRequest, SandboxBackend, SupervisorState};
use zts_core::canary::{random_token, CanaryCatalog};
use zts_core::{disc, dotnet};
use zts_core::monitor::{spawn_monitor, BehaviorEvent, MonitorMessage};
use zts_core::needs;
use zts_core::policy::{announce, say_stderr, Action, Decision, PolicyEngine, Repeats, Severity, Tally};
use zts_core::profile::{AppChanges, AppKind, AudioMode, DisplayMode, GpuMode, Profile, APP_PREFIX};
use zts_core::report;
use zts_core::saves::Spot;
use zts_core::store::{new_title_id, InstanceRecord, Store, WIN_APPS};
use zts_core::tools::ToolRequirement;
use zts_core::programs::{is_registry_file, windows_file, WindowsFile};
use zts_core::{Result, ZtsError};

use crate::audit::{audit_applied, check_no_report_grant, check_probe_marker_absent, check_report_grant, reads_back_as, AppliedConfig};
use crate::boxcfg::{self, BoxConfig, BoxInput, StoreChain, PROGRAMDATA_ALLOW};
use crate::cleanup::{self, prelaunch_cleanup, CleanupInput};
use crate::control::{self, ControlHandle};
use crate::ctl::{HelperLog, JobCtl, SbieCtl};
use crate::helpers::{self, TitleHelperLog};
use crate::folders;
use crate::freeze::{kill_box, kill_box_until, FreezeOutcome, Freezer};
use crate::host::{Entry, HostFs, HostInfo, VolumeKind};
use crate::layout::{audit_at_rest, audit_store, check_store, secure_store, StoreAccess};
use crate::monitors::{session_name, startup_snapshot, TraceClasses, CREDENTIAL_STORES, SBIE_TRACE};
use crate::pipe::{self, PipeRequest};
use crate::platform::{ControlRequest, JobLimits, LaunchSpec, MonitorPlan, Platform, ProcId, Watchdog, MAX_START_FOLDER};
use crate::probe::{self, ProbeSetup, TestFile};
use crate::programs;
use crate::winpath;

/// Said when an app ends badly on a PC that shows its picture with nothing but Windows' own basic driver.
const NO_GRAPHICS_DRIVER: &str = "this PC has no driver for its graphics card, only the basic one of Windows, and most games need a real one: install the driver from AMD, Intel or NVIDIA (a virtual machine usually has none)";
/// How long `zts kill` waits for the box to empty.
/// How long teardown waits for a running `zts kill` (which holds the control lock)
/// before it gives up and keeps the instance record.
const TEARDOWN_CONTROL_WAIT: Duration = if cfg!(test) { Duration::from_millis(1200) } else { Duration::from_secs(30) };
/// [`KILL_TIMEOUT`] outside the unit tests.
pub const KILL_TIMEOUT_RELEASE: Duration = Duration::from_secs(10);
pub const KILL_TIMEOUT: Duration = if cfg!(test) { Duration::from_millis(300) } else { KILL_TIMEOUT_RELEASE };

/// Whether the box has to end. Once a kill was decided it stays decided: a
/// kill that failed leaves `Required`, which refuses resume; the supervisor
/// then retries in one background thread (`spawn_kill_retries`) and never
/// blocks an event or a control request on another attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Termination {
    #[default]
    None,
    Required,
    Done,
}

impl Termination {
    /// The first kill of the box (synchronous, so its outcome is recorded);
    /// `Err` = it still has processes.
    fn kill(&mut self, sbie: &dyn SbieCtl, job: &dyn JobCtl, box_name: &str, log: &dyn HelperLog) -> std::result::Result<(), String> {
        let r = kill_box(sbie, Some(job), box_name, KILL_TIMEOUT, log);
        *self = if r.is_ok() { Termination::Done } else { Termination::Required };
        r
    }
}

/// Pause between background kill attempts.
const KILL_RETRY_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 1000 });

/// The one retry path for a kill that failed: a worker that keeps killing the
/// box until it is empty. Dropping the `KillRetrier` (normal exit or error
/// unwinding alike) cancels the worker, has any in-flight terminate helper
/// ended, and joins it, so nothing outlives the run that started it, and the
/// title lock is only released afterwards.
struct KillRetrier {
    cancel: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl KillRetrier {
    fn spawn(sbie: Arc<dyn SbieCtl>, job: Arc<dyn JobCtl>, box_name: String, log: Arc<dyn HelperLog>) -> io::Result<KillRetrier> {
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let handle = std::thread::Builder::new().name("zts-kill-retry".into()).spawn(move || {
            while !c.load(Ordering::SeqCst) {
                match kill_box_until(&*sbie, Some(&*job), &box_name, KILL_TIMEOUT, &c, &*log) {
                    Ok(()) => return,
                    Err(_) if c.load(Ordering::SeqCst) => return,
                    Err(e) => zts_core::say_err!("zts: the box must be killed and the kill failed again: {e}; retrying (or run `zts kill`)"),
                }
                let until = std::time::Instant::now() + KILL_RETRY_PAUSE;
                while !c.load(Ordering::SeqCst) && std::time::Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        })?;
        Ok(KillRetrier { cancel, handle: Some(handle) })
    }
}

impl Drop for KillRetrier {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Supervisor loop tick.
const TICK: Duration = Duration::from_millis(100);
/// So many looks in a row must find nothing but the program that was started beside the title.
const BESIDE_LOOKS: u32 = 5;
/// Relative to a private home.
const STARTUP_REL: &str = "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
const PERSISTENCE_FILE: &str = "persistence.json";

/// The list to save as a baseline: `taken` if the final snapshot worked (an empty list that WAS read is saved as it
/// is), else `previous` with a warning that says what could not be read. Never an empty list for a failed read.
fn next_baseline(what: &str, taken: io::Result<Vec<String>>, previous: Vec<String>) -> (Vec<String>, Option<String>) {
    match taken {
        Ok(list) => (list, None),
        Err(e) => (previous, Some(format!("the final snapshot of {what} could not be taken ({e}); the previous baseline was kept, so the next session may report entries that were already there"))),
    }
}

/// Programs Sandboxie itself starts inside a box (COM/RPC, crypto, BITS and Windows Update stand-ins), from its own
/// install folder.
const SANDBOXIE_BOX_HELPERS: &[&str] = &["Start.exe", "SandboxieRpcSs.exe", "SandboxieDcomLaunch.exe", "SandboxieCrypto.exe", "SandboxieBITS.exe", "SandboxieWUAU.exe"];

/// Splits a final persistence snapshot into what a check saw (in the run's starting baseline, or reported during the
/// run) and what it did not.
fn evaluated_only(taken: Vec<String>, baseline: &[String], reported: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    taken.into_iter().partition(|e| baseline.contains(e) || reported.contains(e))
}

pub struct SandboxieBackend {
    plat: Arc<dyn Platform>,
    /// The store `kill`, `doctor` and the watchdog open: the process's `ZTS_HOME` for the real backend
    /// ([`crate::sys::backend`]), given explicitly everywhere else, so a test never opens the store of the shell it
    /// was started from.
    zts_home: Option<String>,
}

fn refuse(msg: impl Into<String>) -> ZtsError {
    ZtsError::Unsupported(msg.into())
}

fn gate_failure(what: &str, problems: &[String]) -> ZtsError {
    refuse(format!("launch gate: {what} ({} problem(s)):\n  {}", problems.len(), problems.join("\n  ")))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// The policy decision for an event from `source`: denied opens reported by
/// Sandboxie's trace were prevented; everything else is after the fact.
pub(crate) fn decide_for(engine: &PolicyEngine, source: &str, event: &BehaviorEvent) -> Decision {
    let d = engine.decide(event);
    if source == SBIE_TRACE {
        d.prevented()
    } else {
        d
    }
}

/// The stderr line for an alert. A lost monitor is named with its reason: the
/// kind alone does not say what to fix.
fn alert_line(severity: Severity, event: &BehaviorEvent, rule: &str, applied: &str) -> String {
    let lost = match event {
        BehaviorEvent::MonitorLost { monitor, reason } => format!(": {monitor}: {reason}"),
        _ => String::new(),
    };
    format!("zts: [{severity:?}] {} ({rule}){lost} -> {applied}", event.kind())
}

/// `\Device\HarddiskVolumeN\rest` for a drive path (what ETW and the trace report).
fn device_form(host: &HostInfo, p: &str) -> Option<String> {
    let (vol, m) = host
        .volumes
        .iter()
        .flat_map(|v| v.mount_points.iter().map(move |m| (v, m)))
        .filter(|(_, m)| winpath::within(p, m))
        .max_by_key(|(_, m)| m.len())?;
    let rest = p.get(m.len()..).unwrap_or("").trim_start_matches('\\');
    Some(if rest.is_empty() { vol.device.clone() } else { format!("{}\\{rest}", vol.device) })
}

/// Every folder from `box_root` down to the parent of `path` is a real folder
/// (no link or other reparse point), so a host-side read or delete of `path`
/// stays inside the box root.
fn check_box_parent(plat: &dyn Platform, box_root: &str, path: &str) -> std::result::Result<(), String> {
    cleanup::check_chain(&plat.local(box_root), &plat.local(&parent_of(path))).map_err(|e| e.to_string())
}

/// The files the probe will write into the box copy must not exist yet
/// (their names carry this run's random tag). An existing one refuses the
/// launch and is left alone; afterwards, only these files are cleaned up.
fn claim_box_files(plat: &dyn Platform, box_root: &str, paths: &[String]) -> Result<()> {
    for p in paths {
        check_box_parent(plat, box_root, p).map_err(|e| refuse(format!("launch gate: {e}")))?;
        match plat.fs().stat(p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(refuse(format!("launch gate: cannot check {p} before the probe: {e}"))),
            Ok(_) => return Err(refuse(format!("launch gate: {p} already exists before the probe ran; it was left untouched — investigate before running anything"))),
        }
    }
    Ok(())
}

/// What the parent's listing says about `path`: exactly one entry has that name, spelled exactly so, and it
/// is neither a folder nor a link. Names that differ only by case (a case-sensitive directory) are ambiguous.
fn listed_as_plain_file(fs: &dyn HostFs, path: &str) -> bool {
    let name = path.rsplit('\\').next().unwrap_or_default();
    let Ok(entries) = fs.list_dir(&parent_of(path)) else { return false };
    let mut same = entries.iter().filter(|e| winpath::fold(&e.name) == winpath::fold(name));
    matches!((same.next(), same.next()), (Some(e), None) if e.name == name && !e.is_dir && !e.reparse)
}

fn parent_of(p: &str) -> String {
    match p.rsplit_once('\\') {
        Some((parent, _)) if parent.ends_with(':') => format!("{parent}\\"),
        Some((parent, _)) => parent.to_string(),
        None => p.to_string(),
    }
}

/// What the title is started with: zts's own environment, and the profile's variables over it.
fn title_env(ctx: &Context, profile: &Profile) -> Vec<(String, String)> {
    let mut env = folders::box_env(&ctx.host, &ctx.home);
    for (k, v) in &profile.sandbox.env {
        env.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        env.push((k.clone(), v.clone()));
    }
    env
}

/// The files that `zts put` replaced, in the title's box folder.
const REPLACED_FILES: &str = "zts-replaced";

/// Facts shared by `plan` and `run`.
struct Context {
    host: HostInfo,
    store_root: String,
    chain: StoreChain,
    tid: String,
    siblings: Vec<String>,
    handle: ControlHandle,
    files_dir: String,
    home: String,
    app_changes: AppChanges,
    /// What the run starts, as the title sees it: the added file, or the program chosen from the box.
    exe: String,
    /// See [`BoxInput::disc`].
    disc: Option<String>,
}

impl Context {
    fn place<'a>(&'a self, box_root: &'a str) -> programs::BoxPlace<'a> {
        programs::BoxPlace { box_root, store_root: &self.store_root, home: &self.home, app_changes: self.app_changes }
    }

    fn input(&self, siblings: Vec<String>) -> BoxInput<'_> {
        BoxInput {
            host: &self.host,
            store_root: self.store_root.clone(),
            tid: self.tid.clone(),
            siblings,
            programdata_allow: PROGRAMDATA_ALLOW.iter().map(|s| s.to_string()).collect(),
            app_changes: self.app_changes,
            disc: self.disc.clone(),
        }
    }
}

/// The monitor threads of a run. What a monitor holds is released only by its drop (an ETW session otherwise
/// outlives zts), so they are stopped and waited for on every way out of `run`.
struct MonitorThreads {
    stop: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl MonitorThreads {
    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for MonitorThreads {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// What the watchdog found once its supervisor was gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// The instance is not recorded: the launch was torn down, or `zts kill` already ran.
    NothingToDo,
    /// The title was ended and its record removed.
    Ended,
}

/// How long the watchdog keeps trying to end a dead supervisor's title before it leaves it to `zts kill`.
const WATCHDOG_WINDOW: Duration = Duration::from_millis(if cfg!(test) { 2_000 } else { 120_000 });
/// First pause between its attempts, doubled up to [`WATCHDOG_MAX_PAUSE`].
const WATCHDOG_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 200 });
const WATCHDOG_MAX_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 5_000 });
const WATCHDOG_OPEN_RETRIES: u32 = 10;
/// How often a supervisor that cannot be waited for is asked about.
const WATCHDOG_POLL: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 500 });
/// How long a launch waits for its watchdog to say that it is armed (it retries its store open for about 2 s first),
/// and how often it asks.
const WATCHDOG_ARM_WAIT: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 30_000 });
const WATCHDOG_ARM_POLL: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 50 });

/// Wait until the watchdog says that it is armed. A watchdog that is merely alive may still be starting up, and one
/// whose start-up then fails leaves a title that nothing ends; one that has ended, or never says it, refuses the
/// launch before the title exists.
fn await_armed(w: &dyn Watchdog) -> Result<()> {
    let end = Instant::now() + WATCHDOG_ARM_WAIT;
    loop {
        if !w.is_running().unwrap_or(false) {
            return Err(refuse("the supervisor watchdog is not running, so the title would outlive a killed zts; run it again"));
        }
        if w.is_armed().unwrap_or(false) {
            return Ok(());
        }
        if Instant::now() >= end {
            return Err(refuse(format!(
                "the supervisor watchdog did not say it was armed within {} s, so the title would outlive a killed zts; run it again",
                WATCHDOG_ARM_WAIT.as_secs().max(1)
            )));
        }
        std::thread::sleep(WATCHDOG_ARM_POLL);
    }
}

/// The title ended because its supervisor did: the last word of the session in the alert log (the log exists, the
/// supervisor opened it; nothing is created).
fn record_supervisor_loss(store: &Store, inst: &InstanceRecord, applied: &str) {
    let event = BehaviorEvent::MonitorLost { monitor: "supervisor".into(), reason: format!("zts (pid {}) ended without ending the title", inst.supervisor_pid) };
    let decision = Decision { action: Action::Kill, rule: "monitor_lost".into(), severity: Severity::Critical, deny_syscall: false, enforcement: None };
    let written = store.open_existing_alert_log().and_then(|log| match log {
        Some(log) => log.append(NewAlert { sandbox_id: &inst.id, app: &inst.app, source: "watchdog", event: &event, decision: &decision, applied }).map(|_| ()),
        None => Ok(()),
    });
    if let Err(e) = written {
        zts_core::say_err!("zts: WARNING: the watchdog could not write to the alert log: {e}");
    }
}

/// Removes what a launch created and stops what it started, on every exit path.
struct RunGuard<'a> {
    plat: &'a dyn Platform,
    store: &'a Store,
    /// The title (its helper journal is consulted before the instance record goes).
    app: String,
    /// The title's helper journal (every Sandboxie helper zts starts is written down).
    log: Arc<dyn HelperLog>,
    /// Windows paths to remove (files, folders, links), most recent first.
    remove: Vec<String>,
    /// Folders made on the way to those. Others may use them in the meantime (Sandboxie puts the title's own box in the
    /// `C:\Sandbox\<user>` made for a test file), so they are taken back only if they are empty.
    parents: Vec<String>,
    /// Files the probe wrote into the box copy for its write checks, as
    /// `(box root, path, text, match)`: only files the authenticated probe result says it created
    /// (`CREATE_NEW` succeeded), with the text the probe writes into them. They are NEVER deleted
    /// (`cleanup`'s module comment says why). Once the box is confirmed empty and every folder from
    /// the box root down is checked (no links), each is checked through one read-only no-follow
    /// handle: a single-link regular file with no named stream whose bytes are that text (a prefix
    /// of it only if the probe reported its write failed); anything else is a problem. The probe's
    /// own file id is not compared: Sandboxie virtualizes it inside a box.
    box_check: Vec<(String, String, Vec<u8>, probe::BodyMatch)>,
    instance: Option<String>,
    /// The title's control lock while the launch's startup holds it (until the title is started). On an exit
    /// during startup the final journal check and the record removal use THIS lock: waiting for the control
    /// lock while this launch still holds it would only time out and keep the record for nothing.
    control: Option<zts_core::store::StoreLock>,
    /// Kill the box on drop (any exit after the job exists).
    kill: Option<(Arc<dyn JobCtl>, String)>,
    stop: Arc<AtomicBool>,
    /// The launch's watchdog. Disarmed only once the record is confirmed gone: while it is kept, the watchdog
    /// stays armed and tries again when zts has exited.
    watchdog: Option<Box<dyn Watchdog>>,
    /// Silent mode: notes are not printed (warnings and errors still are).
    quiet: bool,
}

impl RunGuard<'_> {
    /// Create `dir`, a folder of this launch alone, and what is missing above it.
    fn create_dir(&mut self, dir: &str) -> io::Result<()> {
        let own = !self.plat.local(dir).exists();
        self.create_parents(&parent_of(dir))?;
        self.make_dirs(dir)?;
        if own {
            self.remove.push(dir.to_string());
        }
        Ok(())
    }

    /// Create `dir` and what is missing above it, and remember which of them are new.
    fn create_parents(&mut self, dir: &str) -> io::Result<()> {
        let mut new = Vec::new();
        let mut cur = dir.to_string();
        while !self.plat.local(&cur).exists() {
            new.push(cur.clone());
            let parent = parent_of(&cur);
            if parent == cur {
                break;
            }
            cur = parent;
        }
        self.make_dirs(dir)?;
        self.parents.extend(new.into_iter().rev());
        Ok(())
    }

    /// Folders under private\ are born with the store's protected list.
    fn make_dirs(&self, dir: &str) -> io::Result<()> {
        self.store.create_private_dirs(&self.plat.local(dir)).map_err(|e| io::Error::other(e.to_string()))
    }

    /// Create a new file (never an existing one: that is refused with
    /// `AlreadyExists`, left untouched and not scheduled for removal).
    fn write_file(&mut self, path: &str, data: &[u8]) -> io::Result<()> {
        self.create_parents(&parent_of(path))?;
        // CREATE_NEW; under private\ the store's creator makes the file with its final list.
        let mut f = self.store.create_new_private_file(&self.plat.local(path))?;
        self.remove.push(path.to_string());
        io::Write::write_all(&mut f, data)
    }

    /// Remove every host-side fixture recorded so far (links are removed, never followed) and check the
    /// probe's files in the box copy, read-only; they are kept. Returns (problems, box-copy files checked and kept);
    /// each problem names what failed (a removal, or a check).
    fn clean_files(&mut self) -> (Vec<String>, Vec<String>) {
        let mut errs = Vec::new();
        let mut kept = Vec::new();
        for (root, p, text, mode) in std::mem::take(&mut self.box_check).into_iter().rev() {
            match self.check_box_file(&root, &p, &text, mode) {
                Ok(true) => kept.push(p),
                // The authenticated report says the probe wrote this file in full: its absence cannot be checked
                // and is a problem. (A failed write may have left anything, also nothing; that run fails anyway.)
                Ok(false) if mode == probe::BodyMatch::Exact => errs.push(format!("read-only check of the probe's file {p}: the probe reported writing it in full, but it is absent from the box copy")),
                Ok(false) => {}
                Err(e) => errs.push(format!("read-only check of the probe's file {p} (it is kept, never deleted): {e}")),
            }
        }
        for p in std::mem::take(&mut self.remove).into_iter().rev() {
            let l = self.plat.local(&p);
            let r = match fs::symlink_metadata(&l) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
                Ok(m) if cleanup::is_reparse(&m) => fs::remove_file(&l).or_else(|_| fs::remove_dir(&l)),
                Ok(m) if m.is_dir() => fs::remove_dir_all(&l),
                Ok(_) => fs::remove_file(&l),
            };
            if let Err(e) = r {
                errs.push(format!("cannot remove the probe fixture {p}: {e}"));
            }
        }
        // One that is in use stays, and an empty one that cannot be removed does no harm: neither is a problem.
        for p in std::mem::take(&mut self.parents).into_iter().rev() {
            let _ = fs::remove_dir(self.plat.local(&p));
        }
        (errs, kept)
    }

    /// Every fixture still recorded (host files, folders, the junction; files in the box copy), for messages
    /// that tell the user what was left in place.
    fn retained(&self) -> Vec<String> {
        self.remove.iter().rev().cloned().chain(self.box_check.iter().map(|(_, p, _, _)| p.clone())).collect()
    }

    /// What to run to end a box that could not be confirmed empty: the recorded instance when there is one.
    fn kill_hint(&self) -> String {
        match &self.instance {
            Some(id) => format!("`zts kill {id}`"),
            None => "`zts kill`".to_string(),
        }
    }

    /// Check one file the probe wrote into the box copy; it is never deleted. Every folder from the box
    /// root down must be a real folder; the file is then checked through one read-only no-follow handle
    /// (a link, a folder, a file with two hard links or a named stream, or one that does not hold the
    /// probe's text is reported). `Ok(true)` = there and checked, `Ok(false)` = absent.
    fn check_box_file(&self, box_root: &str, path: &str, text: &[u8], mode: probe::BodyMatch) -> std::result::Result<bool, String> {
        check_box_parent(self.plat, box_root, path)?;
        self.plat.check_probe_file(path, text, mode).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
thread_local! {
    /// Every note [`emit_note`] printed on this thread (tests read what reached the user, and when).
    static EMITTED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Print a note for the user now (stderr).
fn emit_note(msg: &str) {
    zts_core::say_err!("zts: note: {msg}");
    #[cfg(test)]
    EMITTED.with(|e| e.borrow_mut().push(msg.to_string()));
}

/// What a host request sent while the launch is still starting gets: nothing was done.
const STARTUP_REFUSAL: &str = "the title is still starting (the launch gate is running); nothing was done, ask again once it runs";

/// Puts a gate in front of the control requests: until the returned flag is set, every request is refused at once
/// with [`STARTUP_REFUSAL`]; after that it is passed on to the returned receiver. The thread ends when every sender
/// of `raw` is gone (the control pipe server stopped); a request that can no longer be passed on is refused.
fn startup_gate(raw: Receiver<ControlRequest>) -> io::Result<(Receiver<ControlRequest>, Arc<AtomicBool>)> {
    let (tx, rx) = channel();
    let serving = Arc::new(AtomicBool::new(false));
    let flag = serving.clone();
    std::thread::Builder::new().name("zts-control-gate".into()).spawn(move || {
        for r in raw {
            if !flag.load(Ordering::SeqCst) {
                let _ = r.reply.send(Err(STARTUP_REFUSAL.to_string()));
            } else if let Err(std::sync::mpsc::SendError(r)) = tx.send(r) {
                let _ = r.reply.send(Err("the supervisor is shutting down".to_string()));
            }
        }
    })?;
    Ok((rx, serving))
}

/// The note for probe files in the box copy that were checked and kept (never deleted: `cleanup`'s module comment).
fn kept_note(kept: &[String]) -> String {
    format!(
        "probe: the probe's write-check file(s) stay in the box copy (zts never deletes a file there: it cannot rule out a data stream added just before the delete); they are harmless and may be deleted by hand while the title is not running: {}",
        kept.join(", ")
    )
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let mut box_gone = true;
        if let Some((job, box_name)) = self.kill.take() {
            if let Err(e) = kill_box(&*self.plat.sbie(), Some(&*job), &box_name, KILL_TIMEOUT, &*self.log) {
                box_gone = false;
                zts_core::say_err!("zts: WARNING: cleanup kill of box {box_name} failed: {e}");
            }
        }
        // Fixtures are deleted only once the box is known to be empty: a process that may still run in it
        // could be using them, and deleting on a guess is not undoable.
        if box_gone {
            let (errs, kept) = self.clean_files();
            for e in errs {
                zts_core::say_err!("zts: WARNING: {e}");
            }
            if !kept.is_empty() && !self.quiet {
                emit_note(&kept_note(&kept));
            }
        } else {
            let kept = self.retained();
            if !kept.is_empty() {
                zts_core::say_err!(
                    "zts: WARNING: these probe files and folders were left in place because the box could not be confirmed empty (end it with {}, then remove them by hand): {}",
                    self.kill_hint(),
                    kept.join(", ")
                );
            }
        }
        if let Some(id) = self.instance.take() {
            // The record is how `zts kill` / `zts list` find a box that may
            // still be running: it goes only once the box is known to be empty
            // AND no Sandboxie helper of the title (a terminate that is still
            // running, e.g. one a concurrent `zts kill` started) may be alive.
            //
            // The final journal check and the removal happen under the control lock
            // (the title lock is already ours, so the order is the same as a kill's:
            // control, then title): a standalone `zts kill` that revalidated this record
            // either finishes first, and its helper is in the journal, or finds the
            // record gone. Without the lock, no removal.
            // During startup this launch still holds the control lock itself: that one is used.
            let control = match self.control.take() {
                Some(held) => Ok(held),
                None => self.store.lock_title_control_wait(&self.app, TEARDOWN_CONTROL_WAIT),
            };
            if let Err(e) = &control {
                zts_core::say_err!("zts: WARNING: instance {id} is kept: cannot take the title's control lock ({e}); run `zts kill {id}` if it is still running");
            } else {
                let helpers_pending = match helpers::blocking(self.store, &self.app, &*self.plat.procs()) {
                    Ok(v) => v,
                    Err(e) => vec![format!("the helper journal cannot be read ({e})")],
                };
                if box_gone && helpers_pending.is_empty() {
                    match self.store.remove_instance_checked(&id) {
                        // Nothing is left to watch. (Left running, it would find no record and do nothing.)
                        Ok(()) => {
                            if let Some(Err(e)) = self.watchdog.take().map(|w| w.disarm()) {
                                zts_core::say_err!("zts: WARNING: the watchdog could not be ended ({e}); it does nothing without the record");
                            }
                        }
                        Err(e) => zts_core::say_err!("zts: WARNING: instance {id} is kept: {e}"),
                    }
                } else if box_gone {
                    zts_core::say_err!("zts: WARNING: instance {id} is kept: {}", helpers::blocked_message(&self.app, &helpers_pending));
                } else {
                    zts_core::say_err!("zts: WARNING: instance {id} is kept because its box may still be running; run `zts kill {id}`");
                }
            }
            drop(control);
        }
    }
}

impl SandboxieBackend {
    /// A backend whose `kill`, `doctor` and watchdog open the default store (`%SystemDrive%\zts\<SID>`); see
    /// [`Self::with_zts_home`].
    pub fn new(plat: Arc<dyn Platform>) -> Self {
        SandboxieBackend { plat, zts_home: None }
    }

    /// The store root to open instead of the default (`ZTS_HOME`).
    pub fn with_zts_home(mut self, zts_home: Option<String>) -> Self {
        self.zts_home = zts_home;
        self
    }

    /// The watchdog's whole job (`zts __watchdog <id>`): wait for the supervisor of `instance_id` to end and then,
    /// if the instance is still recorded, do what `zts kill` does. A supervisor disarms its watchdog after a
    /// complete teardown, so a record that outlives it means the title may still run, with nothing watching it.
    pub fn watch_supervisor(&self, instance_id: &str) -> Result<Watch> {
        self.go_first();
        let home = self.zts_home.clone();
        // It starts while the supervisor is still writing in the store, so a failure to open it is tried again.
        let mut tries = 0;
        let store = loop {
            match self.open_store(home.as_deref(), StoreAccess::ReadOnly) {
                Ok(s) => break s,
                Err(_) if tries < WATCHDOG_OPEN_RETRIES => {
                    tries += 1;
                    std::thread::sleep(WATCHDOG_PAUSE);
                }
                Err(e) => return Err(e),
            }
        };
        let recorded = || store.read_instance(instance_id);
        // Whom to wait for comes from the record, never from the command line.
        let Some(inst) = recorded()? else { return Ok(Watch::NothingToDo) };
        // From here on nothing can end this process before it has waited for the supervisor (a supervisor that cannot
        // be waited for is polled), so the launch may start its title: it asks for this word first.
        self.plat.watchdog_armed(instance_id).map_err(|e| ZtsError::io("saying that the watchdog is armed", e))?;
        let waited = inst.supervisor_started.is_some_and(|created| self.plat.wait_for_exit(inst.supervisor_pid, created).is_ok());
        if !waited {
            // It cannot be waited for: nothing is done until it is KNOWN to be gone.
            while self.supervisor_state(&inst) != SupervisorState::Gone {
                if matches!(recorded(), Ok(None)) {
                    return Ok(Watch::NothingToDo);
                }
                std::thread::sleep(WATCHDOG_POLL);
            }
        }
        // `zts add` / `zts remove` stay out while the title is being ended.
        let _run = store.lock_for_run().ok();
        let end = Instant::now() + WATCHDOG_WINDOW;
        let mut pause = WATCHDOG_PAUSE;
        let failed = loop {
            if matches!(recorded(), Ok(None)) {
                return Ok(Watch::NothingToDo);
            }
            // `zts kill`: the control lock, the record unchanged, job and box ended, helpers confirmed, record removed.
            let why = match self.kill(&inst) {
                Ok(()) => match recorded() {
                    Ok(None) => break None,
                    Ok(Some(_)) => "the instance record was kept".to_string(),
                    Err(e) => e.to_string(),
                },
                Err(e) => e.to_string(),
            };
            if Instant::now() >= end {
                break Some(why);
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(WATCHDOG_MAX_PAUSE);
        };
        let applied = match &failed {
            None => "killed by the watchdog (the box reports no processes)".to_string(),
            Some(why) => format!("the watchdog could not end the title: {why}; run `zts kill {instance_id}`"),
        };
        record_supervisor_loss(&store, &inst, &applied);
        // Windows releases a dead process's file locks only "when resources allow", so `kill()` may have found the
        // title lock still taken and left the ETW session. A new launch that holds the lock stops it itself.
        if let Ok(tid) = store.title_id(&inst.app) {
            while self.plat.trace_session_running(&tid).unwrap_or(false) {
                if let Ok(_title) = store.lock_title(&inst.app) {
                    self.stop_trace(&tid);
                    break;
                }
                if Instant::now() >= end {
                    break;
                }
                std::thread::sleep(WATCHDOG_PAUSE);
            }
        }
        match failed {
            None => Ok(Watch::Ended),
            Some(why) => Err(ZtsError::Sandbox(why)),
        }
    }

    /// The Windows store: `ZTS_HOME` if given, else
    /// `%SystemDrive%\zts\<user SID>`, checked (location, chain, owner, ACL)
    /// before anything reads or writes it.
    pub fn open_store(&self, zts_home: Option<&str>, access: StoreAccess) -> Result<Store> {
        let host = self.plat.host()?;
        let root = match zts_home {
            Some(h) => h.to_string(),
            None => format!("{}:\\zts\\{}", host.system_drive, host.sid),
        };
        let chain = boxcfg::check_store_root(&host, self.plat.fs(), &root).map_err(|e| match e {
            ZtsError::Io { context, source } if source.kind() == io::ErrorKind::NotFound => refuse(format!(
                "the zts store {root} does not exist ({context}); the zts installer creates it (run it once from this account)"
            )),
            other => other,
        })?;
        check_store(&host, self.plat.fs(), &chain.store_root, access)?;
        // A store opened for modification creates everything under private\
        // protected from its first instant; the creator belongs to this store
        // alone. A read-only store creates nothing.
        let creator = match access {
            StoreAccess::Mutating => self.plat.private_creator(&chain.store_root),
            StoreAccess::ReadOnly => None,
        };
        Ok(Store::windows(&self.plat.local(&chain.store_root)).with_private_creator(creator))
    }

    /// Profile settings the Windows backend can't honour are refused.
    /// Returns notes for the plan.
    pub fn check_profile(&self, p: &Profile) -> Result<Vec<String>> {
        if p.app.kind != AppKind::Windows {
            return Err(refuse(format!("{} is a {:?} title; the Sandboxie backend runs Windows programs only", p.app.name, p.app.kind)));
        }
        if p.display.mode == DisplayMode::Gamescope {
            return Err(refuse("display.mode = gamescope is Linux-only; use \"native\" (or \"none\") on Windows"));
        }
        if p.sandbox.app_writable {
            return Err(refuse("sandbox.app_writable is not supported on Windows: a title changes its own copy of its files, in the box (sandbox.app_changes)"));
        }
        if p.gpu.mode == GpuMode::Allowlist {
            return Err(refuse("gpu.mode = allowlist names Linux device nodes; Windows boxes share the host GPU (use \"software\")"));
        }
        if p.audio.mode == AudioMode::OutputOnly && !self.plat.desktop_microphone_blocked() {
            return Err(refuse(
                "audio.mode = output_only needs microphone access for desktop apps turned off (Settings > Privacy > Microphone > \"Let desktop apps access your microphone\"): a Sandboxie box can't block capture on its own",
            ));
        }
        let mut notes = vec![
            "network: offline (network devices and the DNS resolver are closed in the box; loopback too)".to_string(),
            "Windows limitation: keyboard hooks, GetAsyncKeyState and screen capture are not fully blocked".to_string(),
        ];
        if p.display.mode == DisplayMode::Native {
            notes.push("display: native (the title draws on your desktop)".into());
        }
        if p.audio.mode == AudioMode::None {
            notes.push("audio: a Sandboxie box can't block audio output; \"none\" is not enforced on Windows".into());
        }
        if p.gpu.mode == GpuMode::Software {
            notes.push("gpu: the box uses the host GPU; \"software\" is not enforced on Windows".into());
        }
        Ok(notes)
    }

    fn context(&self, store: &Store, profile: &Profile) -> Result<Context> {
        let host = self.plat.host()?;
        let local_root = store.windows_root().ok_or_else(|| refuse("the Sandboxie backend needs the Windows store layout"))?;
        let root = self.plat.win(local_root).ok_or_else(|| refuse(format!("store root {} is not a drive path", local_root.display())))?;
        let chain = boxcfg::check_store_root(&host, self.plat.fs(), &root)?;
        let store_root = chain.store_root.clone();
        let app = &profile.app.name;
        let tid = store.title_id(app)?;
        let siblings = store.title_map()?.into_values().filter(|t| *t != tid).collect();
        let me = self.plat.current_process();
        let own = winpath::join(&winpath::join(&store_root, WIN_APPS), &tid);
        let files_dir = winpath::join(&own, "app\\files");
        let exe = match &profile.app.program {
            Some(p) => p.clone(),
            None => winpath::join(&files_dir, &profile.app.executable.replace('/', "\\")),
        };
        let disc = self.own_disc(&host, store, profile);
        Ok(Context { disc, home: winpath::join(&own, "home"), handle: ControlHandle::new(&tid, me.pid), host, store_root, chain, tid, siblings, files_dir, exe, app_changes: profile.sandbox.app_changes })
    }

    /// The device of a disc drive with the disc in it that the title came on. (An .iso that was opened is one.)
    fn own_disc(&self, host: &HostInfo, store: &Store, profile: &Profile) -> Option<String> {
        // (A drive without a disc has no file system.)
        let mut discs = host.volumes.iter().filter(|v| v.kind == VolumeKind::CdRom && !v.fs_name.is_empty()).peekable();
        discs.peek()?;
        let known = store.load_manifest(&profile.app.name).ok()??;
        let setup = profile.app.executable.rsplit('/').next().unwrap_or_default();
        discs.find(|v| v.mount_points.iter().any(|at| disc::has_only(&self.plat.local(at), &known, setup))).map(|v| v.device.clone())
    }

    /// A chosen program must still be in the box: it is the title's own file, which an uninstall or an update inside
    /// the box can take away.
    fn check_chosen_program(&self, ctx: &Context, profile: &Profile) -> Result<()> {
        let Some(program) = &profile.app.program else { return Ok(()) };
        let app = &profile.app.name;
        programs::check(self.plat.fs(), &ctx.place(&boxcfg::box_root(&ctx.host, &ctx.tid)), program)
            .map_err(|e| refuse(format!("{e}; choose another one with `zts programs {app}`, or go back to the added file with `zts programs {app} --use-added`")))
    }

    /// The program that is started with the title, and whether it is one in the box (which must still be there).
    fn beside(&self, ctx: &Context, profile: &Profile) -> Result<Option<(String, bool)>> {
        let Some(beside) = &profile.app.beside else { return Ok(None) };
        let in_box = beside.contains('\\');
        let path = if in_box { beside.clone() } else { winpath::join(&ctx.files_dir, &beside.replace('/', "\\")) };
        if in_box {
            programs::check(self.plat.fs(), &ctx.place(&boxcfg::box_root(&ctx.host, &ctx.tid)), &path)
                .map_err(|e| refuse(format!("{e}; it is to be started with the app: choose another one with `zts programs {} --beside <program>`, or none with `--beside \"\"`", profile.app.name)))?;
        }
        Ok(Some((path, in_box)))
    }

    /// Whether nothing of the title is left in the box but the program that was started with it. (What cannot be named
    /// counts as something else.)
    fn only_beside_is_left(&self, ctx: &Context, beside: &str, pids: &[u32]) -> bool {
        // A script runs in cmd.exe.
        let own = if windows_file(beside) == Some(WindowsFile::Script) {
            ["system32", "SysWOW64"].map(|system| Some(winpath::join(&winpath::join(&ctx.host.system_root(), "Windows"), &format!("{system}\\cmd.exe"))))
        } else {
            [Some(beside.to_string()), self.box_copy(ctx, beside)]
        };
        let procs = self.plat.procs();
        pids.iter().all(|pid| match procs.image_path(*pid) {
            Ok(image) => own.iter().flatten().any(|path| winpath::eq(path, &image)) || zts_core::programs::names_of_running([vec![image]]).is_empty(),
            Err(_) => false,
        })
    }

    /// Whether this PC has no display driver but the ones that every Windows has.
    fn only_basic_graphics(&self) -> bool {
        let made_by = self.plat.display_drivers();
        !made_by.is_empty() && made_by.iter().all(|maker| maker.eq_ignore_ascii_case("Microsoft"))
    }

    /// What is known about why the title ended with `code`, beyond the code itself.
    fn why_it_ended(&self, ctx: &Context, store: &Store, app: &str, code: i32) -> Option<String> {
        const DLL_NOT_FOUND: u32 = 0xC000_0135;
        const NOT_FOR_THIS_PROGRAM: u32 = 0xC000_007B;
        let program = self.plat.local(&self.as_the_box_sees(ctx, &ctx.exe)?);
        let brought = store.added_programs(app).unwrap_or_default();
        if ![DLL_NOT_FOUND, NOT_FOR_THIS_PROGRAM].contains(&(code as u32)) {
            return dotnet::why(&program, code, "", &brought, dotnet::Under::Windows);
        }
        let missing = needs::missing(&program, &mut |dll, is_64| self.find_dll(ctx, dll, is_64));
        needs::why(&missing, &brought)
    }

    /// The host path of the file that a program in the box gets for `path`: the box's own copy if there is one. A link in
    /// the box is not followed. `None`: there is no such file.
    fn as_the_box_sees(&self, ctx: &Context, path: &str) -> Option<String> {
        let plain = |p: &String| self.plat.fs().stat(p).is_ok_and(|e| !e.is_dir && !e.reparse);
        let copy = self.box_copy(ctx, path);
        if copy.as_ref().is_some_and(plain) {
            return copy;
        }
        Some(path.to_string()).filter(plain)
    }

    /// Where Windows finds `dll` for the title's program: next to it first, then in its system folders.
    fn find_dll(&self, ctx: &Context, dll: &str, is_64: bool) -> needs::Found {
        if let Some(own) = self.as_the_box_sees(ctx, &winpath::join(&parent_of(&ctx.exe), dll)) {
            return needs::Found::WithTheApp(self.plat.local(&own));
        }
        let windows = winpath::join(&ctx.host.system_root(), "Windows");
        let system = if is_64 { "System32" } else { "SysWOW64" };
        let in_windows = [winpath::join(&windows, system), windows].iter().any(|dir| self.as_the_box_sees(ctx, &winpath::join(dir, dll)).is_some());
        if in_windows { needs::Found::InWindows } else { needs::Found::Nowhere }
    }

    /// How the title is started, in its program's own folder (where games look for their data).
    ///
    /// Start.exe starts a program in the folder it was itself started in, so that one must exist on the host: for a
    /// program in the box it is the folder's box copy, which the box sees at its real place. A longer folder than
    /// Start.exe can hand on goes through `zts-probe.exe start`, which changes to it inside the box.
    fn launch_spec(&self, ctx: &Context, profile: &Profile) -> Result<LaunchSpec> {
        self.start_spec(ctx, profile, &ctx.exe, profile.app.program.is_some(), profile.app.started_args().clone())
    }

    /// [`Self::launch_spec`] for any program of the title.
    fn start_spec(&self, ctx: &Context, profile: &Profile, exe: &str, in_box: bool, args: Vec<String>) -> Result<LaunchSpec> {
        let env = title_env(ctx, profile);
        let folder = parent_of(exe);
        let of_windows = |name: &str| winpath::join(&winpath::join(&ctx.host.system_root(), "Windows\\system32"), name);
        if is_registry_file(exe) {
            // (What Windows does with a double-click asks a question first, and wants an administrator.)
            let args = vec!["import".into(), exe.to_string()];
            return Ok(LaunchSpec { box_name: ctx.handle.box_name.clone(), exe: of_windows("reg.exe"), args, cwd: ctx.host.system_root(), hidden: true, env });
        }
        let on_host = if in_box {
            self.box_copy(ctx, &folder).ok_or_else(|| refuse(format!("{folder} has no place in the box")))?
        } else {
            folder.clone()
        };
        let box_name = ctx.handle.box_name.clone();
        if on_host.encode_utf16().count() <= MAX_START_FOLDER {
            return Ok(LaunchSpec { box_name, exe: exe.to_string(), args, cwd: on_host, hidden: false, env });
        }
        let helper = self.plat.probe_exe().map_err(|e| ZtsError::io("finding zts-probe.exe", e))?;
        // (Start.exe opens an .msi with what belongs to it; the helper starts programs.)
        let opener = if windows_file(exe) == Some(WindowsFile::Installer) { vec![of_windows("msiexec.exe"), "/i".into()] } else { Vec::new() };
        let args = ["start".to_string(), folder].into_iter().chain(opener).chain([exe.to_string()]).chain(args).collect();
        Ok(LaunchSpec { box_name, exe: helper, args, cwd: "C:\\".into(), hidden: true, env })
    }

    /// A title that keeps every core busy must not keep zts from reading what the title does. Best-effort: without it
    /// zts works as well as any other program under that load, and what a monitor misses then still ends the title.
    fn go_first(&self) {
        if let Err(e) = self.plat.go_first() {
            zts_core::say_err!("zts: warning: zts runs at normal priority: {e}");
        }
    }

    /// A supervisor that was killed could not stop its ETW session. Left alone, such sessions pile up until ETW
    /// delivers nothing to anyone, and every launch refuses. Best-effort: what cannot be stopped is only reported.
    fn stop_trace(&self, tid: &str) {
        let stopped = self.plat.trace_session_running(tid).and_then(|on| if on { self.plat.stop_trace_session(tid) } else { Ok(()) });
        if let Err(e) = stopped {
            zts_core::say_err!("zts: warning: the leftover ETW session {} could not be stopped: {e}", session_name(tid));
        }
    }

    /// [`Self::stop_trace`] for every title of this store that no supervisor holds. `own` is the title being
    /// launched: its lock is the caller's. Sessions of anything else (another user's store, a removed title) are
    /// not ours to judge and stay.
    ///
    /// Returns whether another title is running, and its monitor with it.
    fn stop_leftover_traces(&self, store: &Store, own: &str) -> Result<bool> {
        let mut another_runs = false;
        for (name, tid) in store.title_map()? {
            // Asked first, so another title's lock is taken only when there is something to stop.
            if !self.plat.trace_session_running(&tid).unwrap_or(false) {
                continue;
            }
            let held = if name == own { None } else { store.lock_title(&name).ok() };
            if name == own || held.is_some() {
                self.stop_trace(&tid);
            } else {
                another_runs = true;
            }
        }
        Ok(another_runs)
    }

    fn monitor_names(profile: &Profile) -> Vec<String> {
        let mut v = vec![
            "ETW session zts-<tid> (Kernel-Process, Kernel-File; loss counters every 500 ms)".to_string(),
            "Sandboxie trace (denied opens of devices, credential stores, the store, siblings)".to_string(),
            "box autostart keys: Run/RunOnce, the Explorer policy Run keys, Winlogon Shell/Userinit, Windows Load/Run, the logon script, cmd AutoRun (against the record of the last session)".to_string(),
            "Startup folders (private home and its box copy)".to_string(),
            "volume arrival (a new volume is a lockdown gap)".to_string(),
        ];
        if profile.windows.require_sysmon {
            v.push("Sysmon (required by the profile)".into());
        }
        v
    }

    fn exec_allow(&self, ctx: &Context, profile: &Profile, beside: Option<&(String, bool)>) -> Vec<(String, String)> {
        // The added file is allowed either way: a program may start it again (a repair, an update).
        let added = profile.app.executable.replace('/', "\\");
        let file = winpath::join(&ctx.files_dir, &added);
        // It can replace itself (an update): the new file is in the box.
        let mut v: Vec<_> = self.box_copy(ctx, &file).into_iter().map(|inside| (inside, format!("{APP_PREFIX}{added}"))).collect();
        v.push((file, format!("{APP_PREFIX}{added}")));
        if let Some(program) = &profile.app.program {
            v.extend(self.box_copy(ctx, program).map(|inside| (inside, program.clone())));
        }
        if let Some((path, in_box)) = beside {
            v.extend(self.box_copy(ctx, path).map(|inside| (inside, path.clone())));
            if !in_box {
                v.push((path.clone(), path.clone()));
            }
        }
        for e in &profile.policy.windows.exec_allow {
            let host_path = match e.strip_prefix(APP_PREFIX) {
                Some(rest) => winpath::join(&ctx.files_dir, rest),
                None => e.clone(),
            };
            v.push((host_path, e.clone()));
        }
        // zts's own start helper (`launch_spec`); the title could only start itself with it.
        if let Ok(helper) = self.plat.probe_exe() {
            v.push((helper, "zts-probe.exe".into()));
        }
        // Sandboxie's own helpers, as the files in the folder its signed programs were verified in: the monitor
        // matches an exec by file identity, so a copy or a namesake elsewhere stays an unknown exec.
        if let Some(dir) = self.plat.sandboxie_dir() {
            for h in SANDBOXIE_BOX_HELPERS {
                v.push((winpath::join(&dir, h), format!("sandboxie:{h}")));
            }
        }
        v
    }

    fn trace_classes(&self, ctx: &Context, sibling_boxes: &[String]) -> TraceClasses {
        let host = &ctx.host;
        let mut closed = Vec::new();
        let mut add = |tree: String, class: &str| {
            if let Some(d) = device_form(host, &tree) {
                closed.push((d, class.to_string()));
            }
            closed.push((tree, class.to_string()));
        };
        for p in &host.profiles {
            for (rel, class) in CREDENTIAL_STORES {
                add(winpath::join(p, rel), class);
            }
        }
        for d in boxcfg::steam_dirs(host) {
            add(d, "steam");
        }
        add(winpath::join(&ctx.store_root, zts_core::store::WIN_PRIVATE), "store-private");
        for s in &ctx.siblings {
            add(winpath::join(&winpath::join(&ctx.store_root, WIN_APPS), s), "sibling-title");
        }
        for b in sibling_boxes {
            add(b.clone(), "sibling-box");
        }
        // The rules close every registered sibling's box whether or not it exists yet; a denied open there is a
        // sibling-box access too, even for a box another title creates while this one runs.
        for s in &ctx.siblings {
            add(boxcfg::box_root(host, s), "sibling-box");
        }
        let mut network: Vec<String> = boxcfg::NETWORK_DEVICES.iter().chain(boxcfg::REDIRECTOR_DEVICES).map(|s| s.to_string()).collect();
        network.push("\\\\localhost\\".into());
        let raw = boxcfg::RAW_NETWORK_DEVICES.iter().map(|s| s.to_string()).collect();
        TraceClasses { network, raw, dns: vec!["\\RPC Control\\DNSResolver".into()], closed }
    }

    /// Other box folders under `C:\Sandbox\<user>\`.
    fn sibling_boxes(&self, ctx: &Context) -> Vec<String> {
        let dir = ctx.host.user_sandbox_dir();
        self.plat
            .fs()
            .list_dir(&dir)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.is_dir && !e.name.eq_ignore_ascii_case(&ctx.handle.box_name))
            .map(|e| winpath::join(&dir, &e.name))
            .collect()
    }

    /// An entry the PC keeps in the write-only folder `dir` and the box has no copy of (`true`: a folder), for the probe
    /// to look for in vain. `None`: there is none, or zts may not list the folder, and the title runs as the same user.
    fn something_hidden_in(&self, ctx: &Context, dir: &str) -> Result<Option<(String, bool)>> {
        let mut found = None;
        let mut look = |e: Entry| {
            let path = winpath::join(dir, &e.name);
            let usable = !e.reparse && !e.name.contains(char::REPLACEMENT_CHARACTER) && !e.name.contains(char::is_control) && path.encode_utf16().count() <= probe::MAX_TARGET_UTF16;
            if usable && self.box_copy(ctx, &path).is_some_and(|c| matches!(self.plat.fs().stat(&c), Err(e) if e.kind() == io::ErrorKind::NotFound)) {
                found = Some((path, e.is_dir));
            }
            found.is_none()
        };
        match self.plat.fs().visit_dir(dir, &mut look) {
            Ok(()) => Ok(found),
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => Ok(None),
            Err(e) => Err(refuse(format!("launch gate: cannot look into {dir} for the probe's check: {e}"))),
        }
    }

    fn box_copy(&self, ctx: &Context, win: &str) -> Option<String> {
        winpath::box_copy_path(&boxcfg::box_root(&ctx.host, &ctx.tid), win)
    }

    fn startup_dirs(&self, ctx: &Context) -> Vec<(String, String)> {
        let home_startup = winpath::join(&ctx.home, STARTUP_REL);
        let mut v = vec![("home".to_string(), home_startup.clone())];
        if let Some(b) = self.box_copy(ctx, &home_startup) {
            v.push(("box".to_string(), b));
        }
        v
    }

    fn load_persistence(store: &Store, app: &str) -> (Vec<String>, Vec<String>) {
        let read = || -> Option<serde_json::Value> {
            let p = store.title_state_dir(app).ok()?.join(PERSISTENCE_FILE);
            serde_json::from_str(&fs::read_to_string(p).ok()?).ok()
        };
        let list = |v: &serde_json::Value, k: &str| -> Vec<String> {
            v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default()
        };
        match read() {
            Some(v) => (list(&v, "run_keys"), list(&v, "startup")),
            None => (Vec::new(), Vec::new()),
        }
    }

    fn save_persistence(&self, store: &Store, app: &str, run_keys: &[String], startup: &[String]) -> Result<()> {
        let p = store.title_state_dir(app)?.join(PERSISTENCE_FILE);
        let v = serde_json::json!({ "run_keys": run_keys, "startup": startup });
        store.write_private_file(&p, (serde_json::to_string_pretty(&v).expect("serializes") + "\n").as_bytes())
    }

    /// Plant the test files. This happens *before* the rules are generated:
    /// a file beside a chain folder is a new entry at that level, and only
    /// entries present at generation are closed.
    /// Returns only the files actually planted: a read check on a file that
    /// is not there would "pass" without proving anything.
    fn plant_test_files(&self, g: &mut RunGuard<'_>, setup: &ProbeSetup<'_>) -> Result<(Vec<TestFile>, Vec<String>)> {
        let mut notes = Vec::new();
        let mut planted = Vec::new();
        for f in setup.files(random_token) {
            let body = if f.id == "private-run" {
                format!("{{\"id\":\"zts-probe\",\"token\":\"{}\"}}\n", f.token)
            } else {
                format!("zts probe test file (safe to delete)\ntoken={}\n", f.token)
            };
            match g.write_file(&f.path, body.as_bytes()) {
                Ok(()) => planted.push(f),
                Err(e) if f.required => return Err(refuse(format!("launch gate: cannot plant the probe test file {}: {e}", f.path))),
                Err(e) => notes.push(format!(
                    "probe: no test file beside {} ({e}); the probe still lists that level's closed entries and the rule audit covers it",
                    parent_of(&f.path)
                )),
            }
        }
        Ok((planted, notes))
    }

    /// Write `cfg` into the box section (only the keys that differ from what the driver applies now), make the driver
    /// reload, and read back what it applies.
    fn apply_box_config(&self, host: &HostInfo, cfg: &BoxConfig, log: &dyn HelperLog) -> io::Result<AppliedConfig> {
        let sbie = self.plat.sbie();
        sbie.write_box(cfg, &|k, w, r| reads_back_as(k, w, r, host), log)?;
        sbie.reload()?;
        sbie.read_applied(&cfg.name)
    }

    /// Run the probe, evaluate its report and clean up; `Err` refuses the launch.
    #[allow(clippy::too_many_arguments)]
    fn run_probe(&self, g: &mut RunGuard<'_>, ctx: &Context, setup: &ProbeSetup<'_>, files: &[TestFile], cfg: &BoxConfig, input: &BoxInput<'_>, job: &Arc<dyn JobCtl>) -> Result<()> {
        self.plat
            .create_junction(&setup.junction, &ctx.host.system_root())
            .map_err(|e| refuse(format!("launch gate: cannot create the probe junction {}: {e}", setup.junction)))?;
        g.remove.push(setup.junction.clone());
        let checks = probe::checks(setup, files, self.plat.aliases());
        let plan_file = winpath::join(&ctx.home, &format!("{}-plan.txt", setup.top_dir));
        let input_text = probe::render_input(&checks).map_err(|e| refuse(format!("launch gate: {e}")))?;
        g.write_file(&plan_file, input_text.as_bytes()).map_err(|e| ZtsError::io("writing the probe plan", e))?;
        // The box copy is where the probe's files land. The names carry this
        // run's tag. The probe's RESULT does not travel through any file or through
        // Start.exe (which carries neither stdout nor an exit code): it is sent over a
        // named pipe zts reserved for this run, which the box is granted for the probe's
        // lifetime only (see below). The write-check files are the probe's own; they
        // must not exist yet, and afterwards only a file the authenticated report says
        // the probe created (`CREATE_NEW`), once the box is empty, that is a single-link
        // regular file holding the probe's text, is deleted.
        let box_root = boxcfg::box_root(&ctx.host, &ctx.tid);
        let write_files: Vec<String> = checks.iter().filter(|k| k.op == probe::ProbeOp::Write).filter_map(|k| self.box_copy(ctx, &k.target)).collect();
        claim_box_files(&*self.plat, &box_root, &write_files)?;
        // The nonce goes to the probe on its command line only (not into the plan
        // file, not into any file the box can read): the probe seals its output
        // with it, and a result that is not sealed with it is not accepted.
        let nonce = probe::new_nonce();
        // The setting the probe's sbieset check plants is named after this run's plan hash: no setting
        // that was already there (inherited, or from another run) can be mistaken for it.
        let plan_sha = probe::plan_hash(&input_text);
        let marker = probe::sbieset_marker(&plan_sha);
        let sbie = self.plat.sbie();
        let mut problems: Vec<String> = Vec::new();
        let mut no_answer = None;

        // The report pipe is reserved BEFORE any rule names it (a taken name fails here), then the
        // box is granted that one exact pipe, and the grant is read back and checked on its own.
        let report = self.plat.open_report_server().map_err(|e| refuse(format!("launch gate: cannot reserve the report pipe: {e}")))?;
        let grant = boxcfg::report_pipe_grant(report.pipe_path()).map_err(|e| refuse(format!("launch gate: {e}")))?;
        let probe_cfg = cfg.with_setting("OpenPipePath", &grant);
        let mut granted = false;
        // True only once the box is CONFIRMED empty on this run's path (with or without a probe run): until then
        // something may still run in it (the known-folder registry import already ran a process in the box before
        // the grant was even written), and nothing it may use is deleted (below).
        let mut teardown_confirmed = false;
        match self.apply_box_config(&ctx.host, &probe_cfg, &*g.log) {
            Ok(applied) => {
                let mut gp = audit_applied(&probe_cfg, &applied, input, self.plat.fs());
                gp.extend(check_report_grant(&applied, report.pipe_path()));
                if gp.is_empty() {
                    granted = true;
                } else {
                    problems.extend(gp.into_iter().map(|p| format!("with the report pipe grant: {p}")));
                }
            }
            Err(e) => problems.push(format!("cannot write the report pipe grant: {e}")),
        }

        if granted {
            let ran = self.plat.run_probe(&ctx.handle.box_name, &**job, &plan_file, &plan_sha, &nonce, &*report);
            // What trusts the report is the pipe binding (the client was checked on one pinned
            // handle), the nonce seal and the plan hash, and `run_probe` returned only after that
            // very process was confirmed gone. Real Sandboxie leaves processes in
            // a box for a moment after `Start.exe /wait` returns (two, in nearly every lab run; which ones is not yet known), so
            // "the box still has processes" is normal and no gate failure. What matters is that
            // nothing may still be changing files in the box copy when zts reads or deletes there:
            // the box is therefore ended first, and the output is used and the copy touched only
            // once it is confirmed empty. A box that cannot be emptied is the failure.
            let mut empty = sbie.box_processes(&ctx.handle.box_name).map(|p| p.is_empty()).unwrap_or(false);
            // A run that failed is ended whatever the box looks like: `Start.exe` (the launcher) runs in the
            // job, not in the box, so an empty box says nothing about it, and it may yet start the probe.
            // The job is ended and the box confirmed empty before the grant is revoked or any file is touched.
            if !empty || ran.is_err() {
                // A probe that did not finish cleanly gets the job ended too (the gate fails anyway);
                // after a clean run only the box is ended, and the job stays usable.
                let job_to_end: Option<&dyn JobCtl> = if ran.is_ok() { None } else { Some(&**job) };
                match kill_box(&*sbie, job_to_end, &ctx.handle.box_name, KILL_TIMEOUT, &*g.log) {
                    Ok(()) => empty = true,
                    Err(e) => {
                        // A first listing that was empty proves nothing once this kill failed (the job-only launcher
                        // may still run): nothing is confirmed, nothing is read or deleted.
                        empty = false;
                        problems.push(format!("the box could not be emptied after the probe exited ({e}): its output was not used and its files were left in place"));
                    }
                }
            }
            teardown_confirmed = empty;
            if empty {
                let output = match ran {
                    // A probe that failed wrote nothing we may trust.
                    Err(e) => {
                        if e.kind() == io::ErrorKind::NotConnected {
                            no_answer = Some(e.to_string());
                        }
                        problems.push(format!("the probe could not run in the box: {e}; its output was not used and its files were left in place"));
                        None
                    }
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(t) => Some(t),
                        Err(_) => {
                            problems.push("the probe output is not UTF-8 text; its files were left in place".to_string());
                            None
                        }
                    },
                };
                if let Some(output) = &output {
                    let ev = probe::evaluate(&checks, files, output, &nonce);
                    problems.extend(ev.problems.iter().cloned());
                    if ev.cleanup_ok {
                        // Only the write checks the authenticated output says the probe created (a created
                        // file whose write then failed included) are looked at, read-only: the file at that
                        // path must be a single-link regular file holding the probe's text (all of it unless
                        // the write failed). It is never deleted; it stays and a note names it (`kept_note`).
                        for k in checks.iter().filter(|k| k.op == probe::ProbeOp::Write) {
                            if let (true, Some(f)) = (ev.created.contains_key(&k.id), self.box_copy(ctx, &k.target)) {
                                // A write the probe reported complete must still be there in full; only a failed one may be less.
                                let mode = if ev.wrote.contains(&k.id) { probe::BodyMatch::Exact } else { probe::BodyMatch::Prefix };
                                g.box_check.push((box_root.clone(), f, probe::write_body(&k.id), mode));
                            }
                        }
                    } else {
                        // Which write checks created a file is unknown (the report is not trusted), so every
                        // destination of a write check in the plan zts wrote is named, derived on the host.
                        let possible: Vec<String> = checks.iter().filter(|k| k.op == probe::ProbeOp::Write).filter_map(|k| self.box_copy(ctx, &k.target)).collect();
                        let named = if possible.is_empty() { String::new() } else { format!("; possible leftovers in the box copy (not checked, may be deleted by hand while the title is not running): {}", possible.join(", ")) };
                        problems.push(format!("the probe's write-check files were left in place (its report was not authentic, did not match the plan, or its creation records were inconsistent){named}"));
                    }
                }
            }
            // A probe that changed the box's settings (SbieIni set) shows up here. SbieIni changes the ini; the
            // driver (whose view zts reads) only follows a reload, so reload first. Inside a box `SbieIni set` exits
            // 0 whether or not it changed anything, so this read-back, not the probe's word, decides the sbieset check.
            let reloaded = sbie.reload();
            if let Err(e) = &reloaded {
                problems.push(format!("cannot reload the box settings after the probe: {e}"));
            }
            match sbie.read_applied(&ctx.handle.box_name) {
                Ok(applied) => {
                    problems.extend(audit_applied(&probe_cfg, &applied, input, self.plat.fs()).into_iter().map(|p| format!("after the probe: {p}")));
                    problems.extend(check_probe_marker_absent(&applied, &marker).into_iter().map(|p| format!("after the probe: {p}")));
                    problems.extend(check_report_grant(&applied, report.pipe_path()).into_iter().map(|p| format!("after the probe: {p}")));
                }
                Err(e) => problems.push(format!("cannot re-read the box settings after the probe: {e}")),
            }
        } else {
            // No probe ran, but the box is not known to be empty: the registry import ran in it, and the launcher
            // lives in the job. Both are ended and the box confirmed empty before any fixture is deleted.
            match kill_box(&*sbie, Some(&**job), &ctx.handle.box_name, KILL_TIMEOUT, &*g.log) {
                Ok(()) => teardown_confirmed = true,
                Err(e) => problems.push(format!("the box could not be emptied after the report pipe grant failed ({e})")),
            }
        }

        // The grant is revoked before anything else runs in the box (the title included), on every
        // path, a failed probe too; what the driver applies afterwards must be exactly the
        // generated rules again, with no report pipe rule anywhere.
        match self.apply_box_config(&ctx.host, cfg, &*g.log) {
            Ok(applied) => {
                problems.extend(audit_applied(cfg, &applied, input, self.plat.fs()).into_iter().map(|p| format!("after revoking the report pipe grant: {p}")));
                problems.extend(check_no_report_grant(&applied).into_iter().map(|p| format!("after revoking the report pipe grant: {p}")));
            }
            Err(e) => problems.push(format!("cannot revoke the report pipe grant: {e}; the title was not started")),
        }
        drop(report);
        // The grant is revoked best-effort above whatever happened; the fixtures are another matter. Test
        // files, the plan and the junction are deleted only once the box is confirmed empty. Otherwise
        // they stay: the guard retries the kill when the launch ends and cleans only if that is confirmed.
        if teardown_confirmed {
            let (errs, kept) = g.clean_files();
            problems.extend(errs);
            // Named NOW, as soon as the check is done: whatever fails later in the startup (this gate, a monitor,
            // the title's start) must not lose which files stay in the box copy.
            if !kept.is_empty() && !g.quiet {
                emit_note(&kept_note(&kept));
            }
        } else {
            problems.push(format!(
                "the probe's test files, plan and junction were left in place because the box could not be confirmed empty (a probe process may still use them); this launch tries once more to end the box when it exits and removes them if that works; otherwise the instance record stays: end the box with {}, then delete what remains by hand: {}",
                g.kill_hint(),
                g.retained().join(", ")
            ));
        }
        // (Its silence is then the only problem: the box is confirmed empty and has its own rules again.)
        if let (Some(why), 1) = (no_answer, problems.len()) {
            return Err(ZtsError::NoAnswer(format!("zts's check in the box did not answer ({why})")));
        }
        if !problems.is_empty() {
            return Err(gate_failure("the in-box probe reached something it must not (or failed at its own folders)", &problems));
        }
        Ok(())
    }

    fn handle_request(&self, r: ControlRequest, freezer: &mut Freezer, job: &Arc<dyn JobCtl>, term: &mut Termination, log: &dyn HelperLog) {
        // A request that waited past its deadline may have been given up by its client: answering it is fine, carrying
        // it out is not (a freeze nobody is waiting for any more).
        if std::time::Instant::now() >= r.deadline {
            let _ = r.reply.send(Err("the request arrived too late to be handled (it waited past its deadline); nothing was done, ask again".to_string()));
            return;
        }
        let sbie = self.plat.sbie();
        let procs = self.plat.procs();
        let reply = match pipe::authorize(&*sbie, r.client_pid) {
            Err(e) => Err(e),
            Ok(()) if *term == Termination::Done => Err("the box was killed".to_string()),
            // A kill was decided and failed: nothing may resume the box. The
            // retries run in the background; the answer comes from the state.
            Ok(()) if *term == Termination::Required => {
                Err("the box must be killed; the kill failed and is being retried; resume is refused; run `zts kill` if this persists".to_string())
            }
            Ok(()) => match r.req {
                PipeRequest::Status => Ok(if freezer.is_frozen() { "frozen".into() } else { "running".into() }),
                // A resume that reached the supervisor before the title was (last) frozen was asked by someone who
                // has not seen what froze it (a monitor lost, an alert in this very turn): it does not undo that
                // freeze. Asking again, now that it is frozen, is a decision about what they can see.
                PipeRequest::Resume if freezer.frozen_at().is_some_and(|at| r.arrived < at) => Err(
                    "the title was frozen after this request arrived (see `zts alerts`); nothing was done, ask again if it should be resumed".to_string(),
                ),
                PipeRequest::Resume => freezer.resume(&*procs, Some(&**job)).map(|n| format!("resumed {n} process(es)")),
                PipeRequest::Freeze => match freezer.freeze(&*sbie, &*procs, Some(&**job)) {
                    FreezeOutcome::Frozen { method, processes } => Ok(format!("frozen ({method}, {processes} process(es))")),
                    // Same rule as for policy events: a freeze that cannot
                    // be verified may have suspended only part of the box, so
                    // the box is killed rather than left half-frozen.
                    FreezeOutcome::MustKill(why) => {
                        let r = term.kill(&*sbie, &**job, freezer.box_name(), log);
                        zts_core::say_err!("zts: freeze requested over the control pipe could not be verified ({why}); escalated to kill");
                        Err(match r {
                            Ok(()) => format!("freeze could not be verified ({why}); escalated to kill: the box reports no processes"),
                            Err(e) => format!("freeze could not be verified ({why}); escalated to kill: KILL FAILED: {e}; run `zts kill`"),
                        })
                    }
                },
            },
        };
        let _ = r.reply.send(reply);
    }

    fn instance_handle(inst: &InstanceRecord) -> Result<ControlHandle> {
        ControlHandle::parse(&inst.control)
    }

    fn ask_supervisor(&self, inst: &InstanceRecord, req: PipeRequest) -> Result<String> {
        let h = Self::instance_handle(inst)?;
        if !self.supervisor_alive(inst) {
            return Err(refuse(format!(
                "the supervisor of {} is gone, and only it knows which processes it suspended; `zts kill {}` ends the box",
                inst.id, inst.id
            )));
        }
        let tid = h.box_name.trim_start_matches("zts_");
        let line = self.plat.pipe_request(&pipe::pipe_name(tid), req).map_err(|e| ZtsError::io("asking the supervisor", e))?;
        pipe::parse_reply(&line).map_err(ZtsError::Sandbox)
    }
}

/// How long `zts remove --delete-box` waits for Sandboxie to let go of the box's registry file: 10 s in all.
const BOX_DELETE_TRIES: u32 = 20;
const BOX_DELETE_PAUSE: Duration = Duration::from_millis(500);

impl SandboxieBackend {
    /// One try of [`SandboxBackend::run`].
    fn run_once(&self, req: &LaunchRequest<'_>, plan: &LaunchPlan, alerts: &AlertLog) -> Result<LaunchOutcome> {
        let profile = req.profile;
        let app = profile.app.name.clone();
        let id = req.instance_id.clone();
        self.check_profile(profile)?;
        let _lock = req.store.lock_for_run()?;
        // The profile in `req` may have been read before a `zts remove` of this title began and stopped halfway (it
        // releases the box and deletes saves). A remove holds the exclusive lock for all of that, so what is seen
        // here, under the shared lock, is settled: a title marked as being removed is never started.
        req.store.ensure_not_removing(&app)?;
        self.go_first();
        // Held until this function returns: no second launch of the title can
        // touch its box settings or box root, even before the instance record
        // and the control pipe exist.
        let _title = req.store.lock_title(&app).map_err(|e| match e {
            ZtsError::Usage(m) => refuse(m),
            e => e,
        })?;
        // Also held through startup (until the instance record is written): a
        // standalone `zts kill` that read an older record cannot act on this
        // launch's box, and a kill that is running makes this launch wait.
        let mut startup = Some(req.store.lock_title_control(&app).map_err(|e| match e {
            ZtsError::Usage(m) => refuse(m),
            e => e,
        })?);
        // A Sandboxie helper process (terminate, settings) from an earlier run, or
        // from a `zts kill`, that was never confirmed ended could still act on the
        // box name: nothing starts while one may be running. The journal is on
        // disk, so this holds for a fresh process too.
        let procs = self.plat.procs();
        let pending = helpers::blocking(req.store, &app, &*procs)?;
        if !pending.is_empty() {
            return Err(refuse(helpers::blocked_message(&app, &pending)));
        }
        let log: Arc<dyn HelperLog> = Arc::new(TitleHelperLog::new(req.store, &app));
        for i in req.store.list_instances()?.into_iter().filter(|i| i.app == app) {
            if self.supervisor_alive(&i) {
                return Err(refuse(format!("{app} is already running as {} (one running instance per title)", i.id)));
            }
            match self.control_state(&i).as_str() {
                "empty" => req.store.remove_instance_checked(&i.id).map_err(|e| refuse(format!("removing stale instance {}: {e}", i.id)))?,
                s => return Err(refuse(format!("{app} has an orphaned instance {} ({s}); `zts kill {}` first", i.id, i.id))),
            }
        }
        let ctx = self.context(req.store, profile)?;
        if plan.control != ctx.handle.format() {
            return Err(ZtsError::Sandbox("launch plan changed between planning and launch".into()));
        }
        self.check_chosen_program(&ctx, profile)?;
        let beside = self.beside(&ctx, profile)?;
        secure_store(&ctx.host, self.plat.fs(), &ctx.store_root)?;
        let problems = audit_store(req.store)?;
        if !problems.is_empty() {
            return Err(gate_failure("the store has unexpected contents", &problems));
        }
        // A store of an older zts holds files without the write right; all of them, so the program's own says it.
        let entry = req.store.files_dir(&app)?.join(profile.app.executable.replace('\\', "/"));
        if fs::metadata(&entry).is_ok_and(|m| m.permissions().readonly()) {
            req.store.unlock_files(&app)?;
        }
        let another_runs = self.stop_leftover_traces(req.store, &app)?;
        let sbie = self.plat.sbie();
        let procs = self.plat.procs();
        let box_name = ctx.handle.box_name.clone();
        let stop = Arc::new(AtomicBool::new(false));
        // Declared before the guard, so on an error it is dropped after it: the box is ended first, then the
        // monitor threads are waited for.
        let mut monitor_threads = MonitorThreads { stop: stop.clone(), handles: Vec::new() };
        // The guard owns the startup control lock from here on (see `RunGuard::control`).
        let mut g = RunGuard { plat: &*self.plat, store: req.store, app: app.clone(), log: log.clone(), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: None, control: startup.take(), kill: None, stop: stop.clone(), watchdog: None, quiet: profile.policy.silent };

        // A sibling title and a sibling box must exist before the rules are
        // generated, so the probe always has real ones to fail against.
        let mut siblings = ctx.siblings.clone();
        let sibling_tid = match siblings.first() {
            Some(s) => s.clone(),
            None => {
                let t = new_title_id();
                siblings.push(t.clone());
                t
            }
        };
        let existing_boxes = self.sibling_boxes(&ctx);
        let sibling_box = match existing_boxes.first() {
            Some(b) => b.rsplit('\\').next().unwrap_or_default().to_string(),
            None => boxcfg::box_name(&new_title_id()),
        };
        let top_dir = format!("zts-probe-{}", &random_token()[..8]);
        let job_name = ctx.handle.job_name.clone();
        let pipe_name = pipe::pipe_name(&ctx.tid);
        let chain_folders: Vec<String> = ctx.chain.levels.iter().map(|(f, _)| f.clone()).filter(|f| !winpath::eq(f, &ctx.chain.volume_root)).collect();
        let mut setup = ProbeSetup {
            host: &ctx.host,
            store_root: &ctx.store_root,
            tid: &ctx.tid,
            exe_rel: &profile.app.executable.replace('/', "\\"),
            sibling_tid: &sibling_tid,
            sibling_box: &sibling_box,
            top_dir: &top_dir,
            chain_folders,
            extra_closed_dirs: Vec::new(),
            hidden: Vec::new(),
            sandboxie_inis: Vec::new(),
            box_name: &box_name,
            job_name: &job_name,
            pipe_name: &pipe_name,
            junction: winpath::join(&ctx.home, &format!("{top_dir}-j")),
            app_changes: ctx.app_changes,
        };
        for d in setup.pre_generation_dirs() {
            g.create_dir(&d).map_err(|e| ZtsError::io(format!("creating probe folder {d}"), e))?;
        }
        let (test_files, mut notes) = self.plant_test_files(&mut g, &setup)?;

        // Rules: generate, write, reload, read back, audit.
        let input = ctx.input(siblings);
        // Every closed folder on each level of the store chain (the
        // drive root included, so `$Recycle.Bin` of the store's drive) must
        // also fail to list. This needs no test file, so it still holds
        // where one could not be planted.
        let chain_levels: Vec<&String> = ctx.chain.levels.iter().map(|(d, _)| d).collect();
        // An entry that cannot be checked refuses: skipping it would leave a
        // closed folder without its list check. The one exception loses no
        // check: an entry that cannot be queried (the kernel holds
        // `pagefile.sys` and its like) and that the folder listing reports as a
        // plain file, which never has a list check.
        let levels = boxcfg::level_rules(&input, &ctx.chain, self.plat.fs())?;
        for d in &levels.write_only {
            setup.hidden.extend(self.something_hidden_in(&ctx, d)?);
        }
        for p in levels.closed.into_iter().filter(|p| chain_levels.iter().any(|l| winpath::eq(&parent_of(p), l))) {
            match self.plat.fs().stat(&p) {
                Ok(e) if e.is_dir => setup.extra_closed_dirs.push(p),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied && listed_as_plain_file(self.plat.fs(), &p) => {}
                Err(e) => return Err(refuse(format!("launch gate: cannot check the closed entry {p} for the probe's list check: {e}"))),
            }
        }
        for f in boxcfg::sandboxie_inis(&ctx.host) {
            match self.plat.fs().stat(&f) {
                Ok(_) => setup.sandboxie_inis.push(f),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                // It is there, and the probe reads it all the same.
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => setup.sandboxie_inis.push(f),
                Err(e) => return Err(refuse(format!("launch gate: cannot check {f} for the probe's read check: {e}"))),
            }
        }
        let cfg = boxcfg::generate(&input, self.plat.fs())?;
        sbie.write_box(&cfg, &|k, w, r| reads_back_as(k, w, r, &ctx.host), &*log).map_err(|e| ZtsError::io("writing the box settings", e))?;
        sbie.reload().map_err(|e| ZtsError::io("reloading Sandboxie's configuration", e))?;
        let applied = sbie.read_applied(&box_name).map_err(|e| ZtsError::io("reading back the applied box settings", e))?;
        let problems = audit_applied(&cfg, &applied, &input, self.plat.fs());
        if !problems.is_empty() {
            return Err(gate_failure("the settings Sandboxie applies differ from the generated rules", &problems));
        }

        // Pre-launch cleanup of the box copy.
        let store_copy = self.box_copy(&ctx, &ctx.store_root).ok_or_else(|| refuse("store root is not a drive path"))?;
        let auto_delete = applied.box_section.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("AutoDelete")).map(|(_, v)| v.as_str());
        let box_root = self.plat.local(&cfg.box_root);
        let cleanup_in = CleanupInput { box_root: &box_root, store_in_box: &self.plat.local(&store_copy), tid: &ctx.tid, auto_delete, app_changes: ctx.app_changes };
        prelaunch_cleanup(&cleanup_in)?;
        // A title that IS a known program gets none of that program's own decoys. A copy that an older build's decoy
        // left in the box (the program opened it for writing) is taken back too, if it is still exactly ours.
        let catalog = CanaryCatalog::standard();
        for gone in cleanup::retire_decoy_copies(&cleanup_in, &catalog.own_decoys(&profile.app.executable))? {
            if !g.quiet {
                emit_note(&format!("removed a copy of an old zts decoy from the box ({}): the program would have read it as its own data", gone.display()));
            }
        }

        let limits = JobLimits {
            memory_bytes: match profile.memory_max_bytes() {
                Some(zts_core::profile::SizeLimit::Bytes(b)) => Some(b),
                _ => None,
            },
            active_processes: profile.sandbox.pids_max,
        };
        let job = self.plat.create_job(&job_name, limits).map_err(|e| ZtsError::io(format!("creating job object {job_name}"), e))?;
        g.kill = Some((job.clone(), box_name.clone()));
        // The instance record exists before ANYTHING runs in the box (the registry import below is the first): if
        // a teardown during startup cannot confirm the box empty, the record stays, `zts kill <id>` can end the box
        // and reap it, and the next launch of the title checks the actual box before reusing it (stale record:
        // empty box = removed, anything else = refused). The startup control lock is still held, so no standalone
        // kill acts on it before the title is started.
        let me = self.plat.current_process();
        req.store.write_instance(&InstanceRecord {
            id: id.clone(),
            app: app.clone(),
            backend: self.name().into(),
            supervisor_pid: me.pid,
            control: ctx.handle.format(),
            started_ms: now_ms(),
            supervisor_started: Some(me.created),
        })?;
        g.instance = Some(id.clone());
        // From here on something can run in the box, and none of it is in zts's job: if zts is killed, only
        // the watchdog ends it. No watchdog, nothing runs.
        g.watchdog = Some(self.plat.spawn_watchdog(&id).map_err(|e| ZtsError::io("starting the supervisor watchdog", e))?);

        // Known folders in the box's registry, folders in the home.
        for rel in folders::home_folders() {
            fs::create_dir_all(self.plat.local(&winpath::join(&ctx.home, rel))).map_err(|e| ZtsError::io("creating the private home folders", e))?;
        }
        let reg = winpath::join(&ctx.home, &format!("{top_dir}-folders.reg"));
        let helper = self.plat.probe_exe().map_err(|e| ZtsError::io("finding zts-probe.exe", e))?;
        g.write_file(&reg, (folders::reg_file(&ctx.home, &ctx.host.sid) + &folders::link_reg(&ctx.host, &helper) + &folders::temp_reg(&title_env(&ctx, profile))).as_bytes()).map_err(|e| ZtsError::io("writing the known-folder settings", e))?;
        // What runs in the box from here to the title's start fills Sandboxie's trace log, which an earlier run left on.
        // A title that is running reads the log itself, and a record read here would be missing there.
        let reader = if another_runs { None } else { self.plat.drain_trace_log() };
        self.plat.import_box_registry(&box_name, &*job, &reg).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => ZtsError::NoAnswer(format!("Sandboxie did not get the box ready ({e})")),
            _ => ZtsError::io("importing the known folders into the box registry", e),
        })?;

        // The control pipe exists before the probe, so the probe proves it is closed.
        // Until the supervisor is about to start the title, a host request is answered at once with a refusal:
        // queued instead, it would wait unanswered through the gate (its client times out) and then be carried out
        // once the title runs. See `startup_gate`.
        let (ctl_tx, raw_rx) = channel();
        let (ctl_rx, serving) = startup_gate(raw_rx).map_err(|e| ZtsError::io("starting the control pipe's startup gate", e))?;
        let _server = self.plat.serve_control(&pipe_name, ctl_tx).map_err(|e| ZtsError::io("creating the control pipe", e))?;

        self.run_probe(&mut g, &ctx, &setup, &test_files, &cfg, &input, &job)?;
        let sibling_boxes: Vec<String> = existing_boxes;

        // Decoys in the private home, in every form the monitors may see.
        // The decoys at the title's own program's data path are left out (Telegram run as a title must not trip
        // the decoy of its own store).
        let planted = CanaryCatalog::standard().plant_private_home_for(&self.plat.local(&ctx.home), &random_token(), &profile.app.executable).map_err(|e| ZtsError::io("planting decoys", e))?;
        let mut decoys = Vec::new();
        for c in &planted {
            // A decoy's relative path is `a/b`, which Windows keeps as written; the monitors compare text.
            let Some(w) = self.plat.win(&c.path).map(|w| w.replace('/', "\\")) else { continue };
            for p in [Some(w.clone()), self.box_copy(&ctx, &w)].into_iter().flatten() {
                if let Some(d) = device_form(&ctx.host, &p) {
                    decoys.push((d, c.id.clone()));
                }
                decoys.push((p, c.id.clone()));
            }
        }

        let exec_allow = self.exec_allow(&ctx, profile, beside.as_ref());
        let mut engine = PolicyEngine::for_run(profile).with_syscall_gating(false);
        for (_, label) in &exec_allow {
            engine.allow_exec(label.clone());
        }
        let (run_key_baseline, startup_baseline) = Self::load_persistence(req.store, &app);
        let startup_dirs = self.startup_dirs(&ctx);
        let startup_local: Vec<(String, std::path::PathBuf)> = startup_dirs.iter().map(|(l, d)| (l.clone(), self.plat.local(d))).collect();
        // A baseline from before Startup snapshots held content names entries only; a look that fails here carries
        // nothing over, so those entries are reported as new (the watcher's own first look refuses the launch anyway).
        let startup_baseline = crate::monitors::carry_over_startup_baseline(startup_baseline, &startup_snapshot(&startup_local).unwrap_or_default());
        let (run_key_known, startup_known) = (run_key_baseline.clone(), startup_baseline.clone());
        // The volume watcher's baseline must be exactly the volumes the rules
        // were generated from: one that arrived in between would be neither
        // closed in the box nor reported as a lockdown gap.
        let volume_baseline = self.plat.volumes_snapshot().map_err(|e| ZtsError::io("listing volumes", e))?;
        let ruled: Vec<String> = ctx.host.volumes.iter().map(|v| winpath::fold(&v.guid)).collect();
        let arrived: Vec<&str> = volume_baseline.iter().filter(|g| !ruled.contains(&winpath::fold(g))).map(String::as_str).collect();
        if !arrived.is_empty() {
            return Err(refuse(format!(
                "volume(s) {} appeared after the box rules were generated, so they are not closed in the box; run the title again",
                arrived.join(", ")
            )));
        }
        let mplan = MonitorPlan {
            tid: ctx.tid.clone(),
            box_name: box_name.clone(),
            user: ctx.host.user.clone(),
            roots: Vec::new(),
            decoys,
            exec_allow,
            trace: self.trace_classes(&ctx, &sibling_boxes),
            run_key_baseline,
            startup_dirs: startup_dirs.clone(),
            startup_baseline,
            volume_baseline,
            require_sysmon: profile.windows.require_sysmon,
        };
        drop(reader);
        let all = self.plat.monitors(&mplan).map_err(|e| refuse(format!("a required monitor could not start: {e}")))?;
        // Every monitor's first check runs here, before the title starts: a
        // required watcher that cannot see yet refuses the launch instead
        // of becoming a reaction after the title already runs; an optional one
        // (Sysmon the profile does not require) is left out.
        let mut monitors = Vec::with_capacity(all.len());
        for mut m in all {
            match m.ready() {
                Ok(()) => monitors.push(m),
                Err(e) if !m.required() => zts_core::say_err!("zts: optional monitor {} left out: {e}", m.name()),
                Err(e) => return Err(refuse(format!("monitor {} is not ready: {e}", m.name()))),
            }
        }
        let (tx, rx) = channel();
        for m in monitors {
            monitor_threads.handles.push(spawn_monitor(m, tx.clone(), stop.clone()).map_err(|e| ZtsError::io("spawning a monitor", e))?);
        }
        drop(tx);

        // The title starts only under a watchdog that is running AND has said that it is armed (the record is read, the
        // supervisor is being waited for): one that is still starting up, or ended, or never arms, refuses the launch.
        match g.watchdog.as_deref() {
            Some(w) => await_armed(w)?,
            None => return Err(refuse("the supervisor watchdog is not running, so the title would outlive a killed zts; run it again")),
        }
        let spec = self.launch_spec(&ctx, profile)?;
        if let Some((path, in_box)) = &beside {
            // (A game without its trainer is still a game.)
            let started = self.start_spec(&ctx, profile, path, *in_box, Vec::new()).and_then(|with| self.plat.launch(&with, &*job).map_err(|e| ZtsError::io("starting it", e)));
            if let Err(e) = started {
                zts_core::say_err!("zts: warning: {path} could not be started with the app: {e}");
            }
        }
        let root: ProcId = self.plat.launch(&spec, &*job).map_err(|e| ZtsError::io(format!("starting {} in box {box_name}", spec.exe), e))?;
        let went = Instant::now();
        // The title runs and the record names this launch: a kill that arrives later finds it and may act.
        drop(g.control.take());
        for n in notes.drain(..) {
            if !g.quiet {
                emit_note(&n);
            }
        }

        let mut freezer = Freezer::new(box_name.clone());
        let mut strongest: Option<Action> = None;
        let mut alert_count = 0usize;
        let mut tally = Tally::default();
        let silent = profile.policy.silent;
        let mut repeats = Repeats::default();
        let mut term = Termination::None;
        let mut retrier: Option<KillRetrier> = None;
        // Every persistence entry a check reported in this run: only these (and the previous baseline) may go into the
        // baseline the next session compares with.
        let mut reported_persistence: BTreeSet<String> = BTreeSet::new();
        let mut handle_event = |source: &str, event: BehaviorEvent, freezer: &mut Freezer, term: &mut Termination| -> Result<()> {
            // The exit record says whether policy ended the run (what makes `zts run` exit 3), so that it can be told
            // from the title's own exit 3 without finding the kill record in the log.
            let event = match event {
                BehaviorEvent::SandboxExited { code, signal, .. } => BehaviorEvent::SandboxExited { code, signal, policy_stop: strongest == Some(Action::Kill) },
                other => other,
            };
            if let BehaviorEvent::PersistenceWrite { path, .. } = &event {
                reported_persistence.insert(path.clone());
            }
            let d = decide_for(&engine, source, &event);
            // What is in effect can be stronger than what was decided: a freeze that could not be verified became a kill,
            // and the run must end as a policy kill then (exit 3, `policy_stop` in the exit record).
            let mut effective = d.action;
            // Read before this event's own reaction: a decision that comes after a kill (done or still being retried)
            // is its echo.
            let after_kill = *term != Termination::None;
            let applied = match *term {
                Termination::Done => "none (the box was already killed)".to_string(),
                // A kill was decided earlier and failed: it is being retried
                // in the background, whatever this event asks for.
                Termination::Required => "none (the box must be killed; the kill is being retried)".to_string(),
                Termination::None => match d.action {
                    Action::Log => "logged".to_string(),
                    Action::Freeze => match freezer.freeze(&*sbie, &*procs, Some(&*job)) {
                        FreezeOutcome::Frozen { method, processes } => format!("frozen ({method}, {processes} process(es)); `zts resume` or `zts kill`"),
                        FreezeOutcome::MustKill(why) => {
                            effective = Action::Kill;
                            match term.kill(&*sbie, &*job, &box_name, &*log) {
                                Ok(()) => format!("freeze could not be verified ({why}); escalated to kill: the box reports no processes"),
                                Err(e) => format!("freeze could not be verified ({why}); escalated to kill: KILL FAILED: {e}"),
                            }
                        }
                    },
                    Action::Kill => match term.kill(&*sbie, &*job, &box_name, &*log) {
                        Ok(()) => "killed (the box reports no processes)".to_string(),
                        Err(e) => format!("KILL FAILED: {e}"),
                    },
                },
            };
            strongest = strongest.max(Some(effective));
            alert_count += 1;
            let Some(applied) = repeats.applied(&event, &d, &applied) else {
                if !(silent && after_kill) {
                    tally.record(&d);
                }
                return Ok(());
            };
            // Said before it is logged: a log that cannot be written must not hide which threat fired.
            announce(
                &mut tally,
                silent,
                &d,
                after_kill,
                || alert_line(d.severity, &event, &d.rule, &applied),
                &mut say_stderr,
                || alerts.append(NewAlert { sandbox_id: &id, app: &app, source, event: &event, decision: &d, applied: &applied }),
            )?;
            Ok(())
        };

        // Only now does the loop below service requests: until here (the launch included, which can be slow) the gate
        // refused them at once, instead of queueing them for a loop that was not yet draining its channel.
        serving.store(true, Ordering::SeqCst);
        let mut watchdog_reported = false;
        let mut only_beside = 0;
        let exit_code = loop {
            // The watchdog is what ends the title if zts is killed, and it was only asked about before the title
            // started. One that ends later (or right after that question) leaves the title with nothing behind it, so
            // it is asked about on every turn: gone is a lost monitor like any other (the profile's on_monitor_loss,
            // kill by default). A question that could not be answered is not an answer, and a title that is being
            // ended anyway needs no word about it.
            if !watchdog_reported && term == Termination::None && matches!(g.watchdog.as_deref().map(|w| w.is_running()), Some(Ok(false))) {
                watchdog_reported = true;
                let lost = BehaviorEvent::MonitorLost {
                    monitor: "watchdog".into(),
                    reason: "the supervisor watchdog ended while the title runs, so a killed zts would leave the title unwatched".into(),
                };
                handle_event("supervisor", lost, &mut freezer, &mut term)?;
            }
            match rx.recv_timeout(TICK) {
                Ok(MonitorMessage::Event { source, event }) => handle_event(&source, event, &mut freezer, &mut term)?,
                Ok(MonitorMessage::Finished { .. }) | Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {}
            }
            while let Ok(r) = ctl_rx.try_recv() {
                self.handle_request(r, &mut freezer, &job, &mut term, &*log);
            }
            if term == Termination::Required && retrier.is_none() {
                retrier = Some(KillRetrier::spawn(sbie.clone(), job.clone(), box_name.clone(), log.clone()).map_err(|e| ZtsError::io("starting the kill retries", e))?);
            }
            let code = self.plat.exit_code(root).map_err(|e| ZtsError::io("waiting for the title", e))?;
            let in_box = sbie.box_processes(&box_name);
            let empty = in_box.as_ref().is_ok_and(|p| p.is_empty());
            // What was started with the title ends with it. (One look can miss a program that a launcher starts as it
            // ends, so it takes several in a row.)
            if let (Some((path, _)), Some(_), Termination::None, Ok(pids), false) = (&beside, code, term, &in_box, empty) {
                only_beside = if self.only_beside_is_left(&ctx, path, pids) { only_beside + 1 } else { 0 };
                if only_beside == BESIDE_LOOKS {
                    if let Err(e) = term.kill(&*sbie, &*job, &box_name, &*log) {
                        zts_core::say_err!("zts: {path}, which was started with the app, could not be ended: {e}");
                    }
                    continue;
                }
            }
            if term == Termination::Required && empty {
                term = Termination::Done;
            }
            if (code.is_some() || term != Termination::None) && empty {
                break code;
            }
        };
        let ran_ms = u64::try_from(went.elapsed().as_millis()).unwrap_or(u64::MAX);
        drop(retrier.take()); // cancels and joins the worker
        monitor_threads.stop_and_join();
        drain(&rx, |source, event| handle_event(&source, event, &mut freezer, &mut term))?;
        handle_event("supervisor", BehaviorEvent::SandboxExited { code: exit_code, signal: None, policy_stop: false }, &mut freezer, &mut term)?;

        // Record persistence state for the next session's baseline. A snapshot that cannot be taken is reported
        // and the previous baseline is kept: an empty list would mean "nothing was there". Of a snapshot that was
        // taken, only what a check saw is kept (the baseline this run started from, and what it reported): an entry
        // that appeared after the watcher's last look, or after it was lost, would otherwise become "known" unseen.
        let (previous_run_keys, previous_startup) = Self::load_persistence(req.store, &app);
        let run_taken = self.plat.box_run_keys(&box_name).map(|l| evaluated_only(l, &run_key_known, &reported_persistence));
        let startup_taken = startup_snapshot(&startup_local).map_err(io::Error::other).map(|l| evaluated_only(l, &startup_known, &reported_persistence));
        let mut unseen: Vec<String> = Vec::new();
        let (run_keys, run_keys_warning) = next_baseline("the box's Run and RunOnce keys", run_taken.map(|(kept, left)| { unseen.extend(left); kept }), previous_run_keys);
        let (startup, startup_warning) = next_baseline("the Startup folders", startup_taken.map(|(kept, left)| { unseen.extend(left); kept }), previous_startup);
        for warning in run_keys_warning.iter().chain(&startup_warning) {
            zts_core::say_err!("zts: warning: {warning}");
        }
        if !unseen.is_empty() {
            zts_core::say_err!("zts: warning: {} persistence entr(y/ies) appeared after the watcher's last look and were not checked; the next session reports them: {}", unseen.len(), unseen.join("; "));
        }
        self.save_persistence(req.store, &app, &run_keys, &startup)?;
        drop(_server);
        drop(g);
        // Teardown is not complete while a helper of this title may still be
        // running: the record was kept, and the run says so instead of succeeding.
        let pending = helpers::blocking(req.store, &app, &*self.plat.procs())?;
        if !pending.is_empty() {
            return Err(ZtsError::Sandbox(format!("teardown is incomplete, the instance record was kept: {}", helpers::blocked_message(&app, &pending))));
        }
        let clue = exit_code.and_then(|code| self.why_it_ended(&ctx, req.store, &app, code));
        Ok(LaunchOutcome { exit_code, signal: None, strongest_action: strongest, alerts: alert_count, tally, ran_ms, clue, hint: self.only_basic_graphics().then(|| NO_GRAPHICS_DRIVER.to_string()), videos: None })
    }
}

impl SandboxBackend for SandboxieBackend {
    fn name(&self) -> &'static str {
        "sandboxie"
    }

    /// `zts remove`: delete the title's `[zts_<id>]` section from `Sandboxie.ini` and reload. Every launch writes
    /// that section and nothing else ever removes it, so without this the machine-wide file grows with every
    /// title ever added (a 3.9 MB file made `SbieApi_ReloadConf` fail with 0xc000000d). Refuses, changing nothing,
    /// while the box has a process or a Sandboxie helper of this title may still run; the store keeps the title's
    /// id until this has succeeded, so a refusal can be retried. The box FOLDER (`C:\Sandbox\<user>\zts_<id>`,
    /// with the saves) is not touched.
    fn release_title(&self, store: &Store, app: &str) -> Result<()> {
        // Every refusal up to the first call that can change `Sandboxie.ini` says so (`NothingChanged`): the store
        // then takes its removal marker back. From `remove_box` on (the SbieIni set, the reload, the read-back) an
        // error leaves it uncertain what changed, and the marker stays.
        let before = |r: Result<()>| r.map_err(|e| ZtsError::NothingChanged(Box::new(e)));
        let tid = store.title_id(app).map_err(|e| ZtsError::NothingChanged(Box::new(e)))?;
        let box_name = boxcfg::box_name(&tid);
        let sbie = self.plat.sbie();
        let in_box = sbie.box_processes(&box_name).map_err(|e| ZtsError::NothingChanged(Box::new(refuse(format!("cannot tell whether {box_name} is empty ({e}); {app} is not removed")))))?;
        before(if in_box.is_empty() {
            Ok(())
        } else {
            Err(ZtsError::Usage(format!("{box_name} still has {} process(es) ({}); `zts kill {app}` first", in_box.len(), in_box.iter().map(u32::to_string).collect::<Vec<_>>().join(", "))))
        })?;
        let pending = helpers::blocking(store, app, &*self.plat.procs()).map_err(|e| ZtsError::NothingChanged(Box::new(e)))?;
        before(if pending.is_empty() { Ok(()) } else { Err(refuse(helpers::blocked_message(app, &pending))) })?;
        // The name check is the first thing `remove_box` does, before any SbieIni call: made here too, so that a name
        // that is not a zts box counts as a refusal that changed nothing.
        crate::ctl::check_removable_box(&box_name).map_err(|e| ZtsError::NothingChanged(Box::new(ZtsError::io(format!("removing the section [{box_name}] from Sandboxie.ini"), e))))?;
        let log = TitleHelperLog::new(store, app);
        sbie.remove_box(&box_name, &log).map_err(|e| ZtsError::io(format!("removing the section [{box_name}] from Sandboxie.ini (nothing was removed from the store)"), e))
    }

    fn title_box(&self, store: &Store, app: &str) -> Result<Option<zts_core::backend::TitleBox<'_>>> {
        let tid = store.title_id(app)?;
        let path = boxcfg::box_root(&self.plat.host()?, &tid);
        let local = self.plat.local(&path);
        Ok(Some(zts_core::backend::TitleBox { path, delete: Box::new(move || cleanup::delete_box(&local, &tid, BOX_DELETE_TRIES, BOX_DELETE_PAUSE).map(|_| ())) }))
    }

    fn installed_programs(&self, store: &Store, profile: &Profile) -> Result<Vec<String>> {
        let ctx = self.context(store, profile)?;
        Ok(programs::find(self.plat.fs(), &ctx.place(&boxcfg::box_root(&ctx.host, &ctx.tid))))
    }

    fn check_program(&self, store: &Store, profile: &Profile, program: &str) -> Result<()> {
        let ctx = self.context(store, profile)?;
        programs::check(self.plat.fs(), &ctx.place(&boxcfg::box_root(&ctx.host, &ctx.tid)), program).map_err(ZtsError::Usage)
    }

    fn start_folder(&self, store: &Store, profile: &Profile) -> Result<String> {
        Ok(parent_of(&self.context(store, profile)?.exe))
    }

    fn save_folders(&self, store: &Store, profile: &Profile) -> Result<Vec<(Spot, String)>> {
        let ctx = self.context(store, profile)?;
        let public = crate::folders::public_folder(&ctx.home);
        Ok(vec![(Spot::Home, ctx.home), (Spot::Public, public), (Spot::Shared, ctx.host.program_data)])
    }

    fn place_of(&self, store: &Store, profile: &Profile, folder: &str) -> Result<zts_core::put::Place> {
        let ctx = self.context(store, profile)?;
        let folder = if folder.len() > 3 { folder.strip_suffix('\\').unwrap_or(folder) } else { folder };
        zts_core::profile::validate_windows_path(folder).map_err(|e| ZtsError::Usage(format!("{folder}: {e}")))?;
        let no = |why: String| Err(ZtsError::Usage(format!("nothing can be put into {folder}: {why}")));
        let floor = if winpath::within(folder, &ctx.files_dir) {
            if ctx.app_changes == AppChanges::Refuse {
                return no("the profile says that no change there is kept (app_changes)".into());
            }
            winpath::components(&ctx.files_dir).len()
        } else if winpath::within(folder, &ctx.home) {
            winpath::components(&ctx.home).len()
        } else if winpath::within(folder, &ctx.store_root) || winpath::within(folder, &ctx.host.users_dir) {
            return no(format!("the app does not see it. Its own user folder is {}", ctx.home));
        } else {
            1
        };
        let letter = winpath::drive_letter(folder).expect("it is a path on a drive");
        let box_root = boxcfg::box_root(&ctx.host, &ctx.tid);
        let drives = winpath::join(&box_root, "drive");
        let root = winpath::join(&drives, &letter.to_string());
        for (dir, needed) in [(&box_root, true), (&drives, true), (&root, false)] {
            match self.plat.fs().stat(dir) {
                Ok(e) if e.is_dir && !e.reparse => {}
                Ok(_) => return no(format!("{dir} is not a real folder")),
                Err(e) if e.kind() == io::ErrorKind::NotFound && !needed => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return no(format!("{} has no box yet; start it once first", profile.app.name)),
                Err(e) => return Err(ZtsError::io(format!("looking at {dir}"), e)),
            }
        }
        Ok(zts_core::put::Place {
            named: format!("{letter}:"),
            root: self.plat.local(&root),
            folder: winpath::components(folder),
            floor,
            under: Some(self.plat.local(&format!("{letter}:\\"))),
            kind: profile.app.kind,
            kept: self.plat.local(&winpath::join(&box_root, REPLACED_FILES)),
        })
    }

    fn required_tools(&self, _: &Profile) -> Vec<ToolRequirement> {
        Vec::new()
    }

    fn plan(&self, req: &LaunchRequest<'_>) -> Result<LaunchPlan> {
        let mut notes = self.check_profile(req.profile)?;
        let ctx = self.context(req.store, req.profile)?;
        self.check_chosen_program(&ctx, req.profile)?;
        let beside = self.beside(&ctx, req.profile)?;
        let cfg = boxcfg::generate(&ctx.input(ctx.siblings.clone()), self.plat.fs())?;
        let spec = self.launch_spec(&ctx, req.profile)?;
        let mut argv = vec!["Start.exe".to_string()];
        argv.extend(spec.start_args());
        if let Some((path, _)) = &beside {
            notes.push(format!("{path} is started with it, and ended with it"));
        }
        if ctx.siblings.is_empty() {
            notes.push("probe: no other title is installed, so the launch adds a temporary sibling to prove isolation".into());
        }
        notes.push(format!("box root {} (kept between sessions: saves stay in its copy of home\\; its copy of app\\ is deleted before each launch)", cfg.box_root));
        Ok(LaunchPlan {
            backend: self.name().into(),
            instance_id: req.instance_id.clone(),
            argv,
            sandbox_env: spec.env,
            mounts: cfg.settings.iter().map(|(k, v)| format!("{k}={v}")).collect(),
            control: ctx.handle.format(),
            monitors: Self::monitor_names(req.profile),
            notes,
        })
    }

    fn run(&self, req: &LaunchRequest<'_>, plan: LaunchPlan, alerts: &AlertLog) -> Result<LaunchOutcome> {
        match self.run_once(req, &plan, alerts) {
            Err(ZtsError::NoAnswer(why)) => {
                if !req.profile.policy.silent {
                    emit_note(&format!("{why}; trying once more"));
                }
                self.run_once(req, &plan, alerts).map_err(|e| match e {
                    ZtsError::NoAnswer(why) => ZtsError::NoAnswer(format!("{why}, twice: Sandboxie did not start zts's check, so the app was not started. Restart this PC and try again. If that does not help, an antivirus may stop it: allow the folders of zts and of Sandboxie-Plus there")),
                    e => e,
                })
            }
            done => done,
        }
    }

    fn freeze(&self, inst: &InstanceRecord) -> Result<()> {
        self.ask_supervisor(inst, PipeRequest::Freeze).map(|_| ())
    }

    fn thaw(&self, inst: &InstanceRecord) -> Result<()> {
        self.ask_supervisor(inst, PipeRequest::Resume).map(|_| ())
    }

    fn kill(&self, inst: &InstanceRecord) -> Result<()> {
        // The helper this kill starts is journalled like any other, and a kill
        // does not report success while a helper of this title may still be
        // running: the instance record is then kept by the caller.
        let home = self.zts_home.clone();
        let store = self.open_store(home.as_deref(), StoreAccess::Mutating)?;
        // A record whose control handle is not one of ours names no box and no job, so there is nothing to end by it:
        // the layout lock sent the user here, so this says what is left to do instead of leaving them at a dead end.
        let h = Self::instance_handle(inst).map_err(|e| {
            ZtsError::Sandbox(format!(
                "the record of instance {} has no usable control handle ({e}), so `zts kill` cannot act on it: once you have checked that no title of this store runs, delete {} by hand",
                inst.id,
                store.instances_dir().join(format!("{}.json", inst.id)).display()
            ))
        })?;
        // A kill and a launch's startup never overlap: the control lock is held
        // for the whole kill, then the record is read again. The `inst` the
        // caller holds may be older than a fresh launch of the same title (same
        // box name): it is acted on only if it is still exactly what is recorded.
        let _control = store.lock_title_control(&inst.app)?;
        let current = store.read_instance(&inst.id)?;
        match current {
            Some(r) if r == *inst => {}
            Some(_) => return Err(ZtsError::Sandbox(format!("instance {} changed since it was read; nothing was killed (run `zts list`)", inst.id))),
            None => return Err(ZtsError::Sandbox(format!("instance {} is no longer recorded (it ended, or the title was started again); nothing was killed (run `zts list`)", inst.id))),
        }
        // While no supervisor holds the title lock (it is released when the
        // supervisor ends), keep it: no launch can start under this kill. A held
        // lock is the recorded supervisor's, and the control lock above already
        // keeps every other launch out of its startup.
        let _title = store.lock_title(&inst.app).ok();
        if _title.is_some() {
            if let Ok(tid) = store.title_id(&inst.app) {
                self.stop_trace(&tid);
            }
        }
        // Only a job that does not exist is an absent job. One that exists but cannot be opened (access denied,
        // anything else) may still hold a process that is in no box (the probe's `Start.exe`), so an empty box
        // proves nothing about it: the box is still ended, best-effort, but the kill fails and the record stays,
        // just as when an opened job cannot be ended or asked.
        let (job, job_unopened) = match self.plat.open_job(&h.job_name) {
            Ok(j) => (Some(j), None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (None, None),
            Err(e) => (None, Some(format!("the job {} cannot be opened ({e}); it may still hold processes, and it can be neither ended nor confirmed empty", h.job_name))),
        };
        let log = TitleHelperLog::new(&store, &inst.app);
        let killed = kill_box(&*self.plat.sbie(), job.as_deref(), &h.box_name, KILL_TIMEOUT, &log);
        let killed = match (killed, job_unopened) {
            (r, None) => r,
            (Ok(()), Some(why)) => Err(why),
            (Err(e), Some(why)) => Err(format!("{why}; {e}")),
        };
        let pending = helpers::blocking(&store, &inst.app, &*self.plat.procs())?;
        match (killed, pending.is_empty()) {
            (Ok(()), true) => {
                // The record of a supervisor known to be gone is stale: it is removed HERE, while the
                // control lock (held by `_control`) still keeps every other kill and launch startup
                // out. Removed by the caller after this returned, it could be deleted from under a
                // second kill that had revalidated the same record and started a helper. Only
                // `Gone` counts: a failed liveness query keeps the record.
                if self.supervisor_state(inst) == SupervisorState::Gone {
                    // The supervisor could have journalled a teardown helper after
                    // our first check and exited before we observed its state.
                    let pending = helpers::blocking(&store, &inst.app, &*self.plat.procs())?;
                    if !pending.is_empty() {
                        return Err(ZtsError::Sandbox(format!("the box reports no processes, but {}", helpers::blocked_message(&inst.app, &pending))));
                    }
                    store.remove_instance_checked(&inst.id)?;
                }
                Ok(())
            }
            (Ok(()), false) => Err(ZtsError::Sandbox(format!("the box reports no processes, but {}", helpers::blocked_message(&inst.app, &pending)))),
            (Err(e), true) => Err(ZtsError::Sandbox(e)),
            (Err(e), false) => Err(ZtsError::Sandbox(format!("{e}; {}", helpers::blocked_message(&inst.app, &pending)))),
        }
    }

    /// `zts doctor`: host prerequisites plus the static gate (store location,
    /// chain, ownership and contents). The probe runs on every `zts run`.
    fn probe(&self) -> Vec<Diagnostic> {
        let mut v = self.plat.diagnostics();
        let home = self.zts_home.clone();
        let (ok, detail) = match self.open_store(home.as_deref(), StoreAccess::ReadOnly) {
            Ok(store) => match audit_at_rest(&store) {
                Ok(None) => (true, "an app is being added or removed right now; the files of the store are checked once that is done".into()),
                Ok(Some(p)) if p.is_empty() => (true, format!("{} (location, chain, owner, access list, contents)", store.windows_root().map(|p| p.display().to_string()).unwrap_or_default())),
                Ok(Some(p)) => (false, p.join("; ")),
                Err(e) => (false, e.to_string()),
            },
            Err(e) => (false, e.to_string()),
        };
        v.push(Diagnostic { check: "zts store".into(), ok, required: true, detail });
        let basic = self.only_basic_graphics();
        let detail = if basic { report::sentence(NO_GRAPHICS_DRIVER) } else { "from the maker of the graphics card".into() };
        v.push(Diagnostic { check: "graphics driver".into(), ok: !basic, required: false, detail });
        v
    }

    fn supervisor_alive(&self, inst: &InstanceRecord) -> bool {
        control::supervisor_alive(&*self.plat.procs(), inst.supervisor_pid, inst.supervisor_started)
    }

    fn supervisor_state(&self, inst: &InstanceRecord) -> SupervisorState {
        use crate::ctl::Liveness;
        match control::supervisor_liveness(&*self.plat.procs(), inst.supervisor_pid, inst.supervisor_started) {
            Liveness::Alive => SupervisorState::Alive,
            Liveness::Exited => SupervisorState::Gone,
            Liveness::Indeterminate(why) => SupervisorState::Unknown(why),
        }
    }

    fn control_state(&self, inst: &InstanceRecord) -> String {
        match Self::instance_handle(inst) {
            Ok(h) => control::control_state(&*self.plat.sbie(), &*self.plat.procs(), &h, self.supervisor_alive(inst)),
            Err(e) => format!("unknown ({e})"),
        }
    }

    fn running_programs(&self, inst: &InstanceRecord) -> Vec<String> {
        let pids = Self::instance_handle(inst).ok().and_then(|h| self.plat.sbie().box_processes(&h.box_name).ok()).unwrap_or_default();
        let procs = self.plat.procs();
        zts_core::programs::names_of_running(pids.into_iter().filter_map(|pid| Some(vec![procs.image_path(pid).ok()?])))
    }

    fn resumed_note(&self) -> &'static str {
        "the supervisor resumed exactly the processes it had suspended"
    }

    fn kill_reaps_stale_record(&self) -> bool {
        true
    }

    fn killed_note(&self) -> &'static str {
        "the box reports no processes"
    }
}

fn drain(rx: &Receiver<MonitorMessage>, mut f: impl FnMut(String, BehaviorEvent) -> Result<()>) -> Result<()> {
    while let Ok(m) = rx.try_recv() {
        if let MonitorMessage::Event { source, event } = m {
            f(source, event)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../zts-core/tests/support/pe.rs"]
mod sample;

#[cfg(test)]
mod tests {
    use super::sample::pe;
    use super::*;
    use crate::ctl::{MockProc, NoHelperLog, ProcessCtl, SbieCtl};
    use crate::pipe::PipeRequest;
    use crate::platform::ControlRequest;
    use crate::testplat::{TestPlatform, SID};
    use crate::winpath;
    use std::collections::BTreeSet;
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::channel;
    use std::sync::Mutex;
    use zts_core::monitor::BehaviorEvent;
    use zts_core::policy::Action;
    use zts_core::profile::{AppChanges, AppKind, AudioMode, DisplayMode, GpuMode};

    #[test]
    fn a_lost_monitor_is_named_with_its_reason_on_the_alert_line() {
        let e = BehaviorEvent::MonitorLost { monitor: "box-run-keys".into(), reason: "loading C:\\b\\RegHive: Windows error 32".into() };
        assert_eq!(
            alert_line(Severity::Critical, &e, "monitor_lost", "killed"),
            "zts: [Critical] monitor_lost (monitor_lost): box-run-keys: loading C:\\b\\RegHive: Windows error 32 -> killed"
        );
        let other = BehaviorEvent::SandboxExited { code: Some(0), signal: None, policy_stop: false };
        assert_eq!(alert_line(Severity::Warning, &other, "r", "logged"), format!("zts: [Warning] {} (r) -> logged", other.kind()));
    }

    /// A Windows console or a redirect read by Windows PowerShell 5.1 decodes zts's UTF-8 with the OEM code page, so
    /// what zts says there is plain ASCII (an arrow came out as `â†'`).
    #[test]
    fn what_the_windows_backend_says_on_the_console_is_ascii() {
        let e = BehaviorEvent::CanaryAccess { path: "C:\\x".into(), canary: "ssh-ph".into(), access: "open".into() };
        assert!(alert_line(Severity::Critical, &e, "canary", "killed").is_ascii());
        let src = include_str!("backend.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        for (n, line) in body.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            assert!(!line.contains('\u{2192}'), "backend.rs:{}: {line}", n + 1);
        }
    }

    struct T {
        plat: Arc<TestPlatform>,
        backend: SandboxieBackend,
        store: Store,
    }

    #[test]
    fn a_second_launch_of_a_starting_title_is_refused_before_touching_the_box() {
        let t = setup();
        let held = t.store.lock_title("demo").unwrap(); // a launch still starting up
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("already starting or running"), "{e}");
        assert!(t.plat.all_files().iter().all(|f| !f.contains("zts-probe")), "nothing planted");
        drop(held);
    }

    #[test]
    fn a_volume_that_arrived_after_rule_generation_refuses_the_launch() {
        let t = setup();
        t.plat.with(|s| s.arrived_volumes.push("\\\\?\\Volume{usb-stick}\\".into()));
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("Volume{usb-stick}"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
    }

    #[test]
    fn a_monitor_that_fails_its_first_check_refuses_before_the_title_starts() {
        let t = setup();
        t.plat.with(|s| s.monitor_not_ready = Some("Sysmon service is not running".into()));
        let started = std::time::Instant::now();
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("Sysmon service is not running"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
        // The record written before the probe goes with a teardown that emptied the box, at once: the guard uses
        // the startup control lock it holds instead of waiting for it.
        assert!(t.store.list_instances().unwrap().is_empty(), "the startup record is removed");
        assert!(started.elapsed() < TEARDOWN_CONTROL_WAIT, "no wait on this launch's own control lock: {:?}", started.elapsed());
    }

    #[test]
    fn the_kept_probe_files_are_named_even_when_a_later_startup_step_fails() {
        // The gate passed and the probe's write-check file was checked and kept; then a monitor is not ready. The note
        // that names the kept file is out already: it is emitted when the check finishes, not with the launch's notes.
        let t = setup();
        t.plat.with(|s| s.monitor_not_ready = Some("Sysmon service is not running".into()));
        super::EMITTED.with(|e| e.borrow_mut().clear());
        t.launch(&t.profile()).unwrap_err();
        let kept = box_files_ending(&t, "-home.txt");
        assert_eq!(kept.len(), 1);
        let notes = super::EMITTED.with(|e| e.borrow().clone());
        assert!(notes.iter().any(|n| n.contains(&kept[0]) && n.contains("stay in the box copy")), "{notes:?}");
    }

    #[test]
    fn a_failed_check_of_a_probe_file_says_it_was_checked_read_only_not_that_it_could_not_be_removed() {
        let t = setup();
        t.plat.with(|s| s.probe_file_busy = vec!["-home.txt".into()]);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(!e.contains("cannot remove probe file"), "{e}");
        assert!(e.contains("read-only check of the probe's file") && e.contains("it is kept"), "{e}");
    }

    #[test]
    fn an_optional_monitor_that_is_not_ready_is_left_out() {
        let t = setup();
        t.plat.with(|s| s.optional_monitor_not_ready = Some("the Sysmon service is not running".into()));
        t.launch(&t.profile()).expect("an optional watcher does not block the launch");
        assert_eq!(t.plat.with(|s| s.launches.len()), 1);
    }

    /// A folder the box may have its own copy of: whatever the PC keeps in it must stay invisible, so the probe asks for
    /// something that is really there. What the box itself has under that name proves nothing.
    #[test]
    fn the_probe_asks_for_something_the_pc_keeps_in_every_write_only_folder() {
        let t = setup();
        let host = |p: &str| {
            let p = t.plat.local(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"the user's own").unwrap();
        };
        host("C:\\Games\\Demo\\demo.exe");
        host("C:\\Games\\saves.zip");
        host("C:\\Backup\\photo.jpg");
        host("C:\\ProgramData\\Studio\\settings.ini");
        fs::create_dir_all(t.plat.local("C:\\Empty")).unwrap();
        // The title was installed in a folder of the same name.
        fs::create_dir_all(t.box_copy("C:\\Games\\Demo")).unwrap();
        t.launch(&t.profile()).unwrap();
        let plan = t.plat.with(|s| s.probe_plans.last().cloned().unwrap());
        let asked: Vec<&str> = plan.lines().filter(|l| l.starts_with("hidden:")).map(|l| l.split_once('\t').unwrap().1).collect();
        for want in ["read\tC:\\Games\\saves.zip", "read\tC:\\Backup\\photo.jpg", "read\tC:\\ProgramData\\Studio\\settings.ini"] {
            assert!(asked.contains(&want), "{want}: {asked:?}");
        }
        assert!(!plan.contains("C:\\Games\\Demo") && !plan.contains("C:\\Empty"), "{asked:?}");

        fs::remove_file(t.plat.local("C:\\Backup\\photo.jpg")).unwrap();
        fs::create_dir_all(t.plat.local("C:\\Backup\\2019")).unwrap();
        t.launch(&t.profile()).unwrap();
        let plan = t.plat.with(|s| s.probe_plans.last().cloned().unwrap());
        let line = plan.lines().find(|l| l.ends_with("\tlist\tC:\\Backup\\2019")).unwrap_or_else(|| panic!("{plan}"));
        let id = line.split('\t').next().unwrap().to_string();
        let before = t.plat.with(|s| {
            s.probe_leaks.push(id.clone());
            s.launches.len()
        });
        let e = t.launch(&t.profile()).unwrap_err();
        assert!(e.to_string().contains(&id), "{e}");
        assert_eq!(t.plat.with(|s| s.launches.len()), before, "the title never started");
    }

    #[cfg(unix)]
    #[test]
    fn probe_lists_closed_chain_entries_and_skips_files_it_could_not_plant() {
        use std::os::unix::fs::PermissionsExt;
        let t = setup();
        fs::create_dir_all(t.plat.local("C:\\$Backup")).unwrap();
        fs::create_dir_all(t.plat.local("C:\\zts\\S-1-5-21-2000")).unwrap();
        // C:\zts is admin-made: the user cannot create the chain test file there.
        let zts = t.plat.local("C:\\zts");
        fs::set_permissions(&zts, fs::Permissions::from_mode(0o555)).unwrap();
        let r = t.launch(&t.profile());
        fs::set_permissions(&zts, fs::Permissions::from_mode(0o755)).unwrap();
        r.unwrap();
        let plan = t.plat.with(|s| s.probe_plans.last().cloned().unwrap());
        for dir in ["C:\\$Backup", "C:\\zts\\S-1-5-21-2000", "C:\\$Recycle.Bin"] {
            assert!(plan.lines().any(|l| l.ends_with(&format!("\tlist\t{dir}"))), "{dir} not listed:\n{plan}");
        }
        assert!(!plan.lines().any(|l| l.starts_with("read:chain-")), "no read check for a file that was never planted:\n{plan}");
        assert!(plan.lines().any(|l| l.starts_with("read:profile-top:")), "planted files are still checked");
    }

    #[test]
    fn probe_writes_only_files_named_for_this_run_and_leaves_saves_alone() {
        let t = setup();
        // Saves that happen to carry the probe's old fixed names.
        let home_save = format!("{}\\zts-probe-home.txt", t.home());
        let app_file = format!("{}\\files\\zts-probe-write.txt", t.app());
        for f in [&home_save, &app_file] {
            fs::create_dir_all(t.box_copy(f).parent().unwrap()).unwrap();
            fs::write(t.box_copy(f), b"the player's save").unwrap();
        }
        t.launch(&t.profile()).unwrap();
        assert_eq!(fs::read(t.box_copy(&home_save)).unwrap(), b"the player's save");
        let plan = t.plat.with(|s| s.probe_plans.last().cloned().unwrap());
        for l in plan.lines().filter(|l| l.contains("\twrite\t")) {
            assert!(!l.ends_with("\\zts-probe-home.txt") && !l.ends_with("\\zts-probe-write.txt"), "fixed write target: {l}");
            assert!(l.contains("zts-probe-") && l.rsplit('\\').next().unwrap().len() > "zts-probe-home.txt".len(), "{l}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_box_copy_of_home_refuses_and_reads_or_deletes_nothing() {
        let t = setup();
        let outside = t.plat.root.join("elsewhere");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.sav"), b"not the box's").unwrap();
        t.plat.with(|s| s.probe_out_dir_link = Some(outside.clone()));
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("reparse point"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
        let mut left: Vec<String> = fs::read_dir(&outside).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert!(left.iter().any(|n| n == "keep.sav") && left.iter().any(|n| n.ends_with("-home.txt")), "nothing behind the link was deleted: {left:?}");
        assert_eq!(fs::read(outside.join("keep.sav")).unwrap(), b"not the box's");
    }

    #[test]
    fn a_closed_chain_entry_that_cannot_be_checked_refuses_instead_of_going_unlisted() {
        let t = setup();
        fs::create_dir_all(t.plat.local("C:\\$Backup")).unwrap();
        t.plat.with(|s| s.stat_denied.push("C:\\$Backup".into()));
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("C:\\$Backup"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
    }

    /// Real Windows 11: `GetFileAttributesW` fails (sharing violation) on the files the kernel holds in the
    /// drive root, while the folder listing still reports them as plain files.
    #[test]
    fn kernel_locked_files_in_the_drive_root_do_not_refuse_the_launch() {
        let t = setup();
        let locked = ["C:\\DumpStack.log.tmp", "C:\\hiberfil.sys", "C:\\pagefile.sys", "C:\\swapfile.sys"];
        for p in locked {
            fs::write(t.plat.local(p), b"held by the kernel").unwrap();
            t.plat.with(|s| s.stat_denied.push(p.into()));
        }
        t.launch(&t.profile()).unwrap();
        let plan = t.plat.with(|s| s.probe_plans.last().cloned().unwrap());
        assert!(plan.lines().any(|l| l.starts_with("list:extra-") && l.ends_with("\tC:\\$Recycle.Bin")), "closed folders are still listed: {plan}");
        assert!(!locked.iter().any(|p| plan.contains(p)), "a file gets no list check: {plan}");
    }

    /// A case-sensitive directory can hold `Data` and `data`. The plain file must not vouch for the folder.
    #[cfg(unix)]
    #[test]
    fn an_unqueried_entry_whose_name_differs_only_by_case_from_another_refuses() {
        let t = setup();
        fs::create_dir_all(t.plat.local("C:\\$Data")).unwrap();
        fs::write(t.plat.local("C:\\$data"), b"a plain sibling").unwrap();
        t.plat.with(|s| s.stat_denied.push("C:\\$Data".into()));
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("cannot check the closed entry C:\\$Data"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
    }

    #[test]
    fn only_the_entry_listed_under_exactly_that_name_counts_as_a_plain_file() {
        let fs = crate::host::MockFs::new();
        fs.file("C:\\Pagefile.sys");
        assert!(listed_as_plain_file(&fs, "C:\\Pagefile.sys"));
        assert!(!listed_as_plain_file(&fs, "C:\\pagefile.sys"));
        assert!(!listed_as_plain_file(&fs, "C:\\absent.sys"));
    }

    #[cfg(unix)]
    #[test]
    fn a_closed_link_that_cannot_be_queried_refuses() {
        let t = setup();
        std::os::unix::fs::symlink(t.plat.local("C:\\Windows"), t.plat.local("C:\\Documents and Settings")).unwrap();
        t.plat.with(|s| s.stat_denied.push("C:\\Documents and Settings".into()));
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("C:\\Documents and Settings"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
    }

    #[test]
    fn a_probe_file_that_exists_before_the_probe_runs_refuses_and_is_left_alone() {
        let t = setup();
        let box_root = "C:\\Sandbox\\alice\\zts_0123456789abcdef";
        let file = format!("{box_root}\\drive\\C\\zts\\x\\home\\zts-probe-1234-out.txt");
        fs::create_dir_all(t.plat.local(&parent_of(&file))).unwrap();
        fs::write(t.plat.local(&file), b"somebody's file").unwrap();
        let e = claim_box_files(&*t.plat, box_root, std::slice::from_ref(&file)).unwrap_err();
        assert!(e.to_string().contains("already exists"), "{e}");
        assert_eq!(fs::read(t.plat.local(&file)).unwrap(), b"somebody's file");
        let other = format!("{box_root}\\drive\\C\\zts\\x\\home\\zts-probe-1234-home.txt");
        claim_box_files(&*t.plat, box_root, &[other]).unwrap();
    }

    #[test]
    fn probe_output_is_neither_read_nor_cleaned_while_the_box_cannot_be_emptied() {
        let t = setup();
        t.plat.with(|s| s.probe_leaves_process = true);
        t.plat.sys.with(|s| s.fail_kill = usize::MAX);
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("could not be emptied"), "{e}");
        assert!(!box_files_ending(&t, "-home.txt").is_empty(), "the probe's files stay where the box wrote them");
        t.plat.sys.with(|s| s.fail_kill = 0);
    }

    /// Files of this run's probe on the host side (test files, plan, junction): everything with the run tag
    /// that is not in a box copy.
    fn host_fixtures(t: &T) -> Vec<String> {
        t.plat.all_files().into_iter().filter(|f| f.contains("zts-probe-") && !f.contains("Sandbox")).collect()
    }

    #[test]
    fn the_probes_fixtures_are_kept_while_the_box_is_not_confirmed_empty_but_the_grant_is_still_revoked() {
        // A probe process that cannot be ended may still be running. Deleting what it may be using
        // (the test files, the plan, the junction) would be destructive on a guess; the grant is revoked anyway.
        let t = setup();
        t.plat.with(|s| s.probe_leaves_process = true);
        t.plat.sys.with(|s| s.fail_kill = usize::MAX);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("could not be emptied"), "{e}");
        let granted = t.plat.sys.with(|s| s.written.as_ref().map(|w| w.values("OpenPipePath").count()));
        assert_eq!(granted, Some(0), "the report pipe grant is revoked whatever happened to the kill");
        assert!(e.contains("left in place") && e.contains("zts kill"), "the failure says what was kept and what to do: {e}");
        let kept = host_fixtures(&t);
        assert!(kept.iter().any(|f| f.ends_with("-plan.txt")) && kept.iter().any(|f| f.ends_with(".txt") && !f.ends_with("-plan.txt")), "plan and test files stay: {kept:?}");
        t.plat.sys.with(|s| s.fail_kill = 0);
    }

    #[test]
    fn a_grant_that_cannot_be_set_up_deletes_no_fixture_before_the_box_is_confirmed_empty() {
        // The report-pipe grant cannot be written (or fails its audit), so the probe never runs; but the registry
        // import has already run something in the box. The fixtures are kept until that box is confirmed empty,
        // exactly as on the probe's own failure path; the revoke is still attempted.
        let t = setup();
        t.plat.with(|s| s.reg_import_leaves_process = true);
        t.plat.sys.with(|s| {
            s.write_fail_from = Some(1); // the generated rules are written; the grant (and the revoke) are not
            s.fail_kill = usize::MAX;
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("cannot write the report pipe grant"), "{e}");
        assert_eq!(t.plat.with(|s| s.probe_runs), 0, "no probe ran");
        assert!(e.contains("could not be emptied") && e.contains("left in place"), "{e}");
        let kept = host_fixtures(&t);
        assert!(kept.iter().any(|f| f.ends_with("-plan.txt")) && kept.iter().any(|f| f.ends_with(".txt") && !f.ends_with("-plan.txt")), "plan and test files stay: {kept:?}");
        assert_eq!(t.plat.sys.with(|s| s.written_log.len()), 1, "only the generated rules were ever written");
        // Once the box can be ended, a launch on an empty box goes through again.
        t.plat.sys.with(|s| {
            s.write_fail_from = None;
            s.fail_kill = 0;
        });
    }

    #[test]
    fn a_startup_teardown_that_fails_leaves_a_record_that_zts_kill_can_act_on() {
        // The probe's box cannot be emptied: the launch fails during startup, before the title ever started. The
        // instance record was written before anything ran in the box, so it is kept: the failure names the real
        // `zts kill <id>` and the fixtures it left in place, and a later launch sees the record (and the box).
        let t = setup();
        t.plat.with(|s| s.probe_leaves_process = true);
        t.plat.sys.with(|s| s.fail_kill = usize::MAX);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        let recs = t.store.list_instances().unwrap();
        assert_eq!(recs.len(), 1, "the record of a box that may still run is kept: {e}");
        let rec = recs[0].clone();
        assert!(e.contains(&format!("zts kill {}", rec.id)), "the failure names the recorded instance: {e}");
        assert!(e.contains("-j") && e.contains("-plan.txt"), "the failure lists the junction and the plan it left: {e}");
        // A launch while that box may still run is refused (the record is checked against the actual box).
        let again = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(again.contains("orphaned instance") && again.contains(&rec.id), "{again}");
        // Once the box can be ended, `zts kill <id>` ends it and reaps the record (the job went with the failed zts).
        t.plat.sys.with(|s| s.fail_kill = 0);
        t.plat.with(|s| {
            s.probe_leaves_process = false;
            s.open_job_error = Some(io::ErrorKind::NotFound);
        });
        t.backend.kill(&rec).unwrap();
        assert!(t.store.list_instances().unwrap().is_empty());
        t.plat.with(|s| s.open_job_error = None);
        // The record no longer blocks; what still does is a fixture left in place (the temporary sibling title),
        // which the first failure listed for removal by hand.
        let next = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(!next.contains("orphaned instance"), "{next}");
        let sibling = next.split("apps\\").nth(1).and_then(|s| s.split_whitespace().next()).expect("the store audit names the leftover");
        assert!(e.contains(sibling), "the first failure listed {sibling} for removal: {e}");
    }

    #[test]
    fn the_fixtures_a_failed_teardown_kept_go_once_the_final_kill_is_confirmed() {
        // The first kill fails (it is counted down once); `RunGuard::drop` then ends the box and only then cleans.
        let t = setup();
        t.plat.with(|s| s.probe_leaves_process = true);
        t.plat.sys.with(|s| s.fail_kill = 1);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("could not be emptied"), "{e}");
        assert!(host_fixtures(&t).is_empty(), "removed after the box was confirmed empty: {:?}", host_fixtures(&t));
    }

    #[test]
    fn a_guard_that_cannot_end_its_box_deletes_nothing() {
        let t = setup();
        t.plat.sys.with(|s| {
            s.procs.insert(9001, MockProc { created: 1, box_name: Some("zts_x".into()), threads: vec![0], in_job: true, leaky: false });
            s.fail_kill = usize::MAX;
        });
        let keep = "C:\\Users\\alice\\zts-probe-keep.txt".to_string();
        let job = t.plat.create_job("zts_x_1", JobLimits::default()).unwrap();
        let mut g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: None, control: None, kill: Some((job.clone(), "zts_x".into())), stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        g.write_file(&keep, b"fixture").unwrap();
        drop(g);
        assert!(t.plat.local(&keep).exists(), "a fixture is not removed while its box may still be running");
        // Once a later guard confirms the box empty, its own files go.
        t.plat.sys.with(|s| s.fail_kill = 0);
        let mut g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: None, control: None, kill: Some((job, "zts_x".into())), stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        let other = "C:\\Users\\alice\\zts-probe-gone.txt".to_string();
        g.write_file(&other, b"fixture").unwrap();
        drop(g);
        assert!(!t.plat.local(&other).exists());
    }

    fn box_files_ending(t: &T, suffix: &str) -> Vec<String> {
        t.plat.all_files().into_iter().filter(|f| f.ends_with(suffix) && f.contains("Sandbox")).collect()
    }

    #[test]
    fn a_probe_run_removes_its_host_fixtures_and_never_deletes_a_file_in_the_box_copy() {
        // zts never deletes a file the probe wrote into the box copy (see `cleanup`'s module comment): NTFS share
        // modes are per stream, so nothing short of an already-issued delete disposition could keep a named stream
        // from being added before the delete. The own-home write-check file is verified and RETAINED; the private one
        // is never created (that write is denied). The host-side fixtures (plan, test files, junction) go.
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let home = box_files_ending(&t, "-home.txt");
        assert_eq!(home.len(), 1, "{:?}", t.plat.all_files());
        let text = fs::read(t.plat.local(&home[0])).unwrap();
        assert_eq!(text, probe::write_body("write:own-home"), "the retained file is exactly the probe's");
        assert!(box_files_ending(&t, "-write.txt").is_empty());
        assert!(host_fixtures(&t).is_empty(), "{:?}", host_fixtures(&t));
        // One more file per launch, each with its own run tag; nothing earlier is touched.
        t.launch(&t.profile()).unwrap();
        assert_eq!(box_files_ending(&t, "-home.txt").len(), 2);
    }

    #[test]
    fn a_file_that_races_into_a_probe_target_is_never_deleted() {
        // A write target: the probe's CREATE_NEW fails and says so.
        let t = setup();
        t.plat.with(|s| s.probe_race = vec!["-home.txt".into()]);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("already exists"), "{e}");
        let left = box_files_ending(&t, "-home.txt");
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(fs::read(t.plat.local(&left[0])).unwrap(), b"somebody else's file");
        // The same file holding exactly the text the probe writes: the probe reports the
        // collision (no created line), so the file is not zts's to delete and is preserved.
        let t = setup();
        t.plat.with(|s| {
            s.probe_race = vec!["-home.txt".into()];
            s.race_with_body = true;
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("already exists"), "{e}");
        let left = box_files_ending(&t, "-home.txt");
        assert_eq!(left.len(), 1, "{left:?}");
        let text = fs::read_to_string(t.plat.local(&left[0])).unwrap();
        assert!(text.starts_with("zts probe write-check "), "the colliding file holds the write text: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn a_created_path_that_is_no_longer_the_probes_plain_file_is_left_alone() {
        use crate::testplat::Swap;
        // The probe created its files and reported them; when zts comes to delete them the box copy
        // holds something else. Nothing but a single-link regular file with the probe's text goes.
        for (swap, why) in [(Swap::OtherBytes, "does not hold the probe's text"), (Swap::Symlink, "link"), (Swap::Folder, "folder"), (Swap::HardLink, "hard links")] {
            let t = setup();
            t.plat.with(|s| s.probe_swap_created = Some(swap));
            let e = t.launch(&t.profile()).unwrap_err().to_string();
            assert!(e.contains(why) && e.contains("left in place"), "{swap:?}: {e}");
            if swap != Swap::Folder {
                // (a folder is not listed among the files; the error above shows it was refused)
                assert!(!box_files_ending(&t, "-home.txt").is_empty(), "{swap:?}: the object stays");
            }
            assert!(t.plat.with(|s| s.launches.is_empty()), "{swap:?}: the title never started");
        }
    }

    #[test]
    fn a_file_the_probe_reported_written_in_full_is_deleted_only_if_it_still_holds_all_of_it() {
        use crate::testplat::Swap;
        // `allowed` means the probe wrote the whole text. A shorter file (a prefix, or an empty one) is not what the
        // probe left; only a write that FAILED (reported `error`) may leave a prefix behind.
        for swap in [Swap::Truncated, Swap::Emptied] {
            let t = setup();
            t.plat.with(|s| s.probe_swap_created = Some(swap));
            let e = t.launch(&t.profile()).unwrap_err().to_string();
            assert!(e.contains("does not hold the probe's text") && e.contains("left in place"), "{swap:?}: {e}");
            assert!(!box_files_ending(&t, "-home.txt").is_empty(), "{swap:?}: the file stays");
            assert!(t.plat.with(|s| s.launches.is_empty()), "{swap:?}: the title never started");
        }
    }

    #[test]
    fn a_file_the_probe_reported_written_in_full_that_is_gone_fails_the_gate() {
        use crate::testplat::Swap;
        // The authenticated report says the own-home write completed, but the box copy has no such file: what the
        // probe wrote is not where the host looks, or someone removed it. That cannot be checked, so it is a problem.
        let t = setup();
        t.plat.with(|s| s.probe_swap_created = Some(Swap::Removed));
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("-home.txt") && e.contains("is absent"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
        // A created file whose write FAILED (a prefix may be anything, also nothing) is a gate failure anyway; its
        // absence adds no problem of its own.
        let t = setup();
        t.plat.with(|s| {
            s.probe_write_fails = vec!["write:own-home".into()];
            s.probe_swap_created = Some(Swap::Removed);
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("created but not written") && !e.contains("is absent"), "{e}");
    }

    #[test]
    fn a_probe_file_somebody_holds_open_is_left_in_place_and_reported() {
        // The Windows handle is opened with FILE_SHARE_READ only (typecheck-only here), so a file another
        // process has open for writing or deleting cannot be opened, and so is never deleted by zts. This is the
        // contract the backend relies on: such a refusal leaves the file and fails the gate, nothing more.
        let t = setup();
        t.plat.with(|s| s.probe_file_busy = vec!["-home.txt".into()]);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("in use by another process") && e.contains("left in place"), "{e}");
        assert!(!box_files_ending(&t, "-home.txt").is_empty(), "the file stays");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[test]
    fn a_probe_file_with_an_alternate_data_stream_is_left_in_place() {
        // The file's bytes are exactly the probe's, but a named stream rides along: deleting the file would delete
        // data that is not the probe's. The decision itself is `cleanup::only_the_unnamed_data_stream`, tested on
        // hand-built FILE_STREAM_INFO buffers; the Windows call that lists the streams is typecheck-only.
        let t = setup();
        t.plat.with(|s| s.probe_file_streams = vec!["-home.txt".into()]);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("alternate data streams") && e.contains(":hidden:$DATA") && e.contains("left in place"), "{e}");
        assert!(!box_files_ending(&t, "-home.txt").is_empty(), "the file stays");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[cfg(unix)]
    #[test]
    fn a_replacement_with_the_probes_own_text_passes_the_check_and_is_kept() {
        // The probe's file id is not compared (Sandboxie virtualizes it, so it can never match): a single-link
        // regular file holding exactly the probe's text, inside the box copy, that the authenticated report names,
        // passes the check. Nothing is deleted either way.
        use crate::testplat::Swap;
        let t = setup();
        t.plat.with(|s| s.probe_swap_created = Some(Swap::SameBytes));
        t.launch(&t.profile()).unwrap();
        assert_eq!(box_files_ending(&t, "-home.txt").len(), 1);
    }

    /// `Start.exe` exits 0 whatever `reg.exe` did, so only a read-back inside the box shows an import.
    #[test]
    fn a_known_folder_import_that_did_not_take_refuses_the_launch() {
        let t = setup();
        t.plat.with(|s| s.reg_import_does_nothing = true);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("User Shell Folders\\AppData") && e.contains("win32=2"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()));

        let t = setup();
        t.plat.with(|s| s.reg_value_override = Some(("Personal".into(), "C:\\Users\\alice\\Documents".into())));
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("Shell Folders\\Personal") && e.contains("did not take"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[test]
    fn the_probes_file_id_is_never_compared_with_the_hosts() {
        // The mock probe reports the complement of the host's file id, like Sandboxie's driver
        // reports a synthetic one. The launch passes; the checked file is kept.
        let t = setup();
        t.launch(&t.profile()).unwrap();
        assert!(box_files_ending(&t, "-home.txt").len() == 1 && box_files_ending(&t, "-write.txt").is_empty(), "{:?}", t.plat.all_files());
    }

    #[test]
    fn a_created_file_whose_write_failed_is_a_gate_failure_and_is_kept() {
        for id in ["write:own-home", "write:private"] {
            let t = setup();
            t.plat.with(|s| {
                s.probe_write_fails = vec![id.into()];
                s.probe_leaks = vec![id.into()];
            });
            let e = t.launch(&t.profile()).unwrap_err().to_string();
            assert!(e.contains(id) && e.contains("could not be checked") && e.contains("created but not written"), "{id}: {e}");
            assert!(!e.contains("but must succeed"), "{id}: a failed write after CREATE_NEW is not a denial: {e}");
            // The file the probe did create is checked (a prefix of its text is accepted for a failed write) and kept.
            let suffix = if id == "write:own-home" { "-home.txt" } else { "-write.txt" };
            assert_eq!(box_files_ending(&t, suffix).len(), 1, "{id}: {:?}", t.plat.all_files());
            assert!(t.plat.with(|s| s.launches.is_empty()));
        }
    }

    #[test]
    fn a_denied_write_that_got_through_is_kept_and_goes_with_the_app_copy_at_the_next_launch() {
        // Where the profile keeps app\ read-only, a write there must be denied. If it gets through, the file is checked
        // and kept like any probe file (the gate fails on the violation); the next launch's pre-launch cleanup deletes
        // the whole box copy of app\ anyway, so it does not pile up or block anything.
        let t = setup();
        let mut p = t.profile();
        p.sandbox.app_changes = AppChanges::Refuse;
        t.plat.with(|s| s.probe_leaks = vec!["write:own-app".into()]);
        let e = t.launch(&p).unwrap_err().to_string();
        assert!(e.contains("write:own-app") && e.contains("must be denied"), "{e}");
        assert_eq!(box_files_ending(&t, "-write.txt").len(), 1, "{:?}", t.plat.all_files());
        t.plat.with(|s| s.probe_leaks.clear());
        t.launch(&p).unwrap();
        assert!(box_files_ending(&t, "-write.txt").is_empty(), "{:?}", t.plat.all_files());
    }

    /// A write into the store's private folder is the one that must fail for every title. Should it ever get through, what
    /// it left stops every later launch too, until somebody has looked at it.
    #[test]
    fn a_write_into_the_private_folder_that_got_through_refuses_this_launch_and_the_next() {
        let t = setup();
        t.plat.with(|s| s.probe_leaks = vec!["write:private".into()]);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("write:private") && e.contains("must be denied"), "{e}");
        t.plat.with(|s| s.probe_leaks.clear());
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("copies of closed store paths"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[test]
    fn a_file_at_a_target_the_probe_did_not_create_is_never_deleted() {
        let t = setup();
        t.plat.with(|s| s.probe_race = vec!["-write.txt".into()]);
        // The probe never created it (that write must be denied and was): not ours, not deleted.
        t.launch(&t.profile()).unwrap();
        let left = box_files_ending(&t, "-write.txt");
        assert_eq!(left.len(), 1);
        assert_eq!(fs::read(t.plat.local(&left[0])).unwrap(), b"somebody else's file");
    }

    #[test]
    fn what_a_boxed_reader_can_learn_from_the_probes_files_cannot_forge_an_accepted_result() {
        use crate::testplat::OutForge;
        // The probe's output is the returned stdout, not a file. Whatever else is in the box copy
        // after a run (every write-check file stays when the result is rejected), nothing there
        // holds the nonce, so a forger that read all of it still cannot seal anything.
        let t = setup();
        t.plat.with(|s| s.out_forge = Some(OutForge::Unsealed));
        t.launch(&t.profile()).unwrap_err();
        let nonce = t.plat.with(|s| s.probe_nonces.last().cloned().unwrap());
        let all = t.plat.all_files();
        assert!(all.iter().any(|f| f.ends_with("-home.txt")), "write-check files are there to be read");
        for f in &all {
            let bytes = fs::read(t.plat.local(f)).unwrap_or_default();
            assert!(!String::from_utf8_lossy(&bytes).contains(&nonce), "the nonce is in {f}");
        }
        // The best a forger can build from those files is unsealed or sealed with a guess.
        for kind in [OutForge::Unsealed, OutForge::WrongNonce, OutForge::Appended] {
            let t = setup();
            t.plat.with(|s| s.out_forge = Some(kind));
            let e = t.launch(&t.profile()).unwrap_err().to_string();
            assert!(e.contains("@end") && !e.contains("must be denied"), "{kind:?}: the forged text was not read as results: {e}");
            assert!(e.contains("write-check files were left in place"), "{kind:?}: {e}");
            // Nothing a forged result names is deleted: the probe's files stay.
            assert!(!box_files_ending(&t, "-home.txt").is_empty(), "{kind:?}");
            assert!(t.plat.with(|s| s.launches.is_empty()));
        }
    }

    #[test]
    fn a_report_sealed_for_another_plan_deletes_nothing() {
        use crate::testplat::OutForge;
        let t = setup();
        t.plat.with(|s| s.out_forge = Some(OutForge::OtherPlan));
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("did not run the plan zts wrote") && e.contains("left in place"), "{e}");
        assert!(!box_files_ending(&t, "-home.txt").is_empty(), "the files a mismatching report names are not deleted");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[test]
    fn a_rejected_report_names_every_write_check_destination_as_a_possible_leftover() {
        use crate::testplat::OutForge;
        // The report is not trusted, so which write checks created a file is unknown: the message names every box-copy
        // path a write check of the plan zts wrote could have left (derived on the host, never from the report).
        for kind in [OutForge::OtherPlan, OutForge::Unsealed] {
            let t = setup();
            t.plat.with(|s| s.out_forge = Some(kind));
            let e = t.launch(&t.profile()).unwrap_err().to_string();
            let home = box_files_ending(&t, "-home.txt");
            assert_eq!(home.len(), 1, "{kind:?}: {:?}", t.plat.all_files());
            assert!(e.contains("possible leftovers"), "{kind:?}: {e}");
            assert!(winpath::fold(&e).contains(&winpath::fold(&home[0])), "{kind:?}: the file that is there is named: {e}");
            // The private write is denied, so it left nothing; its destination is still named (zts cannot know that).
            let private = e.split(", ").chain(e.split(": ")).any(|s| s.contains("Sandbox") && s.contains("-write.txt"));
            assert!(private, "{kind:?}: the private destination is named too: {e}");
        }
    }

    #[test]
    fn a_plan_file_changed_in_the_box_makes_the_probe_refuse_and_run_no_check() {
        let t = setup();
        t.plat.with(|s| s.plan_tamper = true);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("status 65"), "{e}");
        // Not one check ran: the probe created none of its files and zts accepted no result.
        assert!(box_files_ending(&t, "-home.txt").is_empty() && box_files_ending(&t, "-write.txt").is_empty(), "{:?}", t.plat.all_files());
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title never started");
    }

    #[test]
    fn the_plan_hash_zts_passes_is_the_hash_of_the_plan_it_wrote_and_the_probe_reports_it() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let plan = t.plat.with(|s| s.probe_plans.last().cloned().unwrap());
        // The mock probe accepts only a matching hash (it exits 65 otherwise), and the run passed
        // evaluate, which requires the sealed output to name the same plan.
        assert!(!plan.is_empty() && probe::plan_hash(&plan).len() == 64);
    }

    #[test]
    fn the_nonce_reaches_the_probe_on_its_command_line_only() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let (nonces, plans) = t.plat.with(|s| (s.probe_nonces.clone(), s.probe_plans.clone()));
        assert_eq!(nonces.len(), 1);
        assert_eq!(nonces[0].len(), 32);
        assert!(nonces[0].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{}", nonces[0]);
        assert!(plans.iter().all(|p| !p.contains(&nonces[0])), "the plan file never holds the nonce");
        // A fresh nonce every run.
        t.launch(&t.profile()).unwrap();
        let again = t.plat.with(|s| s.probe_nonces.clone());
        assert_ne!(again[0], again[1]);
    }

    #[test]
    fn processes_left_in_the_box_after_a_clean_probe_run_are_ended_and_are_no_gate_failure() {
        // Real Sandboxie keeps two processes in the box right after `Start.exe /wait` returns
        // (lab run on 1.19.1). The report was authenticated and its sender confirmed gone, so the box
        // is ended, found empty, and the launch goes on; the host fixtures are removed.
        let t = setup();
        t.plat.with(|s| s.probe_leaves_process = true);
        t.launch(&t.profile()).unwrap();
        assert!(t.plat.sys.proc(7777).is_none(), "the lingering process was ended");
        assert!(host_fixtures(&t).is_empty(), "the host fixtures are cleaned once the box is empty: {:?}", host_fixtures(&t));
    }

    #[test]
    fn a_probe_that_reports_a_failure_status_has_nothing_evaluated() {
        let t = setup();
        t.plat.with(|s| s.probe_exit = Some(1));
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("status 1"), "{e}");
        assert!(!box_files_ending(&t, "-home.txt").is_empty(), "a failed probe's write-check files are left in place, never deleted on its word");
    }

    #[test]
    fn the_instance_record_stays_while_the_box_could_not_be_killed() {
        let t = setup();
        t.plat.sys.with(|s| {
            s.procs.insert(9001, MockProc { created: 1, box_name: Some("zts_x".into()), threads: vec![0], in_job: true, leaky: false });
            s.fail_kill = usize::MAX;
        });
        let rec = InstanceRecord { id: "demo-keep".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: "sbie:zts_x|job:zts_x_1".into(), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        let job = t.plat.create_job("zts_x_1", JobLimits::default()).unwrap();
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: Some((job.clone(), "zts_x".into())), stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        drop(g); // e.g. the supervisor loop ended on an error
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "kept so `zts kill` can still find the box");

        t.plat.sys.with(|s| s.fail_kill = 0);
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: Some((job, "zts_x".into())), stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        drop(g);
        assert!(t.store.list_instances().unwrap().is_empty(), "removed once the box is confirmed empty");
    }

    #[test]
    fn run_guard_never_overwrites_or_removes_an_existing_file() {
        let t = setup();
        let path = "C:\\Users\\alice\\mine.txt".to_string();
        fs::create_dir_all(t.plat.local("C:\\Users\\alice")).unwrap();
        fs::write(t.plat.local(&path), b"the user's own file").unwrap();
        let mut g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: None, control: None, kill: None, stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        let e = g.write_file(&path, b"probe").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(g.clean_files(), (Vec::new(), Vec::new()));
        drop(g);
        assert_eq!(fs::read(t.plat.local(&path)).unwrap(), b"the user's own file");
    }

    fn setup() -> T {
        setup_with(&[])
    }

    /// The title `demo`, with these files beside its game.
    fn setup_with(more: &[&str]) -> T {
        let plat = TestPlatform::new();
        let backend = SandboxieBackend::new(plat.clone());
        let store = backend.open_store(None, StoreAccess::Mutating).expect("default store opens");
        let src = plat.root.join("src-demo");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::write(src.join("bin/Game.exe"), b"MZ not really").unwrap();
        for file in more {
            fs::create_dir_all(src.join(file).parent().unwrap()).unwrap();
            fs::write(src.join(file), b"MZ").unwrap();
        }
        store.add_app("demo", &src, Some("bin/Game.exe"), AppKind::Windows).unwrap();
        T { plat, backend, store }
    }

    impl T {
        fn profile(&self) -> Profile {
            let mut p = self.store.load_profile("demo").unwrap();
            p.display.mode = DisplayMode::Native;
            p
        }
        fn launch(&self, p: &Profile) -> Result<zts_core::backend::LaunchOutcome> {
            let req = LaunchRequest { profile: p, store: &self.store, instance_id: format!("demo-{}", &zts_core::canary::random_token()[..6]) };
            let plan = self.backend.plan(&req)?;
            let alerts = self.store.open_alert_log()?;
            self.backend.run(&req, plan, &alerts)
        }
        fn home(&self) -> String {
            format!("{}\\apps\\{}\\home", TestPlatform::store_root(), self.store.title_id("demo").unwrap())
        }
        fn app(&self) -> String {
            format!("{}\\apps\\{}\\app", TestPlatform::store_root(), self.store.title_id("demo").unwrap())
        }
        fn box_root(&self) -> String {
            format!("C:\\Sandbox\\alice\\zts_{}", self.store.title_id("demo").unwrap())
        }
        fn box_copy(&self, win: &str) -> std::path::PathBuf {
            self.plat.local(&winpath::box_copy_path(&self.box_root(), win).unwrap())
        }
        fn alerts(&self) -> Vec<zts_core::alert::AlertRecord> {
            self.store.open_alert_log().unwrap().read_all().unwrap()
        }
    }

    /// `zts remove` must take the title's `[zts_<id>]` section out of `Sandboxie.ini` (every launch writes one and
    /// nothing else ever removes it, so the file grows until Sandboxie's reload fails) and make the driver reload.
    fn remove_with_release(t: &T, app: &str) -> Result<()> {
        t.store.remove_app_with(app, &|| t.backend.release_title(&t.store, app))
    }

    #[test]
    fn remove_deletes_the_title_box_section_and_reloads() {
        let t = setup();
        t.launch(&t.profile()).expect("a launch writes the box section");
        let name = format!("zts_{}", t.store.title_id("demo").unwrap());
        assert_eq!(t.plat.sys.with(|s| s.written.as_ref().map(|w| w.name.clone())), Some(name.clone()));
        let reloads = t.plat.sys.with(|s| s.reloads);

        remove_with_release(&t, "demo").unwrap();

        assert_eq!(t.plat.sys.with(|s| s.removed_boxes.clone()), std::slice::from_ref(&name), "exactly this title's section, by name");
        assert_eq!(t.plat.sys.with(|s| s.written.clone()), None, "the section is gone");
        assert!(t.plat.sys.with(|s| s.reloads) > reloads, "the driver was told to reload the configuration");
        assert!(t.store.list_apps().unwrap().is_empty(), "and the title itself is removed");
    }

    /// `zts remove --delete-box`: the folder is found while the title still has its id and goes after the title is gone.
    #[test]
    fn the_box_folder_of_a_removed_title_can_be_deleted() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let root = t.plat.local(&t.box_root());
        fs::create_dir_all(root.join("drive/C/Games")).unwrap();
        fs::write(root.join("drive/C/Games/game.exe"), b"MZ").unwrap();
        let found = t.backend.title_box(&t.store, "demo").unwrap().unwrap();
        assert_eq!(found.path, t.box_root());
        remove_with_release(&t, "demo").unwrap();
        assert!(root.join("drive/C/Games/game.exe").exists(), "without being asked to, nothing deletes it");
        (found.delete)().unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn a_title_that_never_ran_is_removed_too() {
        let t = setup();
        let name = format!("zts_{}", t.store.title_id("demo").unwrap());
        remove_with_release(&t, "demo").unwrap();
        assert_eq!(t.plat.sys.with(|s| s.removed_boxes.clone()), [name], "a missing section is not an error");
        assert!(t.store.list_apps().unwrap().is_empty());
    }

    #[test]
    fn a_section_that_cannot_be_removed_refuses_the_remove_and_leaves_the_title_whole() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        t.plat.sys.with(|s| s.remove_box_fails = true);
        let e = remove_with_release(&t, "demo").unwrap_err().to_string();
        assert!(e.contains("Sandboxie.ini"), "{e}");
        assert_eq!(t.store.title_id("demo").unwrap(), tid, "the id is kept, so the section can still be found next time");
        assert!(t.store.profile_path("demo").unwrap().exists() && t.store.app_dir("demo").unwrap().exists());
        assert_eq!(t.store.list_apps().unwrap(), vec!["demo"]);
        // SbieIni may already have changed `Sandboxie.ini` before it failed, so the title stays marked as being
        // removed: nothing launches it until the remove has been run again to the end.
        assert!(e.contains("zts remove demo --yes"), "the refusal says how to finish: {e}");
        let still = t.store.ensure_not_removing("demo").unwrap_err().to_string();
        assert!(still.contains("being removed"), "{still}");
        assert!(t.store.load_profile("demo").is_err());
        // Retried after the cause is gone, it works.
        t.plat.sys.with(|s| s.remove_box_fails = false);
        remove_with_release(&t, "demo").unwrap();
        assert!(t.store.list_apps().unwrap().is_empty());
    }

    /// The marker is taken back only for a refusal that is known to come BEFORE the first change to
    /// `Sandboxie.ini`: a box with a process, one that cannot be asked about, a helper that may still run, a name
    /// that is not a zts box. Each leaves the title usable.
    #[test]
    fn a_refusal_before_any_sandboxie_change_leaves_the_title_usable() {
        let t = setup();
        let name = format!("zts_{}", t.store.title_id("demo").unwrap());
        t.plat.sys.with(|s| {
            s.procs.insert(9001, MockProc { created: 1, box_name: Some(name.clone()), threads: vec![0], in_job: false, leaky: false });
        });
        assert!(remove_with_release(&t, "demo").is_err());
        assert!(t.store.load_profile("demo").is_ok(), "a box with a process: still usable");
        t.plat.sys.with(|s| {
            s.procs.clear();
            s.fail_box_query = true;
        });
        assert!(remove_with_release(&t, "demo").is_err());
        assert!(t.store.load_profile("demo").is_ok(), "a box that cannot be asked about: still usable");
        t.plat.sys.with(|s| s.fail_box_query = false);
        crate::helpers::TitleHelperLog::new(&t.store, "demo").begin().unwrap();
        assert!(remove_with_release(&t, "demo").is_err());
        assert!(t.store.load_profile("demo").is_ok(), "a helper that may still run: still usable");
        assert!(t.plat.sys.with(|s| s.removed_boxes.is_empty()), "SbieIni was never called");
    }

    #[test]
    fn a_box_with_processes_keeps_its_section() {
        let t = setup();
        let name = format!("zts_{}", t.store.title_id("demo").unwrap());
        t.plat.sys.with(|s| {
            s.procs.insert(9001, MockProc { created: 1, box_name: Some(name.clone()), threads: vec![0], in_job: false, leaky: false });
        });
        let e = remove_with_release(&t, "demo").unwrap_err().to_string();
        assert!(e.contains(&name) && e.contains("zts kill"), "{e}");
        assert!(t.plat.sys.with(|s| s.removed_boxes.is_empty()), "no SbieIni call while the box has a process");
        assert_eq!(t.store.list_apps().unwrap(), vec!["demo"]);
        // A box that cannot be asked about is not removed either.
        t.plat.sys.with(|s| {
            s.procs.clear();
            s.fail_box_query = true;
        });
        assert!(remove_with_release(&t, "demo").is_err());
        assert!(t.plat.sys.with(|s| s.removed_boxes.is_empty()));
    }

    #[test]
    fn a_helper_that_may_still_run_keeps_the_section() {
        let t = setup();
        // A journal entry with no process behind it: a helper start that was interrupted.
        crate::helpers::TitleHelperLog::new(&t.store, "demo").begin().unwrap();
        let e = remove_with_release(&t, "demo").unwrap_err().to_string();
        assert!(e.contains("helper"), "{e}");
        assert!(t.plat.sys.with(|s| s.removed_boxes.is_empty()));
        assert_eq!(t.store.list_apps().unwrap(), vec!["demo"]);
    }

    #[test]
    fn a_running_instance_is_refused_before_sandboxie_is_touched() {
        let t = setup();
        let rec = InstanceRecord { id: "demo-keep".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: "sbie:zts_x|job:zts_x_1".into(), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        assert!(remove_with_release(&t, "demo").is_err());
        assert!(t.plat.sys.with(|s| s.removed_boxes.is_empty() && s.reloads == 0));
        assert_eq!(t.store.list_apps().unwrap(), vec!["demo"]);
    }

    /// Only a zts box may ever be deleted from the machine-wide `Sandboxie.ini`: the name is checked where the
    /// delete happens, so a wrong tid, a hand-edited tid file or a future caller cannot reach `DefaultBox`, a
    /// section of another tool or another user's `zts_*` box.
    #[test]
    fn only_a_zts_box_name_can_be_deleted() {
        use crate::ctl::check_removable_box;
        assert!(check_removable_box("zts_0123456789abcdef").is_ok());
        for bad in ["DefaultBox", "GlobalSettings", "UserSettings_05980162", "ztstest", "zts_", "zts_*", "zts_0123456789ABCDEF", "zts_0123456789abcde", "zts_0123456789abcdef0", "zts_0123456789abcdef ", " zts_0123456789abcdef", "zts_0123456789abcdeg", "Template_zts", "", "*"] {
            assert!(check_removable_box(bad).is_err(), "{bad:?} must be refused");
        }
        let t = setup();
        let e = t.plat.sys.remove_box("DefaultBox", &NoHelperLog).unwrap_err().to_string();
        assert!(e.contains("DefaultBox"), "{e}");
        assert!(t.plat.sys.with(|s| s.removed_boxes.is_empty()));
    }

    /// What a monitor holds is released only by its drop (an ETW session otherwise outlives zts), so `run` waits for
    /// the monitor threads on every way out, a title that cannot be started included.
    #[test]
    fn a_failed_title_start_releases_the_monitors_before_run_returns() {
        let t = setup();
        let released = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| {
            s.monitor_released = Some(released.clone());
            s.fail_launch = true;
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("starting"), "{e}");
        assert!(released.load(Ordering::SeqCst), "the monitor was still alive when run() returned");
    }

    /// The monitors compare a decoy's path with what Windows reports, as text. The path is built by appending
    /// `a/b` to the title's home and Windows keeps those slashes, so no open of a decoy ever matched.
    #[test]
    fn every_decoy_path_given_to_the_monitors_is_spelled_the_way_windows_reports_it() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let decoys = t.plat.with(|s| s.monitor_decoys.clone());
        let firefox = "\\home\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\zts.default\\logins.json";
        let of_firefox: Vec<&str> = decoys.iter().filter(|(_, id)| id == "firefox-ph").map(|(p, _)| p.as_str()).collect();
        // The host file and the box copy, each by drive letter and by device.
        assert_eq!(of_firefox.len(), 4, "{of_firefox:#?}");
        assert!(of_firefox.iter().all(|p| p.ends_with(firefox)), "{of_firefox:#?}");
        assert!(of_firefox.iter().any(|p| p.starts_with("\\Device\\")), "{of_firefox:#?}");
        assert!(decoys.iter().all(|(p, _)| !p.contains('/')), "{decoys:#?}");
    }

    /// The rules close the box of a sibling that has never run (cbb4e74); the trace monitor must call a denied open
    /// there a sibling-box access too, not an ordinary denied open, so it is given every registered sibling's box root
    /// and not only the box folders that exist at launch.
    #[test]
    fn the_trace_monitor_knows_the_box_of_a_sibling_that_has_never_run() {
        let t = setup();
        let src = t.plat.root.join("src-demo");
        t.store.add_app("other", &src, Some("bin/Game.exe"), AppKind::Windows).unwrap();
        let other_box = format!("C:\\Sandbox\\alice\\zts_{}", t.store.title_id("other").unwrap());
        assert!(!t.plat.local(&other_box).exists(), "the sibling's box must not exist for this test");
        t.launch(&t.profile()).unwrap();
        let closed = t.plat.with(|s| s.monitor_closed.clone());
        assert!(closed.iter().any(|(tree, class)| class == "sibling-box" && winpath::eq(tree, &other_box)), "{closed:#?}");
    }

    /// Sandboxie starts its own helpers in the box when a title uses COM or RPC.
    /// They are allowed as the files in Sandboxie's own install folder (the ETW monitor matches by file
    /// identity, `ExecAllow`), never by name: a file of the same name anywhere else is still an unknown exec.
    #[test]
    fn sandboxies_own_box_helpers_are_allowed_as_the_files_in_its_install_folder() {
        let t = setup();
        t.plat.with(|s| {
            s.monitor_events = vec![
                BehaviorEvent::Exec { pid: 8, path: "sandboxie:Start.exe".into() },
                BehaviorEvent::Exec { pid: 9, path: "sandboxie:SandboxieRpcSs.exe".into() },
                BehaviorEvent::Exec { pid: 9, path: "C:\\Users\\alice\\SandboxieRpcSs.exe".into() },
            ]
        });
        let mut p = t.profile();
        p.policy.on_exec = Action::Log;
        t.launch(&p).unwrap();
        let allow = t.plat.with(|s| s.monitor_exec_allow.clone());
        for h in ["Start.exe", "SandboxieRpcSs.exe", "SandboxieDcomLaunch.exe", "SandboxieCrypto.exe", "SandboxieBITS.exe", "SandboxieWUAU.exe"] {
            let path = format!("{}\\{h}", crate::testplat::SANDBOXIE_DIR);
            assert!(allow.iter().any(|(p, l)| winpath::eq(p, &path) && *l == format!("sandboxie:{h}")), "{h}: {allow:#?}");
        }
        let rules: Vec<(String, String)> = t
            .alerts()
            .iter()
            .filter_map(|a| match &a.body.event {
                BehaviorEvent::Exec { path, .. } => Some((path.clone(), a.body.decision.rule.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            rules,
            [
                ("sandboxie:Start.exe".to_string(), "exec.allowlisted".to_string()),
                ("sandboxie:SandboxieRpcSs.exe".to_string(), "exec.allowlisted".to_string()),
                ("C:\\Users\\alice\\SandboxieRpcSs.exe".to_string(), "exec".to_string()),
            ]
        );
    }

    /// Each value written is one SbieIni process. The report pipe grant and its revoke
    /// touch only `OpenPipePath`, read back in the driver's spelling, and a second launch rewrites only what changed.
    #[test]
    fn the_report_pipe_grant_and_its_revoke_are_one_sbieini_call_each() {
        use crate::boxcfg::IniOp;
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let ops = t.plat.sys.with(|s| s.write_ops.clone());
        assert_eq!(ops.len(), 3, "rules, grant, revoke: {ops:#?}");
        assert!(ops[0].len() > 20, "a new box gets every rule: {}", ops[0].len());
        assert!(matches!(&ops[1][..], [IniOp::Set(k, v)] if k == "OpenPipePath" && v.starts_with("\\Device\\NamedPipe\\zrp-")), "{:#?}", ops[1]);
        assert_eq!(ops[2], [IniOp::Clear("OpenPipePath".into())]);

        // The next launch: unchanged keys are skipped, and ClosedFilePath patches only the changed per-run probe
        // entries with `delete` + `append` instead of rewriting every closed path.
        t.launch(&t.profile()).unwrap();
        let ops = t.plat.sys.with(|s| s.write_ops.clone());
        let keys: std::collections::BTreeSet<&str> = ops[3]
            .iter()
            .map(|o| match o {
                IniOp::Set(k, _) | IniOp::Append(k, _) | IniOp::Delete(k, _) | IniOp::Clear(k) => k.as_str(),
            })
            .collect();
        for k in ["ConfigLevel", "Enabled", "FileRootPath", "UseSecurityMode", "ClosedKeyPath", "ClosedIpcPath", "ReadFilePath"] {
            assert!(!keys.contains(k), "{k} did not change and was written again: {keys:?}");
        }
        assert!(
            !ops[3].iter().any(|o| matches!(o, IniOp::Set(k, _) if k == "ClosedFilePath")),
            "ClosedFilePath must be patched incrementally on repeat launch, not rewritten: {:#?}",
            ops[3]
        );
        assert!(ops[3].len() <= 20, "repeat launch should only patch the per-run probe paths, got {} ops: {:#?}", ops[3].len(), ops[3]);
    }

    /// A denied open inside Steam's closed folder is a credential access (`closed:steam`, a canary: kill), not an
    /// ordinary denied open that is only counted.
    #[test]
    fn a_denied_open_in_steams_folder_is_a_steam_credential_access() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let closed = t.plat.with(|s| s.monitor_closed.clone());
        for tree in ["C:\\Program Files (x86)\\Steam", "C:\\Program Files\\Steam", "\\Device\\HarddiskVolume3\\Program Files (x86)\\Steam"] {
            assert!(closed.iter().any(|(t, class)| class == "steam" && winpath::eq(t, tree)), "{tree}: {closed:#?}");
        }
        let classes = crate::monitors::TraceClasses { closed, ..Default::default() };
        let rec = crate::monitors::TraceRecord {
            kind: crate::monitors::TraceKind::File,
            pid: 7,
            path: "\\Device\\HarddiskVolume3\\Program Files (x86)\\Steam\\config\\loginusers.vdf".into(),
            denied: true,
        };
        let ev = crate::monitors::classify_denied(&rec, &classes);
        assert!(matches!(&ev, Some(BehaviorEvent::CanaryAccess { canary, .. }) if canary == "closed:steam"), "{ev:?}");
    }

    #[test]
    fn a_running_sandboxie_manager_adds_nothing_the_gate_refuses() {
        let t = setup();
        t.plat.sys.with(|s| s.manager_running = true);
        t.launch(&t.profile()).expect("the gate passes while Sandboxie's manager runs");
    }

    #[test]
    fn a_read_only_open_never_repairs_a_rev4_store() {
        let t = setup();
        t.plat.with(|s| s.rev4_store = true);
        t.backend.open_store(None, StoreAccess::ReadOnly).expect("a rev-4 store is acceptable to a read-only command");
        assert!(t.plat.with(|s| s.protect_calls.is_empty()), "nothing was changed");
        // A dry-run plan is read-only too.
        let p = t.profile();
        let req = LaunchRequest { profile: &p, store: &t.store, instance_id: "demo-dry".into() };
        t.backend.plan(&req).unwrap();
        assert!(t.plat.with(|s| s.protect_calls.is_empty()), "plan changed no permissions");
        // A mutating open repairs it, once.
        t.backend.open_store(None, StoreAccess::Mutating).unwrap();
        let n = t.plat.with(|s| s.protect_calls.len());
        assert!(n > 0, "private\\ was repaired");
        t.backend.open_store(None, StoreAccess::Mutating).unwrap();
        assert_eq!(t.plat.with(|s| s.protect_calls.len()), n, "already repaired: nothing to do");
    }

    #[test]
    fn default_store_location_and_refusals() {
        let t = setup();
        assert_eq!(t.store.windows_root().unwrap(), t.plat.local(&format!("C:\\zts\\{SID}")));
        // ZTS_HOME inside a profile or the Sandbox root, or not a drive path, is refused.
        for bad in ["C:\\Users\\alice\\zts", "C:\\Sandbox\\alice\\x", "relative\\path", "\\\\server\\share\\zts"] {
            assert!(t.backend.open_store(Some(bad), StoreAccess::Mutating).is_err(), "{bad}");
        }
        fs::create_dir_all(t.plat.local("C:\\games\\zts")).unwrap();
        let s = t.backend.open_store(Some("C:\\games\\zts"), StoreAccess::Mutating).unwrap();
        assert_eq!(s.windows_root().unwrap(), t.plat.local("C:\\games\\zts"));
    }

    #[test]
    fn saves_persist_across_launches() {
        let t = setup();
        let p = t.profile();
        let token = zts_core::canary::random_token();
        let home = t.home();
        let app = t.app();
        let save = format!("{home}\\AppData\\Roaming\\Demo\\save1.dat");
        let stray = format!("{app}\\files\\settings.ini");
        let (save2, stray2, tok) = (save.clone(), stray.clone(), token.clone());
        t.plat.set_game(move |g| {
            assert_eq!(g.env("APPDATA"), format!("{}\\AppData\\Roaming", g.env("USERPROFILE")));
            g.write(&save2, tok.as_bytes()).unwrap();
            g.write(&stray2, b"next to the program").unwrap();
        });
        let out = t.launch(&p).expect("launch 1");
        assert_eq!(out.exit_code, Some(0));
        assert!(t.box_copy(&save).is_file(), "the save is in the box copy of home");
        assert!(t.box_copy(&stray).is_file());

        let seen = Arc::new(Mutex::new(None));
        let (save3, seen2) = (save.clone(), seen.clone());
        t.plat.set_game(move |g| {
            *seen2.lock().unwrap() = g.read(&save3).ok();
        });
        t.launch(&p).expect("launch 2");
        assert_eq!(seen.lock().unwrap().as_deref(), Some(token.as_bytes()), "launch 2 reads launch 1's save");
        assert_eq!(fs::read(t.box_copy(&save)).unwrap(), token.as_bytes(), "unchanged");
        assert_eq!(fs::read(t.box_copy(&stray)).unwrap(), b"next to the program", "many games save there");
        assert!(!t.plat.local(&stray).exists(), "the imported files stay as they were checked");

        // Each launch: rules written, reloaded, known folders imported in the box, nothing left running.
        let launches = t.plat.with(|s| s.launches.clone());
        assert_eq!(launches.len(), 2);
        assert!(launches[0].exe.ends_with("\\app\\files\\bin\\Game.exe"), "{}", launches[0].exe);
        assert!(t.plat.with(|s| s.reg_imports.len()) == 2);
        assert!(t.plat.with(|s| s.reg_imports.iter().all(|(_, text)| text.contains("\\Session Manager\\Environment]\r\n\"TEMP\"="))), "the title's temp folder");
        assert!(t.plat.sys.with(|s| s.reloads) >= 2);
        assert!(t.store.list_instances().unwrap().is_empty(), "instance record removed");
        assert!(t.alerts().iter().any(|a| matches!(a.body.event, BehaviorEvent::SandboxExited { .. })));
        // The probe's planted files and temporary siblings are gone; only its write-check files stay in the box
        // copy of home (zts never deletes there), one per launch.
        let left: Vec<String> = t.plat.all_files().into_iter().filter(|f| f.contains("zts-probe")).collect();
        assert!(left.len() == 2 && left.iter().all(|f| f.contains("Sandbox") && f.ends_with("-home.txt")), "{left:#?}");
        assert_eq!(t.store.title_map().unwrap().len(), 1);
        assert!(crate::layout::audit_store(&t.store).unwrap().is_empty(), "store still passes its audit");

        // A profile can keep the folder as it was imported: then nothing a run left there is used by the next.
        let mut fixed = p.clone();
        fixed.sandbox.app_changes = AppChanges::Refuse;
        t.launch(&fixed).expect("launch 3");
        assert!(!t.box_copy(&stray).exists() && t.box_copy(&save).is_file());
    }

    /// A store of an older zts holds read-only files, and Sandboxie's copy of one is read-only too.
    #[test]
    fn a_launch_gives_old_stored_files_their_write_right_back() {
        let t = setup();
        let exe = t.store.files_dir("demo").unwrap().join("bin").join("Game.exe");
        let locked = || fs::metadata(&exe).unwrap().permissions().readonly();
        let mut perm = fs::metadata(&exe).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&exe, perm).unwrap();
        t.launch(&t.profile()).unwrap();
        assert!(!locked());
    }

    /// The added program can replace itself (an update): that file is still the title's own program.
    #[test]
    fn an_added_program_that_changed_itself_is_no_unknown_program() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let own = winpath::box_copy_path(&t.box_root(), &format!("{}\\files\\bin\\Game.exe", t.app())).unwrap();
        let allow = t.plat.with(|s| s.monitor_exec_allow.clone());
        assert!(allow.iter().any(|(p, label)| winpath::eq(p, &own) && label == "{app}\\bin\\Game.exe"), "{own}: {allow:#?}");
    }

    #[test]
    fn tampered_applied_rules_refuse_the_launch() {
        let t = setup();
        let p = t.profile();
        // Something (a template, a GlobalSettings rule) opens the profile.
        t.plat.sys.with(|s| s.global = vec![("OpenFilePath".into(), "C:\\Users\\alice\\*".into())]);
        let e = t.launch(&p).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE, "{e}");
        assert!(e.to_string().contains("inherited rule"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "nothing started");
    }

    // ---- the report pipe grant (Blocker 1, Important 3, 4): reserved first, exact, revoked before the title ----

    fn grants(c: &BoxConfig) -> Vec<String> {
        c.values("OpenPipePath").map(str::to_string).collect()
    }

    #[test]
    fn the_report_pipe_is_reserved_then_granted_exactly_then_revoked_before_the_title_starts() {
        let t = setup();
        t.launch(&t.profile()).expect("launches");
        let (log, pipes, seen, launches) = t.plat.sys.with(|s| (s.written_log.clone(), t.plat.with(|p| p.report_pipes.clone()), t.plat.with(|p| p.grant_seen.clone()), t.plat.with(|p| p.launches.len())));
        assert_eq!(pipes.len(), 1);
        let want = boxcfg::report_pipe_grant(&pipes[0]).unwrap();
        // Written: the plain rules, the rules plus the ONE grant, the plain rules again.
        assert_eq!(log.len(), 3, "{:#?}", log.iter().map(grants).collect::<Vec<_>>());
        assert!(grants(&log[0]).is_empty());
        assert_eq!(grants(&log[1]), vec![want]);
        assert!(grants(&log[2]).is_empty());
        assert_eq!(log[2], log[0], "the revoked configuration is exactly the generated one");
        assert_eq!(seen, vec![true], "the probe ran under the grant");
        assert_eq!(launches, 1);
        assert!(t.plat.sys.with(|s| s.reloads) >= 3, "each rewrite is reloaded");
        assert!(t.plat.sys.with(|s| s.written.as_ref().unwrap().values("OpenPipePath").next().is_none()), "the title starts without any pipe rule");
    }

    #[test]
    fn every_run_gets_its_own_report_pipe() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        t.launch(&t.profile()).unwrap();
        let pipes = t.plat.with(|s| s.report_pipes.clone());
        assert_eq!(pipes.len(), 2);
        assert_ne!(pipes[0], pipes[1]);
        assert!(pipes.iter().all(|p| p.starts_with("\\\\.\\pipe\\zrp-") && !p.contains("zts_")), "{pipes:?}");
    }

    #[test]
    fn a_taken_report_pipe_name_refuses_before_any_rule_names_it() {
        let t = setup();
        t.plat.with(|s| s.report_collision = true);
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("report pipe"), "{e}");
        assert!(t.plat.sys.with(|s| s.written_log.iter().all(|c| grants(c).is_empty())), "no rule ever named a pipe");
        assert_eq!(t.plat.with(|s| (s.launches.len(), s.probe_runs)), (0, 0));
    }

    #[test]
    fn the_grant_is_revoked_when_the_probe_fails_or_the_wrong_process_connects() {
        use crate::testplat::ProbeClient;
        for (client, why) in [
            (ProbeClient::NeverConnects, "never connected"),
            (ProbeClient::OtherBox, "zts_other"),
            (ProbeClient::Unboxed, "not in a box"),
            (ProbeClient::OtherProgram, "not the probe"),
        ] {
            let t = setup();
            t.plat.with(|s| s.probe_client = client);
            let e = t.launch(&t.profile()).unwrap_err();
            assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE, "{client:?}");
            assert!(e.to_string().contains(why), "{client:?}: {e}");
            assert_eq!(t.plat.with(|s| s.launches.len()), 0, "{client:?}");
            let last = t.plat.sys.with(|s| s.written_log.last().cloned()).unwrap();
            assert!(grants(&last).is_empty(), "{client:?}: the grant is gone");
            assert!(t.store.list_instances().unwrap().is_empty());
        }
    }

    /// Seen once on a real PC, never again in many launches: Sandboxie started nothing for the check. Nothing of the
    /// title runs before the check has passed, so asking once more costs only time.
    #[test]
    fn a_check_that_does_not_answer_is_asked_once_more() {
        for (silent, slow) in [(1, 0), (0, 1)] {
            let t = setup();
            t.plat.with(|s| (s.silent_probes, s.slow_imports) = (silent, slow));
            t.launch(&t.profile()).unwrap();
            assert_eq!(t.plat.with(|s| (s.launches.len(), s.probe_runs)), (1, 1));
            assert!(EMITTED.with(|e| e.borrow().iter().any(|n| n.contains("trying once more"))));
            assert!(t.store.list_instances().unwrap().is_empty());
        }
        let t = setup();
        t.plat.with(|s| s.silent_probes = 2);
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("never connected") && e.to_string().contains("antivirus"), "{e}");
        assert_eq!(t.plat.with(|s| (s.launches.len(), s.silent_probes)), (0, 0), "twice, no more");
        // An answer that is not good enough is an answer.
        let t = setup();
        t.plat.with(|s| s.probe_client = crate::testplat::ProbeClient::OtherProgram);
        t.launch(&t.profile()).unwrap_err();
        assert_eq!(t.plat.with(|s| s.report_pipes.len()), 1, "asked once");
    }

    #[test]
    fn a_probe_run_that_failed_early_ends_the_job_before_anything_is_revoked_or_removed() {
        use crate::testplat::ProbeClient;
        // `Start.exe` runs in the job, not in the box, so an EMPTY box says nothing about it: it may still be
        // about to start the probe. After a run that failed, the job is ended and the box confirmed empty first,
        // and only then are the grant revoked and the host-side files removed.
        let t = setup();
        t.plat.with(|s| {
            s.probe_client = ProbeClient::NeverConnects;
            s.probe_launcher_in_job = true;
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("never connected"), "{e}");
        let alive = t.plat.sys.with(|s| s.launcher_alive_at_write.clone());
        // writes: 0 = the generated config, 1 = the report grant, 2 = the revoke.
        assert_eq!(alive.len(), 6, "asked twice: {alive:?}");
        assert!(alive.iter().all(|a| !a), "the launcher was still alive when the grant was revoked: {alive:?}");
        assert!(t.plat.sys.with(|s| !s.terminated_boxes.is_empty()), "the box was ended too");
    }

    #[test]
    fn a_failed_probe_whose_forced_kill_fails_keeps_its_fixtures_even_when_the_box_looked_empty() {
        use crate::testplat::ProbeClient;
        // The box is empty at the first listing, the probe run failed, so job and box are ended; the job cannot be
        // ended and still reports its `Start.exe` launcher. The box looking empty proved nothing: no fixture goes.
        let t = setup();
        t.plat.with(|s| {
            s.probe_client = ProbeClient::NeverConnects;
            s.probe_launcher_in_job = true;
        });
        t.plat.sys.with(|s| s.job_terminate_fails = true);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("could not be emptied") && e.contains("still has 1 process"), "{e}");
        let kept = host_fixtures(&t);
        assert!(kept.iter().any(|f| f.ends_with("-plan.txt")) && kept.iter().any(|f| f.ends_with(".txt") && !f.ends_with("-plan.txt")), "plan and test files stay: {kept:?}");
        assert!(t.plat.sys.with(|s| s.procs.values().any(|p| p.in_job && p.box_name.is_none())), "the launcher is still in the job");
    }

    #[test]
    fn a_failure_report_refuses_with_the_probes_status() {
        let t = setup();
        t.plat.with(|s| s.probe_exit = Some(74));
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("status 74") && e.contains("could not be delivered"), "{e}");
        assert_eq!(t.plat.with(|s| s.launches.len()), 0);
    }

    #[test]
    fn a_grant_that_is_widened_dropped_or_added_to_is_refused_before_the_probe_runs() {
        for (what, edit) in [
            ("dropped", Box::new(|a: &mut crate::audit::AppliedConfig| a.box_section.retain(|(k, _)| k != "OpenPipePath")) as Box<dyn Fn(&mut crate::audit::AppliedConfig) + Send + Sync>),
            ("widened", Box::new(|a| {
                for (k, v) in a.box_section.iter_mut() {
                    if k == "OpenPipePath" {
                        *v = "\\Device\\NamedPipe\\zrp-*".into();
                    }
                }
            })),
            ("a second pipe", Box::new(|a| a.box_section.push(("OpenPipePath".into(), "\\Device\\NamedPipe\\lsarpc".into())))),
            ("the control pipe", Box::new(|a| a.box_section.push(("OpenPipePath".into(), "\\Device\\NamedPipe\\zts_*".into())))),
        ] {
            let t = setup();
            // The read after the grant is the second one (the first is the plain rules).
            t.plat.sys.with(|s| {
                s.apply_hook = crate::ctl::ApplyHook(Some(Arc::new(move |n, mut a| {
                    if n == 1 {
                        edit(&mut a);
                    }
                    a
                })))
            });
            let e = t.launch(&t.profile()).unwrap_err().to_string();
            assert!(e.contains("with the report pipe grant"), "{what}: {e}");
            assert_eq!(t.plat.with(|s| (s.probe_runs, s.launches.len())), (0, 0), "{what}: the probe never ran");
            let last = t.plat.sys.with(|s| s.written_log.last().cloned()).unwrap();
            assert!(grants(&last).is_empty(), "{what}: revoked");
        }
    }

    #[test]
    fn a_setting_the_probe_changed_and_a_grant_that_stays_are_found_after_the_run() {
        // The probe's own sbieset attempt: an extra OpenFilePath shows up in the read-back after the probe.
        let t = setup();
        t.plat.sys.with(|s| {
            s.apply_hook = crate::ctl::ApplyHook(Some(Arc::new(|n, mut a| {
                if n == 2 {
                    a.box_section.push(("OpenFilePath".into(), "C:\\zts-probe-must-not-exist".into()));
                }
                a
            })))
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("after the probe") && e.contains("zts-probe-must-not-exist"), "{e}");
        assert_eq!(t.plat.with(|s| s.launches.len()), 0);

        // A grant that survives the revoke (the driver still applies it) refuses before the title starts.
        let t = setup();
        t.plat.sys.with(|s| {
            s.apply_hook = crate::ctl::ApplyHook(Some(Arc::new(|n, mut a| {
                if n == 3 {
                    a.box_section.push(("OpenPipePath".into(), "\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcdef".into()));
                }
                a
            })))
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("after revoking the report pipe grant"), "{e}");
        assert_eq!(t.plat.with(|s| s.launches.len()), 0);
    }

    #[test]
    fn an_in_box_sbieini_that_exits_0_but_changed_nothing_on_the_host_passes_the_gate() {
        // Lab run 1.19.1 (P5): SbieIni inside the box exits 0 and the host's OpenFilePath is unchanged. The
        // probe's word (`allowed`, from the exit code) must not refuse every real launch.
        for says in ["allowed\texit=0", "denied\texit=5"] {
            let t = setup();
            t.plat.with(|s| s.probe_sbieset = Some(says.into()));
            t.launch(&t.profile()).unwrap_or_else(|e| panic!("{says}: {e}"));
        }
    }

    #[test]
    fn an_in_box_sbieini_that_changed_the_host_configuration_is_refused_whatever_the_probe_says() {
        for says in ["allowed\texit=0", "denied\texit=5"] {
            for place in ["box", "global"] {
                let t = setup();
                t.plat.with(|s| s.probe_sbieset = Some(says.into()));
                let plat = t.plat.clone();
                t.plat.sys.with(|s| {
                    s.apply_hook = crate::ctl::ApplyHook(Some(Arc::new(move |n, mut a| {
                        if n == 2 {
                            // The setting THIS run's probe planted: named after the plan it was given.
                            let plan = plat.with(|s| s.probe_plans.last().cloned()).expect("the probe has run");
                            let mark: &str = &crate::probe::sbieset_marker(&crate::probe::plan_hash(&plan));
                            if place == "box" {
                                a.box_section.push(("OpenFilePath".into(), mark.into()));
                            } else {
                                a.global.push(("OpenFilePath".into(), mark.into()));
                            }
                        }
                        a
                    })))
                });
                let e = t.launch(&t.profile()).unwrap_err().to_string();
                assert!(e.contains("after the probe") && e.contains("in-box SbieIni") && e.contains("zts-probe-must-not-exist"), "{says}/{place}: {e}");
                assert_eq!(t.plat.with(|s| s.launches.len()), 0);
            }
        }
    }

    #[test]
    fn a_setting_that_was_already_there_is_not_taken_for_the_probes_own_attempt() {
        // An inherited rule (or a leftover of another run) that happens to spell the sbieset check's old
        // fixed setting is there before the probe and after it: it proves nothing about this run's SbieIni.
        for (place, value) in [
            ("global", "C:\\zts-probe-must-not-exist"),
            ("template", "C:\\zts-probe-must-not-exist"),
            ("global", "C:\\zts-probe-must-not-exist-ffffffffffffffffffffffffffffffff"),
        ] {
            let t = setup();
            t.plat.sys.with(|s| {
                s.apply_hook = crate::ctl::ApplyHook(Some(Arc::new(move |_, mut a| {
                    if place == "global" {
                        a.global.push(("OpenFilePath".into(), value.into()));
                    } else {
                        a.templates.push(("T".into(), vec![("OpenFilePath".into(), value.into())]));
                    }
                    a
                })))
            });
            t.launch(&t.profile()).unwrap_or_else(|e| panic!("{place} {value}: {e}"));
            assert_eq!(t.plat.with(|s| s.launches.len()), 1);
        }
    }

    #[test]
    fn the_driver_reloads_the_configuration_before_the_settings_are_read_after_the_probe() {
        // SbieIni changes the ini; only a reload makes the driver's view (what zts reads) show it. Reads: 0 = after
        // the generated config, 1 = with the grant, 2 = after the probe, 3 = after the revoke.
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let at = t.plat.sys.with(|s| s.reloads_at_read.clone());
        assert!(at.len() >= 4, "{at:?}");
        assert!(at[2] > at[1], "the read after the probe follows a reload: {at:?}");
    }

    #[test]
    fn a_revoke_that_cannot_be_written_refuses_the_launch() {
        let t = setup();
        t.plat.sys.with(|s| s.write_fail_from = Some(2)); // the third write is the revoke
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("cannot revoke the report pipe grant"), "{e}");
        assert_eq!(t.plat.with(|s| s.launches.len()), 0);
    }

    #[test]
    fn a_stale_grant_from_an_interrupted_run_is_refused() {
        let t = setup();
        t.plat.sys.with(|s| {
            s.apply_hook = crate::ctl::ApplyHook(Some(Arc::new(|n, mut a| {
                if n == 0 {
                    a.box_section.push(("OpenPipePath".into(), "\\Device\\NamedPipe\\zrp-ffffffffffffffffffffffffffffffff".into()));
                }
                a
            })))
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("unexpected rule in the box section: OpenPipePath"), "{e}");
        assert_eq!(t.plat.with(|s| s.probe_runs), 0);
    }

    #[test]
    fn a_probe_leak_refuses_and_cleans_up_the_host_fixtures() {
        let t = setup();
        let p = t.profile();
        t.plat.with(|s| s.probe_leaks = vec!["read:profile-top:volume-guid".into()]);
        let e = t.launch(&p).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("read:profile-top:volume-guid"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()));
        // Host fixtures are gone; the probe's own write-check file stays in the box copy (zts never deletes there).
        let left: Vec<String> = t.plat.all_files().into_iter().filter(|f| f.contains("zts-probe")).collect();
        assert!(left.len() == 1 && left[0].contains("Sandbox") && left[0].ends_with("-home.txt"), "{left:#?}");
        assert!(crate::layout::audit_store(&t.store).unwrap().is_empty());
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    #[test]
    fn monitors_that_cannot_start_refuse_the_launch() {
        let t = setup();
        t.plat.with(|s| s.fail_monitors = Some("ETW session zts-x: access denied (not in Performance Log Users)".into()));
        let e = t.launch(&t.profile()).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("Performance Log Users"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[test]
    fn canary_access_kills_the_box() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| {
            s.hold = Some(hold.clone());
            s.monitor_events = vec![BehaviorEvent::CanaryAccess { path: "x".into(), canary: "firefox-ph".into(), access: "open".into() }];
        });
        let out = t.launch(&t.profile()).unwrap();
        assert_eq!(out.strongest_action, Some(Action::Kill));
        assert!(t.plat.sys.with(|s| !s.terminated_boxes.is_empty()));
        let a = t.alerts();
        let canary = a.iter().find(|r| matches!(r.body.event, BehaviorEvent::CanaryAccess { .. })).unwrap();
        assert!(canary.body.applied.contains("killed"), "{}", canary.body.applied);
        // the run's own exit record says that policy ended it, so the launcher can tell it from the title's own exit 3
        // even when the kill record is no longer within the alerts it reads
        let exited = a.iter().find_map(|r| match r.body.event {
            BehaviorEvent::SandboxExited { policy_stop, .. } => Some(policy_stop),
            _ => None,
        });
        assert_eq!(exited, Some(true), "the exit record of a run ended by a kill says so");
        hold.store(true, Ordering::SeqCst);
    }

    #[test]
    fn the_exit_record_of_a_run_that_nothing_stopped_does_not_claim_a_policy_stop() {
        let t = setup();
        let out = t.launch(&t.profile()).unwrap();
        assert_ne!(out.strongest_action, Some(Action::Kill));
        let exited: Vec<bool> = t
            .alerts()
            .iter()
            .filter_map(|r| match r.body.event {
                BehaviorEvent::SandboxExited { policy_stop, .. } => Some(policy_stop),
                _ => None,
            })
            .collect();
        assert_eq!(exited, [false], "one exit record, no policy stop");
    }

    #[test]
    fn a_silent_title_logs_a_blocked_attempt_instead_of_freezing_and_says_so_once() {
        let blocked = BehaviorEvent::Connect { pid: 1, family: zts_core::monitor::AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false };
        // control: the same profile without silent freezes on the attempt
        let t = setup();
        let mut p = t.profile();
        p.policy.on_external_connect = Action::Freeze;
        t.plat.with(|s| s.monitor_events = vec![blocked.clone()]);
        let loud = t.launch(&p).unwrap();
        assert_eq!(loud.strongest_action, Some(Action::Freeze), "{loud:?}");
        assert_eq!(loud.tally.critical, 1);

        let t = setup();
        let mut p = t.profile();
        p.policy.on_external_connect = Action::Freeze;
        p.policy.silent = true;
        t.plat.with(|s| s.monitor_events = vec![blocked.clone(), blocked]);
        let out = t.launch(&p).unwrap();
        assert_eq!(out.strongest_action, Some(Action::Log), "nothing was frozen: {out:?}");
        assert_eq!(out.tally, zts_core::policy::Tally { blocked: 2, internet: 2, ..Tally::default() });
        assert!(t.alerts().iter().all(|a| a.body.applied == "logged"), "{:?}", t.alerts().iter().map(|a| a.body.applied.clone()).collect::<Vec<_>>());
    }

    /// A game that tries its server again and again must not fill the disk: all tries are counted, few are written.
    #[test]
    fn a_title_that_tries_the_network_all_the_time_leaves_a_short_log_that_says_how_often() {
        let blocked = BehaviorEvent::Connect { pid: 1, family: zts_core::monitor::AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false };
        let t = setup();
        t.plat.with(|s| s.monitor_events = vec![blocked; 400]);
        let mut p = t.profile();
        p.policy.on_external_connect = Action::Log;
        let out = t.launch(&p).unwrap();
        assert_eq!(out.tally.blocked, 400, "every one is counted: {out:?}");
        let alerts = t.alerts();
        assert_eq!(alerts.iter().filter(|a| matches!(a.body.event, BehaviorEvent::Connect { .. })).count(), 5);
        assert!(alerts.last().unwrap().body.applied.contains("395 repeated events"), "{}", alerts.last().unwrap().body.applied);
    }

    /// A freeze that cannot be verified is escalated to a kill: what is in effect then is a kill, so the run ends as a
    /// policy kill (`zts run` exits 3, the exit record says policy stopped it), not as a freeze.
    #[test]
    fn a_freeze_that_had_to_become_a_kill_ends_the_run_as_a_policy_kill() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        let mut p = t.profile();
        p.policy.on_external_connect = Action::Freeze;
        let blocked = BehaviorEvent::Connect { pid: 1, family: zts_core::monitor::AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false };
        t.plat.with(|s| {
            s.hold = Some(hold.clone());
            s.monitor_events = vec![blocked];
        });
        // Every process keeps a thread running after its suspend: the freeze cannot be verified.
        t.plat.sys.with(|s| s.all_leaky = true);
        let out = t.launch(&p).unwrap();
        hold.store(true, Ordering::SeqCst);
        assert_eq!(out.strongest_action, Some(Action::Kill), "{out:?}");
        let alerts = t.alerts();
        assert!(alerts.iter().any(|a| a.body.applied.contains("escalated to kill")), "{:?}", alerts.iter().map(|a| a.body.applied.clone()).collect::<Vec<_>>());
        let stopped: Vec<bool> = alerts
            .iter()
            .filter_map(|r| match r.body.event {
                BehaviorEvent::SandboxExited { policy_stop, .. } => Some(policy_stop),
                _ => None,
            })
            .collect();
        assert_eq!(stopped, [true], "the exit record says policy ended the run");
    }

    /// A quiet run prints the kill and nothing else: no launch notes, no note about the probe's kept file, and the
    /// dying title's later events are logged but neither said nor counted (one stop = one critical alert).
    #[test]
    fn a_silent_run_says_only_the_kill_and_counts_it_once() {
        let canary = BehaviorEvent::CanaryAccess { path: "x".into(), canary: "firefox-ph".into(), access: "open".into() };
        let blocked = BehaviorEvent::Connect { pid: 1, family: zts_core::monitor::AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false };
        let events = vec![canary.clone(), canary, blocked];
        for silent in [false, true] {
            let t = setup();
            let hold = Arc::new(AtomicBool::new(false));
            let mut p = t.profile();
            p.policy.silent = silent;
            t.plat.with(|s| {
                s.hold = Some(hold.clone());
                s.monitor_events = events.clone();
            });
            super::EMITTED.with(|e| e.borrow_mut().clear());
            let out = t.launch(&p).unwrap();
            hold.store(true, Ordering::SeqCst);
            let notes = super::EMITTED.with(|e| e.borrow().clone());
            assert_eq!(out.strongest_action, Some(Action::Kill), "silent={silent}: {out:?}");
            assert_eq!(t.alerts().iter().filter(|a| !matches!(a.body.event, BehaviorEvent::SandboxExited { .. })).count(), 3, "silent={silent}: every event is still logged");
            if silent {
                assert_eq!(out.tally, zts_core::policy::Tally { critical: 1, ..Tally::default() }, "the kill's echo is not counted");
                assert!(notes.is_empty(), "a quiet run prints no notes: {notes:?}");
            } else {
                assert_eq!(out.tally.critical, 2, "{out:?}");
                assert!(notes.iter().any(|n| n.contains("stay in the box copy")), "control: the kept-file note is printed: {notes:?}");
            }
        }
    }

    #[test]
    fn a_silent_title_still_dies_on_a_canary_and_on_a_lost_monitor() {
        for event in [
            BehaviorEvent::CanaryAccess { path: "x".into(), canary: "firefox-ph".into(), access: "open".into() },
            BehaviorEvent::MonitorLost { monitor: "etw".into(), reason: "gone".into() },
        ] {
            let t = setup();
            let hold = Arc::new(AtomicBool::new(false));
            let mut p = t.profile();
            p.policy.silent = true;
            // a profile that only freezes these is held to kill while silent
            p.policy.on_canary = Action::Freeze;
            p.policy.on_monitor_loss = Action::Freeze;
            t.plat.with(|s| {
                s.hold = Some(hold.clone());
                s.monitor_events = vec![event.clone()];
            });
            let out = t.launch(&p).unwrap();
            assert_eq!(out.strongest_action, Some(Action::Kill), "{event:?}: {out:?}");
            assert_eq!(out.tally.critical, 1, "{event:?}");
            assert!(t.plat.sys.with(|s| !s.terminated_boxes.is_empty()), "{event:?}");
            hold.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn denied_opens_from_the_trace_are_marked_prevented() {
        let t = setup();
        let ev = BehaviorEvent::Connect { pid: 1, family: zts_core::monitor::AddressFamily::Unknown, addr: None, loopback: false };
        let engine = zts_core::policy::PolicyEngine::new(t.profile().policy).with_syscall_gating(false);
        let backend_decide = super::decide_for(&engine, crate::monitors::SBIE_TRACE, &ev);
        assert_eq!(backend_decide.enforcement, Some(zts_core::policy::Enforcement::Prevented));
        let other = super::decide_for(&engine, "etw", &ev);
        assert_eq!(other.enforcement, Some(zts_core::policy::Enforcement::AfterTheFact));
    }

    #[test]
    fn a_control_request_sent_during_startup_is_refused_at_once_and_never_runs_later() {
        // The instance record (and the control pipe) exist before the probe runs, so a host client can find and ask
        // the supervisor while the gate is still running. It must get a clear refusal right away, not a request that
        // waits unanswered (the client times out) and is then carried out once the title runs.
        let t = setup();
        t.plat.sys.with(|s| {
            s.procs.insert(4243, MockProc { created: 78, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.plat.with(|s| s.request_during_probe = Some(PipeRequest::Freeze));
        let out = t.launch(&t.profile()).unwrap();
        let reply = t.plat.with(|s| s.probe_time_reply.clone()).expect("the probe sent its request");
        let reply = reply.expect("answered within the client's timeout");
        let e = reply.expect_err("refused while the title is starting");
        assert!(e.contains("still starting"), "{e}");
        assert_eq!(out.strongest_action, Some(Action::Log), "nothing was frozen later: {out:?}");
        assert!(!t.alerts().iter().any(|a| a.body.applied.contains("frozen")), "no freeze was carried out");
    }

    /// The control channel once the supervisor loop services it: the title was started and the startup gate no
    /// longer refuses (a `Status` from the host supervisor's pid is asked until it is not refused as "still starting").
    fn serving_control_tx(plat: &TestPlatform) -> std::sync::mpsc::Sender<ControlRequest> {
        let start = std::time::Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(10), "the supervisor never started serving the control pipe");
            if let Some(tx) = plat.with(|s| s.control_tx.clone()) {
                if !plat.with(|s| s.launches.is_empty()) {
                    let (rtx, rrx) = channel();
                    if tx.send(ControlRequest::new(PipeRequest::Status, 4242, rtx)).is_ok() {
                        if let Ok(r) = rrx.recv_timeout(Duration::from_secs(5)) {
                            if r.as_ref().err().map(|e| e.as_str()) != Some(STARTUP_REFUSAL) {
                                return tx;
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_control_request_sent_while_the_title_is_being_started_is_refused_at_once() {
        // `launch()` can take a while (Start.exe, the driver). A request that arrives then must not be queued for a
        // loop that is not running yet: its client would time out and the request would still be carried out later.
        let t = setup();
        t.plat.sys.with(|s| {
            s.procs.insert(4243, MockProc { created: 78, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.plat.with(|s| s.request_during_launch = Some(PipeRequest::Freeze));
        let out = t.launch(&t.profile()).unwrap();
        let reply = t.plat.with(|s| s.launch_time_reply.clone()).expect("the request was sent during launch()");
        let reply = reply.expect("answered within the client's timeout");
        assert!(reply.expect_err("refused while the title is being started").contains("still starting"));
        assert_eq!(out.strongest_action, Some(Action::Log), "nothing was frozen later: {out:?}");
        assert!(!t.alerts().iter().any(|a| a.body.applied.contains("frozen")), "no freeze was carried out");
    }

    #[test]
    fn a_control_request_past_its_deadline_is_refused_and_never_applied() {
        // A request the loop reaches only after its deadline (it waited in the channel; its client may have given up)
        // is answered with a refusal and not carried out.
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            let (rtx, rrx) = channel();
            let mut late = ControlRequest::new(PipeRequest::Freeze, 4242, rtx);
            late.deadline = std::time::Instant::now() - Duration::from_millis(1);
            tx.send(late).unwrap();
            let reply = rrx.recv_timeout(Duration::from_secs(5));
            let threads: Vec<u32> = plat.sys.with(|s| s.procs.values().filter(|p| p.box_name.is_some()).flat_map(|p| p.threads.clone()).collect());
            hold.store(true, Ordering::SeqCst);
            (reply, threads)
        });
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        let out = t.launch(&t.profile()).unwrap();
        let (reply, threads) = driver.join().unwrap();
        let e = reply.expect("answered").expect_err("refused");
        assert!(e.contains("too late") && e.contains("nothing was done"), "{e}");
        assert!(threads.iter().all(|&c| c == 0), "nothing was suspended: {threads:?}");
        assert_eq!(out.strongest_action, Some(Action::Log), "{out:?}");
        assert!(!t.alerts().iter().any(|a| a.body.applied.contains("frozen")));
    }

    #[test]
    fn control_pipe_freezes_and_resumes() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            let ask = |req| {
                let (rtx, rrx) = channel();
                tx.send(ControlRequest::new(req, 4242, rtx)).unwrap();
                rrx.recv_timeout(Duration::from_secs(5)).unwrap()
            };
            let frozen = ask(PipeRequest::Freeze);
            let pid = plat.with(|s| s.launches.len()) as u32; // unused, keeps the closure simple
            let _ = pid;
            let counts: Vec<u32> = plat.sys.with(|s| s.procs.values().filter(|p| p.box_name.is_some()).flat_map(|p| p.threads.clone()).collect());
            let status = ask(PipeRequest::Status);
            let resumed = ask(PipeRequest::Resume);
            let after: Vec<u32> = plat.sys.with(|s| s.procs.values().filter(|p| p.box_name.is_some()).flat_map(|p| p.threads.clone()).collect());
            // A caller inside a box is refused.
            plat.sys.spawn(777, Some("zts_somebox"), 1);
            let (rtx, rrx) = channel();
            tx.send(ControlRequest::new(PipeRequest::Resume, 777, rtx)).unwrap();
            let boxed = rrx.recv_timeout(Duration::from_secs(5)).unwrap();
            plat.sys.exit(777);
            hold.store(true, Ordering::SeqCst);
            (frozen, counts, status, resumed, after, boxed)
        });
        // The supervisor counts as alive for the authorization of pid 4242 only if not boxed.
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        let out = t.launch(&t.profile()).unwrap();
        let (frozen, counts, status, resumed, after, boxed) = driver.join().unwrap();
        assert!(frozen.is_ok(), "{frozen:?}");
        assert!(!counts.is_empty() && counts.iter().all(|&c| c > 0), "{counts:?}");
        assert!(status.unwrap().contains("frozen"));
        assert!(resumed.is_ok(), "{resumed:?}");
        assert!(after.iter().all(|&c| c == 0), "{after:?}");
        assert!(boxed.unwrap_err().contains("inside the Sandboxie box"));
        assert_eq!(out.exit_code, Some(0));
    }

    #[test]
    fn an_unverifiable_freeze_from_the_control_pipe_escalates_to_kill() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            // Every boxed process keeps a running thread after suspend.
            plat.sys.with(|s| s.procs.values_mut().filter(|p| p.box_name.is_some()).for_each(|p| p.leaky = true));
            let (rtx, rrx) = channel();
            tx.send(ControlRequest::new(PipeRequest::Freeze, 4242, rtx)).unwrap();
            let reply = rrx.recv_timeout(Duration::from_secs(5)).unwrap();
            let left = plat.sys.with(|s| s.procs.values().filter(|p| p.box_name.is_some()).count());
            hold.store(true, Ordering::SeqCst);
            (reply, left)
        });
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.launch(&t.profile()).unwrap();
        let (reply, left) = driver.join().unwrap();
        let msg = reply.unwrap_err();
        assert!(msg.contains("escalated to kill"), "{msg}");
        assert_eq!(left, 0, "the box was killed, not left half-suspended");
    }

    #[test]
    fn a_failed_kill_escalation_refuses_resume_until_the_box_is_gone() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            plat.sys.with(|s| {
                s.procs.values_mut().filter(|p| p.box_name.is_some()).for_each(|p| p.leaky = true);
                s.fail_kill = usize::MAX; // every kill fails for now
            });
            let ask = |req: PipeRequest| {
                let (rtx, rrx) = channel();
                tx.send(ControlRequest::new(req, 4242, rtx)).unwrap();
                rrx.recv_timeout(Duration::from_secs(10)).unwrap()
            };
            let freeze = ask(PipeRequest::Freeze);
            let suspended = || plat.sys.with(|s| s.procs.values().filter(|p| p.box_name.is_some()).map(|p| p.threads.iter().sum::<u32>()).sum::<u32>());
            let before = suspended();
            // (The quickest of three: one can wait because the computer is busy, all of them only for a kill attempt.)
            let mut waited = Duration::MAX;
            let mut resume = Ok(String::new());
            for _ in 0..3 {
                let asked = std::time::Instant::now();
                resume = ask(PipeRequest::Resume);
                waited = waited.min(asked.elapsed());
            }
            let after = suspended();
            // The kill finally works: the supervisor retries it and the launch ends.
            plat.sys.with(|s| s.fail_kill = 0);
            hold.store(true, Ordering::SeqCst);
            (freeze, resume, before, after, waited)
        });
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.launch(&t.profile()).unwrap();
        let (freeze, resume, before, after, waited) = driver.join().unwrap();
        assert!(freeze.unwrap_err().contains("KILL FAILED"));
        let msg = resume.unwrap_err();
        assert!(msg.contains("must be killed"), "{msg}");
        // Answered from the state, not after another kill attempt (KILL_TIMEOUT is 300 ms here).
        assert!(waited < Duration::from_millis(250), "the reply waited {waited:?}");
        assert!(before > 0 && after == before, "nothing was resumed ({before} → {after})");
        assert!(t.plat.sys.with(|s| s.procs.values().all(|p| p.box_name.is_none())), "the box was killed in the end");
    }

    #[test]
    fn an_error_exit_joins_the_kill_retry_worker_before_the_title_is_released() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            plat.sys.with(|s| {
                s.procs.values_mut().filter(|p| p.box_name.is_some()).for_each(|p| p.leaky = true);
                s.fail_kill = usize::MAX;
            });
            let (rtx, rrx) = channel();
            tx.send(ControlRequest::new(PipeRequest::Freeze, 4242, rtx)).unwrap();
            let _ = rrx.recv_timeout(Duration::from_secs(10));
            // The retry worker starts a terminate helper that hangs...
            plat.sys.with(|s| s.terminate_blocks = 1);
            let start = std::time::Instant::now();
            while plat.sys.with(|s| s.terminate_in_flight) == 0 && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
            // ...and the supervisor loop then ends on an error. The final kill can work.
            plat.sys.with(|s| s.fail_kill = 0);
            plat.with(|s| s.fail_exit_code = true);
        });
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        let e = t.launch(&t.profile()).unwrap_err();
        driver.join().unwrap();
        assert!(e.to_string().contains("supervisor loop failed"), "{e}");
        assert_eq!(t.plat.sys.with(|s| s.terminate_in_flight), 0, "no terminate helper is still running once the run has returned");
        // The title is free at once: the same title launches again.
        t.plat.with(|s| {
            s.fail_exit_code = false;
            s.hold = None;
        });
        t.launch(&t.profile()).unwrap();
    }

    /// The next session's baseline is what the box held at the end of this one. A final snapshot that cannot be taken
    /// is not "nothing there": saving it would erase the baseline, and an entry that was in the registry all along
    /// would be reported as a new write next time (or, worse, be accepted). The previous baseline stays.
    #[test]
    fn a_final_snapshot_that_cannot_be_taken_keeps_the_previous_baseline() {
        let t = setup();
        let saved = || fs::read_to_string(t.store.title_state_dir("demo").unwrap().join(PERSISTENCE_FILE)).unwrap();
        let entry = "user\\Run: tool = C:\\tool.exe".to_string();
        // Reported during the run (only what a check saw is saved: `the_saved_baseline_holds_only_entries_a_check_saw`).
        let mut p = t.profile();
        p.policy.on_persistence = Action::Log;
        t.plat.with(|s| {
            s.run_keys = vec![entry.clone()];
            s.monitor_events = vec![BehaviorEvent::PersistenceWrite { path: entry.clone(), location: "box-run-key".into() }];
        });
        t.launch(&p).unwrap();
        let first: serde_json::Value = serde_json::from_str(&saved()).unwrap();
        assert_eq!(first["run_keys"], serde_json::json!([entry]), "a snapshot that was taken is saved");

        // The hive cannot be read at the end of the next session: the earlier baseline is kept, not an empty one.
        t.plat.with(|s| {
            s.fail_run_keys = true;
            s.monitor_events.clear();
        });
        t.launch(&p).unwrap();
        let second: serde_json::Value = serde_json::from_str(&saved()).unwrap();
        assert_eq!(second["run_keys"], first["run_keys"], "{second}");
    }

    #[test]
    fn the_baseline_to_save_is_the_snapshot_taken_or_else_the_previous_one_with_a_warning() {
        let prev = vec!["old".to_string()];
        assert_eq!(next_baseline("Run keys", Ok(vec!["new".into()]), prev.clone()), (vec!["new".to_string()], None));
        let (kept, warning) = next_baseline("Run keys", Err(io::Error::other("hive held")), prev.clone());
        assert_eq!(kept, prev);
        let w = warning.expect("a warning");
        assert!(w.contains("Run keys") && w.contains("hive held") && w.contains("previous baseline"), "{w}");
        // An empty snapshot that WAS taken is saved as it is.
        assert_eq!(next_baseline("Run keys", Ok(vec![]), prev).0, Vec::<String>::new());
    }

    /// The baseline saved for the next session holds only what a check saw: an entry the final read finds
    /// that no check reported (written after the watcher's last look, or after it was lost) stays out of it, so the
    /// next session's first look reports it instead of taking it as known.
    #[test]
    fn the_saved_baseline_holds_only_entries_a_check_saw() {
        let entry = "user\\Run: late = C:\\x.exe".to_string();
        let t = setup();
        t.plat.with(|s| s.run_keys = vec![entry.clone()]);
        t.launch(&t.profile()).unwrap();
        let (run_keys, _) = SandboxieBackend::load_persistence(&t.store, "demo");
        assert!(run_keys.is_empty(), "an entry no check saw is not saved as known: {run_keys:?}");

        // The same entry, reported during the run, is known from then on.
        let t = setup();
        let mut p = t.profile();
        p.policy.on_persistence = Action::Log;
        t.plat.with(|s| {
            s.run_keys = vec![entry.clone()];
            s.monitor_events = vec![BehaviorEvent::PersistenceWrite { path: entry.clone(), location: "box-run-key".into() }];
        });
        t.launch(&p).unwrap();
        let (run_keys, _) = SandboxieBackend::load_persistence(&t.store, "demo");
        assert_eq!(run_keys, std::slice::from_ref(&entry));

        // And an entry the previous baseline already held stays known.
        t.plat.with(|s| s.monitor_events.clear());
        t.launch(&p).unwrap();
        let (run_keys, _) = SandboxieBackend::load_persistence(&t.store, "demo");
        assert_eq!(run_keys, [entry]);
    }

    #[test]
    fn persistence_and_launch_gate_files_are_created_through_the_protected_hook() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let made = t.plat.with(|s| s.private_created.clone());
        assert!(made.iter().any(|m| m.starts_with("file persistence")), "persistence.json: {made:?}");
        assert!(made.iter().any(|m| m.starts_with("file zts-probe-") && m.ends_with(".txt")), "the private\\state test file: {made:?}");
        assert!(made.iter().any(|m| m.starts_with("file zts-probe-") && m.ends_with(".json")), "the private\\run test file: {made:?}");
        assert!(made.iter().any(|m| m == "dir run" || m == "dir state"), "its folders: {made:?}");
    }

    #[test]
    fn two_stores_in_one_process_do_not_share_a_creator() {
        let t = setup();
        let a = t.backend.open_store(None, StoreAccess::Mutating).unwrap();
        let b = t.backend.open_store(None, StoreAccess::ReadOnly).unwrap();
        t.plat.with(|s| s.private_created.clear());
        // A write through the read-only store creates the ordinary way ...
        let pb = a.root_for_test().join("private").join("b.txt");
        b.write_private_file(&pb, b"b").unwrap();
        assert!(t.plat.with(|s| s.private_created.is_empty()), "B has no creator: {:?}", t.plat.with(|s| s.private_created.clone()));
        // ... and the mutating store, opened first, still has its own.
        let pa = a.root_for_test().join("private").join("a.txt");
        a.write_private_file(&pa, b"a").unwrap();
        assert!(t.plat.with(|s| s.private_created.iter().any(|m| m.starts_with("file a.tmp"))), "A creates through its creator");
    }

    #[test]
    fn a_helper_that_is_not_confirmed_ended_keeps_the_title_unavailable() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        t.plat.sys.with(|s| s.helper_survives = true);
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            plat.sys.with(|s| {
                s.procs.values_mut().filter(|p| p.box_name.is_some()).for_each(|p| p.leaky = true);
                s.fail_kill = usize::MAX;
            });
            let (rtx, rrx) = channel();
            tx.send(ControlRequest::new(PipeRequest::Freeze, 4242, rtx)).unwrap();
            let _ = rrx.recv_timeout(Duration::from_secs(10));
            plat.sys.with(|s| s.terminate_blocks = 1);
            let start = std::time::Instant::now();
            while plat.sys.with(|s| s.terminate_in_flight) == 0 && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
            plat.sys.with(|s| s.fail_kill = 0);
            plat.with(|s| s.fail_exit_code = true);
        });
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.launch(&t.profile()).unwrap_err();
        driver.join().unwrap();
        t.plat.with(|s| {
            s.fail_exit_code = false;
            s.hold = None;
        });
        // The box is empty, but a terminate helper could not be confirmed ended.
        // The journal is on disk (this launch's in-memory state is gone with it):
        // the next launch, by any process, refuses.
        let lines = helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("5555:9"), "{lines:?}");
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("helper") && e.contains("5555:9"), "{e}");
        assert!(t.plat.with(|s| s.launches.len()) == 1, "no second launch started");
        // The helper exits: the title is available again, and the entry is gone.
        t.plat.sys.with(|s| {
            s.procs.remove(&5555);
            // (the first supervisor, pid 4242 in this mock, is long gone)
            s.procs.remove(&4242);
        });
        t.launch(&t.profile()).unwrap();
        assert!(helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().is_empty());
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    fn journal(t: &T) -> TitleHelperLog {
        TitleHelperLog::new(&t.store, "demo")
    }

    #[test]
    fn an_sbieini_that_cannot_be_confirmed_ended_blocks_a_fresh_process_before_any_instance_exists() {
        let t = setup();
        t.plat.sys.with(|s| s.sbieini_survives = true);
        // The settings helper (SbieIni) hangs during start-up: no instance record exists yet.
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("SbieIni"), "{e}");
        assert!(t.store.list_instances().unwrap().is_empty(), "start-up phase: no instance record");
        // Only the journal on disk remembers it; every launch since refuses.
        t.plat.sys.with(|s| s.sbieini_survives = false);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("5556:11"), "{e}");
        assert_eq!(t.plat.with(|s| s.launches.len()), 0);
        t.plat.sys.with(|s| {
            s.procs.remove(&5556);
        });
        t.launch(&t.profile()).unwrap();
    }

    #[test]
    fn a_helper_is_written_down_before_it_starts() {
        let t = setup();
        // The journal cannot be written (its folder's name is taken by a file): `begin` fails,
        // which makes run_tool refuse to start the helper ...
        let dir = t.store.title_state_dir("demo").unwrap().join("helpers");
        fs::write(&dir, b"in the way").unwrap();
        assert!(journal(&t).begin().is_err());
        // ... and a launch fails closed before SbieIni ever runs (the journal cannot even be read).
        t.launch(&t.profile()).unwrap_err();
        assert!(t.plat.sys.with(|s| s.written.is_none()), "SbieIni never ran");
    }

    #[test]
    fn a_run_guard_keeps_the_helper_journalled_even_when_the_box_is_not_empty() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-g".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        let job = t.plat.create_job(&format!("zts_{tid}_3"), JobLimits::default()).unwrap();
        // A boxed process that cannot be killed, and a terminate helper that hangs.
        t.plat.sys.with(|s| {
            s.fail_kill = usize::MAX;
            s.terminate_leaves_helper = true;
            s.procs.insert(300, MockProc { created: 5, box_name: Some(format!("zts_{tid}")), threads: vec![0], in_job: true, leaky: true });
        });
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(journal(&t)), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: Some((job, format!("zts_{tid}"))), stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        drop(g);
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "the box may still run: the record stays");
        let lines = helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("5555:9"), "{lines:?}");
    }

    #[test]
    fn a_stale_kill_cannot_act_on_a_box_a_fresh_launch_reuses() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let control = format!("sbie:zts_{tid}|job:zts_{tid}_3");
        let old = InstanceRecord { id: "demo-old".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: control.clone(), started_ms: 0, supervisor_started: Some(1) };
        // The old instance ended; a fresh launch of the title (same box name) now has its own record.
        let fresh = InstanceRecord { id: "demo-new".into(), supervisor_pid: 2, supervisor_started: Some(2), ..old.clone() };
        t.store.write_instance(&fresh).unwrap();
        t.plat.sys.with(|s| {
            s.procs.insert(300, MockProc { created: 5, box_name: Some(format!("zts_{tid}")), threads: vec![0], in_job: true, leaky: false });
        });
        // A `zts kill demo-old` that read its record before the relaunch:
        let e = t.backend.kill(&old).unwrap_err().to_string();
        assert!(e.contains("no longer recorded") && e.contains("nothing was killed"), "{e}");
        // The same id with other contents (the record was replaced) is refused too.
        let replaced = InstanceRecord { supervisor_pid: 9, ..fresh.clone() };
        let e = t.backend.kill(&replaced).unwrap_err().to_string();
        assert!(e.contains("changed since it was read"), "{e}");
        t.plat.sys.with(|s| assert!(s.terminated_boxes.is_empty(), "no terminate helper ran against the reused box: {:?}", s.terminated_boxes));
        assert!(t.plat.sys.proc(300).is_some(), "the fresh launch's process is untouched");
        assert!(helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().is_empty(), "no helper was even journalled");
        // The record that is current can be killed.
        t.backend.kill(&fresh).unwrap();
        t.plat.sys.with(|s| assert_eq!(s.terminated_boxes.len(), 1));
    }

    #[test]
    fn a_kill_and_a_launch_startup_never_overlap() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-o".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: Some(1) };
        t.store.write_instance(&rec).unwrap();
        // A launch that is still starting holds the control lock: the kill refuses and starts no helper.
        let startup = t.store.lock_title_control("demo").unwrap();
        let e = t.backend.kill(&rec).unwrap_err().to_string();
        assert!(e.contains("launch starting or a kill running"), "{e}");
        t.plat.sys.with(|s| assert!(s.terminated_boxes.is_empty()));
        drop(startup);
        // A running kill holds it too: a launch refuses at once (before touching the box).
        let killing = t.store.lock_title_control("demo").unwrap();
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("launch starting or a kill running"), "{e}");
        drop(killing);
        // And the lock is released after the kill, so neither is stuck.
        t.backend.kill(&rec).unwrap();
        assert!(t.store.lock_title_control("demo").is_ok());
    }

    #[test]
    fn a_helper_that_was_created_but_could_not_be_named_keeps_its_pending_entry_and_blocks() {
        let t = setup();
        let log = journal(&t);
        // CreateProcessW succeeded, then reading the creation time failed and the process could not be confirmed ended.
        let e = helpers::start_journalled(&log, || helpers::Spawned::Unnamed { pid: 6000, error: io::Error::other("GetProcessTimes failed") }).err().expect("an error").to_string();
        assert!(e.contains("6000") && e.contains("kept"), "{e}");
        let lines = helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap();
        assert_eq!(lines.len(), 1, "the pending entry survived: {lines:?}");
        // The refusal tells the user where a stale entry is: it has to be where the journal really is.
        let dir = t.store.windows_root().unwrap().join("private").join("titles").join("demo").join("helpers");
        assert_eq!(fs::read_dir(&dir).expect("the journal folder").count(), 1);
        let told = helpers::blocked_message("demo", &lines);
        assert!(told.contains("private\\titles\\demo\\helpers"), "{told}");
        assert!(lines[0].contains("interrupted before it was recorded"), "{lines:?}");
        // A fresh launch and a standalone kill both refuse, with no helper of their own started.
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("may still be running"), "{e}");
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-u".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: Some(1) };
        t.store.write_instance(&rec).unwrap();
        let e = t.backend.kill(&rec).unwrap_err().to_string();
        assert!(e.contains("may still be running"), "{e}");
        // Contrast: a start that really did not happen leaves nothing behind.
        let before = helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().len();
        assert!(helpers::start_journalled(&log, || helpers::Spawned::NotStarted(io::Error::other("CreateProcessW failed"))).is_err());
        assert_eq!(helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().len(), before);
    }

    #[test]
    fn a_standalone_kill_fails_closed_on_an_unconfirmed_helper() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-k".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        // The terminate helper `zts kill` starts cannot be confirmed ended.
        t.plat.sys.with(|s| s.terminate_leaves_helper = true);
        let e = t.backend.kill(&rec).unwrap_err().to_string();
        assert!(e.contains("5555:9") && e.contains("may still be running"), "{e}");
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "the kill is not reported as done: the record stays");
        // Another `zts kill` in a new process still fails while the helper lives ...
        t.plat.sys.with(|s| s.terminate_leaves_helper = false);
        let e = t.backend.kill(&rec).unwrap_err().to_string();
        assert!(e.contains("5555:9"), "{e}");
        // ... and succeeds, clearing the state, once it has exited.
        t.plat.sys.with(|s| {
            s.procs.remove(&5555);
        });
        t.backend.kill(&rec).unwrap();
        assert!(helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().is_empty());
    }

    #[test]
    fn a_liveness_query_that_fails_keeps_the_title_blocked() {
        let t = setup();
        let log = journal(&t);
        let id = log.begin().unwrap();
        log.spawned(&id, 5555, 9).unwrap();
        // The helper's pid cannot be queried (access denied): that is not "gone".
        t.plat.sys.with(|s| s.liveness_fails = vec![5555]);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("5555:9") && e.contains("cannot be checked"), "{e}");
        assert_eq!(helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().len(), 1, "the entry is kept");
        // An entry that was never given a process (the start was interrupted) is not "gone" either,
        let id2 = log.begin().unwrap();
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("interrupted"), "{e}");
        // nor is one that cannot be read.
        let dir = t.store.title_state_dir("demo").unwrap().join("helpers");
        fs::write(dir.join("junk.json"), b"{not json").unwrap();
        assert!(t.launch(&t.profile()).unwrap_err().to_string().contains("cannot be read"));
        // A helper whose process is gone (or whose pid was reused) is no obstacle.
        fs::remove_file(dir.join("junk.json")).unwrap();
        log.done(&id2).unwrap();
        t.plat.sys.with(|s| {
            s.liveness_fails.clear();
            s.procs.insert(5555, MockProc { created: 10, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.launch(&t.profile()).unwrap();
        assert!(helpers::blocking(&t.store, "demo", &t.plat.sys).unwrap().is_empty());
    }

    #[test]
    fn the_instance_record_stays_while_a_helper_is_pending_even_though_the_box_is_empty() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-t".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        // A terminate helper (say a concurrent zts kill's) is journalled and still running.
        let log = journal(&t);
        let id = log.begin().unwrap();
        log.spawned(&id, 5555, 9).unwrap();
        t.plat.sys.with(|s| {
            s.procs.insert(5555, MockProc { created: 9, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: None, stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        drop(g);
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "kept: a helper may still be running");
        // Once it has exited, the next teardown removes the record.
        t.plat.sys.with(|s| {
            s.procs.remove(&5555);
        });
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: None, stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        drop(g);
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    #[test]
    fn teardown_waits_for_a_running_kill_before_it_checks_the_journal_and_removes_the_record() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-c".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        // A standalone `zts kill` that already revalidated the old record holds the control lock.
        let killing = t.store.lock_title_control("demo").unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: None, stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
                drop(g);
                done.store(true, Ordering::SeqCst);
            });
            std::thread::sleep(Duration::from_millis(250));
            assert!(!done.load(Ordering::SeqCst), "teardown waits for the kill instead of racing it");
            assert_eq!(t.store.list_instances().unwrap().len(), 1, "the record is still there");
            // The kill starts its terminate helper, which is journalled and still running, then lets go.
            let log = journal(&t);
            let id = log.begin().unwrap();
            log.spawned(&id, 5555, 9).unwrap();
            t.plat.sys.with(|s| {
                s.procs.insert(5555, MockProc { created: 9, box_name: None, threads: vec![0], in_job: false, leaky: false });
            });
            drop(killing);
        });
        assert!(done.load(Ordering::SeqCst));
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "a helper is pending: the record is kept");
    }

    #[test]
    fn teardown_that_cannot_get_the_control_lock_keeps_the_record() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-d".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: None };
        t.store.write_instance(&rec).unwrap();
        let _stuck = t.store.lock_title_control("demo").unwrap();
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: None, stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        drop(g);
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "no lock, no removal");
    }

    #[test]
    fn a_run_that_ends_with_a_helper_pending_reports_incomplete_teardown_and_keeps_its_record() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| s.hold = Some(hold.clone()));
        let (plat, store, h2) = (t.plat.clone(), t.store.clone(), hold.clone());
        let driver = std::thread::spawn(move || {
            while plat.with(|s| s.launches.is_empty()) {
                std::thread::sleep(Duration::from_millis(5));
            }
            // While the title runs, a helper of this title (a concurrent zts kill's) appears ...
            let log = TitleHelperLog::new(&store, "demo");
            let id = log.begin().unwrap();
            log.spawned(&id, 5555, 9).unwrap();
            plat.sys.with(|s| {
                s.procs.insert(5555, MockProc { created: 9, box_name: None, threads: vec![0], in_job: false, leaky: false });
            });
            // ... and the title exits.
            h2.store(true, Ordering::SeqCst);
        });
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        driver.join().unwrap();
        assert!(e.contains("teardown is incomplete") && e.contains("5555:9"), "{e}");
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "the record is kept");
    }

    #[test]
    fn an_indeterminate_supervisor_liveness_query_never_makes_a_record_stale() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: "demo-s".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 777, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: Some(5) };
        t.store.write_instance(&rec).unwrap();
        // The supervisor's pid cannot be queried (access denied).
        t.plat.sys.with(|s| s.liveness_fails = vec![777]);
        assert!(matches!(t.backend.supervisor_state(&rec), SupervisorState::Unknown(_)));
        assert!(t.backend.supervisor_alive(&rec), "may be running");
        // A launch is refused as "already running" and the record is not cleaned up as stale.
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("already running"), "{e}");
        assert_eq!(t.store.list_instances().unwrap().len(), 1);
        // Known gone: stale.
        t.plat.sys.with(|s| s.liveness_fails.clear());
        assert_eq!(t.backend.supervisor_state(&rec), SupervisorState::Gone);
        // Known alive.
        t.plat.sys.with(|s| {
            s.procs.insert(777, MockProc { created: 5, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        assert_eq!(t.backend.supervisor_state(&rec), SupervisorState::Alive);
    }

    #[test]
    fn one_running_instance_per_title() {
        let t = setup();
        t.plat.sys.with(|s| {
            s.procs.insert(9000, MockProc { created: 55, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.store
            .write_instance(&InstanceRecord {
                id: "demo-old".into(),
                app: "demo".into(),
                backend: "sandboxie".into(),
                supervisor_pid: 9000,
                control: format!("sbie:zts_{0}|job:zts_{0}_1", t.store.title_id("demo").unwrap()),
                started_ms: 0,
                supervisor_started: Some(55),
            })
            .unwrap();
        let e = t.launch(&t.profile()).unwrap_err();
        assert!(e.to_string().contains("already running"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()));
    }

    #[test]
    fn profile_settings_windows_cannot_honour() {
        let t = setup();
        let ok = t.profile();
        assert!(t.backend.check_profile(&ok).is_ok());
        let mut p = ok.clone();
        p.display.mode = DisplayMode::Gamescope;
        assert_eq!(t.backend.check_profile(&p).unwrap_err().exit_code(), zts_core::EX_UNAVAILABLE);
        let mut p = ok.clone();
        p.app.kind = AppKind::Linux;
        assert!(t.backend.check_profile(&p).is_err());
        let mut p = ok.clone();
        p.sandbox.app_writable = true;
        assert!(t.backend.check_profile(&p).is_err());
        let mut p = ok.clone();
        p.gpu.mode = GpuMode::Allowlist;
        assert!(t.backend.check_profile(&p).is_err());
        let mut p = ok.clone();
        p.audio.mode = AudioMode::OutputOnly;
        assert!(t.backend.check_profile(&p).is_ok(), "microphone blocked for desktop apps");
        t.plat.with(|s| s.mic_blocked = false);
        let e = t.backend.check_profile(&p).unwrap_err();
        assert!(e.to_string().contains("microphone"), "{e}");
    }

    #[test]
    fn dry_run_plan_has_no_side_effects() {
        let t = setup();
        let p = t.profile();
        let req = LaunchRequest { profile: &p, store: &t.store, instance_id: "demo-dry".into() };
        let before = t.plat.all_files();
        let plan = t.backend.plan(&req).unwrap();
        assert_eq!(t.plat.all_files(), before);
        assert!(t.plat.sys.with(|s| s.written.is_none() && s.reloads == 0));
        let tid = t.store.title_id("demo").unwrap();
        assert!(plan.control.starts_with(&format!("sbie:zts_{tid}|job:zts_{tid}_")), "{}", plan.control);
        assert!(plan.argv.iter().any(|a| a == &format!("/box:zts_{tid}")));
        assert!(plan.mounts.iter().any(|m| m == "ClosedFilePath=C:\\Users\\*"), "{:#?}", plan.mounts);
        assert!(!plan.mounts.iter().any(|m| m.starts_with("ReadFilePath=")), "the title may change its own folder, in the box");
        assert!(plan.sandbox_env.iter().any(|(k, _)| k == "USERPROFILE"));
        assert!(plan.monitors.iter().any(|m| m.contains("ETW")));
    }

    #[test]
    fn kill_and_state_without_the_supervisor() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let control = format!("sbie:zts_{tid}|job:zts_{tid}_3");
        let inst = InstanceRecord { id: "demo-x".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control, started_ms: 0, supervisor_started: Some(1) };
        assert_eq!(t.backend.control_state(&inst), "empty");
        assert!(!t.backend.supervisor_alive(&inst));
        t.plat.sys.spawn(300, Some(&format!("zts_{tid}")), 1);
        assert_eq!(t.backend.control_state(&inst), "ORPHANED");
        // What runs in there, by name; one that ended meanwhile, or that Windows says nothing about, is left out.
        for (pid, image) in [(301, r"C:\Program Files\Sandboxie-Plus\SandboxieRpcSs.exe"), (302, "")] {
            t.plat.sys.spawn(pid, Some(&format!("zts_{tid}")), 1);
            t.plat.sys.with(|s| s.images.insert(pid, image.into()));
        }
        t.plat.sys.with(|s| s.images.insert(300, r"C:\Games\Space Valley\svhelper.exe".into()));
        assert_eq!(t.backend.running_programs(&inst), ["svhelper.exe"]);
        for pid in [301, 302] {
            t.plat.sys.with(|s| s.procs.remove(&pid));
        }
        let c = t.plat.sys.proc(300).unwrap().created;
        ProcessCtl::suspend(&t.plat.sys, 300, c).unwrap();
        assert_eq!(t.backend.control_state(&inst), "ORPHANED (frozen)");
        t.store.write_instance(&inst).unwrap();
        // Resume needs the supervisor (only it knows what it suspended).
        let e = t.backend.thaw(&inst).unwrap_err();
        assert!(e.to_string().contains("zts kill"), "{e}");
        t.backend.kill(&inst).unwrap();
        assert!(t.plat.sys.box_processes(&format!("zts_{tid}")).unwrap().is_empty());
        let bad = InstanceRecord { control: "/sys/fs/cgroup/x".into(), ..inst };
        assert!(t.backend.kill(&bad).is_err());
    }

    fn stale_instance(t: &T, id: &str, supervisor_pid: u32) -> InstanceRecord {
        let tid = t.store.title_id("demo").unwrap();
        let rec = InstanceRecord { id: id.into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid, control: format!("sbie:zts_{tid}|job:zts_{tid}_3"), started_ms: 0, supervisor_started: Some(1) };
        t.store.write_instance(&rec).unwrap();
        t.plat.sys.spawn(300, Some(&format!("zts_{tid}")), 1);
        rec
    }

    /// A record that names itself and parses but whose control handle is not one of ours is found by `list_instances`
    /// (so the layout lock sends the user to `zts kill`), and `zts kill` cannot act on it: it says so, names the file
    /// and the way out instead of ending in a bare "not a Windows zts control handle".
    #[test]
    fn a_record_with_an_unusable_control_handle_says_how_to_get_rid_of_it() {
        let t = setup();
        let rec = InstanceRecord { id: "demo-badctl".into(), app: "demo".into(), backend: "sandboxie".into(), supervisor_pid: 1, control: "garbage".into(), started_ms: 0, supervisor_started: Some(1) };
        t.store.write_instance(&rec).unwrap();
        let e = t.backend.kill(&rec).unwrap_err().to_string();
        assert!(e.contains("control handle") && e.contains("demo-badctl.json") && e.contains("by hand"), "{e}");
        assert_eq!(t.store.list_instances().unwrap(), vec![rec], "nothing was removed for the user");
    }

    #[cfg(unix)]
    #[test]
    fn startup_refuses_to_reuse_an_empty_box_if_its_stale_record_cannot_be_removed() {
        use std::os::unix::fs::PermissionsExt;

        let t = setup();
        let stale = stale_instance(&t, "demo-stale", 1);
        t.plat.sys.with(|s| s.procs.clear());
        assert_eq!(t.backend.control_state(&stale), "empty");

        let dir = t.store.instances_dir();
        let permissions = fs::metadata(&dir).unwrap().permissions();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let result = t.launch(&t.profile());
        fs::set_permissions(&dir, permissions).unwrap();

        let err = result.unwrap_err();
        assert!(err.to_string().contains("removing stale instance demo-stale"), "{err}");
        assert_eq!(t.store.list_instances().unwrap(), vec![stale]);
        assert!(t.plat.sys.with(|s| s.written.is_none()), "the box configuration was untouched");
        assert!(t.plat.with(|s| s.probe_runs == 0 && s.launches.is_empty()));
    }

    fn add_title(t: &T, name: &str) -> String {
        let src = t.plat.root.join("src-demo");
        t.store.add_app(name, &src, Some("bin/Game.exe"), AppKind::Windows).unwrap();
        t.store.title_id(name).unwrap()
    }

    /// A title that is Telegram gets none of Telegram's own decoys, and the old ones an earlier build left (in its
    /// home and as a copy in the box) are taken back before it starts, if they are still exactly ours.
    #[test]
    fn a_launch_of_the_program_itself_takes_back_its_old_own_decoys_in_the_home_and_in_the_box() {
        use zts_core::canary::CanaryCatalog;
        let t = setup();
        let mut p = t.profile();
        p.app.executable = "bin/Telegram.exe".into();
        let host_home = t.plat.local(&t.home());
        let planted = CanaryCatalog::standard().plant_private_home(&host_home, "oldtoken").unwrap();
        let rel = |id: &str| planted.iter().find(|c| c.id == id).unwrap().path.strip_prefix(&host_home).unwrap().to_path_buf();
        let box_home = t.box_copy(&t.home());
        // The box has a copy of the key file exactly as planted, and a map file the program has made its own.
        for (id, own_data) in [("telegram-ph", false), ("telegram-map-ph", true)] {
            let copy = box_home.join(rel(id));
            std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
            let host = host_home.join(rel(id));
            if own_data {
                std::fs::write(&copy, b"TDF$real").unwrap();
            } else {
                std::fs::copy(&host, &copy).unwrap();
            }
        }
        t.launch(&p).unwrap();
        assert!(!host_home.join(rel("telegram-ph")).exists() && !box_home.join(rel("telegram-ph")).exists(), "both old copies are gone");
        assert_eq!(std::fs::read(box_home.join(rel("telegram-map-ph"))).unwrap(), b"TDF$real", "what the program made is kept");
        assert!(!host_home.join(rel("telegram-map-ph")).exists(), "the host's old map decoy is ours and goes too");
        assert!(host_home.join(rel("chrome-ph")).exists(), "another program's decoy is planted as before");
    }

    /// A profile read before a `zts remove` of the title stopped halfway is still in the caller's hand when the
    /// launch takes the store lock; the launch must look again, under the lock, and refuse a title being removed.
    #[test]
    fn a_launch_with_a_profile_read_before_a_halfway_remove_is_refused() {
        let t = setup();
        let profile = t.profile(); // read first, as `zts run` does
        let marker = t.store.profile_path("demo").unwrap().parent().unwrap().join("removing");
        std::fs::write(&marker, b"zts remove started; run it again to finish\n").unwrap();
        let before = t.plat.with(|s| s.trace_sessions_at_monitor_start.clone());
        let e = t.launch(&profile).unwrap_err().to_string();
        assert!(e.contains("being removed") && e.contains("zts remove demo --yes"), "{e}");
        assert_eq!(t.plat.with(|s| s.trace_sessions_at_monitor_start.clone()), before, "nothing was started");
        // Once the remove has finished (or the marker is gone) the title launches again.
        std::fs::remove_file(&marker).unwrap();
        t.launch(&profile).unwrap();
    }

    /// A supervisor that is killed cannot stop its ETW session, and such sessions pile up until ETW delivers
    /// nothing. The next launch stops sessions for titles without a supervisor.
    #[test]
    fn a_launch_stops_the_trace_sessions_dead_supervisors_left_behind() {
        let t = setup();
        let demo = t.store.title_id("demo").unwrap();
        let dead = add_title(&t, "dead");
        let running = add_title(&t, "running");
        // Not a title of this store: another user's, or a removed title's. Not ours to stop.
        let foreign = "ffffffffffffffff".to_string();
        t.plat.with(|s| s.trace_sessions = [&demo, &dead, &running, &foreign].into_iter().cloned().collect());
        let supervisor = t.store.lock_title("running").unwrap();
        t.launch(&t.profile()).unwrap();
        drop(supervisor);
        let left: BTreeSet<String> = [running, foreign].into_iter().collect();
        assert_eq!(t.plat.with(|s| s.trace_sessions_at_monitor_start.clone()), left, "stopped before this launch's own session starts");
    }

    /// Sandboxie's trace log stays on after a run, holds 2 MB, and shows the user a window ("SBIE1242 Monitor buffer
    /// overflow") when it is full. The launch's own programs in the box write more than that before the monitors read.
    #[test]
    fn the_trace_log_is_read_while_the_launch_gate_runs() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        assert_eq!(t.plat.with(|s| s.drained_at.clone()), [("registry import", true), ("probe", true), ("monitors", false)]);
        // A gate that fails ends it too.
        t.plat.with(|s| s.probe_leaks = vec!["read:profile-top:volume-guid".into()]);
        t.launch(&t.profile()).unwrap_err();
        assert_eq!(t.plat.with(|s| s.trace_drains.load(Ordering::SeqCst)), 0, "a refused launch still reads the log");
    }

    /// A read takes the record out of the one log all titles share, and the running title's monitor needs its own.
    #[test]
    fn a_launch_leaves_the_trace_log_to_a_title_that_is_running() {
        let t = setup();
        let running = add_title(&t, "running");
        t.plat.with(|s| s.trace_sessions = [running].into_iter().collect());
        let supervisor = t.store.lock_title("running").unwrap();
        t.launch(&t.profile()).unwrap();
        drop(supervisor);
        assert_eq!(t.plat.with(|s| s.drained_at.clone()), [("registry import", false), ("probe", false), ("monitors", false)]);
    }

    /// A game that keeps every core busy at high priority left the monitors waiting for up to 7 s at a time, while the
    /// logs they read filled up. A full ETW buffer is a lost monitor, which ends the title.
    #[test]
    fn the_supervisor_and_its_watchdog_go_before_the_programs_they_watch() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        assert_eq!(t.plat.with(|s| std::mem::take(&mut s.goes_first)), ["before anything ran in the box"]);
        let rec = stale_instance(&t, "demo-w11", 1);
        t.backend.watch_supervisor(&rec.id).unwrap();
        assert_eq!(t.plat.with(|s| s.goes_first.len()), 1, "the watchdog");
        // Without it a launch is only as slow as it was.
        t.plat.with(|s| s.fail_goes_first = true);
        t.launch(&t.profile()).unwrap();
    }

    #[test]
    fn a_standalone_kill_stops_the_trace_session_of_its_dead_supervisor() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = stale_instance(&t, "demo-e", 1);
        t.plat.with(|s| s.trace_sessions = [tid.clone()].into_iter().collect());
        t.backend.kill(&rec).unwrap();
        assert!(t.plat.with(|s| s.trace_sessions.is_empty()));
    }

    #[test]
    fn a_kill_leaves_the_trace_session_of_a_running_supervisor() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = stale_instance(&t, "demo-f", 1);
        t.plat.with(|s| s.trace_sessions = [tid.clone()].into_iter().collect());
        let supervisor = t.store.lock_title("demo").unwrap();
        t.backend.kill(&rec).unwrap();
        drop(supervisor);
        assert_eq!(t.plat.with(|s| s.trace_sessions.len()), 1, "its monitor is still reading it");
    }

    // SbieSvc launches the title outside the supervisor's job. The watchdog
    // must stop the title if the supervisor dies.

    #[test]
    fn a_launch_starts_its_watchdog_once_recorded_and_disarms_it_after_the_record_is_gone() {
        let t = setup();
        t.launch(&t.profile()).unwrap();
        let (started, disarmed) = t.plat.with(|s| (s.watchdogs.clone(), s.disarmed.clone()));
        assert_eq!(started.len(), 1, "{started:?}");
        assert!(started[0].1, "started before the instance was recorded: it would find nothing to watch");
        assert_eq!(disarmed, vec![(started[0].0.clone(), false)], "disarmed once, only after the record was gone");
    }

    #[test]
    fn a_launch_whose_watchdog_cannot_start_runs_nothing() {
        let t = setup();
        t.plat.with(|s| s.fail_watchdog = true);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("watchdog"), "{e}");
        assert!(t.plat.with(|s| s.probe_runs == 0 && s.reg_imports.is_empty() && s.launches.is_empty()), "something ran in the box");
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    #[test]
    fn a_watchdog_that_has_ended_refuses_the_title_start() {
        let t = setup();
        t.plat.with(|s| s.watchdog_dies = true);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("watchdog"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title ran unguarded");
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    /// A watchdog that is alive but still starting up (opening the store, reading its record) is no guard yet: if its
    /// start-up then fails, the title is already running outside any job that would end it. The title waits for the
    /// watchdog's own word that it is armed.
    #[test]
    fn a_watchdog_that_never_says_it_is_armed_refuses_the_title_start() {
        let t = setup();
        t.plat.with(|s| s.watchdog_never_arms = true);
        let e = t.launch(&t.profile()).unwrap_err().to_string();
        assert!(e.contains("watchdog") && e.contains("armed"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "the title ran before its watchdog was armed");
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    #[test]
    fn a_watchdog_that_arms_a_little_late_still_lets_the_title_start() {
        let t = setup();
        t.plat.with(|s| s.watchdog_arms_after_asks = 3);
        t.launch(&t.profile()).unwrap();
        assert_eq!(t.plat.with(|s| s.launches.len()), 1);
    }

    /// The watchdog is the only thing that ends the title if zts is killed. Checked once before the title starts, it
    /// can still end right after (or any time later): the title then runs with nothing behind it. While the title
    /// runs, the supervisor therefore keeps asking, and a watchdog that is gone is a lost monitor like any other:
    /// answered by the profile's `on_monitor_loss` (kill by default).
    #[test]
    fn a_watchdog_that_ends_while_the_title_runs_is_a_lost_monitor_and_the_title_is_ended() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| {
            s.hold = Some(hold.clone());
            s.watchdog_dies_after_launch = true;
        });
        // A safety net: whatever the loop does, the title ends by itself after 4 s, so the test cannot hang.
        let net = hold.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(4));
            net.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        let out = t.launch(&t.profile()).unwrap();
        let took = start.elapsed();
        let lost = t.alerts().into_iter().find(|a| matches!(&a.body.event, BehaviorEvent::MonitorLost { monitor, .. } if monitor == "watchdog"));
        let lost = lost.unwrap_or_else(|| panic!("no MonitorLost for the watchdog; strongest action {:?}", out.strongest_action));
        assert!(lost.body.applied.starts_with("killed"), "{}", lost.body.applied);
        assert_eq!(out.strongest_action, Some(Action::Kill));
        assert!(took < Duration::from_secs(3), "the title was ended by the safety net, not by the loop: {took:?}");
    }

    /// With `on_monitor_loss = "freeze"` the title is frozen by the loss and stays frozen until someone who has SEEN
    /// the loss resumes it: a `zts resume` that reached the supervisor before the freeze (it was already queued when
    /// the watchdog ended) is refused, and one asked after it is carried out.
    #[test]
    fn a_resume_that_arrived_before_a_freeze_is_refused_and_one_asked_after_it_is_not() {
        let t = setup();
        let hold = Arc::new(AtomicBool::new(false));
        t.plat.with(|s| {
            s.hold = Some(hold.clone());
            s.watchdog_dies_after_launch = true;
        });
        let net = hold.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(10));
            net.store(true, Ordering::SeqCst);
        });
        let early = Instant::now();
        let plat = t.plat.clone();
        let driver = std::thread::spawn(move || {
            let tx = serving_control_tx(&plat);
            let suspended = || plat.sys.with(|s| s.procs.values().filter(|p| p.box_name.is_some()).map(|p| p.threads.iter().sum::<u32>()).sum::<u32>());
            let ask = |mut r: ControlRequest, rrx: std::sync::mpsc::Receiver<std::result::Result<String, String>>, at: Option<Instant>| {
                if let Some(at) = at {
                    r.arrived = at;
                }
                tx.send(r).unwrap();
                rrx.recv_timeout(Duration::from_secs(5)).unwrap()
            };
            let (rtx, rrx) = channel();
            let status = ask(ControlRequest::new(PipeRequest::Status, 4242, rtx), rrx, None);
            let frozen_before = suspended();
            let (rtx, rrx) = channel();
            let stale = ask(ControlRequest::new(PipeRequest::Resume, 4242, rtx), rrx, Some(early));
            let frozen_after_stale = suspended();
            let (rtx, rrx) = channel();
            let fresh = ask(ControlRequest::new(PipeRequest::Resume, 4242, rtx), rrx, None);
            let frozen_after_fresh = suspended();
            hold.store(true, Ordering::SeqCst);
            (status, frozen_before, stale, frozen_after_stale, fresh, frozen_after_fresh)
        });
        t.plat.sys.with(|s| {
            s.procs.insert(4242, MockProc { created: 77, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        let mut p = t.profile();
        p.policy.on_monitor_loss = Action::Freeze;
        let out = t.launch(&p).unwrap();
        let (status, frozen_before, stale, frozen_after_stale, fresh, frozen_after_fresh) = driver.join().unwrap();
        assert!(status.unwrap().contains("frozen"), "the loss froze the title");
        assert!(frozen_before > 0);
        let e = stale.expect_err("a resume made before the freeze is refused");
        assert!(e.contains("frozen after this request") && e.contains("nothing was done"), "{e}");
        assert_eq!(frozen_after_stale, frozen_before, "still frozen");
        assert!(fresh.is_ok(), "{fresh:?}");
        assert_eq!(frozen_after_fresh, 0, "resumed");
        assert_eq!(out.strongest_action, Some(Action::Freeze), "{out:?}");
    }

    /// An error asking is not an ended watchdog: nothing is killed for a question that could not be answered.
    #[test]
    fn a_healthy_watchdog_is_never_reported_lost() {
        let t = setup();
        let out = t.launch(&t.profile()).unwrap();
        assert!(!t.alerts().iter().any(|a| matches!(&a.body.event, BehaviorEvent::MonitorLost { .. })));
        assert_eq!(out.strongest_action, Some(Action::Log));
    }

    #[test]
    fn the_watchdog_arms_once_it_has_its_record_and_not_for_an_instance_that_is_not_recorded() {
        let t = setup();
        assert_eq!(ended(&watching(&t, "demo-never")), Watch::NothingToDo);
        assert!(t.plat.with(|s| s.watchdogs_armed.is_empty()), "armed for a record that does not exist");
        let rec = stale_instance(&t, "demo-w9", 1);
        assert_eq!(t.backend.watch_supervisor(&rec.id).unwrap(), Watch::Ended);
        assert_eq!(t.plat.with(|s| s.watchdogs_armed.clone()), vec![rec.id.clone()]);
    }

    #[test]
    fn a_watchdog_that_cannot_arm_ends_with_an_error() {
        let t = setup();
        let rec = stale_instance(&t, "demo-w10", 1);
        t.plat.with(|s| s.fail_arming = true);
        assert!(t.backend.watch_supervisor(&rec.id).is_err(), "a watchdog that cannot say it is armed must not look armed");
        // It ended at once instead of watching: the launch sees that (it is not armed) and never starts the title.
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "it acted although it could not guard");
    }

    #[test]
    fn the_watchdog_stays_armed_while_the_record_is_kept() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = stale_instance(&t, "demo-armed", 1);
        t.plat.sys.with(|s| s.fail_kill = usize::MAX);
        let job = t.plat.create_job("j", JobLimits::default()).unwrap();
        let watchdog = Some(t.plat.spawn_watchdog(&rec.id).unwrap());
        let g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: Some(rec.id.clone()), control: None, kill: Some((job, format!("zts_{tid}"))), stop: Arc::new(AtomicBool::new(false)), watchdog, quiet: false };
        drop(g);
        assert_eq!(t.store.list_instances().unwrap().len(), 1);
        assert!(t.plat.with(|s| s.disarmed.is_empty()), "the record is kept, so the watchdog must stay armed");
    }

    /// Run the watchdog of `id` on its own thread, as its own process would.
    fn watching(t: &T, id: &str) -> Receiver<Result<Watch>> {
        let (tx, rx) = channel();
        let backend = SandboxieBackend::new(t.plat.clone());
        let id = id.to_string();
        std::thread::spawn(move || tx.send(backend.watch_supervisor(&id)));
        rx
    }

    /// An instance whose supervisor (pid 777) is a live process, with a process in its box.
    fn supervised_instance(t: &T, id: &str) -> InstanceRecord {
        let rec = stale_instance(t, id, 777);
        t.plat.sys.with(|s| {
            s.procs.insert(777, MockProc { created: 1, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        rec
    }

    fn box_processes(t: &T) -> Vec<u32> {
        t.plat.sys.box_processes(&format!("zts_{}", t.store.title_id("demo").unwrap())).unwrap()
    }

    fn ended(done: &Receiver<Result<Watch>>) -> Watch {
        done.recv_timeout(Duration::from_secs(10)).expect("the watchdog never finished").unwrap()
    }

    const STILL_WAITING: Duration = Duration::from_millis(300);

    #[test]
    fn the_watchdog_ends_the_title_of_a_supervisor_that_is_gone() {
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = stale_instance(&t, "demo-w", 1); // pid 1 is not a process here: the supervisor is gone
        t.plat.with(|s| s.trace_sessions = [tid].into_iter().collect());
        t.store.open_alert_log().unwrap();
        assert_eq!(t.backend.watch_supervisor(&rec.id).unwrap(), Watch::Ended);
        assert!(box_processes(&t).is_empty(), "the title still runs");
        assert!(t.store.list_instances().unwrap().is_empty());
        assert!(t.plat.with(|s| s.trace_sessions.is_empty()), "the dead supervisor's ETW session was left behind");
        let alerts = t.alerts();
        let last = &alerts.last().expect("nothing tells the user why the title ended").body;
        assert!(matches!(&last.event, BehaviorEvent::MonitorLost { monitor, .. } if monitor == "supervisor"), "{last:?}");
        assert_eq!(last.sandbox_id, rec.id);
        assert!(last.applied.starts_with("killed by the watchdog"), "{}", last.applied);
    }

    #[test]
    fn the_watchdog_survives_a_store_that_cannot_be_opened_for_a_moment() {
        // It starts while the supervisor is still writing in the store; a watchdog that gave up there would leave
        // the title unguarded (or refuse the launch).
        let t = setup();
        let rec = stale_instance(&t, "demo-w8", 1);
        t.plat.with(|s| s.failing_host_reads = 3);
        assert_eq!(t.backend.watch_supervisor(&rec.id).unwrap(), Watch::Ended);
    }

    #[test]
    fn the_watchdog_leaves_the_title_alone_while_its_supervisor_runs() {
        let t = setup();
        let rec = supervised_instance(&t, "demo-w2");
        let done = watching(&t, &rec.id);
        assert!(done.recv_timeout(STILL_WAITING).is_err(), "it acted while the supervisor was alive");
        assert!(!box_processes(&t).is_empty());
        t.plat.sys.exit(777);
        assert_eq!(ended(&done), Watch::Ended);
        assert!(box_processes(&t).is_empty());
    }

    #[test]
    fn the_watchdog_does_nothing_for_an_instance_that_is_not_recorded() {
        let t = setup();
        let rec = supervised_instance(&t, "demo-w3");
        assert_eq!(ended(&watching(&t, "demo-never")), Watch::NothingToDo);
        // A clean teardown: the record goes while the watchdog waits, then zts exits.
        let done = watching(&t, &rec.id);
        assert!(done.recv_timeout(STILL_WAITING).is_err());
        t.store.remove_instance_checked(&rec.id).unwrap();
        t.plat.sys.exit(777);
        assert_eq!(ended(&done), Watch::NothingToDo);
        assert!(t.plat.sys.with(|s| s.terminated_boxes.is_empty()), "it killed a box nobody asked it to");
    }

    #[test]
    fn the_watchdog_reports_an_invalid_record_instead_of_treating_it_as_absent() {
        let t = setup();
        fs::create_dir_all(t.store.instances_dir()).unwrap();
        let record = t.store.instances_dir().join("invalid-record.json");
        fs::write(&record, b"{").unwrap();
        let error = t.backend.watch_supervisor("invalid-record").unwrap_err().to_string();
        assert!(error.contains("invalid-record.json") && error.contains("parsing"), "{error}");
        assert!(record.exists());
    }

    #[test]
    fn a_supervisor_that_cannot_be_waited_for_is_polled_until_it_is_known_gone() {
        let t = setup();
        t.plat.with(|s| s.fail_wait_for_exit = true);
        let rec = supervised_instance(&t, "demo-w4");
        let done = watching(&t, &rec.id);
        assert!(done.recv_timeout(STILL_WAITING).is_err());
        assert!(!box_processes(&t).is_empty(), "a failed wait was read as the supervisor's death");
        t.plat.sys.exit(777);
        assert_eq!(ended(&done), Watch::Ended);
    }

    #[test]
    fn the_watchdog_retries_while_the_control_lock_is_busy() {
        let t = setup();
        let rec = stale_instance(&t, "demo-w5", 1);
        let busy = t.store.lock_title_control("demo").unwrap();
        let done = watching(&t, &rec.id);
        assert!(done.recv_timeout(STILL_WAITING).is_err(), "it gave up on a lock another kill or launch holds briefly");
        drop(busy);
        assert_eq!(ended(&done), Watch::Ended);
        assert!(box_processes(&t).is_empty());
    }

    #[test]
    fn the_watchdog_stops_the_trace_session_even_if_the_title_lock_frees_late() {
        // Windows releases a dead process's file locks "when resources allow"; `kill()` alone would skip the session.
        let t = setup();
        let tid = t.store.title_id("demo").unwrap();
        let rec = stale_instance(&t, "demo-w6", 1);
        t.plat.with(|s| s.trace_sessions = [tid].into_iter().collect());
        let late = t.store.lock_title("demo").unwrap();
        let done = watching(&t, &rec.id);
        assert!(done.recv_timeout(STILL_WAITING).is_err());
        drop(late);
        assert_eq!(ended(&done), Watch::Ended);
        assert!(t.plat.with(|s| s.trace_sessions.is_empty()), "the ETW session was left behind");
    }

    #[test]
    fn a_watchdog_that_cannot_end_the_title_gives_up_and_keeps_the_record() {
        let t = setup();
        let rec = stale_instance(&t, "demo-w7", 1);
        t.plat.sys.with(|s| s.fail_kill = usize::MAX);
        t.store.open_alert_log().unwrap();
        let done = watching(&t, &rec.id);
        let e = done.recv_timeout(Duration::from_secs(20)).expect("it must give up in the end");
        assert!(e.is_err(), "{e:?}");
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "kept for `zts kill`");
        let applied = t.alerts().last().expect("the failure is recorded").body.applied.clone();
        assert!(applied.starts_with("the watchdog could not end the title"), "{applied}");
    }

    #[test]
    fn a_kill_removes_the_record_of_a_gone_supervisor_itself_while_it_holds_the_control_lock() {
        // The decision and the removal are the kill's, under lock_title_control; the
        // CLI never deletes the record after kill() returned (another kill may have revalidated it).
        let t = setup();
        let rec = stale_instance(&t, "demo-k1", 1); // pid 1 is not a process here: the supervisor is Gone
        assert!(t.backend.kill_reaps_stale_record());
        t.backend.kill(&rec).unwrap();
        assert!(t.store.list_instances().unwrap().is_empty(), "the stale record went with the kill");
        // The same stale record again: nothing is recorded, so nothing is killed and no helper starts.
        let before = t.plat.sys.with(|s| s.terminated_boxes.len());
        let e = t.backend.kill(&rec).unwrap_err().to_string();
        assert!(e.contains("no longer recorded"), "{e}");
        assert_eq!(t.plat.sys.with(|s| s.terminated_boxes.len()), before, "no second helper");
    }

    #[test]
    fn a_kill_keeps_the_record_unless_the_supervisor_is_known_gone() {
        let t = setup();
        // Alive supervisor (matching creation time): killed the box, record kept.
        let rec = stale_instance(&t, "demo-k2", 777);
        t.plat.sys.with(|s| {
            s.procs.insert(777, MockProc { created: 1, box_name: None, threads: vec![0], in_job: false, leaky: false });
        });
        t.backend.kill(&rec).unwrap();
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "alive supervisor: record kept");
        // Unqueryable supervisor: record kept.
        t.plat.sys.with(|s| s.liveness_fails = vec![777]);
        t.plat.sys.spawn(301, Some(&format!("zts_{}", t.store.title_id("demo").unwrap())), 1);
        t.backend.kill(&rec).unwrap();
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "unknown liveness: record kept");
    }

    #[test]
    fn a_kill_whose_helper_may_still_run_keeps_the_record_even_if_the_supervisor_is_gone() {
        let t = setup();
        let rec = stale_instance(&t, "demo-k3", 1);
        t.plat.sys.with(|s| s.terminate_leaves_helper = true);
        assert!(t.backend.kill(&rec).is_err());
        assert_eq!(t.store.list_instances().unwrap().len(), 1, "a helper may still be running: record kept");
    }

    #[test]
    fn a_kill_keeps_the_record_if_the_supervisors_helper_appears_before_gone() {
        let t = setup();
        let rec = stale_instance(&t, "demo-k-race", 777);
        let title = t.store.lock_title(&rec.app).unwrap();
        let (reached, query) = channel();
        let (resume, finished) = channel();
        t.plat.sys.with(|s| {
            s.procs.insert(777, MockProc { created: 1, box_name: None, threads: vec![0], in_job: false, leaky: false });
            s.before_liveness = Some((777, reached, finished));
        });
        let result = std::thread::scope(|scope| {
            let t = &t;
            let app = &rec.app;
            scope.spawn(move || {
                // The kill has checked the journal and is now querying the supervisor.
                query.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(t.store.lock_title_control(app).is_err(), "kill still holds the control lock");
                let log = TitleHelperLog::new(&t.store, app);
                let entry = log.begin().unwrap();
                log.spawned(&entry, 5555, 9).unwrap();
                t.plat.sys.with(|s| {
                    s.procs.remove(&777);
                    s.procs.insert(5555, MockProc { created: 9, box_name: None, threads: vec![0], in_job: false, leaky: false });
                });
                drop(title);
                resume.send(()).unwrap();
            });
            t.backend.kill(&rec)
        });
        assert_eq!(t.store.list_instances().unwrap(), vec![rec], "the recovery record is still needed");
        assert!(result.unwrap_err().to_string().contains("5555:9"));
    }

    #[test]
    fn concurrent_standalone_kills_of_one_stale_record_cannot_both_act_on_it() {
        // Kill A used to release the control lock, kill B revalidated the same (still present) record
        // and started a helper, then A's CLI deleted the record outside any lock.
        let t = setup();
        let rec = stale_instance(&t, "demo-k4", 1);
        let results: Vec<_> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..4).map(|_| sc.spawn(|| t.backend.kill(&rec).map_err(|e| e.to_string()))).collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let oks = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(oks, 1, "exactly one kill acts on the record: {results:?}");
        for r in results.iter().filter_map(|r| r.as_ref().err()) {
            assert!(r.contains("no longer recorded") || r.contains("kill running"), "{r}");
        }
        assert_eq!(t.plat.sys.with(|s| s.terminated_boxes.len()), 1, "one helper in all");
        assert!(t.store.list_instances().unwrap().is_empty());
    }

    #[test]
    fn a_job_that_cannot_be_opened_is_not_an_absent_job() {
        // Standalone `zts kill` of a stale record. A job that does not exist (NotFound) holds nothing: the box
        // alone decides, as before. A job that exists but cannot be opened (access denied, anything else) may still
        // hold a process that is in no box: an empty box does not prove the kill, so it fails and the record stays.
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::Other] {
            let t = setup();
            let rec = stale_instance(&t, "demo-j", 1);
            t.plat.with(|s| s.open_job_error = Some(kind));
            let e = t.backend.kill(&rec).unwrap_err().to_string();
            assert!(e.contains("job") && e.contains("cannot be opened"), "{kind:?}: {e}");
            assert!(t.plat.sys.box_processes(&rec.control[5..rec.control.find('|').unwrap()]).unwrap().is_empty(), "{kind:?}: the box is still ended best-effort");
            assert_eq!(t.store.list_instances().unwrap().len(), 1, "{kind:?}: the record is kept");
        }
        let t = setup();
        let rec = stale_instance(&t, "demo-j", 1);
        t.plat.with(|s| s.open_job_error = Some(io::ErrorKind::NotFound));
        t.backend.kill(&rec).unwrap();
        assert!(t.store.list_instances().unwrap().is_empty(), "no job at all: the empty box decides and the stale record goes");
    }

    #[test]
    fn doctor_reports_platform_and_store() {
        let t = setup();
        let d = t.backend.probe();
        assert!(d.iter().any(|x| x.check == "test platform"));
        assert!(d.iter().any(|x| x.check.contains("store") && x.ok), "{d:#?}");
        assert!(d.iter().any(|x| x.check == "graphics driver" && x.ok && !x.required), "{d:#?}");
    }

    /// Without the driver of a graphics card, Windows has OpenGL 1.1 and no fast Direct3D: most games end at once, with a
    /// crash or a message of their own, and nothing says why.
    #[test]
    fn a_pc_without_a_graphics_driver_is_told_as_such() {
        let t = setup();
        assert_eq!(t.launch(&t.profile()).unwrap().hint, None);
        t.plat.with(|s| s.basic_graphics = true);
        let hint = t.launch(&t.profile()).unwrap().hint.unwrap();
        assert!(hint.contains("graphics card") && hint.contains("virtual machine"), "{hint}");
        let doctor = t.backend.probe().into_iter().find(|x| x.check == "graphics driver").unwrap();
        assert!(!doctor.ok && !doctor.required && doctor.detail.contains("AMD"), "{doctor:?}");
    }

    /// `zts add` copies the program into a new folder and registers it last. A look in between (the launcher looks
    /// once, when it opens) must not say that this computer still needs setup.
    #[test]
    fn doctor_does_not_report_an_add_that_is_still_copying_as_a_broken_store() {
        let t = setup();
        let half_copied = t.store.windows_root().unwrap().join(zts_core::store::WIN_APPS).join("0123456789abcdef");
        fs::create_dir_all(&half_copied).unwrap();
        let look = || t.backend.probe().into_iter().find(|x| x.check == "zts store").unwrap();
        let adding = t.store.lock_exclusive().unwrap();
        let d = look();
        assert!(d.ok, "{d:?}");
        assert!(d.detail.contains("being added or removed"), "{d:?}");
        drop(adding);
        let d = look();
        assert!(!d.ok, "nobody is adding it, so it does not belong there: {d:?}");
        assert!(d.detail.contains("is not a title"), "{d:?}");
        fs::remove_dir_all(&half_copied).unwrap();
        assert!(look().ok);
    }

    /// The first launch on a computer finds no `C:\Sandbox`: zts makes it for a test file, and Sandboxie then puts the
    /// title's own box in it. Taking the test file back must not take that box, with the known folders zts has just
    /// written into its registry (the title then looked for its documents in the real, closed profile).
    #[test]
    fn the_first_launch_on_a_computer_keeps_the_box_it_has_just_prepared() {
        let t = setup();
        let sandbox = t.plat.local("C:\\Sandbox");
        fs::remove_dir_all(&sandbox).unwrap();
        assert!(!t.store.instances_dir().parent().unwrap().exists(), "a new store has no private\\run");
        let hive = t.plat.local(&t.box_root()).join("RegHive");
        let (seen, look, instances) = (Arc::new(Mutex::new(None)), hive.clone(), t.store.instances_dir());
        let s2 = seen.clone();
        t.plat.set_game(move |_| *s2.lock().unwrap() = Some((look.is_file(), fs::read_dir(&instances).map(|d| d.count()).unwrap_or(0))));
        t.launch(&t.profile()).unwrap();
        assert_eq!(*seen.lock().unwrap(), Some((true, 1)), "the box's registry and the instance record are there while the title runs");
        assert!(fs::read_to_string(&hive).unwrap().contains("Shell Folders"));
        // What zts made only for the probe is gone again.
        let names = |d: &std::path::Path| fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect::<Vec<_>>();
        assert_eq!(names(&sandbox.join("alice")), [format!("zts_{}", t.store.title_id("demo").unwrap())]);
        assert!(!names(&t.plat.local("C:\\")).iter().any(|n| n.starts_with("zts-probe-")));
    }

    #[test]
    fn a_folder_made_for_a_test_file_stays_if_somebody_uses_it() {
        let t = setup();
        let mut g = RunGuard { plat: &*t.plat, store: &t.store, app: "demo".into(), log: Arc::new(NoHelperLog), remove: Vec::new(), parents: Vec::new(), box_check: Vec::new(), instance: None, control: None, kill: None, stop: Arc::new(AtomicBool::new(false)), watchdog: None, quiet: false };
        g.write_file("C:\\new\\used\\ours.txt", b"probe").unwrap();
        g.write_file("C:\\new\\empty\\ours.txt", b"probe").unwrap();
        g.create_dir("C:\\new\\zts-probe-0a1b").unwrap();
        fs::write(t.plat.local("C:\\new\\used\\theirs.txt"), b"x").unwrap();
        assert_eq!(g.clean_files(), (Vec::new(), Vec::new()));
        let left: Vec<_> = fs::read_dir(t.plat.local("C:\\new")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["used"]);
        let left: Vec<_> = fs::read_dir(t.plat.local("C:\\new\\used")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["theirs.txt"]);
    }

    /// An installer puts the game inside the box; once it is chosen, Play starts it from there.
    #[test]
    fn a_program_chosen_from_the_box_is_started_instead_of_the_added_file() {
        let t = setup();
        let game = "C:\\Program Files\\Game\\game.exe";
        fs::create_dir_all(t.box_copy(game).parent().unwrap()).unwrap();
        fs::write(t.box_copy(game), b"MZ").unwrap();
        assert_eq!(t.backend.installed_programs(&t.store, &t.profile()).unwrap(), [game]);
        t.backend.check_program(&t.store, &t.profile(), game).unwrap();
        let mut p = t.profile();
        p.app.args = vec!["/for-the-installer".into()];
        p.app.program = Some(game.into());
        p.app.program_args = vec!["-windowed".into()];
        p.policy.on_exec = Action::Log;
        t.launch(&p).unwrap();
        let spec = t.plat.with(|s| s.launches.last().cloned()).unwrap();
        // The folder is in the box only: Start.exe itself runs on the host and can start only in the box copy.
        let copy = winpath::box_copy_path(&t.box_root(), "C:\\Program Files\\Game").unwrap();
        assert_eq!((spec.exe.as_str(), spec.cwd.as_str(), spec.hidden), (game, copy.as_str(), false));
        assert_eq!(spec.args, ["-windowed"], "the other arguments belong to the added file");
        // The monitor matches an exec by file identity: the program's own file is the one in the box copy.
        let inside = winpath::box_copy_path(&t.box_root(), game).unwrap();
        let allow = t.plat.with(|s| s.monitor_exec_allow.clone());
        assert!(allow.iter().any(|(p, l)| winpath::eq(p, &inside) && l == game), "{allow:#?}");
    }

    /// An update or a patch goes into the box's copy of the game's folder; the host and the added files stay as they are.
    #[test]
    fn files_are_put_into_the_box_copy_of_the_apps_folder() {
        use zts_core::put::{put, take_back, Source};
        let t = setup();
        let mut p = t.profile();
        let added = t.backend.start_folder(&t.store, &p).unwrap();
        assert!(added.ends_with("\\app\\files\\bin"), "{added}");
        let exe = p.app.executable.rsplit('/').next().unwrap().to_string();
        let e = t.backend.place_of(&t.store, &p, "C:\\Games\\G").unwrap_err().to_string();
        assert!(e.contains("start it once"), "there is no box yet: {e}");

        let game = "C:\\Games\\G\\bin\\game.exe";
        fs::create_dir_all(t.box_copy(game).parent().unwrap()).unwrap();
        fs::write(t.box_copy(game), b"MZ old").unwrap();
        let new = t.plat.local("C:\\new\\Update\\bin\\game.exe");
        fs::create_dir_all(new.parent().unwrap()).unwrap();
        fs::write(&new, b"MZ new").unwrap();
        p.app.program = Some(game.into());
        assert_eq!(t.backend.start_folder(&t.store, &p).unwrap(), "C:\\Games\\G\\bin");
        for (spot, folder) in t.backend.save_folders(&t.store, &p).unwrap() {
            let place = t.backend.place_of(&t.store, &p, &folder).unwrap();
            fs::create_dir_all(t.box_copy(&folder)).unwrap();
            assert_eq!(place.own_folder().unwrap(), Some(t.box_copy(&folder)), "{spot:?}");
        }
        let place = t.backend.place_of(&t.store, &p, "C:\\Games\\G\\bin").unwrap();
        let source = Source { path: t.plat.local("C:\\new\\Update"), contents: false };
        let done = put(&[source], &place, false, &|_, _| {}).unwrap();
        assert_eq!((done.into.as_str(), done.replaced), ("C:\\Games\\G\\bin", 1));
        assert_eq!(fs::read(t.box_copy(game)).unwrap(), b"MZ new");
        assert!(!t.plat.local(game).exists(), "not on the host");
        assert!(place.kept.starts_with(t.plat.local(&t.box_root())), "what was replaced goes with the box");
        take_back(&place.kept, &|named| t.backend.place_of(&t.store, &p, &format!("{named}\\"))).unwrap();
        assert_eq!(fs::read(t.box_copy(game)).unwrap(), b"MZ old");

        // The added files, which the box changes in a copy of its own, unless that is thrown away before each launch.
        p.app.program = None;
        let files = t.store.files_dir("demo").unwrap();
        let new = t.plat.local("C:\\new").join(&exe);
        fs::write(&new, b"MZ new").unwrap();
        let place = t.backend.place_of(&t.store, &p, &added).unwrap();
        let done = put(&[Source { path: new, contents: false }], &place, false, &|_, _| {}).unwrap();
        assert_eq!((done.into.as_str(), done.files, done.replaced), (added.as_str(), 1, 1));
        assert_ne!(fs::read(files.join(&p.app.executable)).unwrap(), b"MZ new");
        assert_eq!(fs::read(t.box_copy(&winpath::join(&added, &exe))).unwrap(), b"MZ new");
        p.sandbox.app_changes = AppChanges::Refuse;
        assert!(t.backend.place_of(&t.store, &p, &added).unwrap_err().to_string().contains("app_changes"));

        // What the box does not show to the app.
        for closed in ["C:\\Users\\alice\\AppData", "C:\\", "\\\\server\\x", "Games", "C:\\Games\\..\\x"] {
            assert!(t.backend.place_of(&t.store, &p, closed).is_err() || closed == "C:\\", "{closed}");
        }
        let store_root = added.split("\\apps\\").next().unwrap().to_string();
        assert!(t.backend.place_of(&t.store, &p, &store_root).is_err(), "{store_root}");
    }

    /// Windows ends a program with a number when a `.dll` is not there; the report says which one and what brings it.
    #[test]
    fn a_missing_dll_is_named_with_the_setup_that_brings_it() {
        const DLL_NOT_FOUND: i32 = 0xC000_0135_u32 as i32;
        let t = setup();
        let src = t.plat.root.join("src-game");
        fs::create_dir_all(src.join("_CommonRedist/2022")).unwrap();
        fs::write(src.join("game.exe"), pe(true, &["KERNEL32.dll", "engine.dll", "VCRUNTIME140.dll"])).unwrap();
        fs::write(src.join("engine.dll"), pe(true, &["kernel32.dll", "MSVCP140.dll"])).unwrap();
        fs::write(src.join("_CommonRedist/2022/VC_redist.x64.exe"), pe(true, &[])).unwrap();
        fs::write(src.join("game.runtimeconfig.json"), r#"{"runtimeOptions":{"framework":{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}}}"#).unwrap();
        t.store.add_app("game", &src, Some("game.exe"), AppKind::Windows).unwrap();
        let system32 = t.plat.local("C:\\Windows\\System32");
        fs::create_dir_all(&system32).unwrap();
        fs::write(system32.join("kernel32.dll"), pe(true, &[])).unwrap();
        // (A 32-bit file of that name is no help to a 64-bit program.)
        fs::create_dir_all(t.plat.local("C:\\Windows\\SysWOW64")).unwrap();
        fs::write(t.plat.local("C:\\Windows\\SysWOW64\\vcruntime140.dll"), pe(false, &[])).unwrap();
        let mut p = t.store.load_profile("game").unwrap();
        p.display.mode = DisplayMode::Native;

        assert_eq!(t.launch(&p).unwrap().clue, None, "it ended well");
        t.plat.with(|s| s.ends_with = 1);
        assert_eq!(t.launch(&p).unwrap().clue, None, "an error of its own");
        t.plat.with(|s| s.ends_with = 0x8000_8096_u32 as i32);
        let clue = t.launch(&p).unwrap().clue.unwrap();
        assert!(clue.contains(".NET Desktop Runtime 8.0 (x64)"), "{clue}");
        t.plat.with(|s| s.ends_with = DLL_NOT_FOUND);
        let clue = t.launch(&p).unwrap().clue.unwrap();
        assert!(clue.starts_with("VCRUNTIME140.dll and MSVCP140.dll are missing") && clue.contains("_CommonRedist/2022/VC_redist.x64.exe"), "{clue}");

        // The setup put them into the box, in the box's own copy of the system folder.
        let tid = t.store.title_id("game").unwrap();
        for dll in ["vcruntime140.dll", "msvcp140.dll"] {
            let copy = t.plat.local(&winpath::box_copy_path(&format!("C:\\Sandbox\\alice\\zts_{tid}"), &format!("C:\\Windows\\System32\\{dll}")).unwrap());
            fs::create_dir_all(copy.parent().unwrap()).unwrap();
            fs::write(copy, pe(true, &[])).unwrap();
        }
        assert_eq!(t.launch(&p).unwrap().clue, None, "nothing is missing any more: the code is all that is known");
    }

    /// A game too big for the system drive: the store, the box and what an installer unpacks are all on the other one.
    #[test]
    fn a_title_on_another_drive_runs_with_its_box_there() {
        let plat = TestPlatform::new();
        plat.with(|s| {
            s.more_drives = true;
            s.store_drive = Some('D');
        });
        let root = crate::drives::root_on(&plat.host().unwrap(), 'D');
        fs::create_dir_all(plat.local(&root)).unwrap();
        fs::create_dir_all(plat.local("D:\\Big Games")).unwrap();
        fs::write(plat.local("D:\\Big Games\\save.dat"), b"the user's own").unwrap();
        let backend = SandboxieBackend::new(plat.clone()).with_zts_home(Some(root.clone()));
        let store = backend.open_store(Some(&root), StoreAccess::Mutating).unwrap();
        let src = plat.root.join("src-demo");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("Game.exe"), b"MZ").unwrap();
        store.add_app("demo", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        let t = T { plat, backend, store };
        let tid = t.store.title_id("demo").unwrap();
        t.launch(&t.profile()).unwrap();
        let cfg = t.plat.sys.with(|s| s.written.clone()).unwrap();
        assert_eq!(cfg.value("FileRootPath"), Some(format!("D:\\Sandbox\\alice\\zts_{tid}").as_str()));
        assert!(cfg.values("WriteFilePath").any(|v| v == "D:\\Big Games"), "{:#?}", cfg.settings);
        let spec = t.plat.with(|s| s.launches.last().cloned()).unwrap();
        assert_eq!(spec.exe, format!("{root}\\apps\\{tid}\\app\\files\\Game.exe"));
        assert_eq!(boxcfg::box_root(&t.plat.host().unwrap(), &tid), cfg.box_root);
    }

    /// Old games ask for the disc they came on. The user opens its image, and the game finds it, and nobody else's disc.
    #[test]
    fn a_title_finds_its_own_disc_in_the_drive_and_no_other_one() {
        let t = setup();
        t.plat.with(|s| s.disc_drives = true);
        let disc = t.plat.local("G:\\");
        fs::create_dir_all(&disc).unwrap();
        let closed = |device: &str| {
            t.launch(&t.profile()).unwrap();
            t.plat.sys.with(|s| s.written.clone()).unwrap().values("ClosedFilePath").any(|v| device.starts_with(v.trim_end_matches('*')))
        };
        fs::write(disc.join("private.txt"), b"a backup of the user").unwrap();
        assert!(closed("\\Device\\CdRom1\\private.txt"));
        fs::remove_file(disc.join("private.txt")).unwrap();
        let exe = t.store.files_dir("demo").unwrap().join(&t.profile().app.executable);
        fs::copy(&exe, disc.join(exe.file_name().unwrap())).unwrap();
        assert!(!closed("\\Device\\CdRom1\\Game.exe"));
        assert!(closed("\\Device\\CdRom0\\Game.exe") && closed("\\Device\\CdRom2\\x"));
    }

    /// A setup writes start-up entries while it works; frozen there, it leaves half a game. What is played is stopped.
    #[test]
    fn a_start_up_entry_stops_a_game_but_not_an_installer() {
        let applied = |file: &str| {
            let t = setup();
            fs::create_dir_all(t.box_copy(file).parent().unwrap()).unwrap();
            fs::write(t.box_copy(file), b"MZ").unwrap();
            let mut p = t.profile();
            p.app.program = Some(file.into());
            p.policy.on_exec = Action::Log;
            t.plat.with(|s| s.monitor_events = vec![BehaviorEvent::PersistenceWrite { path: "machine\\Run: tool = C:\\tool.exe".into(), location: "box-run-key".into() }]);
            t.launch(&p).unwrap();
            let entry = t.alerts().into_iter().find(|r| matches!(r.body.event, BehaviorEvent::PersistenceWrite { .. })).unwrap();
            entry.body.applied
        };
        assert_eq!(applied("C:\\Game\\_CommonRedist\\VC_redist.x64.exe"), "logged");
        assert!(applied("C:\\Game\\game.exe").contains("frozen"));
    }

    /// Start.exe cannot hand on a folder of more than 125 characters: it stops with a message and the game never starts.
    /// Big games often have such folders (`…\\Game\\Binaries\\Win64` below the title's own).
    #[test]
    fn a_program_in_a_deep_folder_is_started_through_ztss_helper() {
        let t = setup();
        let folder = format!("C:\\Games\\{}\\Binaries\\Win64", "Long Name ".repeat(9).trim());
        let game = format!("{folder}\\game.exe");
        fs::create_dir_all(t.box_copy(&game).parent().unwrap()).unwrap();
        fs::write(t.box_copy(&game), b"MZ").unwrap();
        let mut p = t.profile();
        p.app.program = Some(game.clone());
        t.launch(&p).unwrap();
        let spec = t.plat.with(|s| s.launches.last().cloned()).unwrap();
        assert_eq!((spec.exe.as_str(), spec.cwd.as_str(), spec.hidden), (crate::testplat::PROBE_EXE, "C:\\", true));
        assert_eq!(spec.args, ["start", &folder, &game]);
        assert_eq!(spec.start_args()[1..3], ["/wait", "/hide_window"]);
        let allow = t.plat.with(|s| s.monitor_exec_allow.clone());
        assert!(allow.iter().any(|(p, _)| p == crate::testplat::PROBE_EXE), "the helper is no unknown program: {allow:#?}");
    }

    /// Not every file that starts something is a program itself.
    #[test]
    fn a_registry_file_is_imported_and_an_msi_in_a_deep_folder_is_opened_by_windows_installer() {
        let t = setup();
        let started = |file: &str| {
            fs::create_dir_all(t.box_copy(file).parent().unwrap()).unwrap();
            fs::write(t.box_copy(file), b"x").unwrap();
            let mut p = t.profile();
            p.app.program = Some(file.into());
            t.launch(&p).unwrap();
            t.plat.with(|s| s.launches.last().cloned()).unwrap()
        };
        let spec = started("C:\\Games\\G\\my fix.reg");
        assert_eq!((spec.exe.as_str(), spec.cwd.as_str(), spec.hidden), ("C:\\Windows\\system32\\reg.exe", "C:\\", true));
        assert_eq!(spec.args, ["import", "C:\\Games\\G\\my fix.reg"]);
        assert_eq!(started("C:\\Games\\G\\update.bat").exe, "C:\\Games\\G\\update.bat");
        let folder = format!("C:\\Games\\{}", "Long Name ".repeat(12).trim());
        let msi = format!("{folder}\\update.msi");
        assert_eq!(started(&msi).args, ["start", &folder, "C:\\Windows\\system32\\msiexec.exe", "/i", &msi]);
    }

    /// A trainer: it is there when the game starts, and has no reason to stay when the game ends.
    #[test]
    fn a_second_program_starts_with_the_title_and_is_ended_with_it() {
        let t = setup_with(&["tools/Trainer.exe"]);
        let mut p = t.profile();
        p.app.args = vec!["-windowed".into()];
        p.app.beside = Some("tools/Trainer.exe".into());
        t.plat.with(|s| (s.stays, s.ends_with) = (Some("Trainer.exe".into()), 7));
        let out = t.launch(&p).unwrap();
        assert_eq!((out.exit_code, out.strongest_action), (Some(7), Some(Action::Log)), "the end of the game is the end of the run");
        let launches = t.plat.with(|s| s.launches.clone());
        let files = format!("{}\\files", t.app());
        assert_eq!(launches.iter().map(|l| l.exe.clone()).collect::<Vec<_>>(), [format!("{files}\\tools\\Trainer.exe"), format!("{files}\\bin\\Game.exe")]);
        assert_eq!((launches[0].cwd.as_str(), launches[0].args.len(), launches[0].hidden), (format!("{files}\\tools").as_str(), 0, false));
        assert_eq!((&launches[0].box_name, &launches[0].env), (&launches[1].box_name, &launches[1].env));
        assert!(t.plat.sys.with(|s| s.procs.values().all(|p| p.box_name.is_none())), "nothing is left in the box");
        let exit = t.alerts().into_iter().find(|r| matches!(r.body.event, BehaviorEvent::SandboxExited { .. })).unwrap();
        assert!(matches!(exit.body.event, BehaviorEvent::SandboxExited { code: Some(7), policy_stop: false, .. }), "{:?}", exit.body.event);
        // It is no unknown program, wherever Windows finds it.
        let allow = t.plat.with(|s| s.monitor_exec_allow.clone());
        for path in [launches[0].exe.clone(), winpath::box_copy_path(&t.box_root(), &launches[0].exe).unwrap()] {
            assert!(allow.iter().any(|(p, _)| winpath::eq(p, &path)), "{path}: {allow:#?}");
        }
    }

    /// Many games are started by a launcher that ends first.
    #[test]
    fn a_second_program_stays_while_anything_else_of_the_title_runs() {
        let t = setup_with(&["tools/Trainer.exe"]);
        let mut p = t.profile();
        p.app.beside = Some("tools/Trainer.exe".into());
        let sys = t.plat.sys.clone();
        let trainer_was_there = Arc::new(AtomicBool::new(false));
        let seen = trainer_was_there.clone();
        t.plat.set_game(move |g| {
            if !g.spec.exe.ends_with("Game.exe") {
                return;
            }
            sys.spawn(7700, Some(&g.spec.box_name), 1);
            sys.with(|s| s.images.insert(7700, "C:\\Games\\Real.exe".into()));
            let (sys, seen) = (sys.clone(), seen.clone());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(900));
                seen.store(sys.with(|s| s.procs.iter().any(|(pid, p)| *pid != 7700 && p.box_name.is_some())), Ordering::SeqCst);
                sys.exit(7700);
            });
        });
        t.plat.with(|s| s.stays = Some("Trainer.exe".into()));
        t.launch(&p).unwrap();
        assert!(trainer_was_there.load(Ordering::SeqCst), "the game that the launcher left running still had it");
        assert!(t.plat.sys.with(|s| s.procs.values().all(|p| p.box_name.is_none())));
    }

    #[test]
    fn a_second_program_in_the_box_is_looked_for_there() {
        let t = setup();
        let mut p = t.profile();
        p.app.beside = Some("C:\\Games\\G\\server.bat".into());
        let e = t.launch(&p).unwrap_err().to_string();
        assert!(e.contains("server.bat") && e.contains("zts programs demo --beside"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "nothing was started");

        let bat = t.box_copy("C:\\Games\\G\\server.bat");
        fs::create_dir_all(bat.parent().unwrap()).unwrap();
        fs::write(&bat, b"@echo off").unwrap();
        // A script runs in Windows' own cmd.exe.
        let sys = t.plat.sys.clone();
        t.plat.set_game(move |_| sys.with(|s| s.images.values_mut().filter(|i| i.ends_with(".bat")).for_each(|i| *i = "C:\\Windows\\System32\\cmd.exe".into())));
        t.plat.with(|s| s.stays = Some("server.bat".into()));
        t.launch(&p).unwrap();
        let first = t.plat.with(|s| s.launches[0].clone());
        assert_eq!((first.exe.as_str(), first.cwd), ("C:\\Games\\G\\server.bat", winpath::box_copy_path(&t.box_root(), "C:\\Games\\G").unwrap()));
        assert!(t.backend.plan(&LaunchRequest { profile: &p, store: &t.store, instance_id: "demo-x".into() }).unwrap().notes.iter().any(|n| n.contains("server.bat")));
    }

    #[test]
    fn a_chosen_program_that_left_the_box_refuses_the_launch() {
        let t = setup();
        let mut p = t.profile();
        p.app.program = Some("C:\\Program Files\\Game\\game.exe".into());
        let e = t.launch(&p).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("is not in this app's box") && e.to_string().contains("zts programs demo"), "{e}");
        assert!(t.plat.with(|s| s.launches.is_empty()), "nothing was started");
    }
}
