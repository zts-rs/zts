//! Narrow traits over the Windows platform, so freeze, kill, the
//! supervisor and the CLI state logic run against in-memory mocks on any OS.
//! The real implementations are in `sys` (Windows only).

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use crate::audit::AppliedConfig;
use crate::boxcfg::BoxConfig;

/// Whether a process named by (pid, creation time) is still running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Liveness {
    Alive,
    /// It has exited, or the pid now belongs to another process.
    Exited,
    /// The question could not be answered (e.g. access denied). Callers that
    /// protect something treat this like `Alive`.
    Indeterminate(String),
}

/// Processes are named by (pid, creation time) so a reused PID never matches.
pub trait ProcessCtl: Send + Sync {
    /// Is the process created at `created` still running? A process that has
    /// exited but is still open somewhere is `Exited`, and any failure to find
    /// out other than "no such process" is `Indeterminate`, never `Exited`.
    fn liveness(&self, pid: u32, created: u64) -> Liveness;
    /// Creation time (FILETIME) of a running process; `NotFound` if there is none.
    fn creation_time(&self, pid: u32) -> io::Result<u64>;
    /// The file of a running process (`C:\...\game.exe`).
    fn image_path(&self, pid: u32) -> io::Result<String>;
    /// Suspend every thread of the process (`NtSuspendProcess`), if it is still
    /// the process created at `created`.
    fn suspend(&self, pid: u32, created: u64) -> io::Result<()>;
    fn resume(&self, pid: u32, created: u64) -> io::Result<()>;
    /// Suspend count of every thread of the process.
    fn thread_suspend_counts(&self, pid: u32, created: u64) -> io::Result<Vec<u32>>;
}

/// The error of a Sandboxie helper process (`Start.exe /terminate`, SbieIni) that zts started and could not
/// confirm ended: it may still be running. Carried inside an `io::Error` so callers can tell it apart from a
/// helper that exited (with any code), which cannot act any more.
#[derive(Debug)]
pub struct HelperUnconfirmed(pub String);

impl std::fmt::Display for HelperUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HelperUnconfirmed {}

/// How long the `Start.exe /terminate` helper may run before zts ends it.
pub const TERMINATE_HELPER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long zts waits for a helper it ended to be gone before the helper counts as unconfirmed.
pub const HELPER_END_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The only box names [`SbieCtl::remove_box`] accepts: `zts_` and the 16 lowercase hex digits of a title id.
/// `Sandboxie.ini` belongs to the whole machine (`DefaultBox`, other tools' boxes, other users' and other
/// stores' `zts_*` boxes), so the name is checked where the delete happens, never matched by pattern.
pub fn check_removable_box(box_name: &str) -> io::Result<()> {
    let ok = box_name.strip_prefix("zts_").is_some_and(zts_core::store::is_title_id);
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, format!("refusing to delete the Sandboxie.ini section {box_name:?}: only zts_<16 hex digits> boxes are deleted")))
    }
}

/// An `io::Error` that says a helper could not be confirmed ended.
pub fn helper_unconfirmed(msg: impl Into<String>) -> io::Error {
    io::Error::other(HelperUnconfirmed(msg.into()))
}

/// Is `e` a [`helper_unconfirmed`] error?
pub fn is_helper_unconfirmed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<HelperUnconfirmed>())
}

/// Where a Sandboxie helper process (Start.exe terminate, SbieIni) is
/// written down, on disk and per title, so that a later `zts` process, a
/// standalone `zts kill` included, can tell that one may still be running.
/// The entry exists before the helper starts (a failed `begin` means the helper
/// is not started), gets the process's identity right after, and is removed
/// only once its exit is confirmed.
pub trait HelperLog: Send + Sync {
    fn begin(&self) -> io::Result<String>;
    fn spawned(&self, id: &str, pid: u32, created: u64) -> io::Result<()>;
    fn done(&self, id: &str) -> io::Result<()>;
}

/// A journal that records nothing: for a helper that cannot touch a box, and for tests.
pub struct NoHelperLog;

impl HelperLog for NoHelperLog {
    fn begin(&self) -> io::Result<String> {
        Ok(String::new())
    }
    fn spawned(&self, _: &str, _: u32, _: u64) -> io::Result<()> {
        Ok(())
    }
    fn done(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

/// Sandboxie: configuration and the box's process list.
pub trait SbieCtl: Send + Sync {
    /// Make the box section `cfg`, writing only the keys whose values differ from what the driver
    /// applies now ([`crate::boxcfg::plan_box_write`]; `same(key, written, read_back)` compares one value).
    fn write_box(&self, cfg: &BoxConfig, same: &dyn Fn(&str, &str, &str) -> bool, log: &dyn HelperLog) -> io::Result<()>;
    /// Make the driver load the new configuration.
    fn reload(&self) -> io::Result<()>;
    /// Delete the whole section of the zts box `box_name` from `Sandboxie.ini` (header included; a section
    /// that is not there is not an error), make the driver reload, and confirm that the section is gone.
    /// [`check_removable_box`] is applied first: nothing but a `zts_<16 hex>` name is ever deleted.
    fn remove_box(&self, box_name: &str, log: &dyn HelperLog) -> io::Result<()>;
    /// What the driver applies: the box section, `[GlobalSettings]` and every
    /// referenced template.
    fn read_applied(&self, box_name: &str) -> io::Result<AppliedConfig>;
    /// Every process the driver tracks in the box (processes cannot leave a box).
    fn box_processes(&self, box_name: &str) -> io::Result<Vec<u32>>;
    /// The box a process runs in (`SbieApi_QueryProcess`); `None` = not boxed.
    fn process_box(&self, pid: u32) -> io::Result<Option<String>>;
    /// Terminate every process of the box through Sandboxie's Start.exe helper.
    /// The helper is bounded (killed on its own timeout) and killed as soon as
    /// `cancel` is set, so no call outlives a caller that abandons it.
    fn terminate_box(&self, box_name: &str, cancel: &std::sync::atomic::AtomicBool, log: &dyn HelperLog) -> io::Result<()>;
    /// End one listed process of `box_name` directly (`TerminateProcess`): the fallback when `Start.exe /terminate`
    /// failed or left the box populated. The process is opened first and that handle is held while its box is
    /// asked (`SbieApi_QueryProcess`), so its id cannot be reused in between; only a running process that is in
    /// exactly this box is ended.
    fn end_box_process(&self, pid: u32, box_name: &str) -> io::Result<DirectEnd>;
}

/// What [`SbieCtl::end_box_process`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectEnd {
    /// `TerminateProcess` succeeded on the pinned process.
    Ended,
    /// The process had already exited (or no longer exists).
    Gone,
    /// Sandboxie places the process in another box, or in none (the name it gave): left alone.
    NotInBox(Option<String>),
}

/// The job object zts starts the box under (limits + kill-on-close).
pub trait JobCtl: Send + Sync {
    fn name(&self) -> &str;
    /// Undocumented `JobObjectFreezeInformation`; `Unsupported` when unusable.
    fn set_frozen(&self, frozen: bool) -> io::Result<()>;
    fn contains(&self, pid: u32) -> io::Result<bool>;
    fn terminate(&self) -> io::Result<()>;
    /// How many processes are in the job right now (`JobObjectBasicAccountingInformation`), in a box or not.
    /// 0 is the independent proof that nothing the job held is still running.
    fn active_processes(&self) -> io::Result<u32>;
}

// ---------------------------------------------------------------------------
// In-memory mocks.

#[derive(Debug, Clone)]
pub struct MockProc {
    pub created: u64,
    pub box_name: Option<String>,
    pub threads: Vec<u32>,
    pub in_job: bool,
    /// A process whose suspend "succeeds" but leaves a thread running
    /// (e.g. a thread created in between).
    pub leaky: bool,
}

/// Model the value spellings observed on read-back with Sandboxie-Plus 1.19.1.
/// Keep the mock independent of the audit's own translation.
pub fn driver_form(value: &str, sid: &str) -> String {
    let user = format!("\\REGISTRY\\USER\\{sid}\\");
    [
        ("C:\\", "\\Device\\HarddiskVolume3\\"),
        ("HKEY_LOCAL_MACHINE\\", "\\REGISTRY\\MACHINE\\"),
        ("HKEY_CURRENT_USER\\", user.as_str()),
        ("\\Device\\LanmanRedirector\\", "\\Device\\Mup\\"),
    ]
    .iter()
    .find_map(|(from, to)| value.strip_prefix(from).map(|rest| format!("{to}{rest}")))
    .unwrap_or_else(|| value.to_string())
}

/// Lets a test change what the driver "applies" on the Nth `read_applied` call (0-based).
#[derive(Clone, Default)]
pub struct ApplyHook(pub Option<Arc<dyn Fn(usize, AppliedConfig) -> AppliedConfig + Send + Sync>>);

impl std::fmt::Debug for ApplyHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "ApplyHook(set)" } else { "ApplyHook(none)" })
    }
}

#[derive(Debug, Default)]
pub struct MockState {
    /// Every configuration `write_box` was given, in order.
    pub written_log: Vec<BoxConfig>,
    /// The SbieIni calls each `write_box` would make, in order (one list per call).
    pub write_ops: Vec<Vec<crate::boxcfg::IniOp>>,
    /// `write_box` calls from this (0-based) index on fail (SbieIni cannot write).
    pub write_fail_from: Option<usize>,
    /// Every box `remove_box` deleted, in order.
    pub removed_boxes: Vec<String>,
    /// `remove_box` fails (SbieIni cannot delete the section, or it is still there afterwards).
    pub remove_box_fails: bool,
    /// What `read_applied` returns on its Nth call, if set.
    pub apply_hook: ApplyHook,
    /// How many times `read_applied` was called.
    pub reads: usize,
    pub procs: BTreeMap<u32, MockProc>,
    /// The files of the processes (none: Windows does not say).
    pub images: BTreeMap<u32, String>,
    pub next_created: u64,
    pub written: Option<BoxConfig>,
    pub reloads: usize,
    /// At each `write_box`: does a process that is in a job but in no box exist (the probe's `Start.exe`
    /// launcher)? Records WHEN the launcher was ended, not whether it was, in the end.
    pub launcher_alive_at_write: Vec<bool>,
    /// The value of `reloads` at each `read_applied` (a read after a reload sees the ini's changes).
    pub reloads_at_read: Vec<usize>,
    /// Overrides what `read_applied` returns (default: what was written).
    pub applied_override: Option<AppliedConfig>,
    /// Read values back the way the real driver spells them ([`driver_form`] for this user SID).
    pub driver_sid: Option<String>,
    /// Sandboxie's manager is running: see [`manager_defaults`].
    pub manager_running: bool,
    pub global: Vec<(String, String)>,
    /// `box_processes` calls left during which every boxed process spawns a child.
    pub fork_rounds: usize,
    pub job_freeze_supported: bool,
    pub job_frozen: bool,
    pub terminated_boxes: Vec<String>,
    pub fail_box_query: bool,
    /// Pids whose resume fails (not NotFound).
    pub fail_resume: std::collections::BTreeSet<u32>,
    /// Thawing the job fails.
    pub fail_thaw: bool,
    /// The next N kills fail: the job and the box keep their processes. A `terminate_box` this refuses also
    /// refuses every direct end ([`SbieCtl::end_box_process`]) until a later `terminate_box` succeeds.
    pub fail_kill: usize,
    /// Set by a `terminate_box` that `fail_kill` refused; see there.
    pub kill_refused: bool,
    /// Every pid [`SbieCtl::end_box_process`] ended, in order.
    pub ended_directly: Vec<u32>,
    /// Extra pids `box_processes` lists for a box although they are not in it (an id reused after the listing).
    pub listed_in_box: Vec<(String, u32)>,
    /// `process_box` fails for these pids.
    pub process_box_fails: std::collections::BTreeSet<u32>,
    /// Every process keeps one thread running after its suspend (see [`MockProc::leaky`]).
    pub all_leaky: bool,
    /// `TerminateJobObject` fails and the job keeps its processes (the box is unaffected).
    pub job_terminate_fails: bool,
    /// Asking the job how many processes it has fails.
    pub job_query_fails: bool,
    /// On the next job query, every job-only process (in the job, in no box: the probe's `Start.exe`)
    /// first starts a process in this box that is NOT in the job, then exits: a hand-off that happens
    /// while the kill is deciding.
    pub job_query_hands_off: Option<String>,
    /// The next N `terminate_box` calls block (like an in-flight terminate
    /// helper) until cancelled, then fail.
    pub terminate_blocks: usize,
    /// `terminate_box` calls running right now.
    pub terminate_in_flight: usize,
    /// A cancelled `terminate_box` leaves its helper process (pid 5555, created
    /// 9) running and unconfirmed.
    pub helper_survives: bool,
    /// `write_box` (SbieIni) fails and leaves its helper (pid 5556, created 11) running.
    pub sbieini_survives: bool,
    /// Every `terminate_box` leaves its helper (pid 5555, created 9) running,
    /// unconfirmed, and returns an error without ending the box.
    pub terminate_leaves_helper: bool,
    /// Every `terminate_box` helper exits with a failure code, confirmed gone, and does not end the box.
    pub terminate_exits_nonzero: bool,
    /// Liveness queries for these pids fail (as access denied would).
    pub liveness_fails: Vec<u32>,
    #[cfg(test)]
    pub before_liveness: Option<(u32, std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
}

/// One mock "machine" implementing every control trait.
#[derive(Debug, Clone, Default)]
pub struct MockSystem {
    pub state: Arc<Mutex<MockState>>,
}

fn nf() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no such process")
}

impl MockSystem {
    pub fn new() -> Self {
        let s = MockSystem::default();
        s.state.lock().unwrap().next_created = 1000;
        s
    }

    /// Start a process; returns its pid.
    pub fn spawn(&self, pid: u32, box_name: Option<&str>, threads: usize) -> u32 {
        let mut st = self.state.lock().unwrap();
        st.next_created += 1;
        let created = st.next_created;
        st.procs.insert(pid, MockProc { created, box_name: box_name.map(str::to_string), threads: vec![0; threads], in_job: box_name.is_some(), leaky: false });
        pid
    }

    pub fn exit(&self, pid: u32) {
        self.state.lock().unwrap().procs.remove(&pid);
    }

    pub fn proc(&self, pid: u32) -> Option<MockProc> {
        self.state.lock().unwrap().procs.get(&pid).cloned()
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }
}

impl ProcessCtl for MockSystem {
    fn liveness(&self, pid: u32, created: u64) -> Liveness {
        #[cfg(test)]
        if let Some((_, reached, resume)) = self.with(|s| {
            s.before_liveness.take_if(|(watched, _, _)| *watched == pid)
        }) {
            reached.send(()).unwrap();
            resume.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        }
        if self.with(|s| s.liveness_fails.contains(&pid)) {
            return Liveness::Indeterminate(format!("OpenProcess {pid}: access denied"));
        }
        match self.proc(pid) {
            Some(p) if p.created == created => Liveness::Alive,
            _ => Liveness::Exited,
        }
    }
    fn creation_time(&self, pid: u32) -> io::Result<u64> {
        self.proc(pid).map(|p| p.created).ok_or_else(nf)
    }
    fn image_path(&self, pid: u32) -> io::Result<String> {
        self.with(|s| s.images.get(&pid).cloned()).ok_or_else(nf)
    }
    fn suspend(&self, pid: u32, created: u64) -> io::Result<()> {
        let mut st = self.state.lock().unwrap();
        let all_leaky = st.all_leaky;
        let p = st.procs.get_mut(&pid).filter(|p| p.created == created).ok_or_else(nf)?;
        let leaky = p.leaky || all_leaky;
        for (i, t) in p.threads.iter_mut().enumerate() {
            if !(leaky && i == 0) {
                *t += 1;
            }
        }
        Ok(())
    }
    fn resume(&self, pid: u32, created: u64) -> io::Result<()> {
        let mut st = self.state.lock().unwrap();
        if st.fail_resume.contains(&pid) {
            return Err(io::Error::other("NtResumeProcess failed"));
        }
        let p = st.procs.get_mut(&pid).filter(|p| p.created == created).ok_or_else(nf)?;
        for t in p.threads.iter_mut() {
            *t = t.saturating_sub(1);
        }
        Ok(())
    }
    fn thread_suspend_counts(&self, pid: u32, created: u64) -> io::Result<Vec<u32>> {
        self.proc(pid).filter(|p| p.created == created).map(|p| p.threads).ok_or_else(nf)
    }
}

/// What Sandboxie's manager does to a box section it takes for new: unless `ConfigLevel` is at least 10 it appends
/// its default templates (SandMan's `CSandBox` constructor; SbieCtrl's `SetDefaultSettings` has the same threshold).
fn manager_defaults(box_section: &mut Vec<(String, String)>) {
    let level = box_section.iter().find(|(k, _)| k.eq_ignore_ascii_case("ConfigLevel")).and_then(|(_, v)| v.parse::<u32>().ok()).unwrap_or(0);
    if level < 10 {
        for t in ["AutoRecoverIgnore", "LingerPrograms", "BlockPorts", "qWave", "FileCopy", "SkipHook"] {
            box_section.push(("Template".into(), t.into()));
        }
    }
}

impl SbieCtl for MockSystem {
    fn write_box(&self, cfg: &BoxConfig, same: &dyn Fn(&str, &str, &str) -> bool, log: &dyn HelperLog) -> io::Result<()> {
        let id = log.begin().map_err(|e| io::Error::other(format!("cannot record the helper before starting it: {e}")))?;
        if self.with(|s| s.sbieini_survives) {
            self.with(|s| s.procs.insert(5556, MockProc { created: 11, box_name: None, threads: vec![0], in_job: false, leaky: false }));
            log.spawned(&id, 5556, 11)?;
            return Err(helper_unconfirmed("SbieIni did not finish and could not be confirmed ended"));
        }
        log.spawned(&id, 4001, 1)?;
        self.with(|s| {
            let alive = s.procs.values().any(|p| p.in_job && p.box_name.is_none());
            s.launcher_alive_at_write.push(alive);
        });
        let failed = self.with(|s| s.write_fail_from.is_some_and(|n| s.written_log.len() >= n));
        if failed {
            let _ = log.done(&id);
            return Err(io::Error::other("SbieIni could not write the box section"));
        }
        self.with(|s| {
            // What the driver applies now, as `read_applied` would show the box section (without its hooks).
            let mut old: Vec<(String, String)> = match &s.written {
                Some(w) if w.name == cfg.name => w.settings.iter().map(|(k, x)| (k.clone(), s.driver_sid.as_ref().map_or_else(|| x.clone(), |sid| driver_form(x, sid)))).collect(),
                _ => Vec::new(),
            };
            if s.manager_running && !old.is_empty() {
                manager_defaults(&mut old);
            }
            s.write_ops.push(crate::boxcfg::plan_box_write(&old, cfg, same));
            s.written = Some(cfg.clone());
            s.written_log.push(cfg.clone());
        });
        let _ = log.done(&id);
        Ok(())
    }
    fn reload(&self) -> io::Result<()> {
        self.with(|s| s.reloads += 1);
        Ok(())
    }
    fn remove_box(&self, box_name: &str, log: &dyn HelperLog) -> io::Result<()> {
        check_removable_box(box_name)?;
        let id = log.begin().map_err(|e| io::Error::other(format!("cannot record the helper before starting it: {e}")))?;
        log.spawned(&id, 4002, 1)?;
        if self.with(|s| s.remove_box_fails) {
            let _ = log.done(&id);
            return Err(io::Error::other(format!("SbieIni could not delete the [{box_name}] section of Sandboxie.ini")));
        }
        self.with(|s| {
            s.removed_boxes.push(box_name.to_string());
            if s.written.as_ref().is_some_and(|w| w.name == box_name) {
                s.written = None;
            }
            s.reloads += 1;
        });
        let _ = log.done(&id);
        Ok(())
    }
    fn read_applied(&self, box_name: &str) -> io::Result<AppliedConfig> {
        self.with(|s| {
            let n = s.reads;
            s.reads += 1;
            let r = s.reloads;
            s.reloads_at_read.push(r);
            let mut base = if let Some(a) = &s.applied_override {
                a.clone()
            } else {
                let w = s.written.as_ref().filter(|w| w.name == box_name).ok_or_else(nf)?;
                let spell = |v: &[(String, String)]| -> Vec<(String, String)> { v.iter().map(|(k, x)| (k.clone(), s.driver_sid.as_ref().map_or_else(|| x.clone(), |sid| driver_form(x, sid)))).collect() };
                AppliedConfig { box_section: spell(&w.settings), global: spell(&s.global), templates: vec![] }
            };
            if s.manager_running {
                manager_defaults(&mut base.box_section);
            }
            Ok(match &s.apply_hook.0 {
                Some(h) => h(n, base),
                None => base,
            })
        })
    }
    fn box_processes(&self, box_name: &str) -> io::Result<Vec<u32>> {
        let mut st = self.state.lock().unwrap();
        if st.fail_box_query {
            return Err(io::Error::other("SbieApi_EnumProcessEx failed"));
        }
        if st.fork_rounds > 0 {
            st.fork_rounds -= 1;
            let parents: Vec<u32> = st.procs.iter().filter(|(_, p)| p.box_name.as_deref() == Some(box_name)).map(|(k, _)| *k).collect();
            for parent in parents {
                let pid = parent + 10_000;
                if !st.procs.contains_key(&pid) {
                    st.next_created += 1;
                    let created = st.next_created;
                    st.procs.insert(pid, MockProc { created, box_name: Some(box_name.into()), threads: vec![0], in_job: true, leaky: false });
                }
            }
        }
        let mut pids: Vec<u32> = st.procs.iter().filter(|(_, p)| p.box_name.as_deref() == Some(box_name)).map(|(k, _)| *k).collect();
        pids.extend(st.listed_in_box.iter().filter(|(b, p)| b == box_name && st.procs.contains_key(p)).map(|(_, p)| *p));
        Ok(pids)
    }
    fn process_box(&self, pid: u32) -> io::Result<Option<String>> {
        if self.with(|s| s.process_box_fails.contains(&pid)) {
            return Err(io::Error::other(format!("SbieApi_QueryProcess {pid}: status 0xc0000022")));
        }
        Ok(self.proc(pid).and_then(|p| p.box_name))
    }
    fn end_box_process(&self, pid: u32, box_name: &str) -> io::Result<DirectEnd> {
        if self.proc(pid).is_none() {
            return Ok(DirectEnd::Gone);
        }
        match self.process_box(pid)? {
            Some(b) if b.eq_ignore_ascii_case(box_name) => {}
            other => return Ok(DirectEnd::NotInBox(other)),
        }
        self.with(|s| {
            if s.fail_kill > 0 || s.kill_refused {
                return Err(io::Error::other(format!("TerminateProcess {pid}: access denied")));
            }
            s.procs.remove(&pid);
            s.ended_directly.push(pid);
            Ok(DirectEnd::Ended)
        })
    }
    fn terminate_box(&self, box_name: &str, cancel: &std::sync::atomic::AtomicBool, log: &dyn HelperLog) -> io::Result<()> {
        let jid = log.begin().map_err(|e| io::Error::other(format!("cannot record the helper before starting it: {e}")))?;
        if self.with(|s| s.terminate_leaves_helper) {
            self.with(|s| s.procs.insert(5555, MockProc { created: 9, box_name: None, threads: vec![0], in_job: false, leaky: false }));
            log.spawned(&jid, 5555, 9)?;
            return Err(helper_unconfirmed("the terminate helper could not be confirmed ended"));
        }
        if self.with(|s| s.terminate_exits_nonzero) {
            log.spawned(&jid, 4003, 1)?;
            let _ = log.done(&jid);
            return Err(io::Error::other("Start.exe /terminate exited with 2"));
        }
        let blocks = self.with(|s| {
            s.terminate_in_flight += 1;
            let b = s.terminate_blocks > 0;
            s.terminate_blocks = s.terminate_blocks.saturating_sub(1);
            b
        });
        if blocks {
            let start = std::time::Instant::now();
            while !cancel.load(std::sync::atomic::Ordering::SeqCst) && start.elapsed() < std::time::Duration::from_secs(5) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            self.with(|s| {
                s.terminate_in_flight -= 1;
                if s.helper_survives {
                    s.procs.insert(5555, MockProc { created: 9, box_name: None, threads: vec![0], in_job: false, leaky: false });
                }
            });
            if self.with(|s| s.helper_survives) {
                log.spawned(&jid, 5555, 9)?;
                return Err(helper_unconfirmed("the terminate helper was cancelled and could not be confirmed ended"));
            }
            log.spawned(&jid, 4002, 1)?;
            let _ = log.done(&jid);
            return Err(io::Error::other("the terminate helper was cancelled"));
        }
        self.with(|s| s.terminate_in_flight -= 1);
        log.spawned(&jid, 4002, 1)?;
        let _ = log.done(&jid);
        self.with(|s| {
            if s.fail_kill > 0 {
                s.fail_kill -= 1;
                s.kill_refused = true;
                return Err(io::Error::other("SbieDll_KillAll failed"));
            }
            s.kill_refused = false;
            s.procs.retain(|_, p| p.box_name.as_deref() != Some(box_name));
            s.terminated_boxes.push(box_name.to_string());
            Ok(())
        })
    }
}

/// Mock job named `zts_<tid>_<n>`, backed by a [`MockSystem`].
#[derive(Debug, Clone)]
pub struct MockJob {
    pub name: String,
    pub sys: MockSystem,
}

impl JobCtl for MockJob {
    fn name(&self) -> &str {
        &self.name
    }
    fn set_frozen(&self, frozen: bool) -> io::Result<()> {
        self.sys.with(|s| {
            if !s.job_freeze_supported {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "JobObjectFreezeInformation not available"));
            }
            if !frozen && s.fail_thaw {
                return Err(io::Error::other("thaw failed"));
            }
            s.job_frozen = frozen;
            Ok(())
        })
    }
    fn contains(&self, pid: u32) -> io::Result<bool> {
        Ok(self.sys.proc(pid).map(|p| p.in_job).unwrap_or(false))
    }
    fn terminate(&self) -> io::Result<()> {
        self.sys.with(|s| {
            if s.fail_kill > 0 || s.job_terminate_fails {
                return Err(io::Error::other("TerminateJobObject failed"));
            }
            s.procs.retain(|_, p| !p.in_job);
            Ok(())
        })
    }
    fn active_processes(&self) -> io::Result<u32> {
        self.sys.with(|s| {
            if s.job_query_fails {
                return Err(io::Error::other("QueryInformationJobObject failed"));
            }
            if let Some(b) = s.job_query_hands_off.take() {
                let launchers: Vec<u32> = s.procs.iter().filter(|(_, p)| p.in_job && p.box_name.is_none()).map(|(k, _)| *k).collect();
                for pid in launchers {
                    s.procs.remove(&pid);
                    s.next_created += 1;
                    let created = s.next_created;
                    s.procs.insert(pid + 20_000, MockProc { created, box_name: Some(b.clone()), threads: vec![0], in_job: false, leaky: false });
                }
            }
            Ok(s.procs.values().filter(|p| p.in_job).count() as u32)
        })
    }
}
