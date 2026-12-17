//! Freeze, resume and kill.
//!
//! Only the supervisor freezes, and it keeps the set of processes it
//! suspended, so repeated freezes don't stack and resume touches exactly the
//! processes zts suspended. Anything that can't be verified escalates to kill.

use std::time::{Duration, Instant};

use crate::ctl::{DirectEnd, JobCtl, ProcessCtl, SbieCtl};

/// How long a box may stay populated after `Start.exe /terminate` succeeded before its processes are ended
/// directly (capped at half the kill's timeout).
pub const DIRECT_END_AFTER: Duration = Duration::from_secs(1);
/// How often the direct ends are repeated while the box stays populated.
pub const DIRECT_END_EVERY: Duration = Duration::from_millis(250);

pub const DEFAULT_MAX_ROUNDS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreezeOutcome {
    /// Every process in the box is verified frozen.
    Frozen { method: &'static str, processes: usize },
    /// Freezing could not be completed or verified: the caller must kill.
    MustKill(String),
}

#[derive(Debug)]
pub struct Freezer {
    box_name: String,
    max_rounds: usize,
    /// (pid, creation time) of every process zts suspended.
    suspended: Vec<(u32, u64)>,
    job_frozen: bool,
    /// When the latest successful freeze finished; `None` while nothing is frozen.
    frozen_at: Option<Instant>,
}

impl Freezer {
    pub fn new(box_name: impl Into<String>) -> Self {
        Freezer { box_name: box_name.into(), max_rounds: DEFAULT_MAX_ROUNDS, suspended: Vec::new(), job_frozen: false, frozen_at: None }
    }

    /// When the title was last frozen, if it is frozen now.
    pub fn frozen_at(&self) -> Option<Instant> {
        self.frozen_at
    }

    pub fn with_max_rounds(mut self, n: usize) -> Self {
        self.max_rounds = n.max(1);
        self
    }

    pub fn box_name(&self) -> &str {
        &self.box_name
    }

    pub fn is_frozen(&self) -> bool {
        self.job_frozen || !self.suspended.is_empty()
    }

    pub fn suspended(&self) -> &[(u32, u64)] {
        &self.suspended
    }

    pub fn freeze(&mut self, sbie: &dyn SbieCtl, procs: &dyn ProcessCtl, job: Option<&dyn JobCtl>) -> FreezeOutcome {
        use FreezeOutcome::MustKill;
        // 1. The job freeze, if it works (it only covers processes in the job).
        if let (Some(j), false) = (job, self.job_frozen) {
            self.job_frozen = j.set_frozen(true).is_ok();
        }
        let in_frozen_job = |pid: u32| self.job_frozen && job.map(|j| j.contains(pid).unwrap_or(false)).unwrap_or(false);

        // 2. Suspend every boxed process not yet suspended, until a round finds none.
        let mut stable = false;
        for _ in 0..self.max_rounds {
            let pids = match sbie.box_processes(&self.box_name) {
                Ok(p) => p,
                Err(e) => return MustKill(format!("cannot list the box's processes: {e}")),
            };
            let mut new = 0;
            for pid in pids {
                if in_frozen_job(pid) {
                    continue;
                }
                let created = match procs.creation_time(pid) {
                    Ok(c) => c,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue, // already gone
                    Err(e) => return MustKill(format!("cannot open process {pid}: {e}")),
                };
                if self.suspended.contains(&(pid, created)) {
                    continue;
                }
                match procs.suspend(pid, created) {
                    Ok(()) => {
                        self.suspended.push((pid, created));
                        new += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return MustKill(format!("cannot suspend process {pid}: {e}")),
                }
            }
            if new == 0 {
                stable = true;
                break;
            }
        }
        if !stable {
            return MustKill(format!("processes kept appearing in the box after {} rounds of suspending", self.max_rounds));
        }

        // 3. Verify: every thread of every boxed process has a suspend count above 0.
        let pids = match sbie.box_processes(&self.box_name) {
            Ok(p) => p,
            Err(e) => return MustKill(format!("cannot list the box's processes to verify the freeze: {e}")),
        };
        for &pid in &pids {
            if in_frozen_job(pid) {
                continue;
            }
            let created = match procs.creation_time(pid) {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return MustKill(format!("cannot open process {pid} to verify: {e}")),
            };
            if !self.suspended.contains(&(pid, created)) {
                return MustKill(format!("process {pid} appeared after the last round"));
            }
            match procs.thread_suspend_counts(pid, created) {
                Ok(counts) if counts.iter().all(|&c| c > 0) => {}
                Ok(_) => return MustKill(format!("process {pid} still has a thread with suspend count 0")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return MustKill(format!("cannot read thread suspend counts of {pid}: {e}")),
            }
        }
        let method = match (self.job_frozen, self.suspended.is_empty()) {
            (true, true) => "job",
            (true, false) => "job+suspend",
            (false, _) => "suspend",
        };
        self.frozen_at = Some(Instant::now());
        FreezeOutcome::Frozen { method, processes: pids.len() }
    }

    /// Resume exactly the processes zts suspended (and the job, if frozen).
    /// Returns how many processes were resumed. Whatever could not be
    /// resumed stays recorded (still frozen), so a later resume retries it.
    pub fn resume(&mut self, procs: &dyn ProcessCtl, job: Option<&dyn JobCtl>) -> Result<usize, String> {
        let mut n = 0;
        let mut errs = Vec::new();
        self.suspended.retain(|&(pid, created)| match procs.resume(pid, created) {
            Ok(()) => {
                n += 1;
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false, // exited, or the PID was reused
            Err(e) => {
                errs.push(format!("process {pid}: {e}"));
                true
            }
        });
        if self.job_frozen {
            match job {
                Some(j) => match j.set_frozen(false) {
                    Ok(()) => self.job_frozen = false,
                    Err(e) => errs.push(format!("job {}: {e}", j.name())),
                },
                None => errs.push("the job is frozen but its handle is not available to thaw it".into()),
            }
        }
        if !self.is_frozen() {
            self.frozen_at = None;
        }
        if errs.is_empty() {
            Ok(n)
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Kill without the supervisor: terminate the job, terminate the box, then
/// wait until the box has no processes (the Windows "populated 0").
pub fn kill_box(sbie: &dyn SbieCtl, job: Option<&dyn JobCtl>, box_name: &str, timeout: Duration, log: &dyn crate::ctl::HelperLog) -> Result<(), String> {
    kill_box_until(sbie, job, box_name, timeout, &std::sync::atomic::AtomicBool::new(false), log)
}

/// [`kill_box`] that gives up as soon as `cancel` is set (the terminate
/// helper is killed too), so a worker running it can be joined promptly.
pub fn kill_box_until(sbie: &dyn SbieCtl, job: Option<&dyn JobCtl>, box_name: &str, timeout: Duration, cancel: &std::sync::atomic::AtomicBool, log: &dyn crate::ctl::HelperLog) -> Result<(), String> {
    let mut notes = Vec::new();
    // A job that could not be ended may still hold processes that are in NO box (the probe's `Start.exe`
    // launcher lives in the job only), so an empty box proves nothing about it: unless the job itself says
    // it is empty, the kill has failed.
    let mut job_not_ended: Option<&dyn JobCtl> = None;
    if let Some(j) = job {
        if let Err(e) = j.terminate() {
            notes.push(format!("TerminateJobObject: {e}"));
            job_not_ended = Some(j);
        }
    }
    // A terminate helper that exited (with any code) cannot act any more, and an empty box then is an empty
    // box. One that could NOT be confirmed ended may still run and kill whatever starts in this box next (the
    // title): the box is not free to reuse however empty it looks, so this is a failure either way.
    let mut helper_may_run = false;
    let helper_failed = match sbie.terminate_box(box_name, cancel, log) {
        Ok(()) => false,
        Err(e) => {
            helper_may_run = crate::ctl::is_helper_unconfirmed(&e);
            notes.push(format!("terminating the box: {e}"));
            true
        }
    };
    // The title is never in zts's job, so only the box kill reaches it. When the helper failed, or the box is
    // still populated a while after it succeeded, every listed process is ended directly, each only once
    // Sandboxie confirms, on a pinned handle, that it is in this box. The latest answer per pid is kept for the
    // error.
    let direct_after = if helper_failed { Duration::ZERO } else { DIRECT_END_AFTER.min(timeout / 2) };
    let mut direct: std::collections::BTreeMap<u32, String> = std::collections::BTreeMap::new();
    let mut last_direct: Option<Instant> = None;
    let with_direct = |notes: &mut Vec<String>, direct: &std::collections::BTreeMap<u32, String>| {
        notes.extend(direct.iter().map(|(pid, why)| format!("process {pid}: {why}")));
    };
    let start = Instant::now();
    loop {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            notes.push("cancelled".into());
            return Err(notes.join("; "));
        }
        let listed = sbie.box_processes(box_name);
        if let Ok(p) = &listed {
            if !p.is_empty() && start.elapsed() >= direct_after && last_direct.is_none_or(|t| t.elapsed() >= DIRECT_END_EVERY) {
                last_direct = Some(Instant::now());
                for &pid in p {
                    match sbie.end_box_process(pid, box_name) {
                        Ok(DirectEnd::Ended | DirectEnd::Gone) => {
                            direct.remove(&pid);
                        }
                        Ok(DirectEnd::NotInBox(other)) => {
                            let place = other.map_or_else(|| "in no box".to_string(), |b| format!("in box {b}"));
                            direct.insert(pid, format!("listed in the box, but Sandboxie places it {place}: not in this box, left alone"));
                        }
                        Err(e) => {
                            direct.insert(pid, format!("not ended directly: {e}"));
                        }
                    }
                }
            }
        }
        match listed {
            Ok(p) if p.is_empty() && helper_may_run => {
                notes.push("the box is empty, but the terminate helper may still be running".into());
                return Err(notes.join("; "));
            }
            Ok(p) if p.is_empty() => {
                let Some(j) = job_not_ended else { return Ok(()) };
                // Order matters: the job first, the box after. A job-only process (the launcher) can hand a process
                // to the box, one that is outside the job, and exit between a box listing and the job's answer; the
                // listing before proves nothing then. Once the job has 0 processes nothing in it can start anything,
                // so a box listing taken AFTER that answer is the one that counts.
                return match j.active_processes() {
                    Ok(0) => match sbie.box_processes(box_name) {
                        Ok(p) if p.is_empty() => Ok(()),
                        Ok(p) => {
                            notes.push(format!("the job is empty now, but {} process(es) appeared in the box while it was being checked", p.len()));
                            Err(notes.join("; "))
                        }
                        Err(e) => {
                            notes.push(format!("the job is empty, but the box cannot be listed again to confirm it is still empty: {e}"));
                            Err(notes.join("; "))
                        }
                    },
                    Ok(n) => {
                        notes.push(format!("the box is empty, but the job still has {n} process(es)"));
                        Err(notes.join("; "))
                    }
                    Err(e) => {
                        notes.push(format!("the box is empty, but the job cannot be confirmed empty: {e}"));
                        Err(notes.join("; "))
                    }
                };
            }
            Ok(p) if start.elapsed() >= timeout => {
                notes.push(format!("{} process(es) still in the box after {timeout:?}", p.len()));
                with_direct(&mut notes, &direct);
                return Err(notes.join("; "));
            }
            Err(e) if start.elapsed() >= timeout => {
                notes.push(format!("cannot list the box: {e}"));
                with_direct(&mut notes, &direct);
                return Err(notes.join("; "));
            }
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::{MockJob, MockProc, MockSystem};

    const BOX: &str = "zts_0123456789abcdef";

    fn sys() -> (MockSystem, MockJob) {
        let s = MockSystem::new();
        s.spawn(100, Some(BOX), 3);
        s.spawn(101, Some(BOX), 1);
        s.spawn(200, None, 2); // a host process, never touched
        let j = MockJob { name: "zts_0123456789abcdef_1".into(), sys: s.clone() };
        (s, j)
    }

    fn log() -> crate::ctl::NoHelperLog {
        crate::ctl::NoHelperLog
    }

    #[test]
    fn a_terminate_helper_that_may_still_run_fails_the_kill_even_when_the_box_looks_empty() {
        // The job kill empties the box, but the `Start.exe /terminate` helper could not be confirmed ended: it may
        // still run and would kill whatever starts in this box next (the title). The box is not free to reuse.
        let (s, j) = sys();
        s.with(|st| st.terminate_leaves_helper = true);
        let e = kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log()).unwrap_err();
        assert!(e.contains("could not be confirmed ended"), "{e}");
        assert!(s.box_processes(BOX).unwrap().is_empty(), "the box itself is empty");
        // Cancelled and abandoned the same way: also unconfirmed.
        let (s, j) = sys();
        s.with(|st| {
            st.terminate_blocks = 1;
            st.helper_survives = true;
        });
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let e = kill_box_until(&s, Some(&j), BOX, Duration::from_millis(200), &cancel, &log()).unwrap_err();
        assert!(e.contains("could not be confirmed ended"), "{e}");
    }

    #[test]
    fn a_terminate_helper_that_is_confirmed_gone_does_not_fail_a_kill_that_emptied_the_box() {
        // `Start.exe /terminate` exiting with a failure code (what it does on a box that is already empty is
        // not known on real Windows) is a helper that has exited: nothing can still act on the box.
        let (s, j) = sys();
        s.with(|st| st.terminate_exits_nonzero = true);
        kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log()).unwrap();
    }

    #[test]
    fn an_empty_box_does_not_hide_a_job_that_could_not_be_ended() {
        // The job holds a process that is in no box (the probe's `Start.exe` launcher). `TerminateJobObject`
        // failed, and ending the box empties the box: the launcher may still be running and start the probe again.
        let launcher = MockProc { created: 7, box_name: None, threads: vec![0], in_job: true, leaky: false };
        let (s, j) = sys();
        s.with(|st| {
            st.job_terminate_fails = true;
            st.procs.insert(300, launcher.clone());
        });
        let e = kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log()).unwrap_err();
        assert!(e.contains("TerminateJobObject") && e.contains("still has 1 process"), "{e}");
        assert!(s.box_processes(BOX).unwrap().is_empty(), "the box itself is empty");
        // The same failure with the job independently confirmed empty is no obstacle.
        let (s, j) = sys();
        s.with(|st| st.job_terminate_fails = true);
        kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log()).unwrap();
        // A job that cannot be asked cannot be confirmed empty either.
        let (s, j) = sys();
        s.with(|st| {
            st.job_terminate_fails = true;
            st.job_query_fails = true;
        });
        let e = kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log()).unwrap_err();
        assert!(e.contains("TerminateJobObject") && e.contains("cannot be confirmed empty"), "{e}");
        // A job that was ended needs no such question (a failing query changes nothing).
        let (s, j) = sys();
        s.with(|st| st.job_query_fails = true);
        kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log()).unwrap();
        // No job handle at all: only the box is judged, as before.
        let (s, _) = sys();
        kill_box(&s, None, BOX, Duration::from_millis(200), &log()).unwrap();
    }

    /// The title is never in zts's job (it is a child of the `Start.exe` that SbieSvc starts), so only the box
    /// kill reaches it: boxed processes outside the job, plus one host process.
    fn title_outside_the_job() -> (MockSystem, MockJob) {
        let s = MockSystem::new();
        for pid in [100, 101] {
            s.spawn(pid, Some(BOX), 1);
            s.with(|st| st.procs.get_mut(&pid).unwrap().in_job = false);
        }
        s.spawn(200, None, 2);
        let j = MockJob { name: "zts_0123456789abcdef_1".into(), sys: s.clone() };
        (s, j)
    }

    #[test]
    fn a_box_the_terminate_helper_left_populated_is_ended_process_by_process() {
        // `Start.exe /terminate` exited with a failure code and ended nothing; the title is outside the job.
        // Each listed process is then ended directly, and the kill succeeds once the box is empty.
        let (s, j) = title_outside_the_job();
        s.with(|st| st.terminate_exits_nonzero = true);
        kill_box(&s, Some(&j), BOX, Duration::from_millis(400), &log()).unwrap();
        assert!(s.box_processes(BOX).unwrap().is_empty());
        assert_eq!(s.with(|st| st.ended_directly.clone()), vec![100, 101]);
        assert!(s.proc(200).is_some(), "a host process is never touched");
        // Without a job handle (a standalone `zts kill`) the same.
        let (s, _) = title_outside_the_job();
        s.with(|st| st.terminate_exits_nonzero = true);
        kill_box(&s, None, BOX, Duration::from_millis(400), &log()).unwrap();
        assert_eq!(s.with(|st| st.ended_directly.clone()), vec![100, 101]);
    }

    #[test]
    fn the_direct_fallback_ends_only_processes_sandboxie_places_in_this_box() {
        // The box listing names 300, but Sandboxie says 300 is in no box (its id was reused by a host process
        // between the listing and the look), and the box of 101 cannot be asked. Neither is ended; 100 is. The
        // box is not confirmed empty, so the kill fails and says why.
        let (s, j) = title_outside_the_job();
        s.spawn(300, None, 1);
        s.with(|st| {
            st.terminate_exits_nonzero = true;
            st.listed_in_box.push((BOX.into(), 300));
            st.process_box_fails.insert(101);
        });
        let e = kill_box(&s, Some(&j), BOX, Duration::from_millis(400), &log()).unwrap_err();
        assert_eq!(s.with(|st| st.ended_directly.clone()), vec![100]);
        assert!(s.proc(300).is_some(), "a process outside the box is never ended");
        assert!(s.proc(101).is_some(), "a process whose box is unknown is never ended");
        assert!(e.contains("process 300") && e.contains("not in this box"), "{e}");
        assert!(e.contains("process 101") && e.contains("SbieApi_QueryProcess"), "{e}");
        assert!(e.contains("still in the box"), "{e}");
    }

    #[test]
    fn a_failed_direct_end_is_named_in_the_kill_error() {
        // A box whose kill is refused everywhere (`fail_kill`: the helper and every `TerminateProcess`).
        let (s, j) = title_outside_the_job();
        s.with(|st| st.fail_kill = usize::MAX);
        let e = kill_box(&s, Some(&j), BOX, Duration::from_millis(400), &log()).unwrap_err();
        assert!(e.contains("TerminateProcess"), "{e}");
        assert_eq!(s.box_processes(BOX).unwrap(), vec![100, 101]);
        assert!(s.with(|st| st.ended_directly.is_empty()));
    }

    #[test]
    fn a_process_the_launcher_hands_to_the_box_while_the_job_is_asked_is_seen() {
        // `TerminateJobObject` failed; the box is empty; then, before the job says 0, the job-only launcher starts
        // a boxed process outside the job and exits. The job is empty, the box is not: no success. Only a box
        // listing taken AFTER the job was confirmed empty may let the kill succeed.
        let launcher = MockProc { created: 7, box_name: None, threads: vec![0], in_job: true, leaky: false };
        let (s, j) = sys();
        s.with(|st| {
            st.job_terminate_fails = true;
            st.procs.insert(300, launcher);
            st.job_query_hands_off = Some(BOX.to_string());
        });
        let r = kill_box(&s, Some(&j), BOX, Duration::from_millis(200), &log());
        let left = s.box_processes(BOX).unwrap();
        assert!(!left.is_empty(), "the hand-off put a process in the box");
        let e = r.expect_err("a kill that leaves a process in the box must not succeed");
        assert!(e.contains("TerminateJobObject") && e.contains("appeared in the box"), "{e}");
    }

    #[test]
    fn repeated_freezes_do_not_stack_and_resume_restores() {
        let (s, j) = sys();
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { method: "suspend", processes: 2 }));
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { .. }));
        assert_eq!(s.proc(100).unwrap().threads, vec![1, 1, 1]);
        assert_eq!(s.proc(101).unwrap().threads, vec![1]);
        assert_eq!(s.proc(200).unwrap().threads, vec![0, 0]);
        assert_eq!(f.resume(&s, Some(&j)).unwrap(), 2);
        assert_eq!(s.proc(100).unwrap().threads, vec![0, 0, 0]);
        assert!(!f.is_frozen());
        // Resume twice is harmless.
        assert_eq!(f.resume(&s, Some(&j)).unwrap(), 0);
        assert_eq!(s.proc(101).unwrap().threads, vec![0]);
    }

    #[test]
    fn a_freeze_is_dated_and_a_full_resume_clears_the_date() {
        // `frozen_at` is what lets the supervisor tell a resume request that was made before the freeze (and so
        // by someone who has not seen what froze the title) from one made after it.
        let (s, j) = sys();
        let mut f = Freezer::new(BOX);
        assert_eq!(f.frozen_at(), None);
        let before = Instant::now();
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { .. }));
        let first = f.frozen_at().expect("frozen, so dated");
        assert!(first >= before);
        // A later freeze (another alert while frozen) moves the date: a resume asked before it has not seen it.
        std::thread::sleep(Duration::from_millis(2));
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { .. }));
        assert!(f.frozen_at().unwrap() > first);
        f.resume(&s, Some(&j)).unwrap();
        assert_eq!(f.frozen_at(), None, "not frozen any more");
    }

    #[test]
    fn a_failed_resume_keeps_what_is_still_suspended_for_a_retry() {
        let (s, j) = sys();
        s.with(|st| st.job_freeze_supported = true);
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { .. }));
        s.with(|st| {
            st.fail_resume.insert(100);
            st.fail_thaw = true;
        });
        assert!(f.resume(&s, Some(&j)).is_err());
        assert!(f.is_frozen(), "still frozen: the job thaw failed");
        s.with(|st| {
            st.fail_resume.clear();
            st.fail_thaw = false;
        });
        f.resume(&s, Some(&j)).unwrap();
        assert!(!f.is_frozen());
        assert!(!s.with(|st| st.job_frozen));
    }

    #[test]
    fn a_failed_process_resume_is_retried() {
        let (s, j) = sys();
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { method: "suspend", .. }));
        s.with(|st| {
            st.fail_resume.insert(100);
        });
        assert!(f.resume(&s, Some(&j)).unwrap_err().contains("100"));
        assert_eq!(s.proc(101).unwrap().threads, vec![0], "the others are resumed");
        assert_eq!(s.proc(100).unwrap().threads, vec![1, 1, 1], "still suspended");
        assert!(f.is_frozen());
        s.with(|st| st.fail_resume.clear());
        assert_eq!(f.resume(&s, Some(&j)).unwrap(), 1);
        assert_eq!(s.proc(100).unwrap().threads, vec![0, 0, 0]);
        assert!(!f.is_frozen());
    }

    #[test]
    fn fork_bomb_is_caught_within_the_rounds() {
        let (s, j) = sys();
        s.with(|st| st.fork_rounds = 3);
        let mut f = Freezer::new(BOX).with_max_rounds(8);
        match f.freeze(&s, &s, Some(&j)) {
            FreezeOutcome::Frozen { processes, .. } => assert!(processes > 2, "{processes}"),
            o => panic!("{o:?}"),
        }
        let boxed = s.box_processes(BOX).unwrap();
        for pid in boxed {
            assert!(s.proc(pid).unwrap().threads.iter().all(|&c| c > 0), "pid {pid} still running");
        }
    }

    #[test]
    fn gives_up_after_n_rounds_and_escalates_to_kill() {
        let (s, j) = sys();
        s.with(|st| st.fork_rounds = 1000);
        let mut f = Freezer::new(BOX).with_max_rounds(4);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::MustKill(m) if m.contains("rounds")));
    }

    #[test]
    fn a_thread_still_running_leads_to_kill() {
        let (s, j) = sys();
        s.with(|st| st.procs.get_mut(&100).unwrap().leaky = true);
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::MustKill(m) if m.contains("suspend count")));
    }

    #[test]
    fn box_query_failure_leads_to_kill() {
        let (s, j) = sys();
        s.with(|st| st.fail_box_query = true);
        assert!(matches!(Freezer::new(BOX).freeze(&s, &s, Some(&j)), FreezeOutcome::MustKill(_)));
    }

    #[test]
    fn resume_only_touches_what_zts_suspended() {
        let (s, j) = sys();
        // Someone else suspended 101 before zts did.
        s.with(|st| st.procs.get_mut(&101).unwrap().threads = vec![1]);
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { .. }));
        assert_eq!(s.proc(101).unwrap().threads, vec![2]);
        // 100 exits and its PID is reused by a new process zts never suspended.
        s.exit(100);
        s.spawn(100, Some(BOX), 1);
        s.with(|st| st.procs.get_mut(&100).unwrap().threads = vec![5]);
        assert_eq!(f.resume(&s, Some(&j)).unwrap(), 1);
        assert_eq!(s.proc(101).unwrap().threads, vec![1], "the other suspender's suspension stays");
        assert_eq!(s.proc(100).unwrap().threads, vec![5], "the reused PID is not touched");
    }

    #[test]
    fn job_freeze_is_used_when_it_works_and_covers_the_box() {
        let (s, j) = sys();
        s.with(|st| st.job_freeze_supported = true);
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { method: "job", .. }));
        assert!(s.with(|st| st.job_frozen));
        assert_eq!(s.proc(100).unwrap().threads, vec![0, 0, 0], "job freeze, no per-process suspend");
        f.resume(&s, Some(&j)).unwrap();
        assert!(!s.with(|st| st.job_frozen));

        // A boxed process outside the job (started by SbieSvc) falls back to suspending it.
        s.with(|st| st.procs.get_mut(&101).unwrap().in_job = false);
        let mut f = Freezer::new(BOX);
        assert!(matches!(f.freeze(&s, &s, Some(&j)), FreezeOutcome::Frozen { method: "job+suspend", .. }));
        assert_eq!(s.proc(101).unwrap().threads, vec![1]);
    }

    #[test]
    fn kill_terminates_job_and_box_and_waits() {
        let (s, j) = sys();
        kill_box(&s, Some(&j), BOX, Duration::from_secs(1), &crate::ctl::NoHelperLog).unwrap();
        assert!(s.box_processes(BOX).unwrap().is_empty());
        assert!(s.proc(200).is_some(), "host process survives");
        assert_eq!(s.with(|st| st.terminated_boxes.clone()), vec![BOX.to_string()]);
    }
}
