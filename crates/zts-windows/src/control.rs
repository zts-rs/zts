//! The instance control handle and the state `zts list` shows.

use zts_core::{Result, ZtsError};

use crate::ctl::{ProcessCtl, SbieCtl};

/// `sbie:zts_<tid>|job:zts_<tid>_<n>` in `InstanceRecord.control`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlHandle {
    pub box_name: String,
    pub job_name: String,
}

impl ControlHandle {
    pub fn new(tid: &str, n: u32) -> Self {
        let box_name = crate::boxcfg::box_name(tid);
        ControlHandle { job_name: format!("{box_name}_{n}"), box_name }
    }

    pub fn format(&self) -> String {
        format!("sbie:{}|job:{}", self.box_name, self.job_name)
    }

    pub fn parse(s: &str) -> Result<Self> {
        let bad = || ZtsError::Usage(format!("not a Windows zts control handle: {s:?}"));
        let (b, j) = s.split_once('|').ok_or_else(bad)?;
        let box_name = b.strip_prefix("sbie:").ok_or_else(bad)?;
        let job_name = j.strip_prefix("job:").ok_or_else(bad)?;
        let tid = box_name.strip_prefix("zts_").filter(|t| zts_core::store::is_title_id(t)).ok_or_else(bad)?;
        let n = job_name.strip_prefix(box_name).and_then(|r| r.strip_prefix('_')).ok_or_else(bad)?;
        if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        let n: u32 = n.parse().map_err(|_| bad())?;
        Ok(ControlHandle::new(tid, n))
    }
}

/// The supervisor is alive only if a process with that PID exists *and* was
/// created at the recorded time (a reused PID is not the supervisor).
pub fn supervisor_liveness(procs: &dyn ProcessCtl, pid: u32, started: Option<u64>) -> crate::ctl::Liveness {
    match started {
        // No creation time recorded: the record cannot name a process.
        None => crate::ctl::Liveness::Exited,
        Some(want) => procs.liveness(pid, want),
    }
}

/// "May be running": false only when the supervisor is known to be gone. A
/// query that fails (access denied, ...) counts as alive, never as stale.
pub fn supervisor_alive(procs: &dyn ProcessCtl, pid: u32, started: Option<u64>) -> bool {
    !matches!(supervisor_liveness(procs, pid, started), crate::ctl::Liveness::Exited)
}

/// running / FROZEN / empty / ORPHANED (supervisor gone, processes left).
pub fn control_state(sbie: &dyn SbieCtl, procs: &dyn ProcessCtl, handle: &ControlHandle, supervisor_alive: bool) -> String {
    let pids = match sbie.box_processes(&handle.box_name) {
        Ok(p) => p,
        Err(e) => return format!("unknown ({e})"),
    };
    if pids.is_empty() {
        return "empty".into();
    }
    // Frozen = every thread of every live boxed process is suspended.
    let mut frozen = true;
    for pid in pids {
        let counts = procs.creation_time(pid).and_then(|c| procs.thread_suspend_counts(pid, c));
        match counts {
            Ok(c) if !c.is_empty() && c.iter().all(|&n| n > 0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                frozen = false;
                break;
            }
        }
    }
    match (supervisor_alive, frozen) {
        (true, true) => "FROZEN".into(),
        (true, false) => "running".into(),
        (false, true) => "ORPHANED (frozen)".into(),
        (false, false) => "ORPHANED".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::MockSystem;

    const TID: &str = "0123456789abcdef";

    #[test]
    fn handle_roundtrip_and_validation() {
        let h = ControlHandle::new(TID, 3);
        assert_eq!(h.format(), "sbie:zts_0123456789abcdef|job:zts_0123456789abcdef_3");
        assert_eq!(ControlHandle::parse(&h.format()).unwrap(), h);
        for bad in ["", "/sys/fs/cgroup/x", "sbie:DefaultBox|job:x", "sbie:zts_0123456789abcdef|job:other_1", "sbie:zts_0123456789abcdef|job:zts_0123456789abcdef_", "sbie:zts_0123456789abcdef"] {
            assert!(ControlHandle::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn supervisor_alive_needs_the_creation_time_to_match() {
        let s = MockSystem::new();
        s.spawn(42, None, 1);
        let t = s.proc(42).unwrap().created;
        assert!(supervisor_alive(&s, 42, Some(t)));
        assert!(!supervisor_alive(&s, 42, Some(t + 1)), "reused PID");
        assert!(!supervisor_alive(&s, 42, None), "no creation time recorded: cannot rule out reuse");
        assert!(!supervisor_alive(&s, 43, Some(t)));
    }

    #[test]
    fn a_failing_liveness_query_is_neither_alive_nor_stale() {
        use crate::ctl::Liveness;
        let s = MockSystem::new();
        s.spawn(42, None, 1);
        let t = s.proc(42).unwrap().created;
        s.with(|st| st.liveness_fails = vec![42]);
        assert!(matches!(supervisor_liveness(&s, 42, Some(t)), Liveness::Indeterminate(_)));
        assert!(supervisor_alive(&s, 42, Some(t)), "may be running: nothing is cleaned up on this answer");
        assert_eq!(supervisor_liveness(&s, 43, Some(t)), Liveness::Exited);
    }

    #[test]
    fn control_states() {
        let s = MockSystem::new();
        let h = ControlHandle::new(TID, 1);
        assert_eq!(control_state(&s, &s, &h, true), "empty");
        s.spawn(10, Some(&h.box_name), 2);
        assert_eq!(control_state(&s, &s, &h, true), "running");
        assert_eq!(control_state(&s, &s, &h, false), "ORPHANED");
        let c = s.proc(10).unwrap().created;
        crate::ctl::ProcessCtl::suspend(&s, 10, c).unwrap();
        assert_eq!(control_state(&s, &s, &h, true), "FROZEN");
        assert_eq!(control_state(&s, &s, &h, false), "ORPHANED (frozen)");
        s.with(|st| st.fail_box_query = true);
        assert!(control_state(&s, &s, &h, true).starts_with("unknown"));
    }
}
