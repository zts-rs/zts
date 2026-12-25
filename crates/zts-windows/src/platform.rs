//! Everything [`crate::backend::SandboxieBackend`] needs from the operating
//! system, as one trait object. `sys::WinPlatform` is the real one
//! (Windows only); tests use an in-memory platform over a fake `C:\`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use zts_core::backend::Diagnostic;
use zts_core::monitor::BehaviorMonitor;
use zts_core::Result;

use crate::ctl::{JobCtl, ProcessCtl, SbieCtl};
use crate::host::{FileIdentity, FileProbe, HostFs, HostInfo};
use crate::monitors::TraceClasses;
use crate::pipe::PipeRequest;
use crate::probe::AliasSource;

/// A process named by pid and creation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcId {
    pub pid: u32,
    pub created: u64,
}

/// Job object limits from the profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobLimits {
    pub memory_bytes: Option<u64>,
    pub active_processes: Option<u32>,
}

/// The longest folder (in UTF-16 units) that `Start.exe` hands on to the program it starts: it passes its own folder to
/// its second half in the box as a variable whose value may not be longer. Measured with Sandboxie-Plus 1.19.1; over it,
/// Start.exe shows "Invalid command line parameter" and waits, and nothing starts.
pub const MAX_START_FOLDER: usize = 125;

/// What to start in the box (`Start.exe /box:<name> /wait [/hide_window] <exe> <args>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub box_name: String,
    pub exe: String,
    pub args: Vec<String>,
    /// A folder that exists on the host. The box sees a folder of its own box copy at its real place.
    pub cwd: String,
    /// `exe` is zts's own console helper: its window is not shown (the program it starts shows its own).
    pub hidden: bool,
    /// The complete environment (the host's is never inherited).
    pub env: Vec<(String, String)>,
}

impl LaunchSpec {
    /// The arguments of `Start.exe`.
    pub fn start_args(&self) -> Vec<String> {
        let mut v = vec![format!("/box:{}", self.box_name), "/wait".to_string()];
        if self.hidden {
            v.push("/hide_window".into());
        }
        v.push(self.exe.clone());
        v.extend(self.args.iter().cloned());
        v
    }
}

/// Inputs of the behaviour monitors.
#[derive(Debug, Clone, Default)]
pub struct MonitorPlan {
    pub tid: String,
    pub box_name: String,
    pub user: String,
    /// Processes zts started in the box.
    pub roots: Vec<u32>,
    /// `(path in any form ETW reports, canary id)`.
    pub decoys: Vec<(String, String)>,
    /// `(host path, label)` for the exec allowlist (matched by file identity).
    pub exec_allow: Vec<(String, String)>,
    pub trace: TraceClasses,
    /// Box Run/RunOnce entries recorded at the end of the last session.
    pub run_key_baseline: Vec<String>,
    /// `(label, folder)`: the Startup folders to watch (the host home's and
    /// the box copy's); see [`crate::monitors::startup_snapshot`].
    pub startup_dirs: Vec<(String, String)>,
    pub startup_baseline: Vec<String>,
    /// Volumes present at launch.
    pub volume_baseline: Vec<String>,
    pub require_sysmon: bool,
}

/// How long a control request may wait for the supervisor loop to START handling it, from its arrival.
pub const CONTROL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
/// How much longer than [`CONTROL_DEADLINE`] the pipe server waits for the answer: a request the loop started just
/// before the deadline is still answered. The slowest is a freeze that escalates to a kill (about 45 s: the terminate
/// helper's timeout, the wait for it to end, then `KILL_TIMEOUT`); a test pins the margin.
pub const CONTROL_REPLY_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// A request that arrived on the control pipe.
#[derive(Debug)]
pub struct ControlRequest {
    pub req: PipeRequest,
    pub client_pid: u32,
    pub reply: Sender<std::result::Result<String, String>>,
    /// Stamped on arrival: a request the supervisor loop reaches only after this is refused, never applied (its
    /// client may have given up on it).
    pub deadline: std::time::Instant,
    /// When it arrived. A resume that arrived before the title was (last) frozen was asked by someone who has not
    /// seen what froze it, and is refused.
    pub arrived: std::time::Instant,
}

impl ControlRequest {
    /// A request that arrived now, with the standard [`CONTROL_DEADLINE`].
    pub fn new(req: PipeRequest, client_pid: u32, reply: Sender<std::result::Result<String, String>>) -> ControlRequest {
        let arrived = std::time::Instant::now();
        ControlRequest { req, client_pid, reply, deadline: arrived + CONTROL_DEADLINE, arrived }
    }
}

/// Stops serving the control pipe when dropped.
pub trait ControlServer: Send {}

/// The watchdog process of one launch (see `SandboxieBackend::watch_supervisor`). Dropping the value does NOT
/// end it: it stays armed and acts once zts has exited.
pub trait Watchdog: Send {
    /// Whether it is still waiting.
    fn is_running(&self) -> io::Result<bool>;
    /// Whether it has said that it is armed (`Platform::watchdog_armed`): it opened the store, read its record and will
    /// act once the supervisor is gone. A watchdog that is merely alive may still be starting up, and one that fails
    /// there leaves a title nobody ends.
    fn is_armed(&self) -> io::Result<bool>;
    /// End it: the launch was torn down completely, nothing is left to watch.
    fn disarm(self: Box<Self>) -> io::Result<()>;
}

/// The server end of one probe run's report pipe: `\\.\pipe\zrp-<32 random hex>`, created by zts
/// with `FILE_FLAG_FIRST_PIPE_INSTANCE` (a taken name fails instead of being shared), a single
/// instance, local clients only and a protected user-only access list, BEFORE the rule that lets
/// the box open it is written.
pub trait ReportServer: Send + Sync {
    /// The Win32 name the probe is given.
    fn pipe_path(&self) -> &str;
    fn as_any(&self) -> &dyn std::any::Any;
}

pub trait Platform: Send + Sync {
    fn host(&self) -> Result<HostInfo>;
    fn fs(&self) -> &dyn HostFs;
    fn file_probe(&self) -> &dyn FileProbe;
    fn identity(&self) -> Arc<dyn FileIdentity>;
    fn aliases(&self) -> &dyn AliasSource;
    fn sbie(&self) -> Arc<dyn SbieCtl>;
    /// Sandboxie-Plus's install folder (its signed programs, the helpers it starts in a box included).
    fn sandboxie_dir(&self) -> Option<String>;
    /// `zts-probe.exe`, installed next to zts.
    fn probe_exe(&self) -> io::Result<String>;
    fn procs(&self) -> Arc<dyn ProcessCtl>;
    /// A Windows path as a local path (the identity on Windows).
    fn local(&self, win: &str) -> PathBuf;
    /// The reverse of [`Platform::local`].
    fn win(&self, local: &Path) -> Option<String>;

    fn create_job(&self, name: &str, limits: JobLimits) -> io::Result<Arc<dyn JobCtl>>;
    fn open_job(&self, name: &str) -> io::Result<Arc<dyn JobCtl>>;
    /// Start the program in the box with the job assigned at creation.
    fn launch(&self, spec: &LaunchSpec, job: &dyn JobCtl) -> io::Result<ProcId>;
    /// `None` while the process runs.
    fn exit_code(&self, p: ProcId) -> io::Result<Option<i32>>;
    fn current_process(&self) -> ProcId;
    /// Give this process the processor before ordinary programs. What it starts does not inherit that.
    fn go_first(&self) -> io::Result<()>;
    /// Start the watchdog of instance `instance_id`: this program again as `__watchdog <id>`, in no job (zts's
    /// is kill-on-close), with none of zts's handles and with zts's environment (`ZTS_HOME`).
    fn spawn_watchdog(&self, instance_id: &str) -> io::Result<Box<dyn Watchdog>>;
    /// Called by the watchdog process itself, once it has read the record of `instance_id` and cannot fail any more
    /// before it waits: after this, [`Watchdog::is_armed`] of the supervisor's handle answers true for as long as the
    /// watchdog lives.
    fn watchdog_armed(&self, instance_id: &str) -> io::Result<()>;
    /// Block until the process (`pid`, `created`) is gone, holding one handle to it. A pid that no longer exists,
    /// or now names another process, is gone. `Err` = it cannot be waited for (nothing is known).
    fn wait_for_exit(&self, pid: u32, created: u64) -> io::Result<()>;

    /// `reg import <file>` inside the box (the box's registry, not the host's).
    /// `Ok` is not proof the values are there: `Start.exe` exits 0 whatever
    /// `reg.exe` did, so the launch gate's probe reads them back in the box.
    fn import_box_registry(&self, box_name: &str, job: &dyn JobCtl, reg_file: &str) -> io::Result<()>;
    /// Current Run/RunOnce entries of the box's registry.
    fn box_run_keys(&self, box_name: &str) -> io::Result<Vec<String>>;
    fn volumes_snapshot(&self) -> io::Result<Vec<String>>;
    fn create_junction(&self, link: &str, target: &str) -> io::Result<()>;
    /// Check the file a probe run left at `path` in the box copy, and never delete it (see `cleanup`'s
    /// module comment): through ONE read-only no-follow handle it must be a regular file (no link,
    /// reparse point or folder) with exactly one hard link, no data stream but its unnamed one, whose
    /// bytes fit `body` (the probe's text) under `mode`: all of it for a write the probe reported
    /// complete, a prefix of it (also nothing) for one that failed. Anything else is reported.
    /// `Ok(true)` = present, checked and retained; `Ok(false)` = absent. The probe's own file id is
    /// not compared: inside a box Sandboxie virtualizes it.
    fn check_probe_file(&self, path: &str, body: &[u8], mode: crate::probe::BodyMatch) -> io::Result<bool>;
    /// What creates the store's new private files and folders with their final
    /// (protected, user-and-SYSTEM-only) access list; `None` = the ordinary way.
    fn private_creator(&self, _store_root: &str) -> Option<Arc<dyn zts_core::private::PrivateCreate>> {
        None
    }
    /// Reserve the report pipe of ONE probe run (see [`ReportServer`]). Fails if the name is taken.
    /// It exists before any rule names it and lives until the caller drops it.
    fn open_report_server(&self) -> io::Result<Arc<dyn ReportServer>>;
    /// Run the probe in the box and return the report it sent over `report`. The probe is
    /// started through Sandboxie's `Start.exe`, which carries neither the probe's standard
    /// output nor its exit code, so the probe connects BY NAME to the report pipe (the one pipe
    /// the box was granted, see `boxcfg::report_pipe_grant`) and sends its sealed report there.
    /// Before any byte is trusted the connected process is checked to be this run's probe
    /// (`probe::check_client`); connecting, reading to EOF and the probe's exit all happen under
    /// one deadline, and on any failure or timeout nothing is returned. `nonce` and `plan_sha`
    /// reach the probe on its command line only: it seals its report with the nonce, reads the
    /// plan file once, refuses to run unless that file hashes to `plan_sha`, and reports the
    /// hash it ran in the report's first line. `Ok` bytes still have to pass
    /// `probe::evaluate` (nonce seal, plan hash, one terminal status 0).
    fn run_probe(&self, box_name: &str, job: &dyn JobCtl, plan_file: &str, plan_sha: &str, nonce: &str, report: &dyn ReportServer) -> io::Result<Vec<u8>>;
    /// Desktop apps have no microphone access (`CapabilityAccessManager`).
    fn desktop_microphone_blocked(&self) -> bool;
    /// Who made the drivers of the display adapters (`Microsoft` for the ones that every Windows has).
    fn display_drivers(&self) -> Vec<String>;

    /// Whether the ETW session of title `tid` (`monitors::session_name`) is running.
    fn trace_session_running(&self, tid: &str) -> io::Result<bool>;
    /// Stop it; none running is not an error. Only for a title whose title lock the caller holds:
    /// a live supervisor's monitor reads its session.
    fn stop_trace_session(&self, tid: &str) -> io::Result<()>;

    /// Read Sandboxie's trace log away until the result is dropped; `None` = this Sandboxie has no log to read.
    fn drain_trace_log(&self) -> Option<crate::monitors::TraceDrain>;
    /// The required monitors (and Sysmon if asked for); `Err` = one could not start.
    fn monitors(&self, plan: &MonitorPlan) -> std::result::Result<Vec<Box<dyn BehaviorMonitor>>, String>;
    fn serve_control(&self, pipe: &str, tx: Sender<ControlRequest>) -> io::Result<Box<dyn ControlServer>>;
    /// Send one request to a supervisor's pipe; returns the reply line.
    fn pipe_request(&self, pipe: &str, req: PipeRequest) -> io::Result<String>;

    /// Host prerequisites for `zts doctor` (Sandboxie installed and signed,
    /// driver running, Performance Log Users, Sysmon, …).
    fn diagnostics(&self) -> Vec<Diagnostic>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_reply_grace_covers_the_slowest_request_the_loop_can_start_before_the_deadline() {
        // The slowest request: a Freeze that cannot be verified escalates to a kill (`kill_box`): the `Start.exe
        // /terminate` helper may run its whole timeout, is then killed and waited for, and the box must then be seen
        // empty within the kill timeout. A request started just before its deadline must still get its answer.
        let kill = crate::ctl::TERMINATE_HELPER_TIMEOUT + crate::ctl::HELPER_END_WAIT + crate::backend::KILL_TIMEOUT_RELEASE;
        assert!(CONTROL_REPLY_GRACE >= kill + Duration::from_secs(10), "grace {CONTROL_REPLY_GRACE:?}, worst kill {kill:?}");
    }
}
