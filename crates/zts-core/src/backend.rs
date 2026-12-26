//! The interface every platform backend implements.

use serde::Serialize;

use crate::alert::AlertLog;
use crate::error::{Result, ZtsError};
use crate::policy::{Action, Tally};
use crate::profile::Profile;
use crate::store::{InstanceRecord, Store};
use crate::tools::ToolRequirement;

/// What a backend that cannot start a program from inside a title's box says.
pub const NO_INSTALLED_PROGRAMS: &str = "this backend cannot start a program that an installer put inside the sandbox";

pub struct LaunchRequest<'a> {
    pub profile: &'a Profile,
    pub store: &'a Store,
    pub instance_id: String,
}

/// A fully resolved, inspectable description of what `run` would do.
/// `zts run --dry-run` prints this and stops.
#[derive(Debug, Clone, Serialize)]
pub struct LaunchPlan {
    pub backend: String,
    pub instance_id: String,
    /// Outermost command (e.g. gamescope … -- zts __display-child …, or bwrap …).
    pub argv: Vec<String>,
    /// Environment of the sandboxed program (the host environment is never inherited).
    pub sandbox_env: Vec<(String, String)>,
    /// Human-readable mount table.
    pub mounts: Vec<String>,
    /// Backend control handle (Linux: cgroup directory).
    pub control: String,
    pub monitors: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LaunchOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Strongest policy action applied during the run.
    pub strongest_action: Option<Action>,
    pub alerts: usize,
    /// What the run's decisions amounted to (critical / blocked-and-logged / other logged); the one
    /// summary line of a silent run is made from it.
    pub tally: Tally,
    /// How long the title itself ran.
    pub ran_ms: u64,
    /// What the title's own output says about its end (see [`crate::report::clue`]); the title wrote it.
    pub clue: Option<String>,
    /// Something about this PC that may be the reason if the title ended badly (see [`crate::report::RunReport::hint`]).
    pub hint: Option<String>,
    /// Why videos of the title could not play, and what plays them (see [`crate::report::RunReport::videos`]).
    pub videos: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub check: String,
    pub ok: bool,
    /// `false` = optional capability (missing only disables a feature).
    pub required: bool,
    pub detail: String,
}

/// Whether an instance's supervisor is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorState {
    Alive,
    /// Known to be gone (or its PID belongs to another process).
    Gone,
    /// The query failed (e.g. access denied): neither alive nor stale.
    Unknown(String),
}

pub trait SandboxBackend {
    fn name(&self) -> &'static str;
    /// External tools this profile needs on this backend.
    fn required_tools(&self, profile: &Profile) -> Vec<ToolRequirement>;
    /// Resolve everything without side effects on the host beyond reading (Linux: and the empty folders of the title's own
    /// layer, which it needs to know whether this computer can make one).
    fn plan(&self, req: &LaunchRequest<'_>) -> Result<LaunchPlan>;
    /// Launch and supervise until the sandbox exits or is killed.
    fn run(&self, req: &LaunchRequest<'_>, plan: LaunchPlan, alerts: &AlertLog) -> Result<LaunchOutcome>;
    fn freeze(&self, inst: &InstanceRecord) -> Result<()>;
    fn thaw(&self, inst: &InstanceRecord) -> Result<()>;
    fn kill(&self, inst: &InstanceRecord) -> Result<()>;
    /// Kernel / platform capability checks for `zts doctor`.
    fn probe(&self) -> Vec<Diagnostic>;
    /// The instance's supervisor MAY still be running: false only when it is
    /// known to be gone (a reused PID never counts as the supervisor). A liveness
    /// query that fails is "may be running", never "gone".
    fn supervisor_alive(&self, inst: &InstanceRecord) -> bool;
    /// The three-way answer behind [`SandboxBackend::supervisor_alive`]; callers
    /// that clean up (a stale record) act only on `Gone`.
    fn supervisor_state(&self, inst: &InstanceRecord) -> SupervisorState {
        if self.supervisor_alive(inst) {
            SupervisorState::Alive
        } else {
            SupervisorState::Gone
        }
    }
    /// What `zts list` shows: running / FROZEN / empty / ORPHANED / unknown (…).
    fn control_state(&self, inst: &InstanceRecord) -> String;
    /// The names of the programs that run in the instance (see [`crate::programs::names_of_running`]). Only for people to
    /// read: one that cannot be looked at is missing.
    fn running_programs(&self, _inst: &InstanceRecord) -> Vec<String> {
        Vec::new()
    }
    /// Printed after a successful `zts resume` (backend-specific evidence).
    fn resumed_note(&self) -> &'static str {
        "resumed"
    }
    /// True if `kill` itself removes the instance record of a supervisor known to be gone (under
    /// the backend's own lock, so no other kill can act on the record in between); the CLI then
    /// must not delete it again after `kill` returned. False: the CLI removes a stale record.
    fn kill_reaps_stale_record(&self) -> bool {
        false
    }
    /// Printed after a successful `zts kill`.
    fn killed_note(&self) -> &'static str {
        "killed"
    }
    /// Programs the title's own installer put inside its box, as the title sees their paths (a convenience list:
    /// uninstallers, runtimes and temporary files are left out).
    fn installed_programs(&self, _store: &Store, _profile: &Profile) -> Result<Vec<String>> {
        Err(ZtsError::Unsupported(NO_INSTALLED_PROGRAMS.into()))
    }
    /// Whether a run could start `program` from the title's box now.
    fn check_program(&self, _store: &Store, _profile: &Profile, _program: &str) -> Result<()> {
        Err(ZtsError::Unsupported(NO_INSTALLED_PROGRAMS.into()))
    }
    /// The folder of what a run starts, as the title sees it: where an update or a patch belongs.
    fn start_folder(&self, _store: &Store, _profile: &Profile) -> Result<String> {
        Err(ZtsError::Unsupported(NO_INSTALLED_PROGRAMS.into()))
    }
    /// The folders apps save in, as the title sees them, without the one of its program.
    fn save_folders(&self, _store: &Store, _profile: &Profile) -> Result<Vec<(crate::saves::Spot, String)>> {
        Err(ZtsError::Unsupported(NO_INSTALLED_PROGRAMS.into()))
    }
    /// Where `folder` (a whole path, as the title sees it) is on this computer, for [`crate::put`]. Refused for one that
    /// the title does not have or that would not be kept.
    fn place_of(&self, _store: &Store, _profile: &Profile, _folder: &str) -> Result<crate::put::Place> {
        Err(ZtsError::Unsupported(NO_INSTALLED_PROGRAMS.into()))
    }
    /// `zts remove`: take back what this backend keeps outside the store for `app` (Windows: the title's box
    /// section in the machine-wide `Sandboxie.ini`). Called by [`Store::remove_app_with`] under the exclusive
    /// store lock, once nothing runs and while the title is still complete. An error refuses the remove and
    /// leaves the title as it was, so it can be retried. Default: nothing to take back.
    fn release_title(&self, _store: &Store, _app: &str) -> Result<()> {
        Ok(())
    }
    /// Where this backend keeps what `app` wrote, if that is outside the store (Windows: the Sandboxie box folder, with
    /// the saves and what an installer put there), and what deletes it. Asked while the title is still complete; run by
    /// `zts remove --delete-box` right after [`SandboxBackend::release_title`]. `None`: it all goes with the store's own
    /// copy.
    fn title_box(&self, _store: &Store, _app: &str) -> Result<Option<TitleBox<'_>>> {
        Ok(None)
    }
}

/// See [`SandboxBackend::title_box`].
pub struct TitleBox<'a> {
    pub path: String,
    pub delete: Box<dyn Fn() -> Result<()> + 'a>,
}
