mod cli;
pub mod import;
pub mod single;
pub mod startup;
mod view;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Child;

use cli::{Cli, Request};
use serde::Serialize;
use zts_core::profile::{validate_name, AppKind};

pub use view::{Alert, Check, InstanceState, Library, Programs, Readiness, Settings};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseDecision {
    Exit,
    Ask,
    Wait,
}

#[derive(Debug, PartialEq, Eq)]
enum ClosePlan {
    Exit,
    Ask,
    Stop(Vec<String>),
    Wait,
}

fn close_plan(library: Option<&Library>, stop: bool) -> ClosePlan {
    let Some(library) = library else { return ClosePlan::Ask };
    let active: Vec<_> = library.instances.iter().filter(|i| i.state != InstanceState::Stale).collect();
    if active.is_empty() && library.pending.is_empty() {
        return ClosePlan::Exit;
    }
    if !stop {
        return ClosePlan::Ask;
    }
    if library.pending.iter().any(|name| !active.iter().any(|i| &i.app == name)) {
        return ClosePlan::Wait;
    }
    ClosePlan::Stop(active.iter().map(|i| i.id.clone()).collect())
}

/// Whether starting `name` should minimize the launcher: only a title the library lists as silent. Minimizing
/// hands the focus to the title that is starting instead of taking it; any other title (or one the library does
/// not know) leaves the window as it is.
pub fn quiet_launch(library: &Library, name: &str) -> bool {
    library.apps.iter().any(|app| app.name == name && app.silent)
}

/// Whether a start of `name` is quiet: a silent title always is, any other one when the user asked for this run
/// ("Play quietly", `zts run --silent`).
fn launches_quietly(library: &Library, name: &str, asked: bool) -> bool {
    asked || quiet_launch(library, name)
}

/// How long the search of a title's box (or storing the choice) may take. The search itself is bounded too.
const PROGRAMS_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long `zts remove` may take while the launcher's mutex is held (Windows also rewrites and reloads Sandboxie's
/// configuration). A big game is tens of gigabytes in many thousand files, and nothing continues a delete of its box folder
/// that is ended part-way, so this only ends a remove that hangs.
const REMOVE_LIMIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// What the launcher says about the way a title's `zts run` ended. A quiet title is minimized and prints
/// nothing, so a policy kill (exit 3) must reach the user here, not only in the alert log.
pub fn exit_notice(code: Option<i32>) -> Option<&'static str> {
    match code {
        Some(0) => None,
        // The launcher never signals its `zts run`; one that ended with no code was ended from outside.
        None => Some("zts stopped unexpectedly while this app was running. Check that the app is no longer running and open Alerts."),
        Some(3) => Some("zts stopped this app because of a security alert. Open Alerts to see what happened."),
        Some(65) => Some("The app did not pass its security checks. Check its files before playing."),
        Some(69 | 77) => Some("The protected app could not start. Check the protection status."),
        Some(_) => Some("The app closed with an error."),
    }
}

/// Like [`exit_notice`], but exit 3 is told as a plain error only when the alert log shows that the title itself ended
/// with 3. `zts run` exits 3 when a decision of the run was a kill, and a title's own exit code is forwarded unchanged,
/// so a title that exits with 3 by itself would otherwise be reported as an attack. The reverse mistake is the worse
/// one (a real stop shown as a plain error), so only positive evidence downgrades it: `evidence` reads the log and
/// answers `Some(ExitedWith(3))` for that. A kill of the run, nothing of the run (the look covers only the last records,
/// and the clock may have moved), another code, or a log that could not be read (`None`) all keep the security notice.
/// Other codes never ask.
pub fn exit_notice_checked(code: Option<i32>, evidence: impl FnOnce() -> Option<view::RunEvidence>) -> Option<&'static str> {
    if code == Some(3) && evidence() == Some(view::RunEvidence::ExitedWith(3)) {
        return exit_notice(Some(1));
    }
    exit_notice(code)
}

/// How long the launcher waits for `zts alerts` when an exit 3 needs the log. It holds the UI's mutex meanwhile.
const ALERT_LOOK_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long `zts list --json` may take for the library view (it is the same look the quiet watcher repeats).
const LIST_LOOK_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);

/// What the watcher of a minimized (quiet) title should do after looking at the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuietWatch {
    /// Nothing to report yet; look again.
    Keep,
    /// The title ended without anything the user must see.
    Done,
    /// The title ended with a notice, or is paused by an alert: bring the launcher back.
    ShowLauncher,
}

pub fn quiet_watch(library: &Library, name: &str) -> QuietWatch {
    if library.notices.contains_key(name) {
        QuietWatch::ShowLauncher
    } else if library.instances.iter().any(|i| i.app == name && i.state == InstanceState::Frozen) {
        // A title frozen by an alert stays alive until someone resumes or stops it. Its supervisor is still
        // running, so no exit notice will ever come: the launcher has to be the one that says so.
        QuietWatch::ShowLauncher
    } else if library.pending.iter().any(|app| app == name) {
        QuietWatch::Keep
    } else {
        QuietWatch::Done
    }
}

/// Whether the launcher may now get out of the way of a quiet title: the library lists it as running. Until then (its
/// launch checks can take a minute or more on Windows) the card shows "Starting…" in a window the user can see.
pub fn ready_to_minimize(library: &Library, name: &str) -> bool {
    library.instances.iter().any(|i| i.app == name && i.state == InstanceState::Running)
}

/// Consecutive failed looks at the library after which the watcher of a quiet title gives up and shows the launcher.
pub const QUIET_WATCH_MAX_FAILURES: u32 = 5;

/// One step of the quiet-title watcher. A single failed look (the CLI busy, a store lock) must not end the watch,
/// because then nothing would ever tell the user about a later stop; but a watcher that can no longer tell what
/// is happening must not hide the launcher either. `failures` counts the failed looks in a row.
pub fn quiet_step(look: Result<QuietWatch, ()>, failures: &mut u32) -> QuietWatch {
    match look {
        Ok(verdict) => {
            *failures = 0;
            verdict
        }
        Err(()) => {
            *failures += 1;
            if *failures >= QUIET_WATCH_MAX_FAILURES { QuietWatch::ShowLauncher } else { QuietWatch::Keep }
        }
    }
}

fn now_ms() -> u64 {
    // Before 1970 or out of range: 0, which makes the alert check look at the whole log (the cautious side).
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok()).unwrap_or(0)
}

pub struct Ui {
    cli: Cli,
    children: BTreeMap<String, Child>,
    notices: BTreeMap<String, String>,
    /// Titles whose running instance the user ended with Stop: their `zts run` then exits with an error code.
    stopped: BTreeSet<String>,
    /// When each running title was started (ms since the epoch), to tell this run's alerts from older ones.
    started: BTreeMap<String, u64>,
    closing: bool,
    /// The last successful `zts list --json` answer and when it was read, for [`Ui::library_reusing`].
    last_list: Option<(std::time::Instant, Vec<u8>)>,
}

/// How old an answer of `zts list` the quiet watcher may reuse instead of starting another one: the page asks every 2.5 s.
pub const QUIET_WATCH_LIST_AGE: std::time::Duration = std::time::Duration::from_secs(2);

impl Ui {
    pub fn beside(executable: &Path) -> Result<Self, String> {
        Ok(Self { cli: Cli::beside(executable)?, children: BTreeMap::new(), notices: BTreeMap::new(), stopped: BTreeSet::new(), started: BTreeMap::new(), closing: false, last_list: None })
    }

    /// The library as `zts list` says it now (never a reused answer), with this launcher's starting titles and notices.
    pub fn library(&mut self) -> Result<Library, String> {
        self.library_within(LIST_LOOK_LIMIT)
    }

    /// [`Ui::library`] that may reuse a successful `zts list` answer younger than `max_age` (the quiet watcher, which
    /// would otherwise list again next to the page). The titles this launcher started are always checked afresh.
    pub fn library_reusing(&mut self, max_age: std::time::Duration) -> Result<Library, String> {
        self.look(LIST_LOOK_LIMIT, Some(max_age))
    }

    /// [`Ui::library`] with the time `zts list` may take: it runs while the launcher's one mutex is held, and the
    /// quiet watcher only reaches its failure count if the look ends.
    fn library_within(&mut self, list_limit: std::time::Duration) -> Result<Library, String> {
        self.look(list_limit, None)
    }

    fn look(&mut self, list_limit: std::time::Duration, reuse: Option<std::time::Duration>) -> Result<Library, String> {
        let cli = &self.cli;
        let started = &mut self.started;
        let notices = &mut self.notices;
        let stopped = &mut self.stopped;
        self.children.retain(|name, child| match child.try_wait() {
            Ok(Some(status)) => {
                let since = started.remove(name).unwrap_or(0);
                let evidence = || {
                    let output = cli.output_within(Request::Alerts, ALERT_LOOK_LIMIT).ok().filter(|o| o.status.success())?;
                    view::run_evidence(&String::from_utf8_lossy(&output.stdout), name, since).ok()
                };
                let asked = stopped.remove(name);
                if let Some(message) = exit_notice_checked(status.code(), evidence).filter(|m| !(asked && Some(*m) == exit_notice(Some(1)))) {
                    notices.insert(name.clone(), message.into());
                }
                false
            }
            _ => true,
        });
        let recent = match (reuse, &self.last_list) {
            (Some(max_age), Some((at, stdout))) if at.elapsed() < max_age => Some(stdout.clone()),
            _ => None,
        };
        let stdout = match recent {
            Some(stdout) => stdout,
            None => {
                // Until this look succeeds there is no answer to reuse.
                self.last_list = None;
                let result = self.cli.output_within(Request::List, list_limit)?;
                if !result.status.success() {
                    return Err("Could not open the app library. Check the protection status for setup help.".into());
                }
                self.last_list = Some((std::time::Instant::now(), result.stdout.clone()));
                result.stdout
            }
        };
        let mut library = view::parse_library(&stdout)?;
        library.pending = self.children.keys().cloned().collect();
        library.notices = self.notices.clone();
        library.installed_programs = true;
        library.settings = cfg!(target_os = "linux");
        Ok(library)
    }

    pub fn doctor(&self) -> Result<Readiness, String> {
        let output = self.cli.output(Request::Doctor)?;
        Ok(view::parse_doctor(output.status.success(), &String::from_utf8_lossy(&output.stdout)))
    }

    /// `quick`: files that are unchanged since they were last checked are not read again (a big game takes minutes).
    pub fn verify(&self, name: &str, quick: bool) -> Result<Check, String> {
        valid_id(name)?;
        let output = self.cli.output(Request::Verify { name, quick })?;
        Ok(view::parse_preflight(output.status.success(), &output.stdout))
    }

    /// `silent`: the title is stored in quiet mode (every run is silent, see `zts add --silent`). `gpu`: it may use the
    /// graphics card (Linux; on Windows it always can).
    pub fn add(&self, source: &Path, name: &str, executable: &str, kind: AppKind, silent: bool, gpu: bool) -> Result<Check, String> {
        import::validate(source, name, executable)?;
        let kind = import::kind_of(executable, kind);
        import::supported_on(kind, import::Host::current())?;
        let output = self.cli.output(Request::Add { name, source, executable, kind, silent, extras: cli::add_extras(cfg!(target_os = "linux"), gpu) })?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            return Err(if error.contains("already exists") {
                "This app name is already in the library. Choose a different name."
            } else if disk_is_full(&error) {
                "There is not enough free disk space for zts's copy of this app. Free some space and add it again."
            } else if error.contains("refused while") || error.contains("lock") {
                "The library is busy. Stop running apps and try again."
            } else {
                "Could not add this app. Check the selected folder and executable."
            }.into());
        }
        // `zts add` has just read every file.
        self.verify(name, true)
    }

    /// Starts the title; `quiet` runs a title that is not silent in silent mode this once. `true` = a quiet start: the
    /// launcher should get out of the way (see [`quiet_launch`]).
    pub fn play(&mut self, name: &str, quiet: bool) -> Result<bool, String> {
        valid_id(name)?;
        if self.closing {
            return Err("The desktop app is closing.".into());
        }
        let library = self.library()?;
        if library.pending.iter().any(|app| app == name) || library.instances.iter().any(|i| i.app == name && i.state != InstanceState::Stale) {
            return Err("This app is already starting or running.".into());
        }
        // `--silent` only when the user asked: a silent profile is silent on its own (zts reads the profile, not the list).
        let since = now_ms();
        let child = self.cli.play(name, quiet)?;
        self.notices.remove(name);
        self.stopped.remove(name);
        self.started.insert(name.into(), since);
        self.children.insert(name.into(), child);
        Ok(launches_quietly(&library, name, quiet))
    }

    /// What Play can start for this title: the added file and the programs its installer put in the box.
    pub fn programs(&self, name: &str) -> Result<view::Programs, String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Programs(name), PROGRAMS_LIMIT)?;
        if !output.status.success() {
            return Err("Could not look for installed programs. Run zts programs in a terminal for the details.".into());
        }
        serde_json::from_slice(&output.stdout).map_err(|_| "Could not read the list of installed programs.".into())
    }

    /// Makes `program` (`None`: the added file) what Play starts.
    pub fn choose_program(&self, name: &str, program: Option<&str>) -> Result<(), String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Choose { name, program }, PROGRAMS_LIMIT)?;
        if output.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(if is_in_use(&error) {
            "An app is still running. Stop it first, then choose the program."
        } else if error.contains("is not in this app's box") {
            "That program is no longer installed. Choose another one, or run the installer again."
        } else {
            "Could not choose this program. Run zts programs in a terminal for the details."
        }.into())
    }

    /// The title's window, sound and graphics card (Linux).
    pub fn settings(&self, name: &str) -> Result<Settings, String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Settings(name), PROGRAMS_LIMIT)?;
        if !output.status.success() {
            return Err("Could not read this app's settings. Run zts settings in a terminal for the details.".into());
        }
        serde_json::from_slice(&output.stdout).map_err(|_| "Could not read this app's settings.".into())
    }

    pub fn change_settings(&self, name: &str, settings: &Settings) -> Result<(), String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Set { name, settings }, PROGRAMS_LIMIT)?;
        if output.status.success() {
            return Ok(());
        }
        Err(if is_in_use(&String::from_utf8_lossy(&output.stderr)) {
            "This app is running. Stop it first, then change its settings."
        } else {
            "Could not change this app's settings. Run zts settings in a terminal for the details."
        }.into())
    }

    pub fn stop(&mut self, instance: &str) -> Result<(), String> {
        valid_id(instance)?;
        let output = self.cli.output(Request::Kill(instance))?;
        // An instance id is `<app>-<random hex>`.
        if let Some((app, _)) = instance.rsplit_once('-').filter(|(app, _)| output.status.success() && self.children.contains_key(*app)) {
            self.stopped.insert(app.into());
        }
        if output.status.success() { Ok(()) } else { Err("Could not confirm that the app stopped. Refresh its status and try again.".into()) }
    }

    pub fn resume_once(&self, instance: &str) -> Result<(), String> {
        valid_id(instance)?;
        let output = self.cli.output(Request::Resume(instance))?;
        if output.status.success() { Ok(()) } else { Err("Could not resume the app. Check its latest alert before trying again.".into()) }
    }

    /// Removes the title from the library: its stored copy and its saves (`zts remove --yes`). Never while this launcher
    /// is starting it or the library lists it as running; `zts remove` refuses a running instance on its own as well.
    pub fn remove(&mut self, name: &str) -> Result<(), String> {
        valid_id(name)?;
        let library = self.library()?;
        if library.pending.iter().any(|app| app == name) || library.instances.iter().any(|i| i.app == name && i.state != InstanceState::Stale) {
            return Err("This app is starting or running. Stop it first, then remove it.".into());
        }
        let output = self.cli.output_within(Request::Remove(name), REMOVE_LIMIT)?;
        if output.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(if error.contains("was removed, but its box folder") {
            "The app was removed, but some of its files could not be deleted. Run zts list in a terminal, then delete its folder under C:\\Sandbox by hand."
        } else if error.contains("running") {
            "This app is still running. Stop it first, then remove it."
        } else {
            "Could not remove this app. Run zts remove in a terminal for the details."
        }.into())
    }

    pub fn alerts(&self) -> Result<Vec<Alert>, String> {
        let output = self.cli.output(Request::Alerts)?;
        if !output.status.success() {
            return Err("Could not read the alerts.".into());
        }
        view::parse_alerts(&String::from_utf8_lossy(&output.stdout))
    }

    pub fn request_close(&mut self) -> CloseDecision {
        let library = self.library().ok();
        match close_plan(library.as_ref(), false) {
            ClosePlan::Exit => self.close_ui_only(),
            _ => CloseDecision::Ask,
        }
    }

    pub fn close_ui_only(&mut self) -> CloseDecision {
        self.closing = true;
        CloseDecision::Exit
    }

    pub fn stop_and_close(&mut self) -> Result<CloseDecision, String> {
        let library = self.library()?;
        match close_plan(Some(&library), true) {
            ClosePlan::Exit => Ok(self.close_ui_only()),
            ClosePlan::Stop(ids) => {
                for id in ids {
                    if let Err(e) = self.stop(&id) {
                        if self.library()?.instances.iter().any(|i| i.id == id && i.state != InstanceState::Stale) {
                            return Err(e);
                        }
                    }
                }
                Ok(if self.request_close() == CloseDecision::Exit { CloseDecision::Exit } else { CloseDecision::Wait })
            }
            _ => Ok(CloseDecision::Wait),
        }
    }
}

/// What `zts` says when a change of a title is refused because it (on Windows: any title) is running.
fn is_in_use(error: &str) -> bool {
    error.contains("refused while") || error.contains("in use by a run") || error.contains("lock")
}

/// ENOSPC / EDQUOT on Linux, ERROR_DISK_FULL / ERROR_HANDLE_DISK_FULL on Windows, as Rust prints them.
fn disk_is_full(error: &str) -> bool {
    let codes: &[&str] = if cfg!(windows) { &["(os error 112)", "(os error 39)"] } else { &["(os error 28)", "(os error 122)"] };
    codes.iter().any(|code| error.contains(code))
}

fn valid_id(value: &str) -> Result<(), String> {
    validate_name(value).map_err(|_| "This app selection is no longer valid. Refresh the library.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn library_with(apps: &[(&str, bool)]) -> Library {
        let json = serde_json::json!({
            "apps": apps.iter().map(|(name, silent)| serde_json::json!({ "name": name, "kind": "linux", "silent": silent })).collect::<Vec<_>>(),
            "instances": [],
        });
        view::parse_library(json.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn a_silent_title_is_launched_quietly_and_any_other_is_not() {
        let library = library_with(&[("quiet", true), ("loud", false)]);
        assert!(quiet_launch(&library, "quiet"));
        assert!(!quiet_launch(&library, "loud"));
        assert!(!quiet_launch(&library, "unknown"), "an app the library does not list gets no special treatment");
    }

    /// The notices point at the panel by the name its button has ("Alerts"); there is no "Protection activity" to open.
    #[test]
    fn exit_notices_point_at_the_alerts_button_by_its_name() {
        for code in [None, Some(3)] {
            let notice = exit_notice(code).unwrap();
            assert!(notice.contains("Alerts") && !notice.contains("Protection activity"), "{notice}");
        }
    }

    #[test]
    fn what_zts_says_about_a_running_app_and_a_full_disk_is_recognized() {
        assert!(is_in_use(r#"zts: another zts add or remove of "g" is in progress, or "g" is in use by a run (a launch holds it…); try again"#));
        assert!(!is_in_use("zts: no such app"));
        let full = std::io::Error::from_raw_os_error(if cfg!(windows) { 112 } else { 28 });
        assert!(disk_is_full(&format!("zts: copying big.pak: {full}")));
        assert!(!disk_is_full("zts: copying big.pak: Permission denied (os error 13)"));
    }

    #[test]
    fn a_kill_by_policy_is_told_to_the_user_and_a_clean_end_is_not() {
        assert_eq!(exit_notice(Some(0)), None);
        let killed = exit_notice(Some(3)).expect("exit 3 = killed by policy: the launcher must say so");
        assert!(killed.contains("security alert"), "{killed}");
        assert!(exit_notice(Some(65)).is_some() && exit_notice(Some(69)).is_some() && exit_notice(Some(77)).is_some());
        assert!(exit_notice(Some(1)).is_some());
        // A Windows crash of zts itself arrives as a negative code: never a clean end.
        assert!(exit_notice(Some(0xC000_0005_u32 as i32)).is_some());
    }

    /// The launcher stops a title with `zts kill`, never by signalling its `zts run`. A `zts run` that ended with no
    /// exit code was ended from outside (killed, out of memory): the title's protection state is unknown, so the user
    /// is told and a minimized launcher comes back.
    #[test]
    fn a_supervisor_that_ended_without_an_exit_code_is_told_and_brings_the_launcher_back() {
        let notice = exit_notice(None).expect("a supervisor ended by a signal is not a clean end");
        assert!(notice.contains("unexpectedly"), "{notice}");
        let mut library = library_with(&[("quiet", true)]);
        library.notices.insert("quiet".into(), notice.into());
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::ShowLauncher);
    }

    #[test]
    fn exit_3_is_a_plain_exit_only_when_the_alert_log_shows_the_title_ended_with_3_itself() {
        use view::RunEvidence;
        let stop = exit_notice(Some(3)).unwrap();
        // the log has a kill of this run: the security notice
        assert_eq!(exit_notice_checked(Some(3), || Some(RunEvidence::Killed)), Some(stop));
        // the log has the title's own exit record with code 3 and no kill: it exited with 3 itself, which says nothing
        // about a security alert
        let own = exit_notice_checked(Some(3), || Some(RunEvidence::ExitedWith(3))).expect("an exit code other than 0 is still told");
        assert!(!own.contains("security alert"), "{own}");
        // Anything else is not evidence of a plain exit, and a real stop must never be shown as a plain error: the log
        // could not be read, shows nothing of this run (the window is only the last records, the clock may have moved),
        // or has another exit code.
        assert_eq!(exit_notice_checked(Some(3), || None), Some(stop));
        assert_eq!(exit_notice_checked(Some(3), || Some(RunEvidence::Nothing)), Some(stop));
        assert_eq!(exit_notice_checked(Some(3), || Some(RunEvidence::ExitedWith(1))), Some(stop));
        // other codes never ask the log
        assert_eq!(exit_notice_checked(Some(0), || unreachable!()), None);
        assert_eq!(exit_notice_checked(Some(65), || unreachable!()), exit_notice(Some(65)));
    }

    #[test]
    fn a_title_paused_by_an_alert_brings_the_launcher_back_so_it_can_be_resumed_or_stopped() {
        let mut library = library_with(&[("quiet", true)]);
        library.pending.push("quiet".into());
        library.instances.push(view::Instance { id: "quiet-1".into(), app: "quiet".into(), state: InstanceState::Running });
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::Keep);
        library.instances[0].state = InstanceState::Frozen;
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::ShowLauncher, "frozen while the supervisor is alive: nothing else will tell the user");
        // another title's pause is not this title's
        library.instances[0].app = "other".into();
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::Keep);
    }

    #[test]
    fn one_failed_look_at_the_library_does_not_end_the_watch() {
        let mut failures = 0;
        // a failed look is tolerated, up to a limit; a good look in between starts the count again
        for _ in 0..(QUIET_WATCH_MAX_FAILURES - 1) {
            assert_eq!(quiet_step(Err(()), &mut failures), QuietWatch::Keep);
        }
        assert_eq!(quiet_step(Ok(QuietWatch::Keep), &mut failures), QuietWatch::Keep);
        assert_eq!(failures, 0, "a look that worked clears the count");
        for _ in 0..(QUIET_WATCH_MAX_FAILURES - 1) {
            assert_eq!(quiet_step(Err(()), &mut failures), QuietWatch::Keep);
        }
        // the limit: the state cannot be told any more, so the user gets the launcher back
        assert_eq!(quiet_step(Err(()), &mut failures), QuietWatch::ShowLauncher);
        // a verdict that is not Keep passes through
        assert_eq!(quiet_step(Ok(QuietWatch::Done), &mut 0), QuietWatch::Done);
        assert_eq!(quiet_step(Ok(QuietWatch::ShowLauncher), &mut 0), QuietWatch::ShowLauncher);
    }

    /// The quiet watcher counts failed looks, but it only reaches the count if a look ENDS. `zts list` is one of them, and
    /// it runs while the launcher's mutex is held: a list that never answers must be ended and counted as a failure.
    #[cfg(unix)]
    #[test]
    fn a_zts_list_that_never_answers_is_ended_and_reported_as_a_failed_look() {
        let (dir, _serial) = fake_zts("hang", "exec sleep 30");
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let started = std::time::Instant::now();
        let err = ui.library_within(std::time::Duration::from_millis(300)).unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "it did not wait for the list: {:?}", started.elapsed());
        assert!(err.contains("did not answer"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fake `zts` (a shell script) in a fresh folder, for the tests that drive [`Ui`] through the CLI. `body` sees the
    /// arguments as `$1…`. Writing an executable and running it at once can fail with ETXTBSY while another test thread
    /// forks (the child holds the write handle until it execs), so the script is run once with `__probe` until it starts.
    /// The guard runs these tests one at a time: [`Ui`] looks share the process-wide reader budget, and a hung look holds
    /// its two places until it is ended, so tests running side by side could fill it and be refused.
    #[cfg(unix)]
    pub(crate) fn fake_zts(tag: &str, body: &str) -> (std::path::PathBuf, std::sync::MutexGuard<'static, ()>) {
        use std::os::unix::fs::PermissionsExt;
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = std::env::temp_dir().join(format!("zts-ui-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("zts");
        std::fs::write(&fake, format!("#!/bin/sh\n[ \"$1\" = __probe ] && exit 0\n{body}\n")).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..200 {
            match std::process::Command::new(&fake).arg("__probe").status() {
                Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(std::time::Duration::from_millis(10)),
                other => {
                    other.unwrap();
                    break;
                }
            }
        }
        (dir, serial)
    }

    /// A folder is picked first and its .exe typed or changed later, so the platform chosen for the folder can be wrong:
    /// an .exe is added as a Windows program whatever the form still says.
    #[cfg(unix)]
    #[test]
    fn an_exe_is_added_as_a_windows_program_whatever_the_form_says() {
        let (dir, _serial) = fake_zts("kind", r#"[ "$1" = add ] && echo "$*" > "$(dirname "$0")/calls"; exit 0"#);
        let app = dir.join("app");
        std::fs::create_dir_all(&app).unwrap();
        let ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        for (exe, chosen, wanted) in [("Setup.EXE", AppKind::Linux, "--kind windows"), ("bin/game", AppKind::Linux, "--kind linux"), ("run", AppKind::Windows, "--kind windows")] {
            ui.add(&app, "demo", exe, chosen, false, false).unwrap();
            let call = std::fs::read_to_string(dir.join("calls")).unwrap();
            assert!(call.contains(wanted), "{exe}: {call}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_program_from_the_box_can_be_listed_and_chosen() {
        let (dir, _serial) = fake_zts(
            "programs",
            r#"case "$*" in
  "programs --json -- demo") printf '%s' '{"added":"setup.exe","chosen":null,"programs":["C:\\Games\\g.exe"]}' ;;
  'programs --use C:\Games\g.exe -- demo') echo chosen > "$(dirname "$0")/calls" ;;
  "programs --use-added -- demo") echo added > "$(dirname "$0")/calls" ;;
  *gone.exe*) echo "zts: that is not in this app's box" >&2; exit 64 ;;
  *) echo "zts: refused while other-1 is running" >&2; exit 69 ;;
esac"#,
        );
        let ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let found = ui.programs("demo").unwrap();
        assert_eq!((found.added.as_str(), found.chosen, found.programs), ("setup.exe", None, vec!["C:\\Games\\g.exe".to_string()]));
        ui.choose_program("demo", Some("C:\\Games\\g.exe")).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap().trim(), "chosen");
        ui.choose_program("demo", None).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap().trim(), "added");
        assert!(ui.choose_program("demo", Some("C:\\gone.exe")).unwrap_err().contains("no longer installed"));
        assert!(ui.choose_program("other", None).unwrap_err().contains("Stop it first"));
        assert!(ui.programs("../x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Remove deletes the stored copy and the saves, so the launcher never asks for it while the title runs or is being
    /// started; anything else is zts's to decide (`zts remove` refuses a running instance itself), and its refusal is shown.
    #[cfg(unix)]
    #[test]
    fn removing_refuses_a_running_title_and_otherwise_asks_zts() {
        let library = r#"{"apps":[{"name":"busy","kind":"linux"},{"name":"idle","kind":"linux"},{"name":"locked","kind":"linux"}],"instances":[{"id":"busy-1","app":"busy","state":"running"},{"id":"idle-0","app":"idle","state":"stale"}]}"#;
        let (dir, _serial) = fake_zts(
            "remove",
            &format!(
                "echo \"$*\" >> \"$(dirname \"$0\")/calls\"\ncase \"$1\" in\n  list) printf '%s' '{library}' ;;\n  remove) [ \"$5\" = locked ] && {{ echo 'zts: refused while locked is running' >&2; exit 1; }} ;;\nesac\nexit 0"
            ),
        );
        let calls = || std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let busy = ui.remove("busy").unwrap_err();
        assert!(busy.contains("Stop"), "{busy}");
        assert!(!calls().contains("remove"), "a running title was never handed to zts remove: {}", calls());
        ui.remove("idle").expect("a stale record does not block the launcher; zts decides");
        assert!(calls().lines().any(|l| l == "remove --yes --delete-box -- idle"), "{}", calls());
        let refused = ui.remove("locked").unwrap_err();
        assert!(!refused.is_empty() && !refused.contains("refused while"), "a plain message, not zts's raw text: {refused}");
        assert!(ui.remove("../x").is_err());
        assert!(!calls().contains("../x"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `zts run` ends with an error code when `zts kill` ended its title. After Stop that is what the user asked for;
    /// without it, it is still told.
    #[cfg(unix)]
    #[test]
    fn a_title_the_user_stopped_is_not_reported_as_an_error() {
        let library = r#"{"apps":[{"name":"my-game","kind":"linux"}],"instances":[]}"#;
        let (dir, _serial) = fake_zts(
            "stopped",
            &format!(
                "d=\"$(dirname \"$0\")\"\ncase \"$1\" in\n  list) printf '%s' '{library}' ;;\n  kill) touch \"$d/end\" ;;\n  run) while [ ! -e \"$d/end\" ]; do sleep 0.05; done; rm \"$d/end\"; exit 1 ;;\nesac\nexit 0"
            ),
        );
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let ended = |ui: &mut Ui| loop {
            let library = ui.library().unwrap();
            if library.pending.is_empty() {
                break library.notices.get("my-game").cloned();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        ui.play("my-game", false).unwrap();
        ui.stop("my-game-1a2b3c").unwrap();
        assert_eq!(ended(&mut ui), None);
        // The next run is a new one: an error of its own is told.
        ui.play("my-game", false).unwrap();
        std::fs::write(dir.join("end"), "").unwrap();
        assert_eq!(ended(&mut ui).as_deref(), exit_notice(Some(1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The page asks for the library every 2.5 s and the quiet watcher every second: two `zts list` processes for the same
    /// answer. The page's look is always fresh; the watcher's reuses a successful answer younger than its age limit.
    #[cfg(unix)]
    #[test]
    fn the_quiet_watcher_reuses_a_recent_library_instead_of_listing_again() {
        let (dir, _serial) = fake_zts(
            "reuse",
            "case \"$1\" in\n  list) echo list >> \"$(dirname \"$0\")/calls\"; printf '%s' '{\"apps\":[],\"instances\":[]}' ;;\nesac",
        );
        let lists = || std::fs::read_to_string(dir.join("calls")).unwrap_or_default().lines().count();
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        ui.library().unwrap();
        ui.library().unwrap();
        assert_eq!(lists(), 2, "the page's look is never served from the cache");
        ui.library_reusing(std::time::Duration::from_secs(60)).unwrap();
        assert_eq!(lists(), 2, "the watcher reused the page's answer");
        ui.library_reusing(std::time::Duration::ZERO).unwrap();
        assert_eq!(lists(), 3, "an answer older than the limit is not reused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed `zts list` is never kept, so the watcher does not reuse an old answer past a failure as if it were new.
    #[cfg(unix)]
    #[test]
    fn a_failed_list_clears_the_answer_the_watcher_may_reuse() {
        let (dir, _serial) = fake_zts(
            "reuse-fail",
            "case \"$1\" in\n  list) [ -e \"$(dirname \"$0\")/fail\" ] && exit 1; printf '%s' '{\"apps\":[],\"instances\":[]}' ;;\nesac",
        );
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        ui.library().unwrap();
        std::fs::write(dir.join("fail"), "").unwrap();
        assert!(ui.library().is_err());
        assert!(ui.library_reusing(std::time::Duration::from_secs(60)).is_err(), "the answer before the failure was not reused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A quiet start minimized the launcher at once, while the title was still in its launch checks (on Windows a minute
    /// or more): the user saw nothing happen. The launcher now waits until the library lists the title as running.
    #[test]
    fn a_quiet_title_minimizes_the_launcher_only_once_it_runs() {
        let mut library = library_with(&[("quiet", true)]);
        library.pending.push("quiet".into());
        assert!(!ready_to_minimize(&library, "quiet"), "only being started: the card shows Starting…");
        library.instances.push(view::Instance { id: "quiet-1".into(), app: "quiet".into(), state: InstanceState::Starting });
        assert!(!ready_to_minimize(&library, "quiet"), "the launch checks are still running");
        library.instances[0].state = InstanceState::Running;
        assert!(ready_to_minimize(&library, "quiet"));
        library.instances[0].app = "other".into();
        assert!(!ready_to_minimize(&library, "quiet"), "another title running is not this one");
        library.instances[0].app = "quiet".into();
        library.instances[0].state = InstanceState::Frozen;
        assert!(!ready_to_minimize(&library, "quiet"), "a paused title needs the user");
    }

    /// "Play quietly" on a card runs a title that is not silent in silent mode once; it is then watched like a silent one.
    #[test]
    fn a_title_played_quietly_once_is_launched_like_a_silent_one() {
        let library = library_with(&[("quiet", true), ("loud", false)]);
        assert!(launches_quietly(&library, "loud", true));
        assert!(!launches_quietly(&library, "loud", false));
        assert!(launches_quietly(&library, "quiet", false), "a silent profile stays silent whatever the card says");
    }

    #[test]
    fn a_minimized_quiet_title_brings_the_launcher_back_when_it_ends_with_a_notice() {
        let mut library = library_with(&[("quiet", true)]);
        library.pending.push("quiet".into());
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::Keep, "still running: keep waiting");
        library.pending.clear();
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::Done, "ended cleanly: nothing to show");
        library.notices.insert("quiet".into(), "stopped".into());
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::ShowLauncher, "ended with a notice: the user must see it");
        // a notice that arrives while the title is still being listed as pending counts at once (a policy kill is immediate)
        library.pending.push("quiet".into());
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::ShowLauncher);
        // another title's notice is not this title's
        library.notices.clear();
        library.notices.insert("other".into(), "x".into());
        assert_eq!(quiet_watch(&library, "quiet"), QuietWatch::Keep);
    }

    #[test]
    fn a_library_from_an_older_zts_without_the_field_is_not_silent() {
        let old = view::parse_library(br#"{"apps":[{"name":"game","kind":"linux"}],"instances":[]}"#).unwrap();
        assert!(!old.apps[0].silent);
        assert!(!quiet_launch(&old, "game"));
    }

    #[test]
    fn closing_an_idle_window_exits_and_one_with_an_app_asks() {
        // The idle launcher closes cleanly; with a title running (silent or not) it must ask what to do with it.
        let mut library = library_with(&[("quiet", true)]);
        assert_eq!(close_plan(Some(&library), false), ClosePlan::Exit);
        library.instances.push(view::Instance { id: "quiet-1".into(), app: "quiet".into(), state: InstanceState::Running });
        assert_eq!(close_plan(Some(&library), false), ClosePlan::Ask);
    }

    #[test]
    fn close_does_not_confuse_failed_listing_with_idle() {
        assert_eq!(close_plan(None, false), ClosePlan::Ask);
        assert_eq!(close_plan(Some(&Library::default()), false), ClosePlan::Exit);
    }

    #[test]
    fn close_keeps_starting_apps_in_view_until_they_can_be_stopped() {
        let mut library = Library { pending: vec!["app".into()], ..Library::default() };
        assert_eq!(close_plan(Some(&library), false), ClosePlan::Ask);
        assert_eq!(close_plan(Some(&library), true), ClosePlan::Wait);
        library.instances.push(view::Instance { id: "app-42".into(), app: "app".into(), state: InstanceState::Frozen });
        assert_eq!(close_plan(Some(&library), true), ClosePlan::Stop(vec!["app-42".into()]));
        library.pending.clear();
        library.instances[0].state = InstanceState::Stale;
        assert_eq!(close_plan(Some(&library), false), ClosePlan::Exit);
    }
}
