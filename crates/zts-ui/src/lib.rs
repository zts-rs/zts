mod cli;
pub mod import;
pub mod single;
pub mod startup;
pub mod terminal;
mod view;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Child;

use cli::{Cli, Request};
pub use cli::{Adding, Progress, Start};
use serde::Serialize;
use zts_core::profile::{validate_name, AppKind};
use zts_core::programs;
use zts_core::report::{self, RunReport};

pub use view::{Added, Drive, Alert, Check, InstanceState, Library, Programs, Readiness, Settings};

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

/// What the Add dialog asks for.
#[derive(Clone, Copy, Debug)]
pub struct NewApp<'a> {
    /// A file, or the app's folder.
    pub source: &'a Path,
    pub name: &'a str,
    /// Relative to the folder; for a file its own name.
    pub executable: &'a str,
    pub kind: AppKind,
    pub silent: bool,
    pub gpu: bool,
    /// For a file: the names of the files next to it that are copied with it (an installer's archives).
    pub parts: &'a [String],
}

/// How long the search of a title's box (or storing the choice) may take. The search itself is bounded too.
const PROGRAMS_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long `zts remove` may take while the launcher's mutex is held (Windows also rewrites and reloads Sandboxie's
/// configuration). A big game is tens of gigabytes in many thousand files, and nothing continues a delete of its box folder
/// that is ended part-way, so this only ends a remove that hangs.
const REMOVE_LIMIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

const NOT_STOPPED: &str = "Could not confirm that the app stopped. Refresh its status and try again.";

/// How long Remove waits for a run that was just stopped to let go of the store: 5 s in all.
const LET_GO_TRIES: u32 = 20;
const LET_GO_PAUSE: std::time::Duration = std::time::Duration::from_millis(250);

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

/// What the launcher says about a run that ended, with the reason if zts wrote one (`zts run --report`). `asked`: the user
/// pressed Stop, so an error code is no news. `installs`: an installer that is done at once is no news either. Without a report (zts itself was ended, or could not write it) the code
/// is all there is, and `evidence` as in [`exit_notice_checked`].
fn end_notice(code: Option<i32>, report: Option<&RunReport>, asked: bool, installs: bool, evidence: impl FnOnce() -> Option<view::RunEvidence>) -> Option<String> {
    let plain_error = exit_notice(Some(1));
    let Some(report) = report else {
        return exit_notice_checked(code, evidence).filter(|m| !(asked && Some(*m) == plain_error)).map(Into::into);
    };
    if report.policy_stop {
        return exit_notice(Some(3)).map(Into::into);
    }
    if let Some(error) = &report.error {
        // Files of zts's copy that are gone or changed: which ones, and what to do about it.
        let problems: Vec<String> = error.lines().filter_map(|line| line.strip_prefix("  - ")).map(str::to_string).collect();
        if code == Some(65) && problems.iter().any(|p| ["missing: ", "modified: ", "unexpected new entry: "].iter().any(|start| p.starts_with(start))) {
            return Some(view::changed_files(&problems));
        }
        let what = exit_notice(code).filter(|m| Some(*m) != plain_error && code != Some(3));
        return match what {
            Some(message) => Some(with_reason(message, error)),
            None if asked => None,
            None => Some(with_reason("zts could not run this app.", error)),
        };
    }
    if asked {
        return None;
    }
    if report.exit_code == Some(0) {
        let seconds = report.ran_ms.filter(|ms| *ms < AT_ONCE_MS && !installs)? / 1000;
        let after = match seconds {
            0 => "at once".to_string(),
            1 => "after 1 second".to_string(),
            n => format!("after {n} seconds"),
        };
        let hint = report.hint.as_ref().map(|hint| format!(" {}.", report::sentence(hint))).unwrap_or_default();
        return Some(format!("The app closed by itself {after}, without an error. Games that need Steam, another launcher or the internet do that. If this was not the game itself, press Programs and choose another one.{hint}"));
    }
    Some(match report.why_it_ended() {
        Some(why) => format!("The app closed with an error: {why}."),
        None => plain_error?.into(),
    })
}

/// An app that ends cleanly sooner than this was probably never seen by the user, who pressed Play and is still waiting.
const AT_ONCE_MS: u64 = 8_000;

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

/// A running `zts run`.
struct Run {
    child: Child,
    /// Where it writes its report.
    report: Option<PathBuf>,
    /// When it was started (ms since the epoch), to tell this run's alerts from older ones.
    since: u64,
    /// It runs an installer.
    installs: bool,
}

pub struct Ui {
    cli: Cli,
    /// The running `zts run` of each title.
    children: BTreeMap<String, Run>,
    reports: Option<PathBuf>,
    notices: BTreeMap<String, String>,
    /// Titles whose running instance the user ended with Stop: their `zts run` then exits with an error code.
    stopped: BTreeSet<String>,
    closing: bool,
    /// The last successful `zts list --json` answer and when it was read, for [`Ui::library_reusing`].
    last_list: Option<(std::time::Instant, Vec<u8>)>,
}

/// How old an answer of `zts list` the quiet watcher may reuse instead of starting another one: the page asks every 2.5 s.
pub const QUIET_WATCH_LIST_AGE: std::time::Duration = std::time::Duration::from_secs(2);

impl Ui {
    pub fn beside(executable: &Path) -> Result<Self, String> {
        Ok(Self { cli: Cli::beside(executable)?, children: BTreeMap::new(), reports: None, notices: BTreeMap::new(), stopped: BTreeSet::new(), closing: false, last_list: None })
    }

    /// Has zts write what became of each run into `dir` (created if missing), for [`end_notice`].
    pub fn reporting_in(mut self, dir: &Path) -> Self {
        self.reports = Some(dir.to_path_buf());
        self
    }

    /// Where the next run of `name` writes its report: a new file. `None`: nowhere, so the run goes without one.
    fn report_file(&self, name: &str) -> Option<PathBuf> {
        let dir = self.reports.as_ref()?;
        single::create_private_dir(dir).ok()?;
        let file = dir.join(format!("{name}.run.json"));
        // One left by an earlier launcher must never be read as this run's.
        match std::fs::remove_file(&file) {
            Ok(()) => Some(file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(file),
            Err(_) => None,
        }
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
        let notices = &mut self.notices;
        let stopped = &mut self.stopped;
        self.children.retain(|name, run| match run.child.try_wait() {
            Ok(Some(status)) => {
                let evidence = || {
                    let output = cli.output_within(Request::Alerts, ALERT_LOOK_LIMIT).ok().filter(|o| o.status.success())?;
                    view::run_evidence(&String::from_utf8_lossy(&output.stdout), name, run.since).ok()
                };
                let asked = stopped.remove(name);
                let report = run.report.as_deref().and_then(RunReport::load);
                if let Some(file) = &run.report {
                    let _ = std::fs::remove_file(file);
                }
                if let Some(message) = end_notice(status.code(), report.as_ref(), asked, run.installs, evidence) {
                    notices.insert(name.clone(), message);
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
        library.terminal = cfg!(target_os = "linux");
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
    /// `adding` can end it from another thread, and `tell` hears how far it is.
    pub fn add(&self, app: &NewApp<'_>, adding: &Adding, tell: &dyn Fn(Progress)) -> Result<Check, String> {
        let NewApp { source, name, executable, silent, parts, .. } = *app;
        let kind = import::kind_of(executable, app.kind);
        let executable = &programs::inside(executable, kind);
        import::validate(source, name, executable)?;
        import::supported_on(kind, import::Host::current())?;
        let request = Request::Add { name, source, executable, kind, silent, extras: cli::add_extras(cfg!(target_os = "linux"), app.gpu), parts };
        let Some(output) = self.cli.add(request, adding, tell)? else {
            return Err("Adding was cancelled. Nothing was kept.".into());
        };
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            return Err(if error.contains("already exists") {
                "This app name is already in the library. Choose a different name.".into()
            } else if disk_is_full(&error) {
                let or = if error.contains("`zts drive ") { ", or choose another drive under \"Keep apps on\"," } else { "" };
                with_reason(&format!("There is not enough free disk space for zts's copy of this app. Free some space{or} and add it again."), &error)
            } else if is_in_use(&error) {
                "The library is busy. Stop running apps and try again.".into()
            } else {
                with_reason("Could not add this app.", &error)
            });
        }
        // `zts add` has just read every file.
        let mut check = self.verify(name, true)?;
        for warning in warnings(&String::from_utf8_lossy(&output.stderr)) {
            check.message = format!("{} {warning}.", check.message);
        }
        Ok(check)
    }

    /// Starts the title; `quiet` runs a title that is not silent in silent mode this once. `true` = a quiet start: the
    /// launcher should get out of the way (see [`quiet_launch`]).
    pub fn play(&mut self, name: &str, quiet: bool) -> Result<bool, String> {
        self.start(name, quiet, |cli, report| cli.play(name, quiet, report))
    }

    /// Starts the title in the user's terminal (Linux): for an installer that asks its questions in text.
    pub fn play_in_terminal(&mut self, name: &str) -> Result<(), String> {
        self.start(name, false, |cli, report| cli.play_in_terminal(name, report)).map(|_| ())
    }

    fn start(&mut self, name: &str, quiet: bool, run: impl FnOnce(&Cli, Option<&Path>) -> Result<Child, String>) -> Result<bool, String> {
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
        let report = self.report_file(name);
        let child = run(&self.cli, report.as_deref())?;
        self.notices.remove(name);
        self.stopped.remove(name);
        let installs = library.apps.iter().any(|app| app.name == name && app.installer && app.program.is_none());
        self.children.insert(name.into(), Run { child, report, since, installs });
        Ok(launches_quietly(&library, name, quiet))
    }

    /// What Play can start for this title: the added file and the programs its installer put in the box.
    pub fn programs(&self, name: &str) -> Result<view::Programs, String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Programs(name), PROGRAMS_LIMIT)?;
        if !output.status.success() {
            return Err(with_reason("Could not look for installed programs.", &String::from_utf8_lossy(&output.stderr)));
        }
        serde_json::from_slice(&output.stdout).map_err(|_| "Could not read the list of installed programs.".into())
    }

    /// Makes `start` what Play starts from now on.
    pub fn choose_program(&self, name: &str, start: Start<'_>) -> Result<(), String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Choose { name, start }, PROGRAMS_LIMIT)?;
        if output.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(if is_in_use(&error) {
            "An app is still running. Stop it first, then choose the program.".into()
        } else if error.contains("is not in this app's box") {
            "That program is no longer installed. Choose another one, or run the installer again.".into()
        } else {
            with_reason("Could not choose this program.", &error)
        })
    }

    /// The title's window, sound and graphics card (Linux).
    pub fn settings(&self, name: &str) -> Result<Settings, String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Settings(name), PROGRAMS_LIMIT)?;
        if !output.status.success() {
            return Err(with_reason("Could not read this app's settings.", &String::from_utf8_lossy(&output.stderr)));
        }
        serde_json::from_slice(&output.stdout).map_err(|_| "Could not read this app's settings.".into())
    }

    pub fn change_settings(&self, name: &str, settings: &Settings) -> Result<(), String> {
        valid_id(name)?;
        let output = self.cli.output_within(Request::Set { name, settings }, PROGRAMS_LIMIT)?;
        if output.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(if is_in_use(&error) {
            "This app is running. Stop it first, then change its settings.".into()
        } else {
            with_reason("Could not change this app's settings.", &error)
        })
    }

    /// The drives that can hold apps (Windows; nothing to choose elsewhere).
    pub fn drives(&self) -> Result<Vec<view::Drive>, String> {
        if cfg!(windows) { self.drives_from_zts() } else { Ok(Vec::new()) }
    }

    fn drives_from_zts(&self) -> Result<Vec<view::Drive>, String> {
        let output = self.cli.output_within(Request::Drives, PROGRAMS_LIMIT)?;
        if !output.status.success() {
            return Err(with_reason("Could not list the drives.", &String::from_utf8_lossy(&output.stderr)));
        }
        view::parse_drives(&output.stdout)
    }

    /// Apps are kept on `drive` (`D:`) from now on; each drive has its own.
    pub fn use_drive(&mut self, drive: &str) -> Result<(), String> {
        if !matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic()) {
            return Err("Choose one of the drives.".into());
        }
        let output = self.cli.output_within(Request::UseDrive(drive), PROGRAMS_LIMIT)?;
        self.last_list = None;
        if output.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(if is_in_use(&error) {
            "An app is still running. Stop it first, then change the drive.".into()
        } else {
            with_reason("Could not use this drive.", &error)
        })
    }

    pub fn stop(&mut self, instance: &str) -> Result<(), String> {
        valid_id(instance)?;
        let output = self.cli.output(Request::Kill(instance))?;
        // An instance id is `<app>-<random hex>`.
        if let Some((app, _)) = instance.rsplit_once('-').filter(|(app, _)| output.status.success() && self.children.contains_key(*app)) {
            self.stopped.insert(app.into());
        }
        if output.status.success() { Ok(()) } else { Err(NOT_STOPPED.into()) }
    }

    /// Stop on the page. `zts kill` can take a while, so it runs without the launcher's mutex: the page goes on reading the
    /// library. The title's `zts run` may end before the kill does, so the title is noted as stopped by the user first, and
    /// the note goes again if the kill failed.
    pub fn stop_shared(ui: &std::sync::Mutex<Ui>, instance: &str) -> Result<(), String> {
        const CLOSED: &str = "The desktop app could not open its session.";
        valid_id(instance)?;
        // An instance id is `<app>-<random hex>`.
        let app = instance.rsplit_once('-').map_or(instance, |(app, _)| app);
        let (cli, noted) = {
            let mut ui = ui.lock().map_err(|_| CLOSED)?;
            (ui.cli.clone(), ui.children.contains_key(app) && ui.stopped.insert(app.into()))
        };
        let killed = cli.output(Request::Kill(instance)).is_ok_and(|output| output.status.success());
        if killed {
            return Ok(());
        }
        if noted {
            ui.lock().map_err(|_| CLOSED)?.stopped.remove(app);
        }
        Err(NOT_STOPPED.into())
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
        let mut output = self.cli.output_within(Request::Remove(name), REMOVE_LIMIT)?;
        // Nothing the library lists is running, but a run that was just stopped holds the store until it has cleaned up.
        for _ in 0..LET_GO_TRIES {
            if !String::from_utf8_lossy(&output.stderr).contains("the zts store is locked by") {
                break;
            }
            std::thread::sleep(LET_GO_PAUSE);
            output = self.cli.output_within(Request::Remove(name), REMOVE_LIMIT)?;
        }
        if output.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(if error.contains("was removed, but its box folder") {
            with_reason("The app was removed, but some of its files could not be deleted.", &error)
        } else if error.contains("running") || is_in_use(&error) {
            "An app is still running. Stop it first, then remove this one.".into()
        } else {
            with_reason("Could not remove this app.", &error)
        })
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
    ["refused while", "in use by a run", "is in progress", "is locked by", "has a launch starting", "locking the zts store", "locking title"].iter().any(|text| error.contains(text))
}

/// Why zts could not do it, in its own words: the last thing it said on stderr that is no note or warning, on one line.
fn reason(stderr: &str) -> Option<String> {
    let mut said: Option<String> = None;
    for line in stderr.lines().map(str::trim_end).filter(|line| !line.trim().is_empty()) {
        match (line.strip_prefix("  - "), &mut said) {
            (Some(item), Some(text)) => {
                text.push_str(if text.ends_with(':') { " " } else { "; " });
                text.push_str(item);
            }
            _ => {
                let line = line.strip_prefix("zts: ").unwrap_or(line);
                if !line.starts_with("note:") && !line.starts_with("warning:") {
                    said = Some(line.to_string());
                }
            }
        }
    }
    const LONGEST: usize = 400;
    said.map(|text| if text.chars().count() > LONGEST { text.chars().take(LONGEST).chain(['…']).collect() } else { text })
}

/// What zts warned about while it did what it was asked to.
fn warnings(stderr: &str) -> Vec<String> {
    stderr.lines().filter_map(|line| line.strip_prefix("zts: warning: ")).map(|text| {
        let mut letters = text.trim_end().chars();
        letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default()
    }).collect()
}

/// `message`, and what zts said about it.
fn with_reason(message: &str, stderr: &str) -> String {
    reason(stderr).map_or_else(|| message.to_string(), |why| format!("{message} zts said: {why}"))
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
        assert!(is_in_use("zts: refused while any title is running: the zts store is locked by a zts run; stop it (or `zts kill`) first"));
        assert!(is_in_use("zts: an add or remove of \"g\" is in progress; try again"));
        // Sherlock's files are not a lock.
        assert!(!is_in_use("zts: copying /games/Sherlock/a.pak: Permission denied (os error 13)"));
        let full = std::io::Error::from_raw_os_error(if cfg!(windows) { 112 } else { 28 });
        assert!(disk_is_full(&format!("zts: copying big.pak: {full}")));
        assert!(!disk_is_full("zts: copying big.pak: Permission denied (os error 13)"));
    }

    /// "Could not add this app" helps nobody, neither the user nor whoever they ask: zts said why.
    #[test]
    fn the_reason_zts_gave_is_the_last_thing_it_said_that_is_no_note() {
        let said = "zts: note: no graphics card was found; the app draws in software\nzts: copying C:\\Games\\a.pak: Access is denied. (os error 5)\n";
        assert_eq!(reason(said).as_deref(), Some("copying C:\\Games\\a.pak: Access is denied. (os error 5)"));
        let list = "zts: profile validation failed:\n  - --exe: \"a:b\": bad\n  - app.executable: windows apps must point at a .exe\n";
        assert_eq!(reason(list).as_deref(), Some("profile validation failed: --exe: \"a:b\": bad; app.executable: windows apps must point at a .exe"));
        assert_eq!(reason("zts: warning: x\nthread main panicked\n").as_deref(), Some("thread main panicked"));
        assert_eq!(reason("  \n"), None);
        assert!(reason(&format!("zts: {}", "é".repeat(2000))).unwrap().chars().count() <= 401);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_add_says_why() {
        let (dir, _guard) = fake_zts("add-why", "echo 'zts: copying /x/a.pak: Input/output error (os error 5)' >&2; exit 1");
        let ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let source = dir.join("Game.exe");
        std::fs::write(&source, b"MZ").unwrap();
        let app = NewApp { source: &source, name: "g", executable: "Game.exe", kind: AppKind::Windows, silent: false, gpu: false, parts: &[] };
        let e = ui.add(&app, &Adding::default(), &|_| {}).unwrap_err();
        assert!(e.contains("Input/output error (os error 5)"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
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

    /// "The app closed with an error" helps nobody. What zts and the title said about it does.
    #[test]
    fn the_end_of_a_run_is_told_with_its_reason() {
        let told = |code: i32, report: RunReport| end_notice(Some(code), Some(&report), false, false, || unreachable!("the report says it"));
        let refused = |error: &str| RunReport { error: Some(error.into()), ..RunReport::default() };
        let ended = |code: i32, ran_ms: u64| RunReport { exit_code: Some(code), ran_ms: Some(ran_ms), ..RunReport::default() };

        let tools = told(69, refused("required external tools are missing:\n  - wine (Wine) needed for Windows apps; install hint: pacman -S wine")).unwrap();
        assert!(tools.contains("could not start") && tools.contains("pacman -S wine"), "{tools}");
        let gone = told(65, refused("preflight failed:\n  - missing: bin/steam_api64.dll")).unwrap();
        assert!(gone.contains("lost bin/steam_api64.dll") && gone.contains("antivirus"), "{gone}");
        let check = told(65, refused("preflight failed:\n  - game.exe: the file changed since it was added")).unwrap();
        assert!(check.contains("security checks") && check.contains("the file changed"), "{check}");
        let other = told(1, refused("sandbox error: the box could not be emptied")).unwrap();
        assert!(other.contains("could not run this app") && other.contains("the box could not be emptied"), "{other}");

        let dll = told(1, RunReport { clue: Some("d3dx9_43.dll is missing".into()), ..ended(53, 700) }).unwrap();
        assert!(dll.contains("closed with an error") && dll.contains("d3dx9_43.dll is missing"), "{dll}");
        let crash = told(1, ended(0xC000_0005_u32 as i32, 90_000)).unwrap();
        assert!(crash.contains("it crashed (code 0xC0000005)"), "{crash}");
        assert_eq!(told(1, ended(1, 90_000)).as_deref(), exit_notice(Some(1)));

        // A clean end is only news when it came at once: the user pressed Play and saw nothing.
        assert_eq!(told(0, ended(0, 90_000)), None);
        let at_once = told(0, ended(0, 2_300)).unwrap();
        assert!(at_once.contains("2 seconds") && at_once.contains("Steam"), "{at_once}");
        // A game that says itself that it has no graphics often ends cleanly after that.
        let hint = told(0, RunReport { hint: Some("this PC has no driver".into()), ..ended(0, 2_300) }).unwrap();
        assert!(hint.contains("2 seconds") && hint.contains("This PC has no driver"), "{hint}");
    }

    #[test]
    fn a_stop_by_zts_or_by_the_user_is_told_as_such_whatever_the_report_adds() {
        let killed = RunReport { policy_stop: true, exit_code: Some(0xC000_0005_u32 as i32), ran_ms: Some(10), ..RunReport::default() };
        assert_eq!(end_notice(Some(3), Some(&killed), true, false, || unreachable!()).as_deref(), exit_notice(Some(3)));
        // The report knows that nobody stopped a title that ends with 3 by itself.
        let own = RunReport { exit_code: Some(3), ran_ms: Some(90_000), ..RunReport::default() };
        assert_eq!(end_notice(Some(3), Some(&own), false, false, || unreachable!()).as_deref(), exit_notice(Some(1)));
        // Stop: the title ends with an error code, or at once and cleanly; neither is news.
        for (code, exit) in [(1, 1), (0, 0), (137, 137)] {
            let r = RunReport { exit_code: Some(exit), ran_ms: Some(500), ..RunReport::default() };
            assert_eq!(end_notice(Some(code), Some(&r), true, false, || unreachable!()), None);
        }
        // No report: as before.
        // An archive that unpacks itself is done in a second: that is no app that closed by itself.
        let done = RunReport { exit_code: Some(0), ran_ms: Some(500), ..RunReport::default() };
        assert!(end_notice(Some(0), Some(&done), false, false, || unreachable!()).unwrap().contains("closed by itself"));
        assert_eq!(end_notice(Some(0), Some(&done), false, true, || unreachable!()), None);
        assert_eq!(end_notice(Some(3), None, false, false, || None).as_deref(), exit_notice(Some(3)));
        assert_eq!(end_notice(None, None, false, false, || unreachable!()).as_deref(), exit_notice(None));
        assert_eq!(end_notice(Some(1), None, true, false, || unreachable!()), None);
    }

    /// The whole way: zts writes the report where the launcher asked, and a report of an earlier run is never read for a
    /// run that wrote none.
    #[cfg(unix)]
    #[test]
    fn a_run_that_fails_says_why_on_the_page() {
        let (dir, _serial) = fake_zts(
            "why",
            "d=\"$(dirname \"$0\")\"\ncase \"$1\" in\n  list) printf '%s' '{\"apps\":[{\"name\":\"my-game\",\"kind\":\"linux\"}],\"instances\":[]}' ;;\n  run) [ \"$2\" = --report ] || exit 9; [ -e \"$d/mute\" ] || printf '%s' '{\"exit_code\":127,\"ran_ms\":40,\"clue\":\"libfoo.so is missing\"}' > \"$3\"; exit 127 ;;\nesac\nexit 0",
        );
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap().reporting_in(&dir.join("reports"));
        let mut ended = || {
            ui.play("my-game", false).unwrap();
            loop {
                let library = ui.library().unwrap();
                if library.pending.is_empty() {
                    break library.notices.get("my-game").cloned().unwrap();
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        let told = ended();
        assert!(told.contains("libfoo.so is missing"), "{told}");
        assert_eq!(std::fs::read_dir(dir.join("reports")).unwrap().count(), 0, "a report is read once");
        std::fs::write(dir.join("reports/my-game.run.json"), r#"{"clue":"an old one"}"#).unwrap();
        std::fs::write(dir.join("mute"), "").unwrap();
        assert_eq!(Some(ended().as_str()), exit_notice(Some(127)));
        let _ = std::fs::remove_dir_all(&dir);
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

    /// Windows: the drive that holds the apps can be changed, also when the chosen one is gone and nothing else answers.
    #[cfg(unix)]
    #[test]
    fn the_drives_are_offered_and_one_can_be_chosen() {
        let (dir, _serial) = fake_zts(
            "drives",
            r#"d="$(dirname "$0")"
[ "$*" = "drive --json" ] && printf '[{"drive":"C:","free":5400000000,"apps":27,"current":true},{"drive":"D:","free":null,"apps":1,"current":false}]' && exit 0
[ "$1" = drive ] && echo "$2" > "$d/calls" && [ ! -e "$d/busy" ] && exit 0
echo "zts: usage: refused while any title is running: x" >&2; exit 64"#,
        );
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let drives = ui.drives_from_zts().unwrap();
        assert_eq!(drives.iter().map(|d| (d.drive.as_str(), d.label.as_str(), d.current)).collect::<Vec<_>>(), [("C:", "C: · 5.4 GB free · 27 apps", true), ("D:", "D: · 1 app", false)]);
        ui.use_drive("D:").unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap(), "D:\n");
        std::fs::write(dir.join("busy"), "").unwrap();
        assert!(ui.use_drive("D:").unwrap_err().contains("running"));
        for bad in ["", "--json", "D:\\x"] {
            assert!(ui.use_drive(bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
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
        for (exe, chosen, wanted) in [("Setup.EXE", AppKind::Linux, "--kind windows"), ("bin/game", AppKind::Linux, "--kind linux"), ("run", AppKind::Windows, "--kind windows"), (".\\bin\\Game.exe", AppKind::Linux, "--exe bin/Game.exe")] {
            ui.add(&NewApp { source: &app, name: "demo", executable: exe, kind: chosen, silent: false, gpu: false, parts: &[] }, &Adding::default(), &|_| {}).unwrap();
            let call = std::fs::read_to_string(dir.join("calls")).unwrap();
            assert!(call.contains(wanted), "{exe}: {call}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A big game is copied for minutes: the page hears how far it is, and Cancel ends it and has zts take the half away.
    #[cfg(unix)]
    #[test]
    fn an_add_tells_how_far_it_is_and_can_be_cancelled() {
        let (dir, _serial) = fake_zts(
            "progress",
            r#"d="$(dirname "$0")"
case "$1" in
  add) echo "$2" > "$d/calls"; echo "progress copying 7"; echo "progress checking 100"; echo "added demo"
       [ -e "$d/slow" ] && exec sleep 20 ;;
  tidy) echo tidy >> "$d/calls" ;;
  verify) printf '%s' '{"passed":true,"problems":[]}' ;;
esac
exit 0"#,
        );
        let app = dir.join("app");
        std::fs::create_dir_all(&app).unwrap();
        let ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let new = NewApp { source: &app, name: "demo", executable: "game", kind: AppKind::Linux, silent: false, gpu: false, parts: &[] };
        let told = std::sync::Mutex::new(Vec::new());
        let adding = Adding::default();
        ui.add(&new, &adding, &|p| told.lock().unwrap().push((p.step, p.percent))).unwrap();
        assert_eq!(*told.lock().unwrap(), [("copying".to_string(), 7), ("checking".to_string(), 100)]);
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap(), "--progress\n");

        std::fs::write(dir.join("slow"), "").unwrap();
        let begun = std::time::Instant::now();
        let e = ui
            .add(&new, &adding, &|p| {
                if p.percent == 100 {
                    adding.cancel();
                }
            })
            .unwrap_err();
        assert!(e.contains("cancelled"), "{e}");
        assert!(begun.elapsed() < std::time::Duration::from_secs(10));
        assert!(std::fs::read_to_string(dir.join("calls")).unwrap().ends_with("tidy\n"));
        // The next one is a new add.
        std::fs::remove_file(dir.join("slow")).unwrap();
        ui.add(&new, &adding, &|_| {}).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The archives of an installer that is added alone go with it, each named to zts.
    #[cfg(unix)]
    #[test]
    fn an_installer_is_added_with_its_archives() {
        let (dir, _serial) = fake_zts("parts", r#"[ "$1" = add ] && printf '%s|' "$@" > "$(dirname "$0")/calls"; exit 0"#);
        let setup = dir.join("setup.exe");
        std::fs::write(&setup, b"MZ").unwrap();
        let ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let parts = ["fg-01.bin".to_string(), "fg 02.bin".to_string()];
        let new = NewApp { source: &setup, name: "game", executable: "setup.exe", kind: AppKind::Windows, silent: false, gpu: false, parts: &parts };
        ui.add(&new, &Adding::default(), &|_| {}).unwrap();
        let call = std::fs::read_to_string(dir.join("calls")).unwrap();
        assert!(call.contains("|--with|fg-01.bin|--with|fg 02.bin|") && call.find("--with") < call.find("|--|"), "{call}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `zts kill` answers when the box is empty; the run that watched it still holds the store for a moment. Remove right
    /// after Stop waits for that instead of calling the app running.
    #[cfg(unix)]
    #[test]
    fn remove_right_after_stop_waits_for_the_run_to_let_go() {
        let (dir, _serial) = fake_zts(
            "letgo",
            r#"d="$(dirname "$0")"
case "$1" in
  list) printf '%s' '{"apps":[{"name":"game","kind":"windows"}],"instances":[]}' ;;
  remove) echo x >> "$d/tries"; [ "$(wc -l < "$d/tries")" -ge 3 ] || { echo 'zts: usage: refused while any title is running: the zts store is locked by game-1' >&2; exit 64; } ;;
esac"#,
        );
        let mut ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        ui.remove("game").unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("tries")).unwrap().lines().count(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The card says Install for an app whose added file is an installer.
    #[test]
    fn the_library_knows_an_installer() {
        let library = view::parse_library(
            br#"{"apps":[{"name":"a","kind":"windows","entry":"setup.exe"},{"name":"b","kind":"windows","entry":"sub/Setup_Game.exe"},{"name":"c","kind":"windows","entry":"game.exe"},{"name":"d","kind":"linux","entry":"start.sh"},{"name":"e","kind":"windows"},{"name":"f","kind":"linux","entry":"Some_Game_1_2_3_45678.sh"},{"name":"g","kind":"linux","entry":"game-1.0.run"}],"instances":[]}"#,
        )
        .unwrap();
        assert_eq!(library.apps.iter().map(|a| a.installer).collect::<Vec<_>>(), [true, true, false, false, false, true, true]);
    }

    #[cfg(unix)]
    #[test]
    fn a_program_from_the_box_can_be_listed_and_chosen() {
        let (dir, _serial) = fake_zts(
            "programs",
            r#"case "$*" in
  "programs --json -- demo") printf '%s' '{"added":"setup.exe","chosen":null,"programs":["C:\\Games\\g.exe"],"files":["setup.exe","portable.exe"]}' ;;
  'programs --use C:\Games\g.exe -- demo') echo chosen > "$(dirname "$0")/calls" ;;
  "programs --use-added -- demo") echo added > "$(dirname "$0")/calls" ;;
  "programs --use-file portable.exe -- demo") echo file > "$(dirname "$0")/calls" ;;
  *gone.exe*) echo "zts: that is not in this app's box" >&2; exit 64 ;;
  *) echo "zts: refused while other-1 is running" >&2; exit 69 ;;
esac"#,
        );
        let ui = Ui::beside(&dir.join("zts-ui")).unwrap();
        let found = ui.programs("demo").unwrap();
        assert_eq!((found.added.as_str(), found.chosen, found.programs), ("setup.exe", None, vec!["C:\\Games\\g.exe".to_string()]));
        assert_eq!(found.files, ["setup.exe", "portable.exe"]);
        ui.choose_program("demo", Start::InBox("C:\\Games\\g.exe")).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap().trim(), "chosen");
        ui.choose_program("demo", Start::OfTheAdded("portable.exe")).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap().trim(), "file");
        ui.choose_program("demo", Start::Added).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap().trim(), "added");
        assert!(ui.choose_program("demo", Start::InBox("C:\\gone.exe")).unwrap_err().contains("no longer installed"));
        assert!(ui.choose_program("other", Start::Added).unwrap_err().contains("Stop it first"));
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

    /// Stop as the page does it, against the launcher's shared state. The title's `zts run` ends while `zts kill` is still
    /// working and the page reads the library in between: that must neither wait for the kill nor call the end an error.
    /// A kill that failed stopped nothing, so a later error of the title is told.
    #[cfg(unix)]
    #[test]
    fn stop_on_the_page_is_remembered_by_the_launcher_and_does_not_hold_it_up() {
        let (dir, _serial) = fake_zts(
            "stop-shared",
            "d=\"$(dirname \"$0\")\"\ncase \"$1\" in\n  list) printf '%s' '{\"apps\":[{\"name\":\"my-game\",\"kind\":\"linux\"}],\"instances\":[]}' ;;\n  kill) [ -e \"$d/refuse\" ] && exit 1; touch \"$d/end\"; while [ ! -e \"$d/killed\" ]; do sleep 0.05; done ;;\n  run) while [ ! -e \"$d/end\" ]; do sleep 0.05; done; rm \"$d/end\"; exit 1 ;;\nesac\nexit 0",
        );
        let ui = std::sync::Mutex::new(Ui::beside(&dir.join("zts-ui")).unwrap());
        let ended = || loop {
            let library = ui.lock().unwrap().library().unwrap();
            if library.pending.is_empty() {
                break library.notices.get("my-game").cloned();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        ui.lock().unwrap().play("my-game", false).unwrap();
        std::thread::scope(|scope| {
            let stop = scope.spawn(|| Ui::stop_shared(&ui, "my-game-1a2b3c"));
            let notice = ended();
            assert!(!stop.is_finished(), "the library was read while zts kill was still working");
            std::fs::write(dir.join("killed"), "").unwrap();
            assert_eq!(stop.join().unwrap(), Ok(()));
            assert_eq!(notice, None);
        });
        ui.lock().unwrap().play("my-game", false).unwrap();
        std::fs::write(dir.join("refuse"), "").unwrap();
        assert!(Ui::stop_shared(&ui, "my-game-1a2b3c").is_err());
        std::fs::write(dir.join("end"), "").unwrap();
        assert_eq!(ended().as_deref(), exit_notice(Some(1)));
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

    #[test]
    fn what_zts_warned_about_an_added_app_is_passed_on() {
        assert_eq!(warnings("zts: note: x\nzts: warning: 3 file(s) lie deep\nzts: warning: second\n"), ["3 file(s) lie deep", "Second"]);
        assert!(warnings("").is_empty());
    }
}
