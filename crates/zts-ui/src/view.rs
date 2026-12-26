use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zts_core::alert::AlertRecord;
use zts_core::monitor::BehaviorEvent;
use zts_core::policy::{Action, Enforcement, Severity};
use zts_core::preflight::PreflightReport;
use zts_core::profile::AppKind;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct App {
    pub name: String,
    pub kind: Option<AppKind>,
    /// The title runs in silent (set-and-forget) mode. Absent from a `zts list --json` of an older release: false.
    #[serde(default)]
    pub silent: bool,
    /// The program from the title's box that Play starts instead of the added file, if one was chosen.
    #[serde(default)]
    pub program: Option<String>,
    /// The added file, relative to the title's files (an older `zts list --json` does not say).
    #[serde(default)]
    pub entry: Option<String>,
    /// The added file is an installer: it is run once, and what it installs is then played from the box.
    #[serde(default)]
    pub installer: bool,
    /// The bytes of the installer's packed data that the installed game does not need (see [`zts_core::store::Store::spare`]).
    #[serde(default)]
    pub spare: u64,
}

/// A drive that can hold apps, as the page offers it.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Drive {
    /// `D:`
    pub drive: String,
    pub label: String,
    pub current: bool,
}

/// The answer of `zts drive --json`.
pub fn parse_drives(json: &[u8]) -> Result<Vec<Drive>, String> {
    #[derive(Deserialize)]
    struct Said {
        drive: String,
        free: Option<u64>,
        apps: usize,
        current: bool,
    }
    let said: Vec<Said> = serde_json::from_slice(json).map_err(|_| "Could not read the list of drives.")?;
    Ok(said
        .into_iter()
        .map(|Said { drive, free, apps, current }| {
            let free = free.map(|free| format!(" · {} free", zts_core::disk::readable_size(free))).unwrap_or_default();
            Drive { label: format!("{drive}{free} · {apps} app{}", if apps == 1 { "" } else { "s" }), drive, current }
        })
        .collect())
}

/// The answer of `zts programs --json`.
#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Programs {
    pub added: String,
    pub chosen: Option<String>,
    pub programs: Vec<String>,
    /// The programs among the added files, `added` with them (an older `zts` does not say).
    #[serde(default)]
    pub files: Vec<String>,
    /// The folders and archives that came with it (see [`zts_core::store::Store::added_extras`]).
    #[serde(default)]
    pub extras: Vec<String>,
    /// The added files with entries for the registry: they are imported once, Play cannot start them.
    #[serde(default)]
    pub registry: Vec<String>,
    /// What it is started with, as it is typed.
    #[serde(default)]
    pub options: String,
    /// The program that is started with it each time.
    #[serde(default)]
    pub beside: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Starting,
    Running,
    Frozen,
    Stale,
    Orphaned,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Instance {
    pub id: String,
    pub app: String,
    pub state: InstanceState,
    /// The names of the programs that run in it (an older `zts` does not say).
    #[serde(default)]
    pub programs: Vec<String>,
    /// What the card says about them.
    #[serde(skip)]
    pub about: Option<String>,
}

impl Instance {
    pub fn new(id: &str, app: &str, state: InstanceState) -> Self {
        Instance { id: id.into(), app: app.into(), state, programs: Vec::new(), about: None }
    }

    /// What is worth a line about the programs that run: one that is not what Play starts for this `app`.
    fn what_runs(&self, app: &App) -> Option<String> {
        let started = app.program.as_deref().or(app.entry.as_deref())?.rsplit(['/', '\\']).next()?;
        let others: Vec<&str> = self.programs.iter().map(String::as_str).filter(|p| !p.eq_ignore_ascii_case(started)).collect();
        if others.is_empty() || !matches!(self.state, InstanceState::Running | InstanceState::Orphaned) {
            return None;
        }
        let (names, one) = (others.join(", "), others.len() == 1);
        if others.len() < self.programs.len() {
            // (An installer starts helpers of its own.)
            return (!app.installer || app.program.is_some()).then(|| format!("Also running in its sandbox: {names}."));
        }
        if !started.to_lowercase().ends_with(".exe") {
            return Some(format!("Running in its sandbox: {names}."));
        }
        let (are, them) = if one { ("is", "it") } else { ("are", "them") };
        Some(format!("{started} is not running, but {names} {are}. Press Stop to end {them}."))
    }
}

/// What the page says about an instance: a short label, whether it needs the user, the label of the one button that
/// deals with it (it always runs `zts kill <id>`: that stops a live run and removes a stale record), and why.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct InstanceStatus {
    pub label: &'static str,
    pub warn: bool,
    pub action: &'static str,
    pub note: Option<&'static str>,
}

impl InstanceState {
    pub fn status(self) -> InstanceStatus {
        let (label, warn, action, note) = match self {
            Self::Starting => ("Starting…", false, "Stop", None),
            Self::Running => ("Running", false, "Stop", None),
            Self::Frozen => ("Frozen — Action Needed", true, "Kill", None),
            Self::Orphaned => (
                "Running without zts",
                true,
                "Stop",
                Some("zts no longer watches this run, but the app is still running in its sandbox. Stop it before you play again."),
            ),
            Self::Stale => (
                "Not running",
                true,
                "Clean up",
                Some("The last run of this app did not close cleanly. Nothing is running; Clean up removes what it left behind."),
            ),
            Self::Unknown => ("Status unknown", true, "Stop", Some("zts could not check this run. Stop it to make sure the app is no longer running.")),
        };
        InstanceStatus { label, warn, action, note }
    }
}

impl Serialize for Instance {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = serializer.serialize_struct("Instance", 5)?;
        out.serialize_field("id", &self.id)?;
        out.serialize_field("app", &self.app)?;
        out.serialize_field("state", &self.state)?;
        out.serialize_field("status", &self.state.status())?;
        out.serialize_field("about", &self.about)?;
        out.end()
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Library {
    pub apps: Vec<App>,
    pub instances: Vec<Instance>,
    #[serde(default)]
    pub pending: Vec<String>,
    #[serde(default)]
    pub notices: BTreeMap<String, String>,
    /// What a title did and tried in its last run, in words. It is no notice: nothing has to be done about it.
    #[serde(default)]
    pub tried: BTreeMap<String, String>,
    /// This computer can start a program that an installer put inside a title's box (`zts programs`).
    #[serde(default)]
    pub installed_programs: bool,
    /// An installer can also be run in the user's terminal (see [`crate::terminal`]).
    #[serde(default)]
    pub terminal: bool,
    /// An app has its own window, sound, controller and graphics card settings here (Linux, `zts settings`).
    #[serde(default)]
    pub settings: bool,
}

/// `zts settings --json`: what the page shows and, changed, sends back.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Settings {
    pub window: bool,
    pub width: u32,
    pub height: u32,
    pub fullscreen: bool,
    pub sound: bool,
    #[serde(default)]
    pub controller: bool,
    /// `off`, `on`, the id of one of `cards`, or `custom` (a device list written into the profile by hand).
    pub gpu: String,
    #[serde(default)]
    pub cards: Vec<Card>,
    /// Whether it draws DirectX with DXVK where zts has that. `None`: it is no Windows app.
    #[serde(default)]
    pub dxvk: Option<bool>,
    #[serde(default)]
    pub dxvk_there: Dxvk,
    /// The one of `languages` that the Windows of the app speaks. `None`: it is no Windows app.
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub languages: Vec<Language>,
}

/// `zts dxvk --json`: what zts has for games made for DirectX 8 to 11, and for 12.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Dxvk {
    pub dx11: bool,
    pub dx12: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Language {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Card {
    pub id: String,
    pub maker: String,
    pub main: bool,
}

pub fn parse_library(output: &[u8]) -> Result<Library, String> {
    let mut library: Library = serde_json::from_slice(output).map_err(|_| "Could not read the app library. Check that the desktop app and zts tools are from the same release.")?;
    for app in &mut library.apps {
        let file = app.entry.as_deref().and_then(|entry| entry.rsplit('/').next());
        app.installer = app.kind.is_some() && file.is_some_and(zts_core::programs::is_installer_name);
    }
    for instance in &mut library.instances {
        instance.about = library.apps.iter().find(|app| app.name == instance.app).and_then(|app| instance.what_runs(app));
    }
    Ok(library)
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub ok: bool,
    pub message: String,
}

/// An app that was added: what zts calls it, and what the check of its files said.
#[derive(Debug, Serialize)]
pub struct Added {
    pub name: String,
    #[serde(flatten)]
    pub check: Check,
}

pub fn parse_preflight(success: bool, output: &[u8]) -> Check {
    match serde_json::from_slice::<PreflightReport>(output) {
        Ok(report) if success && report.passed() => Check { ok: true, message: "App checks passed.".into() },
        Ok(report) if report.problems.iter().any(|p| p == zts_core::preflight::WINDOWS_AS_LINUX) => Check { ok: false, message: "This is a Windows program that was added as a Linux one. Remove it and add it again.".into() },
        Ok(report) if !report.problems.is_empty() => Check { ok: false, message: changed_files(&report.problems) },
        Ok(report) => {
            let name = report.executable.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let why = report.pe.iter().flat_map(|pe| &pe.findings).find(|f| f.severity == Severity::Critical);
            Check { ok: false, message: why.map_or("Security checks found a problem with this executable.".into(), |why| format!("{name}: {}.", why.message)) }
        }
        Err(_) => Check { ok: false, message: "Could not verify this app. Check its executable and app files.".into() },
    }
}

/// What to do about files of zts's copy that are no longer as they were added.
pub(crate) fn changed_files(problems: &[String]) -> String {
    let named = |start: &str| problems.iter().filter_map(|p| p.strip_prefix(start)).collect::<Vec<_>>();
    let list = |files: &[&str]| match files {
        [] => String::new(),
        [one] => one.to_string(),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
    };
    let missing = named("missing: ");
    if !missing.is_empty() {
        return format!(
            "zts's copy lost {}. An antivirus often does that to games from the internet: look at what it removed (Windows Security, Protection history). Then remove this app here and add it again, or restore the file there.",
            list(&missing)
        );
    }
    let changed = [named("modified: "), named("unexpected new entry: ")].concat();
    match changed.is_empty() {
        true => "An app file is missing or has changed. Remove this app and add a fresh copy.".into(),
        false => format!("{} in zts's copy changed since it was added. Remove this app and add a fresh copy.", list(&changed)),
    }
}

#[derive(Debug, Serialize)]
pub struct Readiness {
    pub ready: bool,
    pub issues: Vec<String>,
}

pub fn parse_doctor(success: bool, output: &str) -> Readiness {
    let ready = success && output.lines().any(|line| line.trim() == "doctor: ready");
    let mut issues = Vec::new();
    if !ready {
        for line in output.lines().filter(|line| ["[FAIL]", "[missing] bwrap"].iter().any(|s| line.trim_start().starts_with(s))) {
            // What follows says itself what to do, for this computer.
            let after = |mark: &str| line.split_once(mark).map(|(_, detail)| detail.trim()).filter(|d| !d.is_empty());
            if let Some(why) = after("making a sandbox") {
                issues.push(format!("{}.", zts_core::report::sentence(why)));
                continue;
            }
            if let Some(how) = after("install: ").filter(|_| line.contains("[missing]")) {
                issues.push(format!("Bubblewrap is missing, and zts needs it to protect this computer. To install it: {how}"));
                continue;
            }
            let hint = match line {
                l if l.contains("cgroup") => "This Linux session could not start an isolated app. Use a desktop session with systemd and sandbox support.",
                l if l.contains("seccomp") => "This Linux kernel does not provide the required app monitoring.",
                l if l.contains("zts-init") => "Reinstall the zts command-line tools alongside the desktop app.",
                // before the group match: this check's detail names the group the installer allows
                l if l.contains("ETW trace providers") => "Run the zts installer once more as an administrator, so Windows lets zts monitor apps from your account. Then check again.",
                // before the ETW match: this check's detail names the ETW monitor it is needed for
                l if l.contains("Performance Log Users") && l.contains("this sign-in is older") => "One step left. Restart Windows (or sign out and in again), so it lets zts monitor apps from your account.",
                l if l.contains("Performance Log Users") => "Run the zts installer from this Windows account. It adds the account to the Performance Log Users group. Then sign out, sign in again and check again.",
                // before the backend match: a backend that cannot start because of Sandboxie says so
                l if l.contains("Sandboxie") => "Sandboxie-Plus is missing or not running. Run the zts installer again to install it, then restart Windows and check again.",
                l if l.contains("ETW") || l.contains("store") || l.contains("backend") => "Run the zts installer from this Windows account to finish the setup, then check again.",
                _ => "A required protection check failed. Run zts doctor in a terminal for the setup details.",
            };
            if !issues.iter().any(|i| i == hint) {
                issues.push(hint.to_string());
            }
        }
        if issues.is_empty() {
            issues.push("Protection could not be checked. Run zts doctor in a terminal for the setup details.".into());
        }
    }
    Readiness { ready, issues }
}

#[derive(Debug, Serialize)]
pub struct Alert {
    pub id: u64,
    pub instance: String,
    pub app: String,
    pub time: u64,
    pub title: &'static str,
    pub result: &'static str,
    pub critical: bool,
}

pub fn parse_alerts(output: &str) -> Result<Vec<Alert>, String> {
    let mut alerts = Vec::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        if alerts.is_empty() && line.starts_with("no alert log yet (") && output.lines().count() == 1 {
            return Ok(Vec::new());
        }
        let record: AlertRecord = serde_json::from_str(line).map_err(|_| "Could not read the alerts.".to_owned())?;
        let b = record.body;
        if b.decision.severity == Severity::Info && b.decision.action == Action::Log {
            continue;
        }
        let title = match &b.event {
            BehaviorEvent::Exec { .. } => "Tried to start another program",
            BehaviorEvent::Socket { .. } | BehaviorEvent::Connect { .. } => "Tried to use the network",
            BehaviorEvent::IoUring { .. } => "Tried an unsupported system operation",
            // Windows reports a denied open of a closed area as `closed:<class>`; it is not a decoy file.
            BehaviorEvent::CanaryAccess { canary, .. } => match canary.strip_prefix("closed:") {
                Some("steam") => "Tried to read your Steam account files",
                Some("sibling-title" | "sibling-box") => "Tried to reach another protected app",
                Some("store-private") => "Tried to reach zts's own protected files",
                Some(_) => "Tried to open your private files",
                None => "Opened a protected decoy file",
            },
            BehaviorEvent::PersistenceWrite { .. } => "Tried to run automatically later",
            BehaviorEvent::MonitorLost { .. } => "Protection monitoring was interrupted",
            BehaviorEvent::LockdownGap { .. } => "A change on your computer affected isolation",
            BehaviorEvent::SandboxExited { .. } => "App closed",
        };
        // A kill that did not take effect (first, or after a failed freeze) leaves the app possibly running: never "stopped".
        let result = if b.applied.contains("KILL FAILED") {
            "Stop failed: the app may still be running. Use Stop, or run zts kill."
        } else if b.applied.starts_with("killed") || b.applied.contains("escalated to kill") {
            "App stopped"
        } else if b.applied.starts_with("frozen") {
            "App paused"
        } else if b.decision.enforcement == Some(Enforcement::Prevented) || b.decision.deny_syscall {
            "Attempt blocked"
        } else {
            "Activity recorded"
        };
        alerts.push(Alert { id: b.seq, instance: b.sandbox_id, app: b.app, time: b.ts_ms, title, result, critical: b.decision.severity == Severity::Critical });
    }
    alerts.reverse();
    Ok(alerts)
}

/// What the alert log shows about how a run of one app ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEvidence {
    /// A decision of the run was the action `kill`: exactly what makes `zts run` exit 3.
    Killed,
    /// No such decision, and the title's own exit record says it ended with this code.
    ExitedWith(i32),
    /// Neither is there: nothing of this run, or only an exit by signal.
    Nothing,
}

/// How many records of the alert log the launcher's look asks `zts alerts` for (`-n`). [`run_evidence`] needs it to tell a
/// look that is the whole log from one that is only its end.
pub(crate) const ALERT_LOOK_RECORDS: usize = 100;

/// What the alert log (`zts alerts --json` output) says about the run of `app` that started at `since_ms`: records of
/// that app at or after the start. `zts run` exits 3 when a decision of the run was `kill` (whatever became of it: on
/// Windows a failed first kill is recorded as `KILL FAILED` and retried), but it also forwards the title's own exit
/// code, so the code alone does not say which it was. A kill record wins over the title's exit record, and the exit
/// record itself says whether policy ended the run (`policy_stop`), which holds when the kill record is no longer within
/// the alerts that were read. An unreadable log is an error, never "no evidence".
///
/// The launcher knows the app and the time it started, not the instance id, and the window can hold an earlier run of
/// the same title (one run per title holds its title lock at a time, but runs follow each other closely). So no record
/// is attributed to the run by its position: a kill, or an exit that says policy stopped
/// it, ANYWHERE in the window is a stop (the cautious side), and a title's own exit code is reported only when every
/// record of the window belongs to ONE instance. Two instances in the window with no stop in it: `Nothing`.
///
/// The look is the last [`ALERT_LOOK_RECORDS`] records of the whole log, every title together. When it is full and its
/// oldest record is not older than the start, records of this run (its own stop among them) may have scrolled out, so
/// a window that shows one instance exiting says nothing: no plain exit is reported, whatever it shows. A stop that IS
/// in the look stays a stop.
pub fn run_evidence(output: &str, app: &str, since_ms: u64) -> Result<RunEvidence, String> {
    let mut instances = std::collections::BTreeSet::new();
    let mut exit_code = None;
    let mut policy_stopped = false;
    let mut records = 0usize;
    let mut oldest = None;
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        if line.starts_with("no alert log yet (") && output.lines().count() == 1 {
            return Ok(RunEvidence::Nothing);
        }
        let record: AlertRecord = serde_json::from_str(line).map_err(|_| "Could not read the alerts.".to_owned())?;
        let b = record.body;
        records += 1;
        oldest.get_or_insert(b.ts_ms);
        if b.app != app || b.ts_ms < since_ms {
            continue;
        }
        if b.decision.action == Action::Kill {
            return Ok(RunEvidence::Killed);
        }
        instances.insert(b.sandbox_id);
        // An exit record says itself whether policy ended that run, so a kill record that has scrolled out of the alerts
        // that were read is not needed.
        if let BehaviorEvent::SandboxExited { code, policy_stop, .. } = b.event {
            if policy_stop {
                policy_stopped = true;
            } else if exit_code.is_none() {
                exit_code = code;
            }
        }
    }
    // A full look whose oldest record is not BEFORE the start may have lost records of the run (the log is oldest first).
    let may_be_incomplete = records >= ALERT_LOOK_RECORDS && oldest.is_none_or(|t| t >= since_ms);
    Ok(if policy_stopped {
        RunEvidence::Killed
    } else if may_be_incomplete {
        RunEvidence::Nothing
    } else if let (1, Some(code)) = (instances.len(), exit_code) {
        RunEvidence::ExitedWith(code)
    } else {
        RunEvidence::Nothing
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Someone who runs a download they do not trust wants to see what else is running, and an app that seems to have
    /// ended but goes on (its helper is still there) has to say what it is.
    #[test]
    fn the_card_names_what_else_runs() {
        let about = |app: &str, state: &str, programs: &str| {
            let json = format!(r#"{{"apps":[{{"name":"g","kind":"windows",{app}}}],"instances":[{{"id":"g-1","app":"g","state":"{state}","programs":{programs}}}]}}"#);
            parse_library(json.as_bytes()).unwrap().instances.remove(0).about
        };
        let game = r#""program":"C:\\Games\\SV\\SpaceValley.exe","entry":"setup.exe""#;
        assert_eq!(about(game, "running", r#"["SpaceValley.exe"]"#), None);
        assert_eq!(about(game, "running", "[]"), None);
        assert_eq!(about(game, "running", r#"["spacevalley.exe","svhelper.exe","b.exe"]"#).unwrap(), "Also running in its sandbox: svhelper.exe, b.exe.");
        assert_eq!(about(game, "running", r#"["svhelper.exe"]"#).unwrap(), "SpaceValley.exe is not running, but svhelper.exe is. Press Stop to end it.");
        assert_eq!(about(game, "orphaned", r#"["svhelper.exe"]"#).unwrap(), "SpaceValley.exe is not running, but svhelper.exe is. Press Stop to end it.");
        // An installer starts helpers of its own; only what stays after it is news.
        let setup = r#""entry":"x/setup.exe""#;
        assert_eq!(about(setup, "running", r#"["setup.exe","setup.tmp"]"#), None);
        assert_eq!(about(setup, "running", r#"["svhelper.exe","b.exe"]"#).unwrap(), "setup.exe is not running, but svhelper.exe, b.exe are. Press Stop to end them.");
        // What a script or another file starts has another name by nature.
        assert_eq!(about(r#""entry":"start.sh""#, "running", r#"["game.x86_64"]"#).unwrap(), "Running in its sandbox: game.x86_64.");
        // An older zts does not say.
        let old = parse_library(br#"{"apps":[],"instances":[{"id":"g-1","app":"g","state":"running"}]}"#).unwrap();
        assert_eq!(old.instances[0].about, None);
    }


    #[test]
    fn unknown_and_empty_library_results_remain_distinct() {
        let library = parse_library(br#"{"apps":[],"instances":[{"id":"game-a","app":"game","state":"future"}]}"#).unwrap();
        assert_eq!(library.instances[0].state, InstanceState::Unknown);
        assert!(parse_library(b"").is_err());
    }

    /// The page shows every instance with what it is and the one thing the user can do about it. A stale record (zts
    /// gone, nothing in the box) is not hidden: it is named as a leftover with a "Clean up" (`zts kill` removes it).
    #[test]
    fn every_instance_reaches_the_page_with_a_status_and_a_recovery_action() {
        let library = parse_library(
            br#"{"apps":[],"instances":[
                {"id":"a-1","app":"a","state":"running"},
                {"id":"b-1","app":"b","state":"stale"},
                {"id":"c-1","app":"c","state":"orphaned"},
                {"id":"d-1","app":"d","state":"future"}]}"#,
        )
        .unwrap();
        let page = serde_json::to_value(&library).unwrap();
        let status = |i: usize| page["instances"][i]["status"].clone();
        assert_eq!(page["instances"][1]["state"], "stale", "the state itself is still there");
        assert_eq!(status(0)["label"], "Running");
        assert_eq!(status(0)["action"], "Stop");
        assert_eq!(status(0)["warn"], false);
        assert_eq!(status(0)["note"], serde_json::Value::Null);
        assert_eq!(status(1)["action"], "Clean up");
        assert_eq!(status(1)["warn"], true);
        assert!(status(1)["note"].as_str().unwrap().contains("did not close cleanly"), "{}", status(1));
        assert_eq!(status(2)["action"], "Stop");
        assert!(status(2)["note"].as_str().unwrap().contains("still running"), "{}", status(2));
        assert_eq!(status(3)["label"], "Status unknown");
        assert_eq!(status(3)["action"], "Stop");
    }

    #[test]
    fn doctor_uses_exit_status_and_a_confirmed_ready_line() {
        assert!(parse_doctor(true, "doctor: ready\n").ready);
        assert!(!parse_doctor(false, "doctor: ready\n").ready);
        assert!(!parse_doctor(true, "").ready);
        let report = parse_doctor(false, "  [FAIL] delegated cgroup   /secret\ndoctor: NOT READY\n");
        assert_eq!(report.issues.len(), 1);
        assert!(!report.issues[0].contains("/secret"));
    }

    /// The two Windows setup steps a user can fix are named: Sandboxie-Plus (missing, driver or service stopped, or the
    /// backend refusing because of it) and the Performance Log Users group (the installer adds the account, then sign out and
    /// in). The generic "finish the setup" hint said neither.
    /// The command comes from zts, which knows the system it runs on.
    #[test]
    fn what_a_linux_system_needs_is_told_with_its_command() {
        let line = format!("  [FAIL] {:<44} this computer lets only programs it knows make a sandbox. Allow zts, once: zts apparmor | sudo tee x", "making a sandbox");
        let r = parse_doctor(false, &format!("{line}\ndoctor: NOT READY (exit 69)\n"));
        assert_eq!(r.issues, ["This computer lets only programs it knows make a sandbox. Allow zts, once: zts apparmor | sudo tee x."]);
        let missing = "tools (required):\n  [missing] bwrap                    needed for x (y) — install: sudo apt install bubblewrap\n  [missing] wine  needed for z — install: w\n";
        let r = parse_doctor(false, &format!("{missing}doctor: NOT READY (exit 69)\n"));
        assert_eq!(r.issues, ["Bubblewrap is missing, and zts needs it to protect this computer. To install it: sudo apt install bubblewrap"]);
    }

    #[test]
    fn windows_doctor_failures_name_the_step_that_fixes_them() {
        let one = |line: &str| {
            let r = parse_doctor(false, &format!("{line}\ndoctor: NOT READY (exit 69)\n"));
            assert_eq!(r.issues.len(), 1, "{line}: {:?}", r.issues);
            r.issues[0].clone()
        };
        for line in [
            "  [FAIL] Sandboxie-Plus                               C:\\Program Files\\Sandboxie-Plus is missing",
            "  [FAIL] Sandboxie driver                             SbieDrv stopped",
            "  [FAIL] Sandboxie service                            SbieSvc not installed",
            "  [FAIL] Sandboxie trace log                          SbieApi_MonitorControl failed",
            "  [FAIL] backend: Sandboxie-Plus is not usable: Sandboxie folder C:\\x is missing",
        ] {
            let hint = one(line);
            assert!(hint.contains("Sandboxie-Plus"), "{line}: {hint}");
        }
        let perf = one("  [FAIL] Performance Log Users                        not a member: needed for the ETW monitor (the zts installer adds you once; sign out and in again)");
        assert!(perf.contains("Performance Log Users") && perf.contains("sign out"), "{perf}");
        // The installer has added the account; only the sign-in is missing, and no administrator is needed for that.
        let added = one("  [FAIL] Performance Log Users                        added, but this sign-in is older: sign out and in again, or restart Windows (needed for the ETW monitor)");
        assert!(added.contains("Restart") && added.contains("sign out") && !added.contains("administrator"), "{added}");
        // Windows refuses the trace providers to a non-administrator until the installer has allowed them once.
        let trace = one("  [FAIL] ETW trace providers                          Microsoft-Windows-Kernel-Process: Windows error 5: run install-windows-ui.ps1 once from an elevated PowerShell, it allows the Performance Log Users group to turn them on");
        assert!(trace.contains("installer") && trace.contains("administrator") && !trace.contains("sign out"), "{trace}");
        // the other Windows failures keep the general setup hint
        let store = one("  [FAIL] zts store                                    folder-mounted volume");
        assert!(!store.contains("Sandboxie") && !store.contains("Performance"), "{store}");
        let missing = one("  [FAIL] zts store                                    unsupported: C:\\zts: C:\\zts not found (the zts installer creates it)");
        assert!(missing.contains("installer"), "{missing}");
    }

    #[test]
    fn reports_preserve_actual_outcomes_without_exposing_raw_alerts() {
        let row = r#"{"seq":3,"ts_ms":10,"sandbox_id":"game-a","app":"game","source":"watcher","event":{"type":"monitor_lost","monitor":"example","reason":"raw detail"},"decision":{"action":"freeze","rule":"monitor_lost","severity":"critical","deny_syscall":false},"applied":"killed (could not freeze)","prev":"","hash":""}"#;
        let alerts = parse_alerts(row).unwrap();
        assert_eq!(alerts[0].result, "App stopped");
        assert!(!serde_json::to_string(&alerts).unwrap().contains("raw detail"));
        assert!(parse_alerts("no alert log yet (/path)\n").unwrap().is_empty());
        assert!(parse_alerts("garbled alert").is_err());
    }

    fn alert_row(event: &str, action: &str, applied: &str) -> String {
        format!(
            r#"{{"seq":1,"ts_ms":10,"sandbox_id":"game-a","app":"game","source":"w","event":{event},"decision":{{"action":"{action}","rule":"r","severity":"critical","deny_syscall":false}},"applied":"{applied}","prev":"","hash":""}}"#
        )
    }

    /// A denied open of a closed area (Windows: `closed:<class>`) is not a decoy file; Steam has its own label because a
    /// game reading the Steam folder is the case users meet.
    #[test]
    fn a_closed_area_access_is_labelled_by_what_was_reached() {
        let title = |canary: &str| {
            let ev = format!(r#"{{"type":"canary_access","path":"x","canary":"{canary}","access":"open"}}"#);
            parse_alerts(&alert_row(&ev, "kill", "killed")).unwrap()[0].title
        };
        assert!(title("closed:steam").contains("Steam"), "{}", title("closed:steam"));
        for class in ["closed:ssh", "closed:browser", "closed:wallet"] {
            let t = title(class);
            assert!(!t.contains("decoy") && t.contains("private"), "{class}: {t}");
        }
        for class in ["closed:sibling-title", "closed:sibling-box"] {
            assert!(title(class).contains("another protected app"), "{class}: {}", title(class));
        }
        assert!(title("closed:store-private").contains("zts"), "{}", title("closed:store-private"));
        assert_eq!(title("chrome-cookies"), "Opened a protected decoy file", "a decoy stays a decoy");
    }

    /// A freeze that failed and was escalated to a kill ended the app; a kill that did not take effect did not, and the
    /// user must know the app may still run.
    #[test]
    fn an_escalated_kill_is_a_stop_and_a_failed_kill_is_not() {
        let ev = r#"{"type":"persistence_write","path":"x","location":"run key"}"#;
        let result = |action: &str, applied: &str| parse_alerts(&alert_row(ev, action, applied)).unwrap()[0].result;
        assert_eq!(result("freeze", "freeze failed (EBUSY); escalated to kill: populated 0"), "App stopped");
        assert_eq!(result("freeze", "freeze could not be verified (x); escalated to kill: the box reports no processes"), "App stopped");
        for failed in [
            "KILL FAILED: access denied",
            "freeze failed (EBUSY); escalated to kill: KILL FAILED",
            "freeze could not be verified (x); escalated to kill: KILL FAILED: denied; run `zts kill`",
        ] {
            let r = result("kill", failed);
            assert!(r.contains("Stop failed"), "{failed}: {r}");
        }
        assert_eq!(result("freeze", "frozen (suspended)"), "App paused");
    }

    /// `zts run` exits 3 when a decision of the run had the action `kill`, and also when the title exits with 3 on its
    /// own. Only the alert log tells them apart: a record of that decision, or the title's own exit record.
    #[test]
    fn the_alert_log_says_how_a_run_ended_for_that_app_and_since_its_start() {
        let alert = |seq: u64, ts: u64, app: &str, action: &str, applied: &str| {
            format!(
                r#"{{"seq":{seq},"ts_ms":{ts},"sandbox_id":"{app}-a","app":"{app}","source":"w","event":{{"type":"canary_access","path":"x","canary":"c","access":"open"}},"decision":{{"action":"{action}","rule":"canary","severity":"critical","deny_syscall":true}},"applied":"{applied}","prev":"","hash":""}}"#
            )
        };
        let exit = |seq: u64, ts: u64, app: &str, code: &str| {
            format!(
                r#"{{"seq":{seq},"ts_ms":{ts},"sandbox_id":"{app}-a","app":"{app}","source":"supervisor","event":{{"type":"sandbox_exited","code":{code},"signal":null}},"decision":{{"action":"log","rule":"exit","severity":"info","deny_syscall":false}},"applied":"","prev":"","hash":""}}"#
            )
        };
        let log = [alert(1, 100, "game", "kill", "killed"), alert(2, 200, "other", "kill", "killed"), alert(3, 300, "game", "freeze", "frozen (suspended)")].join("\n");
        assert_eq!(run_evidence(&log, "game", 50), Ok(RunEvidence::Killed));
        assert_eq!(run_evidence(&log, "game", 100), Ok(RunEvidence::Killed), "at the start counts");
        assert_eq!(run_evidence(&log, "game", 101), Ok(RunEvidence::Nothing), "an older kill of the same app is not this run's");
        assert_eq!(run_evidence(&log, "third", 0), Ok(RunEvidence::Nothing), "another app's kill is not this app's");
        assert_eq!(run_evidence(&log, "other", 0), Ok(RunEvidence::Killed));
        // `zts run` exits 3 for the ACTION kill, whatever became of it: on Windows a first kill that failed is recorded as
        // `KILL FAILED` and a retry ends the box, and it is still a stop by policy
        assert_eq!(run_evidence(&alert(1, 100, "game", "kill", "KILL FAILED: the box did not end"), "game", 0), Ok(RunEvidence::Killed));
        // a freeze is not a kill (exit 3 does not follow), nor is an empty log
        assert_eq!(run_evidence(&alert(1, 100, "game", "freeze", "frozen (suspended)"), "game", 0), Ok(RunEvidence::Nothing));
        assert_eq!(run_evidence("no alert log yet (/path)\n", "game", 0), Ok(RunEvidence::Nothing));
        assert!(run_evidence("garbled", "game", 0).is_err(), "an unreadable log is not 'no kill'");
        // the title's own exit record is positive evidence of a plain exit, but a kill record of the run wins over it
        assert_eq!(run_evidence(&exit(1, 100, "game", "3"), "game", 0), Ok(RunEvidence::ExitedWith(3)));
        assert_eq!(run_evidence(&exit(1, 100, "game", "null"), "game", 0), Ok(RunEvidence::Nothing), "ended by a signal: no code to report");
        assert_eq!(run_evidence(&exit(1, 100, "game", "3"), "game", 101), Ok(RunEvidence::Nothing), "an older run's exit is not this run's");
        assert_eq!(run_evidence(&exit(1, 100, "other", "3"), "game", 0), Ok(RunEvidence::Nothing));
        let both = [alert(1, 100, "game", "kill", "killed"), exit(2, 110, "game", "3")].join("\n");
        assert_eq!(run_evidence(&both, "game", 0), Ok(RunEvidence::Killed));
    }

    /// The kill record can scroll out of the last 100 records (events the title raised while it was being ended are
    /// logged after it, and other apps write to the same log), while the run's own exit record stays. That record says
    /// whether policy ended the run, so a stop by policy is still a stop by policy, and a title's own exit 3 is not.
    #[test]
    fn an_exit_record_that_says_policy_stopped_the_run_counts_without_the_kill_record() {
        let exit = |seq: u64, ts: u64, app: &str, code: &str, policy: bool| {
            let flag = if policy { r#","policy_stop":true"# } else { "" };
            format!(
                r#"{{"seq":{seq},"ts_ms":{ts},"sandbox_id":"{app}-a","app":"{app}","source":"supervisor","event":{{"type":"sandbox_exited","code":{code},"signal":null{flag}}},"decision":{{"action":"log","rule":"exit","severity":"info","deny_syscall":false}},"applied":"","prev":"","hash":""}}"#
            )
        };
        assert_eq!(run_evidence(&exit(9, 500, "game", "3", true), "game", 0), Ok(RunEvidence::Killed), "the kill record is gone, the exit record remembers it");
        assert_eq!(run_evidence(&exit(9, 500, "game", "null", true), "game", 0), Ok(RunEvidence::Killed), "also when a signal ended it");
        assert_eq!(run_evidence(&exit(9, 500, "game", "3", false), "game", 0), Ok(RunEvidence::ExitedWith(3)), "the title's own exit 3 stays a plain exit");
        assert_eq!(run_evidence(&exit(9, 500, "game", "3", true), "game", 501), Ok(RunEvidence::Nothing), "an older run's record is not this run's");
    }

    /// The launcher does not know the instance id of the run it started, and the window can hold another run of the
    /// same title. So a record is never attributed to "this run" by its position in the log: an
    /// exit code is reported as the title's own only when the window holds ONE instance of the app, and a stop by policy
    /// anywhere in the window is told as a stop (the cautious side: the reverse mistake hides a real stop).
    #[test]
    fn records_of_two_instances_of_the_app_are_not_told_apart_by_position() {
        let exit = |seq: u64, ts: u64, id: &str, code: &str, policy: bool| {
            let flag = if policy { r#","policy_stop":true"# } else { "" };
            format!(
                r#"{{"seq":{seq},"ts_ms":{ts},"sandbox_id":"{id}","app":"game","source":"supervisor","event":{{"type":"sandbox_exited","code":{code},"signal":null{flag}}},"decision":{{"action":"log","rule":"exit","severity":"info","deny_syscall":false}},"applied":"","prev":"","hash":""}}"#
            )
        };
        // another instance ended by itself with 3 first; this run was stopped by policy later and its kill record is gone
        let stopped_later = [exit(1, 100, "game-b", "3", false), exit(2, 900, "game-a", "3", true)].join("\n");
        assert_eq!(run_evidence(&stopped_later, "game", 0), Ok(RunEvidence::Killed));
        // and the other way round
        let stopped_first = [exit(1, 100, "game-a", "3", true), exit(2, 900, "game-b", "3", false)].join("\n");
        assert_eq!(run_evidence(&stopped_first, "game", 0), Ok(RunEvidence::Killed));
        // two natural exits of two instances: which code is this run's cannot be said
        let two_plain = [exit(1, 100, "game-b", "3", false), exit(2, 900, "game-a", "1", false)].join("\n");
        assert_eq!(run_evidence(&two_plain, "game", 0), Ok(RunEvidence::Nothing));
        // one instance in the window: its own exit is positive evidence, as before
        assert_eq!(run_evidence(&exit(1, 100, "game-a", "3", false), "game", 0), Ok(RunEvidence::ExitedWith(3)));
        // an older instance before the start does not make the window ambiguous
        let older_before = [exit(1, 100, "game-b", "1", false), exit(2, 900, "game-a", "3", false)].join("\n");
        assert_eq!(run_evidence(&older_before, "game", 500), Ok(RunEvidence::ExitedWith(3)));
    }

    /// The look reads the last `ALERT_LOOK_RECORDS` records of the whole log, all titles together. When it is full and its
    /// oldest record is not older than the run's start, records of the run may have scrolled out: "one instance, it
    /// exited with 3" then says nothing, because the run's own stop could be among the records that are gone. A stop that
    /// IS in the look stays a stop.
    #[test]
    fn a_full_look_that_does_not_reach_back_to_the_start_proves_no_plain_exit() {
        let rec = |seq: u64, ts: u64, app: &str, id: &str, event: &str| {
            format!(
                r#"{{"seq":{seq},"ts_ms":{ts},"sandbox_id":"{id}","app":"{app}","source":"supervisor","event":{event},"decision":{{"action":"log","rule":"x","severity":"info","deny_syscall":false}},"applied":"","prev":"","hash":""}}"#
            )
        };
        let exited = r#"{"type":"sandbox_exited","code":3,"signal":null}"#;
        let stopped = r#"{"type":"sandbox_exited","code":3,"signal":null,"policy_stop":true}"#;
        let other = r#"{"type":"sandbox_exited","code":0,"signal":null}"#;
        // 99 records of another title, then the exit of ONE instance of ours: 100 records, the oldest after the start
        let mut full: Vec<String> = (0..ALERT_LOOK_RECORDS as u64 - 1).map(|i| rec(i, 1_000 + i, "noise", "noise-a", other)).collect();
        full.push(rec(500, 2_000, "game", "game-b", exited));
        let full = full.join("\n");
        assert_eq!(run_evidence(&full, "game", 500), Ok(RunEvidence::Nothing), "records of the run may be gone: no plain exit is shown");
        // the same look reaches back past the start (the oldest record is older than it): complete, the exit counts
        assert_eq!(run_evidence(&full, "game", 1_000), Ok(RunEvidence::Nothing), "a record AT the start is not before it");
        let mut reaching: Vec<String> = vec![rec(0, 100, "noise", "noise-a", other)];
        reaching.extend((1..ALERT_LOOK_RECORDS as u64 - 1).map(|i| rec(i, 1_000 + i, "noise", "noise-a", other)));
        reaching.push(rec(500, 2_000, "game", "game-b", exited));
        assert_eq!(run_evidence(&reaching.join("\n"), "game", 500), Ok(RunEvidence::ExitedWith(3)));
        // a look that is not full is the whole log, whatever its oldest record
        assert_eq!(run_evidence(&rec(1, 2_000, "game", "game-b", exited), "game", 500), Ok(RunEvidence::ExitedWith(3)));
        // a stop in a truncated look is still a stop
        let mut with_stop: Vec<String> = (0..ALERT_LOOK_RECORDS as u64 - 1).map(|i| rec(i, 1_000 + i, "noise", "noise-a", other)).collect();
        with_stop.push(rec(500, 2_000, "game", "game-a", stopped));
        assert_eq!(run_evidence(&with_stop.join("\n"), "game", 500), Ok(RunEvidence::Killed));
    }

    /// The count the look asks `zts alerts` for is the one `run_evidence` assumes when it judges whether the look is full.
    #[test]
    fn the_alert_look_asks_for_the_number_of_records_run_evidence_assumes() {
        let args = crate::cli::Request::Alerts.arguments();
        let n = args.iter().position(|a| a == "-n").expect("it passes -n");
        assert_eq!(args[n + 1].to_string_lossy(), ALERT_LOOK_RECORDS.to_string());
    }

    #[test]
    fn invalid_manifests_and_nonzero_verification_are_not_ready() {
        let report = br#"{"executable":"a","exe_sha256":null,"expected_sha256":"","problems":[],"pe":null}"#;
        assert!(parse_preflight(true, report).ok);
        assert!(!parse_preflight(false, report).ok);
        assert!(!parse_preflight(true, b"invalid").ok);
    }

    /// Half a download, or a game for DOS on Windows: the page says which, and what to do.
    #[test]
    fn a_program_that_cannot_start_says_why() {
        let report = br#"{"executable":"/store/files/bin/KEEN4.EXE","exe_sha256":"a","expected_sha256":"a","problems":[],"pe":{"machine":0,"is_64":false,"is_dll":false,"findings":[
            {"severity":"info","code":"pe.a","message":"small talk"},{"severity":"critical","code":"pe.dos","message":"this is a program for DOS"}]}}"#;
        let check = parse_preflight(false, report);
        assert_eq!((check.ok, check.message.as_str()), (false, "KEEN4.EXE: this is a program for DOS."));
    }

    /// Antivirus programs take files out of cracked and modded games, from zts's copy too. The page names the file and
    /// where to look, not only that something is wrong.
    #[test]
    fn a_file_that_is_gone_is_named_with_the_likely_cause() {
        let told = |problems: &[&str]| changed_files(&problems.iter().map(|p| p.to_string()).collect::<Vec<_>>());
        let gone = told(&["missing: bin/steam_api64.dll"]);
        assert!(gone.contains("lost bin/steam_api64.dll.") && gone.contains("antivirus"), "{gone}");
        assert!(told(&["missing: a.dll", "missing: b.dll", "missing: c.dll"]).contains("a.dll and 2 more"));
        let changed = told(&["modified: game.exe"]);
        assert!(changed.starts_with("game.exe in zts's copy changed") && !changed.contains("antivirus"), "{changed}");
        assert!(told(&["executable: something else"]).contains("add a fresh copy"));
    }
}
