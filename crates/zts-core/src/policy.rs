//! Policy engine: maps behaviour events to Log / Freeze / Kill.

use serde::{Deserialize, Serialize};

use crate::monitor::{AddressFamily, BehaviorEvent, SOCK_DGRAM, SOCK_STREAM, SOCK_TYPE_MASK};
use crate::profile::{PolicySection, Profile};
use crate::programs;

/// Ordered: `Log < Freeze < Kill`, so the strongest action wins with `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Log,
    Freeze,
    Kill,
}

impl Action {
    // Constructors usable as serde `default = "..."` functions.
    pub fn log() -> Self {
        Action::Log
    }
    pub fn freeze() -> Self {
        Action::Freeze
    }
    pub fn kill() -> Self {
        Action::Kill
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Action::Log => "log",
            Action::Freeze => "freeze",
            Action::Kill => "kill",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// How the event was handled at the moment it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// The sandbox denied the operation itself (e.g. a Sandboxie closed path).
    Prevented,
    /// The operation was not denied; it was detected afterwards and reacted to.
    AfterTheFact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    pub rule: String,
    pub severity: Severity,
    /// For syscall-gated events: answer the syscall with EPERM instead of letting it run.
    pub deny_syscall: bool,
    /// Only set by backends that cannot gate syscalls (Windows). Left out of the
    /// JSON when empty, so Linux records stay byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<Enforcement>,
}

impl Decision {
    /// Mark the event as already denied by the sandbox.
    pub fn prevented(mut self) -> Self {
        self.enforcement = Some(Enforcement::Prevented);
        self
    }

    /// Something the user must hear about even in silent mode: the title was (or is being) killed or
    /// frozen, or the event is critical in itself.
    pub fn is_critical(&self) -> bool {
        self.action >= Action::Freeze || self.severity == Severity::Critical
    }
}

/// Whether the supervisor prints this decision on its stderr. Normally everything stronger than a quiet
/// log or at least a warning; in silent mode only what [`Decision::is_critical`]. The alert log records
/// every decision either way.
pub fn alert_visible(silent: bool, d: &Decision) -> bool {
    if silent {
        d.is_critical()
    } else {
        d.action > Action::Log || d.severity >= Severity::Warning
    }
}

/// What a supervisor does with a decision once its reaction has been applied: count it, say it if it is
/// visible, and write it to the alert log. The line comes BEFORE the log write: a full disk or a locked log
/// must not hide which threat fired or whether the kill worked. The log write's own failure is returned.
///
/// `after_kill` says the run was already being ended by an earlier kill when this decision came. In Silent
/// mode such a decision is the echo of the kill (the dying title's last denials, a second decoy touch): it is
/// still written to the alert log, but neither said nor counted, so one stop is one critical line and the
/// summary does not count the same event several times. Outside Silent mode everything is said and counted.
pub fn announce<T, E>(
    tally: &mut Tally,
    silent: bool,
    d: &Decision,
    after_kill: bool,
    line: impl FnOnce() -> String,
    say: &mut dyn FnMut(&str),
    append: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    if !(silent && after_kill) {
        tally.record(d);
        if alert_visible(silent, d) {
            say(&line());
        }
    }
    append()
}

/// Writes one line and its newline, and ignores a failed write. Used for the visible alert line: `eprintln!`
/// panics on a broken stderr, and that panic would leave the alert path between the reaction and the log write.
pub fn say_to(out: &mut dyn std::io::Write, line: &str) {
    let _ = writeln!(out, "{line}");
}

/// [`say_to`] on stderr.
pub fn say_stderr(line: &str) {
    say_to(&mut std::io::stderr(), line);
}

/// `eprintln!` that never panics: the arguments of `format!`, said through [`say_stderr`].
#[macro_export]
macro_rules! say_err {
    ($($arg:tt)*) => {
        $crate::policy::say_stderr(&format!($($arg)*))
    };
}

/// Text on stdout, as it is. What cannot be written (`zts list | head`) is nobody's loss.
pub fn say_stdout(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// `println!` that never panics.
#[macro_export]
macro_rules! say {
    ($($arg:tt)*) => {
        $crate::policy::say_stdout(&(format!($($arg)*) + "\n"))
    };
}

/// What a session did, for the one summary line of a silent run: critical decisions, blocked attempts that
/// were only logged (network attempts, anything the sandbox itself denied), and other logged events.
/// The exit row and the always-quiet local sockets / allowlisted execs are no event of the session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub critical: usize,
    pub blocked: usize,
    pub other: usize,
    /// How often the title tried to reach the internet, and how many entries it wrote that start it by itself later
    /// (both also count in the fields above).
    #[serde(default)]
    pub internet: usize,
    #[serde(default)]
    pub autostart: usize,
}

impl Tally {
    pub fn record(&mut self, d: &Decision) {
        match d.rule.as_str() {
            "connect.external" => self.internet += 1,
            "persistence" => self.autostart += 1,
            _ => {}
        }
        if d.is_critical() {
            self.critical += 1;
        } else if d.action == Action::Log && !matches!(d.rule.as_str(), "exit" | "exec.allowlisted" | "socket.unix" | "socket.netlink" | "connect.local") {
            // An external connect always fails (the network namespace / box has no route out). A socket that
            // was merely created is a blocked attempt only if something refused it.
            if d.rule == "connect.external" || d.deny_syscall || d.enforcement == Some(Enforcement::Prevented) {
                self.blocked += 1;
            } else {
                self.other += 1;
            }
        }
    }

    /// The one line of a quiet session.
    pub fn summary(&self) -> String {
        if self.critical > 0 {
            return format!("zts: session ended with {} critical alert(s), see `zts alerts`", self.critical);
        }
        let other = if self.other > 0 { format!(", {} other event(s) logged", self.other) } else { String::new() };
        format!("zts: session clean (0 critical alerts, {} blocked attempt(s) logged{other})", self.blocked)
    }
}

/// How many different quiet events (rule and target) of one run are told apart. The ones after that count as one per rule.
const DIFFERENT_EVENTS: usize = 256;

/// The quiet events of one run that were already written. A game that has no network may try its server hundreds of
/// times a second for hours; written out, each try is a locked and synced line of some 600 bytes. So the same event is
/// written the first three times and then the 10th, 100th, 1000th ... time, and the exit record says how many were only
/// counted. Anything critical, and anything that made zts act, is written every time.
#[derive(Debug, Default)]
pub struct Repeats {
    seen: std::collections::HashMap<String, u64>,
    only_counted: u64,
}

impl Repeats {
    /// What the record of this event says was done, or `None` if the event is only counted.
    pub fn applied(&mut self, event: &BehaviorEvent, d: &Decision, applied: &str) -> Option<String> {
        if let BehaviorEvent::SandboxExited { .. } = event {
            return Some(match self.only_counted {
                0 => applied.to_string(),
                n => format!("{applied}; {n} repeated events of this run were counted, not written"),
            });
        }
        if d.is_critical() {
            return Some(applied.to_string());
        }
        let target = match event {
            BehaviorEvent::Exec { path, .. } | BehaviorEvent::CanaryAccess { path, .. } | BehaviorEvent::PersistenceWrite { path, .. } => path.clone(),
            BehaviorEvent::Socket { family, sock_type, .. } => format!("{family:?} {sock_type}"),
            BehaviorEvent::Connect { family, addr, .. } => format!("{family:?} {}", addr.as_deref().unwrap_or("")),
            BehaviorEvent::MonitorLost { monitor, .. } => monitor.clone(),
            BehaviorEvent::LockdownGap { detail } => detail.clone(),
            BehaviorEvent::IoUring { .. } | BehaviorEvent::SandboxExited { .. } => String::new(),
        };
        let mut key = format!("{}\n{target}", d.rule);
        if self.seen.len() >= DIFFERENT_EVENTS && !self.seen.contains_key(&key) {
            key = d.rule.clone();
        }
        let n = self.seen.entry(key).or_default();
        *n += 1;
        match *n {
            1..=3 => Some(applied.to_string()),
            n if 10u64.pow(n.ilog10()) == n => Some(format!("{applied}; number {n} of the same event in this run, most of them only counted")),
            _ => {
                self.only_counted += 1;
                None
            }
        }
    }
}

/// Whether a new start-up entry is the one that the setup of a runtime (Visual C++, .NET: every installer made with WiX's
/// bundles) writes while it works, to go on if the PC is restarted: a `RunOnce` value that is named like the folder of
/// the cached installer it starts. Games bring such setups along and start them themselves. `entry` is what the monitors
/// report: `machine\RunOnce: {id} = "C:\ProgramData\Package Cache\{id}\setup.exe" /burn.runonce`, or a line of Wine's
/// registry file with its quoting.
fn resumes_a_setup(entry: &str) -> bool {
    let Some((key, value)) = entry.split_once(": ") else { return false };
    let value = match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).and_then(|v| v.split_once("\"=\"")) {
        Some((name, command)) => format!("{name} = {}", command.replace("\\\"", "\"").replace("\\\\", "\\")),
        None => value.to_string(),
    };
    let Some((name, command)) = value.split_once(" = ") else { return false };
    let is_id = name.len() == 38 && name.starts_with('{') && name.ends_with('}') && name[1..37].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let Some(file) = command.strip_prefix('"').and_then(|c| c.strip_suffix("\" /burn.runonce")) else { return false };
    let parts: Vec<&str> = file.split('\\').collect();
    let [.., cache, folder, exe] = parts.as_slice() else { return false };
    key.to_ascii_lowercase().ends_with("\\runonce")
        && is_id
        && cache.eq_ignore_ascii_case("Package Cache")
        && folder.eq_ignore_ascii_case(name)
        && exe.to_ascii_lowercase().ends_with(".exe")
        && !file.contains(['"', '/'])
        && !parts.contains(&"..")
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    cfg: PolicySection,
    /// The profile as written. `cfg` is what `silent` turned it into; which syscalls are refused is decided
    /// from this one, so `silent` can quiet a reaction but never let through what the profile refuses.
    profile: PolicySection,
    /// Paths always treated as allowlisted exec (e.g. the app entry point / wine loader).
    implicit_exec_allow: Vec<String>,
    /// `true` when the backend can answer a syscall with EPERM (Linux seccomp
    /// user-notify). `false` on Windows: every reaction is after the fact.
    can_gate_syscalls: bool,
    /// Whether the run was started to install something (see [`PolicyEngine::started_file`]).
    installs: bool,
}

impl PolicyEngine {
    /// `cfg` is read as the profile means it: with `silent` on, through [`PolicySection::effective`].
    pub fn new(cfg: PolicySection) -> Self {
        PolicyEngine { cfg: cfg.effective(), profile: cfg, implicit_exec_allow: Vec::new(), can_gate_syscalls: true, installs: false }
    }

    /// `false` makes `deny_syscall` false on every rule (io_uring included) and
    /// marks every decision `after_the_fact`.
    pub fn with_syscall_gating(mut self, can_gate_syscalls: bool) -> Self {
        self.can_gate_syscalls = can_gate_syscalls;
        self
    }

    /// The engine of a run of `profile`.
    pub fn for_run(profile: &Profile) -> Self {
        Self::new(profile.policy.clone()).started_file(profile.app.program.as_deref().unwrap_or(&profile.app.executable))
    }

    /// The file a run starts, by its path or name. An installer adds start-up entries as part of its work, and freezing
    /// it there leaves half a game behind; the entry itself does nothing outside the box. So a freeze over one becomes a
    /// warning while an installer runs. (A `kill` that the profile sets stays.)
    fn started_file(mut self, file: &str) -> Self {
        self.installs = programs::sets_something_up(file.rsplit(['/', '\\']).next().unwrap_or(file));
        self
    }

    pub fn can_gate_syscalls(&self) -> bool {
        self.can_gate_syscalls
    }

    pub fn allow_exec(&mut self, path: impl Into<String>) {
        self.implicit_exec_allow.push(path.into());
    }

    pub fn config(&self) -> &PolicySection {
        &self.cfg
    }

    pub fn decide(&self, ev: &BehaviorEvent) -> Decision {
        let mut d = self.decide_gated(ev);
        if !self.can_gate_syscalls {
            d.deny_syscall = false;
            d.enforcement = Some(Enforcement::AfterTheFact);
        }
        d
    }

    fn decide_gated(&self, ev: &BehaviorEvent) -> Decision {
        let d = |action: Action, rule: &str, severity: Severity| Decision {
            action,
            rule: rule.to_string(),
            severity,
            deny_syscall: action >= Action::Freeze,
            enforcement: None,
        };
        // Whether the syscall is refused follows the profile as written (`self.profile`), not the reaction
        // `silent` left: a quiet log on a rule the profile freezes or kills is a refused syscall that is not
        // frozen or printed, never a syscall that is let through.
        let refuses = |profile_action: Action, mut dec: Decision| {
            dec.deny_syscall = profile_action >= Action::Freeze;
            dec
        };
        match ev {
            BehaviorEvent::Exec { path, .. } => {
                if self.cfg.exec_allow.iter().chain(&self.implicit_exec_allow).any(|p| p == path) {
                    d(Action::Log, "exec.allowlisted", Severity::Info)
                } else {
                    refuses(self.profile.on_exec, d(self.cfg.on_exec, "exec", sev(self.cfg.on_exec)))
                }
            }
            BehaviorEvent::Socket { family, sock_type, .. } => {
                let ty = sock_type & SOCK_TYPE_MASK;
                match *family {
                    AddressFamily::Unix => d(Action::Log, "socket.unix", Severity::Info),
                    // Linux AF_NETLINK in the isolated netns; Windows never reports Netlink.
                    AddressFamily::Netlink if ty == SOCK_DGRAM || ty == 3 => {
                        d(Action::Log, "socket.netlink", Severity::Info)
                    }
                    AddressFamily::Inet | AddressFamily::Inet6 if ty == SOCK_STREAM || ty == SOCK_DGRAM => refuses(
                        self.profile.on_inet_socket,
                        d(self.cfg.on_inet_socket, "socket.inet", sev(self.cfg.on_inet_socket)),
                    ),
                    _ => d(self.cfg.on_raw_socket, "socket.raw_or_unusual", Severity::Critical),
                }
            }
            BehaviorEvent::Connect { family, loopback, .. } => {
                if *family == AddressFamily::Unix || *loopback {
                    d(Action::Log, "connect.local", Severity::Info)
                } else {
                    refuses(
                        self.profile.on_external_connect,
                        d(
                            self.cfg.on_external_connect,
                            "connect.external",
                            Severity::Warning.max(sev(self.cfg.on_external_connect)),
                        ),
                    )
                }
            }
            BehaviorEvent::IoUring { browser_engine: true, .. } => Decision {
                action: Action::Log,
                rule: "io_uring.browser_engine".into(),
                severity: Severity::Warning,
                deny_syscall: true,
                enforcement: None,
            },
            BehaviorEvent::IoUring { .. } => Decision {
                action: self.cfg.on_io_uring,
                rule: "io_uring".into(),
                severity: Severity::Critical,
                // io_uring would bypass per-syscall monitoring: always denied.
                deny_syscall: true,
                enforcement: None,
            },
            BehaviorEvent::CanaryAccess { .. } => d(self.cfg.on_canary, "canary", Severity::Critical),
            BehaviorEvent::PersistenceWrite { path, .. } => {
                let severity = Severity::Warning.max(sev(self.cfg.on_persistence));
                let expected = self.cfg.on_persistence == Action::Freeze && (self.installs || resumes_a_setup(path));
                d(if expected { Action::Log } else { self.cfg.on_persistence }, "persistence", severity)
            }
            BehaviorEvent::MonitorLost { .. } => {
                // Fail-closed even if a profile somehow carried `log` here.
                let a = self.cfg.on_monitor_loss.max(Action::Freeze);
                d(a, "monitor_lost", Severity::Critical)
            }
            BehaviorEvent::LockdownGap { .. } => d(Action::Freeze, "lockdown_gap", Severity::Critical),
            BehaviorEvent::SandboxExited { .. } => d(Action::Log, "exit", Severity::Info),
        }
    }
}

fn sev(a: Action) -> Severity {
    match a {
        Action::Log => Severity::Info,
        Action::Freeze => Severity::Warning,
        Action::Kill => Severity::Critical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::{AddressFamily, SOCK_RAW};

    fn engine() -> PolicyEngine {
        PolicyEngine::new(PolicySection::default())
    }

    #[test]
    fn ordering() {
        assert!(Action::Log < Action::Freeze && Action::Freeze < Action::Kill);
        assert_eq!(Action::Log.max(Action::Kill), Action::Kill);
    }

    #[test]
    fn defaults() {
        let e = engine();
        let exec = e.decide(&BehaviorEvent::Exec { pid: 1, path: "/usr/bin/true".into() });
        assert_eq!(exec.action, Action::Log);
        assert!(!exec.deny_syscall);

        let uring = e.decide(&BehaviorEvent::IoUring { pid: 1, browser_engine: false });
        assert_eq!(uring.action, Action::Kill);
        assert!(uring.deny_syscall);

        let raw = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_RAW });
        assert_eq!(raw.action, Action::Kill);
        let packet = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Other(17), sock_type: SOCK_RAW });
        assert_eq!(packet.action, Action::Kill);
        let netlink = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Netlink, sock_type: SOCK_DGRAM });
        assert_eq!(netlink.action, Action::Log);
        // SOCK_NONBLOCK|SOCK_CLOEXEC bits must not turn a TCP socket into "unusual".
        let tcp = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: 0o4000 | 0o2000000 | SOCK_STREAM });
        assert_eq!(tcp.action, Action::Log);

        let canary = e.decide(&BehaviorEvent::CanaryAccess { path: "x".into(), canary: "ssh".into(), access: "open".into() });
        assert_eq!(canary.action, Action::Kill);
        let persist = e.decide(&BehaviorEvent::PersistenceWrite { path: "x".into(), location: "autostart".into() });
        assert_eq!(persist.action, Action::Freeze);
    }

    /// What someone who runs a program from the internet wants to know afterwards: whether it went for the network, and
    /// whether it wanted to come back by itself. Wine's own sockets are no such attempt.
    #[test]
    fn a_run_counts_what_the_program_tried() {
        let e = engine();
        let mut t = Tally::default();
        for ev in [
            BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false },
            BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet6, addr: None, loopback: false },
            BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: Some("127.0.0.1:80".into()), loopback: true },
            BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_STREAM },
            BehaviorEvent::PersistenceWrite { path: "x".into(), location: "autostart".into() },
            BehaviorEvent::Exec { pid: 1, path: "/usr/bin/true".into() },
        ] {
            t.record(&e.decide(&ev));
        }
        assert_eq!((t.internet, t.autostart), (2, 1));
    }

    #[test]
    fn monitor_loss_is_fail_closed_even_if_misconfigured() {
        // Validation forbids this; the engine still fails closed.
        let cfg = PolicySection { on_monitor_loss: Action::Log, ..PolicySection::default() };
        let e = PolicyEngine::new(cfg);
        let d = e.decide(&BehaviorEvent::MonitorLost { monitor: "seccomp".into(), reason: "x".into() });
        assert!(d.action >= Action::Freeze);
    }

    #[test]
    fn exec_allowlist() {
        let cfg = PolicySection { on_exec: Action::Kill, exec_allow: vec!["/usr/bin/wine".into()], ..PolicySection::default() };
        let mut e = PolicyEngine::new(cfg);
        e.allow_exec("/app/game");
        assert_eq!(e.decide(&BehaviorEvent::Exec { pid: 1, path: "/usr/bin/wine".into() }).action, Action::Log);
        assert_eq!(e.decide(&BehaviorEvent::Exec { pid: 1, path: "/app/game".into() }).action, Action::Log);
        let other = e.decide(&BehaviorEvent::Exec { pid: 1, path: "/usr/bin/curl".into() });
        assert_eq!(other.action, Action::Kill);
        assert!(other.deny_syscall);
    }

    #[test]
    fn loopback_connect_is_local() {
        let cfg = PolicySection { on_external_connect: Action::Freeze, ..PolicySection::default() };
        let e = PolicyEngine::new(cfg);
        let lo = e.decide(&BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: Some("127.0.0.1:80".into()), loopback: true });
        assert_eq!(lo.action, Action::Log);
        let ext = e.decide(&BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false });
        assert_eq!(ext.action, Action::Freeze);
    }

    #[test]
    fn linux_decisions_have_no_enforcement_field() {
        let d = engine().decide(&BehaviorEvent::IoUring { pid: 1, browser_engine: false });
        assert_eq!(d.enforcement, None);
        let j = serde_json::to_string(&d).unwrap();
        assert_eq!(j, r#"{"action":"kill","rule":"io_uring","severity":"critical","deny_syscall":true}"#);
    }

    #[test]
    fn without_syscall_gating_nothing_is_denied_in_the_syscall() {
        let cfg = PolicySection { on_exec: Action::Kill, ..PolicySection::default() };
        let e = PolicyEngine::new(cfg).with_syscall_gating(false);
        for ev in [
            BehaviorEvent::IoUring { pid: 1, browser_engine: false },
            BehaviorEvent::Exec { pid: 1, path: "C:\\x.exe".into() },
            BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_RAW },
            BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() },
        ] {
            let d = e.decide(&ev);
            assert!(!d.deny_syscall, "{ev:?}");
            assert_eq!(d.enforcement, Some(Enforcement::AfterTheFact), "{ev:?}");
            assert!(d.action >= Action::Freeze, "{ev:?}");
        }
        let d = e.decide(&BehaviorEvent::IoUring { pid: 1, browser_engine: false }).prevented();
        assert_eq!(d.enforcement, Some(Enforcement::Prevented));
        assert!(serde_json::to_string(&d).unwrap().contains(r#""enforcement":"prevented""#));
    }

    #[test]
    fn unknown_family_connect_is_external() {
        let cfg = PolicySection { on_external_connect: Action::Kill, ..PolicySection::default() };
        let e = PolicyEngine::new(cfg);
        let d = e.decide(&BehaviorEvent::Connect { pid: 1, family: AddressFamily::Unknown, addr: None, loopback: false });
        assert_eq!(d.action, Action::Kill);
        let s = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Unknown, sock_type: -1 });
        assert_eq!(s.rule, "socket.raw_or_unusual");
        // Windows 16 (AppleTalk) must not get the Linux netlink exemption.
        let at = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::from_windows(16), sock_type: SOCK_DGRAM });
        assert_eq!(at.rule, "socket.raw_or_unusual");
    }

    fn silent(cfg: PolicySection) -> PolicyEngine {
        PolicyEngine::new(PolicySection { silent: true, ..cfg })
    }

    fn noise_events() -> Vec<BehaviorEvent> {
        vec![
            BehaviorEvent::Exec { pid: 1, path: "/usr/bin/helper".into() },
            BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_STREAM },
            BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false },
        ]
    }

    fn threat_events() -> Vec<BehaviorEvent> {
        vec![
            BehaviorEvent::CanaryAccess { path: "x".into(), canary: "ssh".into(), access: "open".into() },
            BehaviorEvent::MonitorLost { monitor: "seccomp".into(), reason: "x".into() },
            BehaviorEvent::IoUring { pid: 1, browser_engine: false },
            BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_RAW },
        ]
    }

    #[test]
    fn silent_turns_a_noise_freeze_into_a_quiet_log() {
        let freezing = PolicySection {
            on_exec: Action::Freeze,
            on_inet_socket: Action::Freeze,
            on_external_connect: Action::Freeze,
            ..PolicySection::default()
        };
        for ev in noise_events() {
            // control: without silent the very same profile freezes
            let loud = PolicyEngine::new(freezing.clone()).decide(&ev);
            assert_eq!(loud.action, Action::Freeze, "{ev:?}");
            let d = silent(freezing.clone()).decide(&ev);
            assert_eq!(d.action, Action::Log, "{ev:?}");
            assert!(!d.is_critical(), "{ev:?}");
            // Silent changes the reaction and the noise, never the containment: the syscall the profile
            // would have refused is still refused (it is only no longer frozen or printed).
            assert!(d.deny_syscall, "{ev:?}: the profile's freeze denied this syscall, silent must too");
        }
    }

    #[test]
    fn silent_denies_exactly_what_the_same_profile_denies_without_silent() {
        for action in [Action::Log, Action::Freeze, Action::Kill] {
            let cfg = PolicySection { on_exec: action, on_inet_socket: action, on_external_connect: action, ..PolicySection::default() };
            for ev in noise_events() {
                let loud = PolicyEngine::new(cfg.clone()).decide(&ev);
                let quiet = silent(cfg.clone()).decide(&ev);
                assert_eq!(quiet.deny_syscall, loud.deny_syscall, "{ev:?} with {action}");
            }
        }
    }

    #[test]
    fn silent_still_cannot_gate_a_syscall_the_backend_cannot_gate() {
        let cfg = PolicySection { on_exec: Action::Freeze, ..PolicySection::default() };
        let e = silent(cfg).with_syscall_gating(false);
        let d = e.decide(&BehaviorEvent::Exec { pid: 1, path: "C:\\x.exe".into() });
        assert_eq!(d.action, Action::Log);
        assert!(!d.deny_syscall);
        assert_eq!(d.enforcement, Some(Enforcement::AfterTheFact));
    }

    #[test]
    fn silent_keeps_a_kill_the_profile_asked_for_on_a_noise_rule() {
        let cfg = PolicySection { on_exec: Action::Kill, on_external_connect: Action::Kill, ..PolicySection::default() };
        let e = silent(cfg);
        assert_eq!(e.decide(&BehaviorEvent::Exec { pid: 1, path: "/usr/bin/curl".into() }).action, Action::Kill);
        let c = e.decide(&BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: None, loopback: false });
        assert_eq!(c.action, Action::Kill);
    }

    #[test]
    fn silent_fails_closed_on_every_real_threat_even_if_the_profile_says_less() {
        // Validation refuses `log` for these while silent; the engine is the second wall and holds for a freeze or a log as well.
        for weak in [Action::Freeze, Action::Log] {
            let cfg = PolicySection {
                on_canary: weak,
                on_io_uring: weak,
                on_raw_socket: weak,
                on_monitor_loss: weak,
                ..PolicySection::default()
            };
            let e = silent(cfg);
            for ev in threat_events() {
                let d = e.decide(&ev);
                assert_eq!(d.action, Action::Kill, "{ev:?} with {weak}");
                assert_eq!(d.severity, Severity::Critical, "{ev:?}");
                assert!(d.is_critical(), "{ev:?}");
            }
            assert!(e.decide(&BehaviorEvent::IoUring { pid: 1, browser_engine: false }).deny_syscall);
        }
    }

    #[test]
    fn the_one_raw_socket_exemption_is_netlink_in_the_private_namespace_and_it_is_the_same_when_silent() {
        // glibc's resolver and getifaddrs open AF_NETLINK/SOCK_RAW (and DGRAM) sockets in the sandbox's own
        // offline network namespace; killing those would break ordinary programs. Every other raw or
        // unusual family is a `kill`, silent or not.
        for e in [engine(), silent(PolicySection::default())] {
            for ty in [SOCK_DGRAM, SOCK_RAW] {
                let d = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Netlink, sock_type: ty });
                assert_eq!((d.action, d.rule.as_str()), (Action::Log, "socket.netlink"), "type {ty}");
            }
            for family in [AddressFamily::Other(17), AddressFamily::Unknown, AddressFamily::Inet] {
                let d = e.decide(&BehaviorEvent::Socket { pid: 1, family, sock_type: SOCK_RAW });
                assert_eq!((d.action, d.rule.as_str()), (Action::Kill, "socket.raw_or_unusual"), "{family:?}");
            }
            // a netlink socket of a type other than raw / datagram is still unusual
            let d = e.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Netlink, sock_type: SOCK_STREAM });
            assert_eq!(d.action, Action::Kill);
        }
    }

    #[test]
    fn silent_default_profile_keeps_every_threat_decision_it_had_before() {
        let before = PolicyEngine::new(PolicySection::default());
        let after = silent(PolicySection::default());
        for ev in threat_events() {
            assert_eq!(before.decide(&ev), after.decide(&ev), "{ev:?}");
        }
    }

    #[test]
    fn silent_does_not_touch_persistence_or_a_lockdown_gap() {
        let e = silent(PolicySection::default());
        let p = e.decide(&BehaviorEvent::PersistenceWrite { path: "x".into(), location: "autostart".into() });
        assert_eq!(p.action, Action::Freeze);
        assert!(p.is_critical(), "a freeze is always something the user must hear about");
        let g = e.decide(&BehaviorEvent::LockdownGap { detail: "volume".into() });
        assert_eq!(g.action, Action::Freeze);
    }

    /// What Microsoft's Visual C++ setup (and every other installer made with WiX) writes so that it could go on after a
    /// restart of the PC, as the Windows backend reports it.
    const BUNDLE_ENTRY: &str = r#"machine-wow64\RunOnce: {0b5169e3-39da-4313-808e-1f9c0407f3bf} = "C:\ProgramData\Package Cache\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\VC_redist.x86.exe" /burn.runonce"#;

    fn entry(path: &str) -> BehaviorEvent {
        BehaviorEvent::PersistenceWrite { path: path.into(), location: "box-run-key".into() }
    }

    #[test]
    fn an_installer_that_adds_a_start_up_entry_is_not_stopped_half_way() {
        for file in ["setup.exe", r"C:\Users\u\Desktop\Setup_Some_Game_1.6.exe", "installer/Game.msi", "game-installer.run", r"D:\_CommonRedist\vcredist\2022\VC_redist.x64.exe", "dotnet-runtime-8.0-win-x64.exe"] {
            let e = PolicyEngine::new(PolicySection::default()).started_file(file);
            let d = e.decide(&entry("machine\\Run: Launcher = C:\\Game\\launcher.exe"));
            assert_eq!((d.action, d.severity), (Action::Log, Severity::Warning), "{file}");
            assert!(alert_visible(false, &d), "it is still told: {file}");
        }
        for file in ["Game.exe", r"C:\GOG Games\Some Game\game.exe", "game.x86_64"] {
            let e = PolicyEngine::new(PolicySection::default()).started_file(file);
            assert_eq!(e.decide(&entry("machine\\Run: Launcher = C:\\Game\\launcher.exe")).action, Action::Freeze, "{file}");
        }
    }

    #[test]
    fn a_profile_that_kills_on_a_start_up_entry_does_so_for_an_installer_too() {
        let cfg = PolicySection { on_persistence: Action::Kill, ..PolicySection::default() };
        let e = PolicyEngine::new(cfg).started_file("setup.exe");
        assert_eq!(e.decide(&entry("machine\\Run: x = y")).action, Action::Kill);
        assert_eq!(e.decide(&entry(BUNDLE_ENTRY)).action, Action::Kill);
    }

    #[test]
    fn a_runtime_that_a_game_sets_up_itself_may_ask_to_go_on_after_a_restart() {
        let e = PolicyEngine::new(PolicySection::default()).started_file("Game.exe");
        let d = e.decide(&entry(BUNDLE_ENTRY));
        assert_eq!((d.action, d.severity), (Action::Log, Severity::Warning));
        // The same entry as a line of Wine's registry file.
        let wine = "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce] 1700000000\n\"{0b5169e3-39da-4313-808e-1f9c0407f3bf}\"=\"\\\"C:\\\\ProgramData\\\\Package Cache\\\\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\\\\VC_redist.x86.exe\\\" /burn.runonce\"\n";
        let wine = crate::canary::registry_run_entries(wine);
        assert_eq!(e.decide(&entry(&wine[0])).action, Action::Log, "{wine:?}");
        // Only exactly that: the value is named like the folder of the cached installer it starts.
        for other in [
            r#"machine\RunOnce: {0b5169e3-39da-4313-808e-1f9c0407f3bf} = "C:\ProgramData\Package Cache\{11111111-39da-4313-808e-1f9c0407f3bf}\VC_redist.x86.exe" /burn.runonce"#,
            r#"machine\RunOnce: updater = "C:\ProgramData\Package Cache\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\VC_redist.x86.exe" /burn.runonce"#,
            r#"machine\RunOnce: {0b5169e3-39da-4313-808e-1f9c0407f3bf} = "C:\Users\u\AppData\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\VC_redist.x86.exe" /burn.runonce"#,
            r#"machine\RunOnce: {0b5169e3-39da-4313-808e-1f9c0407f3bf} = "C:\ProgramData\Package Cache\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\..\..\x.exe" /burn.runonce"#,
            r#"machine\RunOnce: {0b5169e3-39da-4313-808e-1f9c0407f3bf} = "C:\ProgramData\Package Cache\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\VC_redist.x86.exe" /burn.runonce & evil.exe"#,
            r#"machine\Run: {0b5169e3-39da-4313-808e-1f9c0407f3bf} = "C:\ProgramData\Package Cache\{0b5169e3-39da-4313-808e-1f9c0407f3bf}\VC_redist.x86.exe" /burn.runonce"#,
        ] {
            assert_eq!(e.decide(&entry(other)).action, Action::Freeze, "{other}");
        }
    }

    #[test]
    fn who_hears_what() {
        let e = engine();
        let s = silent(PolicySection::default());
        let connect = BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: None, loopback: false };
        // A blocked outbound attempt is a warning-level log line: shown normally, silent in silent mode.
        let d = s.decide(&connect);
        assert_eq!((d.action, d.severity), (Action::Log, Severity::Warning));
        assert!(alert_visible(false, &d));
        assert!(!alert_visible(true, &d));
        // Kill and Freeze are shown in both modes.
        for ev in threat_events() {
            assert!(alert_visible(true, &s.decide(&ev)), "{ev:?}");
            assert!(alert_visible(false, &e.decide(&ev)), "{ev:?}");
        }
        let persist = s.decide(&BehaviorEvent::PersistenceWrite { path: "x".into(), location: "a".into() });
        assert!(alert_visible(true, &persist));
        // A critical-severity decision is shown even if its action is only `log` (a profile without silent may log a canary hit).
        let logged_canary = PolicyEngine::new(PolicySection { on_canary: Action::Log, ..PolicySection::default() })
            .decide(&BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() });
        assert_eq!(logged_canary.action, Action::Log);
        assert!(alert_visible(true, &logged_canary));
    }

    #[test]
    fn the_tally_separates_critical_blocked_and_other_events() {
        let s = silent(PolicySection::default());
        let mut t = Tally::default();
        let connect = BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: None, loopback: false };
        for _ in 0..3 {
            t.record(&s.decide(&connect));
        }
        t.record(&s.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_STREAM }));
        t.record(&s.decide(&BehaviorEvent::Exec { pid: 1, path: "/usr/bin/helper".into() }));
        // the exit row and the always-quiet local sockets are no event of the session
        t.record(&s.decide(&BehaviorEvent::SandboxExited { code: Some(0), signal: None, policy_stop: false }));
        t.record(&s.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Unix, sock_type: SOCK_STREAM }));
        // A socket the profile lets be created is no blocked attempt (only the connects were: the netns is offline).
        assert_eq!(t, Tally { critical: 0, blocked: 3, other: 2, internet: 3, autostart: 0 });
        // The same socket under a profile that refuses it IS a blocked attempt, silent or not.
        let refusing = silent(PolicySection { on_inet_socket: Action::Freeze, ..PolicySection::default() });
        t.record(&refusing.decide(&BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet, sock_type: SOCK_STREAM }));
        assert_eq!(t, Tally { critical: 0, blocked: 4, other: 2, internet: 3, autostart: 0 });
        t.record(&s.decide(&BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() }));
        assert_eq!(t.critical, 1);
        // A Windows trace denial is a prevented attempt whatever its rule.
        let mut w = Tally::default();
        w.record(&s.decide(&connect).prevented());
        assert_eq!(w, Tally { critical: 0, blocked: 1, other: 0, internet: 1, autostart: 0 });
    }

    #[test]
    fn a_critical_line_is_said_before_the_log_write_and_survives_its_failure() {
        let s = silent(PolicySection::default());
        let canary = s.decide(&BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() });
        let mut tally = Tally::default();
        let order = std::cell::RefCell::new(Vec::<String>::new());
        let r: Result<(), &str> = announce(
            &mut tally,
            true,
            &canary,
            false,
            || "zts: [Critical] canary_access (canary) → killed".to_string(),
            &mut |l| order.borrow_mut().push(format!("say {l}")),
            || {
                order.borrow_mut().push("log".into());
                Err("no space left on device")
            },
        );
        assert_eq!(r, Err("no space left on device"), "the failure is still reported");
        assert_eq!(
            *order.borrow(),
            ["say zts: [Critical] canary_access (canary) → killed", "log"],
            "said first: the log write may be what fails"
        );
        assert_eq!(tally.critical, 1, "counted even though it could not be logged");
    }

    /// `eprintln!` panics when stderr cannot be written (a closed pipe: the launcher that started a quiet title may
    /// be gone). The panic would unwind out of the alert path after the kill was applied but before the alert was
    /// logged, so the line is written by `say_to`, which ignores a failed write.
    #[test]
    fn a_line_that_cannot_be_written_does_not_stop_the_alert() {
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let s = silent(PolicySection::default());
        let canary = s.decide(&BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() });
        let mut tally = Tally::default();
        let mut logged = false;
        let r: Result<(), ()> = announce(&mut tally, true, &canary, false, || "line".to_string(), &mut |l| say_to(&mut Broken, l), || {
            logged = true;
            Ok(())
        });
        assert_eq!(r, Ok(()));
        assert!(logged, "the alert is still logged when the line could not be said");
        let mut out = Vec::new();
        say_to(&mut out, "zts: a line");
        assert_eq!(out, b"zts: a line\n");
    }

    /// Every program with a current Node in it (Electron, NW.js) asks for io_uring at its start and goes on without it.
    /// It never gets it, like any other; only the kill is left out, because the question alone says nothing about it.
    #[test]
    fn a_browser_engine_that_asks_for_io_uring_is_refused_but_not_ended() {
        for e in [engine(), silent(PolicySection::default())] {
            let d = e.decide(&BehaviorEvent::IoUring { pid: 1, browser_engine: true });
            assert!(d.deny_syscall, "{d:?}");
            assert_eq!((d.action, d.severity, d.rule.as_str()), (Action::Log, Severity::Warning, "io_uring.browser_engine"));
            assert!(!d.is_critical());
            assert_eq!(e.decide(&BehaviorEvent::IoUring { pid: 1, browser_engine: false }).action, Action::Kill);
        }
    }

    /// `println!` and `eprintln!` panic on an output that cannot be written (`zts list | head`). In the supervisors and in
    /// the CLI's run path a panic ends the kill-retry worker (nobody restarts it while the box lives), skips the alert log
    /// or replaces the exit code, so they print through `say!` and `say_err!` (which ignore a failed write). A broken
    /// output cannot be made in a unit test, so this reads the sources: neither may be left above the test module of
    /// these files.
    #[test]
    fn the_supervisors_and_the_cli_do_not_print_with_a_macro_that_panics() {
        for (name, source) in [
            ("zts-linux/src/backend.rs", include_str!("../../zts-linux/src/backend.rs")),
            ("zts-windows/src/backend.rs", include_str!("../../zts-windows/src/backend.rs")),
            ("zts-cli/src/main.rs", include_str!("../../zts-cli/src/main.rs")),
            ("zts-linux/src/bin/zts-init.rs", include_str!("../../zts-linux/src/bin/zts-init.rs")),
        ] {
            let production = source.split("#[cfg(test)]").next().unwrap();
            let bad: Vec<_> = production.lines().enumerate().filter(|(_, l)| (l.contains("print!(") || l.contains("println!(")) && !l.trim_start().starts_with("//")).map(|(n, _)| n + 1).collect();
            assert!(bad.is_empty(), "{name} prints with a macro that panics at line(s) {bad:?}: use zts_core::say! or say_err!");
        }
    }

    #[test]
    fn a_quiet_event_is_neither_said_nor_counted_as_critical_when_the_log_fails() {
        let s = silent(PolicySection::default());
        let connect = s.decide(&BehaviorEvent::Connect { pid: 1, family: AddressFamily::Inet, addr: None, loopback: false });
        let mut tally = Tally::default();
        let mut said = 0;
        let r: Result<(), ()> = announce(&mut tally, true, &connect, false, || unreachable!("no line is built for a quiet event"), &mut |_| said += 1, || Ok(()));
        assert_eq!(r, Ok(()));
        assert_eq!((said, tally), (0, Tally { critical: 0, blocked: 1, other: 0, internet: 1, autostart: 0 }));
    }

    /// After the kill the dying title's last events still arrive (more reads of the same decoy, the exit). A quiet run
    /// has said its one critical line: the rest is logged, but neither said nor counted again. A loud run says them.
    #[test]
    fn after_the_kill_a_quiet_run_logs_the_rest_without_saying_or_counting_it() {
        let s = silent(PolicySection::default());
        let canary = s.decide(&BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() });
        for (quiet, said_want, critical_want) in [(true, 1, 1), (false, 3, 3)] {
            let mut tally = Tally::default();
            let (mut said, mut logged) = (0, 0);
            for after_kill in [false, true, true] {
                let r: Result<(), ()> = announce(&mut tally, quiet, &canary, after_kill, || "line".to_string(), &mut |_| said += 1, || {
                    logged += 1;
                    Ok(())
                });
                assert_eq!(r, Ok(()));
            }
            assert_eq!((said, tally.critical, logged), (said_want, critical_want, 3), "quiet: {quiet}");
        }
    }

    #[test]
    fn the_summary_line_says_clean_only_without_a_critical_alert() {
        assert_eq!(Tally { critical: 0, blocked: 3, other: 0, ..Tally::default() }.summary(), "zts: session clean (0 critical alerts, 3 blocked attempt(s) logged)");
        assert_eq!(
            Tally { critical: 0, blocked: 0, other: 2, ..Tally::default() }.summary(),
            "zts: session clean (0 critical alerts, 0 blocked attempt(s) logged, 2 other event(s) logged)"
        );
        let bad = Tally { critical: 1, blocked: 5, other: 0, ..Tally::default() }.summary();
        assert!(!bad.contains("clean") && bad.contains("1 critical"), "{bad}");
    }

    #[test]
    fn lockdown_gap_freezes_at_least() {
        let cfg = PolicySection { on_monitor_loss: Action::Freeze, ..PolicySection::default() };
        let e = PolicyEngine::new(cfg).with_syscall_gating(false);
        let d = e.decide(&BehaviorEvent::LockdownGap { detail: "new volume \\Device\\HarddiskVolume9".into() });
        assert_eq!(d.action, Action::Freeze);
        assert_eq!(d.rule, "lockdown_gap");
        assert_eq!(d.severity, Severity::Critical);
    }

    fn connect(addr: &str) -> BehaviorEvent {
        BehaviorEvent::Connect { pid: 7, family: AddressFamily::Inet, addr: Some(addr.into()), loopback: false }
    }

    /// A game that tries its server again every few milliseconds must not fill the disk with the same line (each one
    /// is a locked, synced write): the first ones are written, then every tenfold, and the exit record says how many
    /// were only counted.
    #[test]
    fn the_same_quiet_event_over_and_over_is_written_a_few_times_and_then_counted() {
        let engine = silent(PolicySection::default());
        let mut repeats = Repeats::default();
        let event = connect("1.1.1.1:443");
        let d = engine.decide(&event);
        let written: Vec<(u32, String)> = (1..=5000).filter_map(|n| repeats.applied(&event, &d, "logged").map(|a| (n, a))).collect();
        assert_eq!(written.iter().map(|w| w.0).collect::<Vec<_>>(), [1, 2, 3, 10, 100, 1000]);
        assert_eq!(written[0].1, "logged", "an event that did not repeat reads as before");
        assert_eq!(written[4].1, "logged; number 100 of the same event in this run, most of them only counted");
        let exit = BehaviorEvent::SandboxExited { code: Some(0), signal: None, policy_stop: false };
        assert_eq!(repeats.applied(&exit, &engine.decide(&exit), "logged").unwrap(), "logged; 4994 repeated events of this run were counted, not written");
        // another process of the title doing the same is the same event; another target is not
        let other = BehaviorEvent::Connect { pid: 8, family: AddressFamily::Inet, addr: Some("1.1.1.1:443".into()), loopback: false };
        assert_eq!(repeats.applied(&other, &d, "logged"), None);
        assert_eq!(repeats.applied(&connect("2.2.2.2:443"), &d, "logged").as_deref(), Some("logged"));
    }

    /// A program that walks through addresses never repeats itself. The number of different targets is bounded too.
    #[test]
    fn many_different_targets_do_not_fill_the_log_either() {
        let engine = silent(PolicySection::default());
        let mut repeats = Repeats::default();
        let written = (0..100_000u32)
            .filter(|n| {
                let event = connect(&format!("10.{}.{}.{}:80", n >> 16, (n >> 8) & 255, n & 255));
                repeats.applied(&event, &engine.decide(&event), "logged").is_some()
            })
            .count();
        assert!((200..=300).contains(&written), "{written}");
        // what is seen for the first time under another rule is still written
        let exec = BehaviorEvent::Exec { pid: 1, path: "/usr/bin/helper".into() };
        assert!(repeats.applied(&exec, &engine.decide(&exec), "logged").is_some());
    }

    /// Whatever stopped the title, or is critical in itself, is written every time.
    #[test]
    fn a_critical_event_is_never_only_counted() {
        let engine = PolicyEngine::new(PolicySection::default());
        let mut repeats = Repeats::default();
        let canary = BehaviorEvent::CanaryAccess { path: "x".into(), canary: "c".into(), access: "open".into() };
        let d = engine.decide(&canary);
        assert!((0..500).all(|_| repeats.applied(&canary, &d, "killed").as_deref() == Some("killed")));
        let quiet = Decision { action: Action::Log, severity: Severity::Critical, ..d };
        assert!((0..500).all(|_| repeats.applied(&canary, &quiet, "logged").is_some()));
        let frozen = Decision { action: Action::Freeze, severity: Severity::Info, ..quiet };
        assert!((0..500).all(|_| repeats.applied(&canary, &frozen, "frozen").is_some()));
    }
}
