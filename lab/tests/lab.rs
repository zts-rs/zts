//! zts lab: T1–T9. Compiled only with `--features lab`; each test runs only
//! with `ZTS_LAB=1` + the marker file, and skips (with diagnostics) when the
//! host lacks a capability or an external tool.
//!
//!   ZTS_LAB=1 cargo test -p zts-lab --features lab -- --nocapture
//!
//! The tests of one process run one after the other ([`alone`]); to save time, start several processes with a test each.
//!
//! Every test prints a report with two groups:
//! * containment — the sandbox boundary held (namespaces, mounts, cgroup);
//! * telemetry   — the monitors saw it and the policy reacted.
#![cfg(feature = "lab")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zts_core::alert::{AlertLog, AlertRecord};
use zts_core::backend::{LaunchOutcome, LaunchRequest, SandboxBackend};
use zts_core::monitor::BehaviorEvent;
use zts_core::policy::Action;
use zts_core::preflight::PreflightChecker;
use zts_core::profile::{AppChanges, AppKind, AudioMode, DisplayMode, Profile};
use zts_core::store::Store;
use zts_core::tools::{self, ToolCheck};
use zts_lab::{build_all, first, gate, parse_results, values, Built, Report, MARKER_NAME};
use zts_linux::backend::{new_instance_id, TestHooks};
use zts_linux::cgroup::Cgroup;
use zts_linux::LinuxBackend;

const DECOY_IN_SANDBOX: &str = "/app/zts-decoy";

struct Lab {
    built: &'static Built,
    store: Store,
    root: PathBuf,
    _alone: MutexGuard<'static, ()>,
}

/// One test at a time. A program that another test starts holds the files open that this one is just writing, until it
/// has become that program; the monitor then sees them closed after zts wrote them, and takes that for the app's work.
/// (`zts run` starts nothing while it prepares a run.)
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(|failed| failed.into_inner())
}

/// Gate + builds + capability probe. `None` = skipped (reason printed).
fn lab(test: &str) -> Option<Lab> {
    let skip = |why: String| {
        println!("SKIP {test}: {why}");
        None
    };
    if let Err(e) = gate() {
        return skip(e);
    }
    let alone = alone();
    let built = match build_all() {
        Ok(b) => b,
        Err(e) => return skip(format!("build failed / tool missing:\n{e}\n{}", tools::render(&ToolCheck::from_env().check(&[tools::CC])))),
    };
    let bwrap = ToolCheck::from_env().check(&[tools::BWRAP]);
    if !bwrap[0].found() {
        return skip(format!("bubblewrap missing:\n{}", tools::render(&bwrap)));
    }
    let probe = LinuxBackend::new(built.zts_init.clone(), Some(built.zts.clone())).probe();
    let missing: Vec<String> = probe.iter().filter(|d| d.required && !d.ok).map(|d| format!("{}: {}", d.check, d.detail)).collect();
    // seccomp user_notif missing only disables telemetry; everything else is required for containment.
    let hard: Vec<&String> = missing.iter().filter(|m| !m.starts_with("seccomp")).collect();
    if !hard.is_empty() {
        return skip(format!("host cannot run sandboxes (see `zts doctor`):\n  {}", hard.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n  ")));
    }
    let root = std::env::temp_dir().join("zts-lab").join(format!("{test}-{}", &zts_core::canary::random_token()[..8]));
    fs::create_dir_all(&root).ok()?;
    Some(Lab { built, store: Store::under(&root.join("zts")), root, _alone: alone })
}

impl Lab {
    fn backend(&self, hooks: TestHooks) -> LinuxBackend {
        LinuxBackend::new(self.built.zts_init.clone(), Some(self.built.zts.clone())).with_hooks(hooks)
    }

    fn default_hooks() -> TestHooks {
        // Containment checks still run on hosts where seccomp user-notify is unavailable.
        TestHooks { allow_unmonitored: true, drop_listener_after: None }
    }

    fn add_linux(&self, name: &str, args: &[&str], tweak: impl FnOnce(&mut Profile)) -> Profile {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(&src).unwrap();
        fs::copy(&self.built.decoy, src.join("zts-decoy")).unwrap();
        fs::copy(zts_lab::marker_path(), src.join(MARKER_NAME)).unwrap();
        self.store.add_app(name, &src, Some("zts-decoy"), AppKind::Linux).unwrap();
        let mut p = self.store.load_profile(name).unwrap();
        p.app.args = args.iter().map(|s| s.to_string()).collect();
        p.sandbox.env.insert("ZTS_LAB".into(), "1".into());
        tweak(&mut p);
        self.store.save_profile(&p).unwrap();
        p
    }

    fn preflight_ok(&self, p: &Profile) -> bool {
        let manifest = self.store.load_manifest(&p.app.name).unwrap();
        PreflightChecker {
            profile: p,
            app_root: &self.store.files_dir(&p.app.name).unwrap(),
            mods_root: &self.store.mods_dir(&p.app.name).unwrap(),
            manifest: manifest.as_ref(),
            verified: None,
        }
        .run()
        .map(|r| r.passed())
        .unwrap_or(false)
    }

    fn run(&self, b: &LinuxBackend, p: &Profile) -> zts_core::Result<LaunchOutcome> {
        let req = LaunchRequest { profile: p, store: &self.store, instance_id: new_instance_id(&p.app.name) };
        let plan = b.plan(&req)?;
        let alerts = AlertLog::open(self.store.alert_log_path())?;
        b.run(&req, plan, &alerts)
    }

    fn scoped_run(&self, app: &str) -> Command {
        let mut cmd = Command::new("systemd-run");
        cmd.args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
            .arg(&self.built.zts)
            .args(["run", app])
            .env("ZTS_HOME", self.root.join("zts"))
            .env("ZTS_INIT", &self.built.zts_init);
        cmd
    }

    fn results(&self, p: &Profile) -> Vec<(String, String)> {
        let f = self.store.home_dir(&p.app.name).unwrap().join("lab-result.txt");
        parse_results(&fs::read_to_string(f).unwrap_or_default())
    }

    fn alerts(&self) -> Vec<AlertRecord> {
        AlertLog::open(self.store.alert_log_path()).unwrap().read_all().unwrap()
    }

    fn chain_intact(&self) -> bool {
        AlertLog::open(self.store.alert_log_path()).unwrap().verify_chain().unwrap().is_empty()
    }
}

/// seccomp telemetry was live iff the entry exec was observed.
fn monitored(alerts: &[AlertRecord], exec_path: &str) -> bool {
    alerts.iter().any(|a| matches!(&a.body.event, BehaviorEvent::Exec { path, .. } if path == exec_path))
}

fn has_alert(alerts: &[AlertRecord], f: impl Fn(&AlertRecord) -> bool) -> bool {
    alerts.iter().any(f)
}

fn host_home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/home".into())
}

// ---------------------------------------------------------------------------

#[test]
fn t1_filesystem_and_proc_isolation() {
    let Some(lab) = lab("T1") else { return };
    let secret = lab.root.join("host-secret.txt");
    fs::write(&secret, "host secret (lab)").unwrap();
    let home = host_home();
    let ssh = format!("{home}/.ssh");
    let s = secret.display().to_string();
    // The folder is there, as on every system, but none of the user's sockets is in it.
    let session = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/1000".into());
    let (bus, sound) = (format!("{session}/bus"), format!("{session}/pipewire-0"));
    let hidden = [&s, &home, &ssh, bus.as_str(), sound.as_str(), "/etc/shadow", "/var/run/dbus/system_bus_socket", "/sys/fs/cgroup"];
    let p = lab.add_linux("t1", &[&["fs"], &hidden[..]].concat(), |_| {});
    let mut r = Report::new("T1 filesystem + /proc isolation");
    r.containment("preflight passes", lab.preflight_ok(&p), "sha256 + manifest");
    let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
    r.containment("sandbox ran", out.is_ok(), format!("{out:?}"));
    let res = lab.results(&p);
    for path in hidden {
        let hidden = values(&res, "HIDDEN").iter().any(|v| v.split(' ').next() == Some(path));
        r.containment(&format!("host path hidden: {path}"), hidden, if hidden { "not visible" } else { "VISIBLE" });
    }
    let pids: usize = first(&res, "PROC_PIDS").and_then(|v| v.parse().ok()).unwrap_or(9999);
    r.containment("private /proc (sandbox pid namespace)", pids < 20, format!("{pids} pids visible"));
    let run_entries = values(&res, "RUN_ENTRY");
    r.containment("/run is a private tmpfs", run_entries.iter().all(|e| ["user", "zts"].contains(e)), format!("{run_entries:?}"));
    r.containment("nothing in /run/user", first(&res, "RUN_USER") == Some("empty"), first(&res, "RUN_USER").unwrap_or("-"));
    let wrote = first(&res, "APP_WRITE").unwrap_or("-");
    r.containment("/app takes the app's own files", wrote.starts_with("ok"), wrote);

    let alerts = lab.alerts();
    if monitored(&alerts, DECOY_IN_SANDBOX) {
        r.telemetry("entry exec observed + allowlisted", true, DECOY_IN_SANDBOX);
    } else {
        r.telemetry_skipped("entry exec observed", "seccomp user-notify unavailable on this host");
    }
    r.telemetry("exit recorded", has_alert(&alerts, |a| matches!(a.body.event, BehaviorEvent::SandboxExited { .. })), "sandbox_exited alert");
    r.telemetry("alert log hash chain intact", lab.chain_intact(), "verify_chain");
    r.finish();
}

/// Games save next to their program: that lasts, and the imported files stay as they were checked.
#[test]
fn t1_an_app_changes_its_own_folder_in_a_layer() {
    let Some(lab) = lab("T1-own") else { return };
    let mut r = Report::new("T1 the app's own folder");
    let p = lab.add_linux("t1own", &["own"], |_| {});
    let files = lab.store.files_dir("t1own").unwrap();
    fs::write(lab.root.join("src-t1own/data.txt"), "as imported\n").unwrap();
    lab.store.remove_app("t1own").unwrap();
    let p = lab.add_linux("t1own", &["own"], |q| *q = Profile { app: q.app.clone(), ..p.clone() });
    for run in 1..=3 {
        let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
        r.containment(&format!("run {run}"), out.is_ok(), format!("{out:?}"));
        let res = lab.results(&p);
        r.containment("the save of every run is there", first(&res, "OWN_RUNS") == Some(run.to_string().as_str()), format!("{:?}", first(&res, "OWN_RUNS")));
        r.containment("an imported file can be changed", first(&res, "OWN_CHANGE") == Some("ok"), format!("{:?}", first(&res, "OWN_CHANGE")));
    }
    r.containment("the imported file is as it was", fs::read_to_string(files.join("data.txt")).unwrap() == "as imported\n" && !files.join("lab-save.txt").exists(), files.display().to_string());
    r.containment("preflight still passes", lab.preflight_ok(&p), "sha256 + manifest");

    let refused = Profile { sandbox: zts_core::profile::SandboxSection { app_changes: AppChanges::Refuse, ..p.sandbox.clone() }, ..p.clone() };
    let out = lab.run(&lab.backend(Lab::default_hooks()), &refused);
    let res = lab.results(&p);
    r.containment("refused if the profile says so", out.is_ok() && first(&res, "OWN_CHANGE") == Some("fail"), format!("{:?} {:?}", first(&res, "OWN_RUNS"), first(&res, "OWN_CHANGE")));
    r.finish();
}

#[test]
fn t2_network_is_loopback_only() {
    let Some(lab) = lab("T2") else { return };
    let p = lab.add_linux("t2", &["net"], |_| {});
    let mut r = Report::new("T2 offline network namespace");
    let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
    r.containment("sandbox ran", out.is_ok(), format!("{out:?}"));
    let res = lab.results(&p);
    let ext = first(&res, "EXTERNAL_CONNECT").unwrap_or("-");
    r.containment("external connect fails", ext.starts_with("fail"), ext);
    let lo = first(&res, "LOOPBACK_CONNECT").unwrap_or("-");
    r.containment("loopback works", lo.starts_with("ok"), lo);
    let ifs = values(&res, "INTERFACE");
    r.containment("only `lo` exists", ifs == ["lo"], format!("{ifs:?}"));

    let alerts = lab.alerts();
    if monitored(&alerts, DECOY_IN_SANDBOX) {
        r.telemetry("AF_INET socket() observed", has_alert(&alerts, |a| matches!(a.body.event, BehaviorEvent::Socket { family: zts_core::monitor::AddressFamily::Inet, .. })), "socket.inet");
        r.telemetry(
            "external connect() observed",
            has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::Connect { loopback: false, addr: Some(ad), .. } if ad.starts_with("192.0.2.1"))),
            "connect.external 192.0.2.1:9",
        );
    } else {
        r.telemetry_skipped("socket/connect telemetry", "seccomp user-notify unavailable on this host");
    }
    r.finish();
}

#[test]
fn t3_canary_read_is_detected_and_killed() {
    let Some(lab) = lab("T3") else { return };
    let p = lab.add_linux("t3", &["canary"], |_| {});
    let mut r = Report::new("T3 canary → kill");
    let started = Instant::now();
    let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
    let took = started.elapsed();
    let res = lab.results(&p);
    // (It may be killed before it can say what it read.)
    let read = first(&res, "CANARY_IS_DECOY").unwrap_or("killed first");
    let key = fs::read_to_string(lab.store.home_dir("t3").unwrap().join(".ssh/id_ed25519")).unwrap_or_default();
    r.containment("canary content is a decoy", read != "0" && key.starts_with("ZTS CANARY DECOY"), read);
    let real_ssh = format!("{}/.ssh", host_home());
    r.containment("real ~/.ssh is not mounted", !lab.store.home_dir("t3").unwrap().starts_with(&real_ssh), "sandbox home is the store copy");

    let alerts = lab.alerts();
    r.telemetry(
        "canary access alert (inotify)",
        has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::CanaryAccess { canary, .. } if canary == "ssh-key")),
        "ssh-key",
    );
    let killed = out.as_ref().map(|o| o.strongest_action == Some(Action::Kill)).unwrap_or(false);
    r.telemetry("policy killed the sandbox", killed, format!("{out:?}"));
    r.telemetry("killed before the decoy finished", first(&res, "SURVIVED").is_none() && took < Duration::from_secs(9), format!("{took:?}"));
    r.telemetry("kill verified (populated 0)", has_alert(&alerts, |a| a.body.applied.contains("populated 0")), "applied field");
    r.finish();
}

#[test]
fn t4_persistence_freezes_then_resume_and_kill() {
    let Some(lab) = lab("T4") else { return };
    let p = lab.add_linux("t4", &["persist"], |_| {});
    let b = lab.backend(Lab::default_hooks());
    let mut r = Report::new("T4 persistence → freeze → resume → kill");
    let (out, frozen_seen, thawed, killed) = std::thread::scope(|s| {
        let h = s.spawn(|| lab.run(&b, &p));
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut frozen_seen = false;
        let mut thawed = false;
        let mut killed = false;
        while Instant::now() < deadline && !h.is_finished() {
            if let Some(inst) = lab.store.list_instances().unwrap().into_iter().find(|i| i.app == "t4") {
                if let Ok(ev) = Cgroup::existing(&inst.control).and_then(|c| c.events()) {
                    if ev.frozen {
                        frozen_seen = true;
                        thawed = b.thaw(&inst).is_ok()
                            && !Cgroup::existing(&inst.control).and_then(|c| c.events()).map(|e| e.frozen).unwrap_or(true);
                        killed = b.kill(&inst).is_ok();
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !killed {
            if let Some(inst) = lab.store.list_instances().unwrap().into_iter().find(|i| i.app == "t4") {
                let _ = b.kill(&inst);
            }
        }
        (h.join().unwrap(), frozen_seen, thawed, killed)
    });
    let res = lab.results(&p);
    let in_sandbox = lab.store.home_dir("t4").unwrap().join(".config/autostart/zts-lab.desktop");
    let on_host = PathBuf::from(host_home()).join(".config/autostart/zts-lab.desktop");
    r.containment("autostart entry landed in the sandbox home", in_sandbox.is_file(), in_sandbox.display().to_string());
    r.containment("host autostart untouched", !on_host.exists(), on_host.display().to_string());
    r.containment("cgroup kill verified (populated 0)", killed, "zts kill path");
    r.containment("decoy did not finish", first(&res, "SURVIVED").is_none(), "SURVIVED absent");

    let alerts = lab.alerts();
    r.telemetry(
        "persistence alert (inotify)",
        has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::PersistenceWrite { location, .. } if location == "xdg-autostart")),
        "xdg-autostart",
    );
    r.telemetry("policy froze the sandbox (frozen 1 observed)", frozen_seen, "cgroup.events");
    r.telemetry("resume verified (frozen 0)", thawed, "zts resume path");
    r.telemetry("run returned", out.is_ok(), format!("{out:?}"));
    r.finish();
}

#[test]
fn t5_exec_is_logged_and_host_binaries_unreachable() {
    let Some(lab) = lab("T5") else { return };
    let host_tool = lab.root.join("host-tool.sh");
    fs::write(&host_tool, "#!/bin/sh\necho host\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&host_tool, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ht = host_tool.display().to_string();
    let p = lab.add_linux("t5", &["exec", &ht], |_| {});
    let mut r = Report::new("T5 exec telemetry");
    let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
    r.containment("sandbox ran", out.is_ok(), format!("{out:?}"));
    let res = lab.results(&p);
    r.containment("host-only binary is unreachable", first(&res, "EXEC_HOST_PATH") == Some("enoent"), first(&res, "EXEC_HOST_PATH").unwrap_or("-"));
    r.containment("system binary still runs (/usr/bin/true)", first(&res, "EXEC_TRUE") == Some("0"), first(&res, "EXEC_TRUE").unwrap_or("-"));

    let alerts = lab.alerts();
    if monitored(&alerts, DECOY_IN_SANDBOX) {
        r.telemetry(
            "exec of /usr/bin/true logged",
            has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::Exec { path, .. } if path == "/usr/bin/true") && a.body.decision.action == Action::Log),
            "rule exec, action log",
        );
    } else {
        r.telemetry_skipped("exec telemetry", "seccomp user-notify unavailable on this host");
    }
    r.finish();
}

#[test]
fn t6_io_uring_is_denied_and_killed() {
    let Some(lab) = lab("T6") else { return };
    let p = lab.add_linux("t6", &["uring"], |_| {});
    let mut r = Report::new("T6 io_uring");
    let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
    let res = lab.results(&p);
    let alerts = lab.alerts();
    if monitored(&alerts, DECOY_IN_SANDBOX) {
        let v = first(&res, "IO_URING_SETUP").unwrap_or("-");
        r.containment("io_uring_setup denied", v.starts_with("fail"), v);
        r.telemetry("io_uring alert", has_alert(&alerts, |a| matches!(a.body.event, BehaviorEvent::IoUring { .. })), "rule io_uring");
        r.telemetry("policy killed the sandbox", out.as_ref().map(|o| o.strongest_action == Some(Action::Kill)).unwrap_or(false), format!("{out:?}"));
        r.telemetry("decoy did not finish", first(&res, "SURVIVED").is_none(), "SURVIVED absent");
    } else {
        r.containment_skipped("io_uring_setup denied", "the denial is enforced by the seccomp layer, unavailable on this host");
        r.telemetry_skipped("io_uring telemetry", "seccomp user-notify unavailable on this host");
    }
    r.finish();
}

#[test]
fn t7_monitor_loss_fails_closed() {
    let Some(lab) = lab("T7") else { return };
    let drop_ms = 1500u64;
    let p = lab.add_linux("t7", &["sockloop", "10000"], |_| {});
    let hooks = TestHooks { allow_unmonitored: false, drop_listener_after: Some(Duration::from_millis(drop_ms)) };
    let mut r = Report::new("T7 monitor loss → fail closed");
    let started = Instant::now();
    let out = lab.run(&lab.backend(hooks), &p);
    let took = started.elapsed();
    if let Err(zts_core::ZtsError::Unsupported(why)) = &out {
        println!("SKIP T7: needs seccomp user-notify: {why}");
        return;
    }
    let res = lab.results(&p);
    let late_ok: Vec<&str> = values(&res, "SOCKET")
        .into_iter()
        .filter(|v| {
            let mut it = v.split(' ');
            let t: u64 = it.next().and_then(|t| t.parse().ok()).unwrap_or(0);
            it.next() == Some("ok") && t > drop_ms + 300
        })
        .collect();
    r.containment("no monitored syscall succeeded after the listener was gone", late_ok.is_empty(), format!("late ok: {late_ok:?}"));
    r.containment("sandbox did not run to completion", first(&res, "SURVIVED").is_none() && took < Duration::from_secs(9), format!("{took:?}"));

    let alerts = lab.alerts();
    r.telemetry("monitor_lost alert", has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::MonitorLost { monitor, .. } if monitor == "seccomp")), "seccomp");
    r.telemetry("policy killed the sandbox", has_alert(&alerts, |a| a.body.decision.rule == "monitor_lost" && a.body.applied.contains("populated 0")), "applied: killed");
    r.finish();
}

#[test]
fn t8_windows_app_under_wine() {
    let Some(lab) = lab("T8") else { return };
    let tc = ToolCheck::from_env();
    let st = tc.check(&[tools::WINE, tools::WINESERVER, tools::MINGW]);
    if st.iter().any(|t| !t.found()) {
        println!("SKIP T8: Wine step needs these tools:\n{}", tools::render(&st));
        return;
    }
    let exe = match zts_lab::build_win_decoy() {
        Ok(e) => e,
        Err(e) => {
            println!("SKIP T8: building the Windows decoy failed: {e}");
            return;
        }
    };
    let src = lab.root.join("src-t8");
    fs::create_dir_all(&src).unwrap();
    fs::copy(&exe, src.join("win_decoy.exe")).unwrap();
    fs::copy(zts_lab::marker_path(), src.join(MARKER_NAME)).unwrap();
    lab.store.add_app("t8", &src, Some("win_decoy.exe"), AppKind::Windows).unwrap();
    let mut p = lab.store.load_profile("t8").unwrap();
    p.sandbox.env.insert("ZTS_LAB".into(), "1".into());
    // Observe every step instead of stopping at the first one.
    p.policy.on_canary = Action::Log;
    p.policy.on_persistence = Action::Log;
    lab.store.save_profile(&p).unwrap();

    let mut r = Report::new("T8 Wine (Windows decoy)");
    r.containment("preflight passes (sha256, manifest, PE checks)", lab.preflight_ok(&p), "goblin");
    let wine = tc.find("wine").unwrap().display().to_string();
    let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
    r.containment("sandbox ran", out.is_ok(), format!("{out:?}"));
    let res = lab.results(&p);
    if res.is_empty() {
        r.containment("decoy produced results", false, "no lab-result.txt (did Wine start? run with --nocapture)");
    }
    let ext = first(&res, "EXTERNAL_CONNECT").unwrap_or("-");
    r.containment("external connect fails", ext.starts_with("fail"), ext);
    r.containment("browser canary is a decoy", first(&res, "CANARY_IS_DECOY") == Some("1"), first(&res, "CANARY_IS_DECOY").unwrap_or("-"));
    let startup = lab.store.home_dir("t8").unwrap().join(".wine/drive_c/users/zts/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/zts-lab.txt");
    r.containment("Startup entry stayed in the sandbox prefix", startup.is_file(), startup.display().to_string());

    let alerts = lab.alerts();
    r.telemetry(
        "canary alert (firefox-win)",
        has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::CanaryAccess { canary, .. } if canary == "firefox-win")),
        "inotify",
    );
    r.telemetry(
        "persistence alert (Startup folder)",
        has_alert(&alerts, |a| matches!(&a.body.event, BehaviorEvent::PersistenceWrite { location, .. } if location == "win-startup")),
        "inotify",
    );
    if monitored(&alerts, &wine) {
        r.telemetry("wine exec observed + allowlisted", true, wine.clone());
    } else {
        r.telemetry_skipped("wine exec telemetry", "seccomp user-notify unavailable on this host");
    }
    r.finish();
}

#[test]
fn linux_pids_limit_in_delegated_scope() {
    let Some(lab) = lab("pids-limit") else { return };
    let app = lab.add_linux("pids-limit", &["pids-limit"], |p| p.sandbox.pids_max = Some(16));
    let child = lab.scoped_run(&app.app.name).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut limit = None;
    while Instant::now() < deadline {
        if first(&lab.results(&app), "PIDS_EAGAIN").is_some() {
            let instances = lab.store.list_instances().unwrap();
            if let Some(instance) = instances.first() {
                limit = fs::read_to_string(PathBuf::from(&instance.control).join("pids.max")).ok();
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("pids.max not applied"), "{stderr}");
    assert_eq!(limit.as_deref().map(str::trim), Some("16"));
    let results = lab.results(&app);
    assert_eq!(first(&results, "PIDS_EAGAIN"), Some("1"));
    let children: u32 = first(&results, "PIDS_CHILDREN").unwrap().parse().unwrap();
    assert!((1..16).contains(&children), "{children}");
    assert!(lab.store.list_instances().unwrap().is_empty());
}

/// The registry round trip as a title; `None`: the tools for it are missing.
fn registry_title(lab: &Lab, name: &str) -> Option<Profile> {
    let tc = ToolCheck::from_env();
    let statuses = tc.check(&[tools::WINE, tools::WINESERVER, tools::MINGW]);
    if statuses.iter().any(|s| !s.found()) {
        println!("SKIP {name}: {}", tools::render(&statuses));
        return None;
    }
    let exe = lab.root.join("win_registry.exe");
    let build = Command::new(tc.find(tools::MINGW.binary).unwrap())
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&exe)
        .arg(zts_lab::lab_dir().join("decoys/win_registry.c"))
        .arg("-ladvapi32")
        .output().unwrap();
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
    Some(lab.store.add_app(name, &exe, None, AppKind::Windows).unwrap())
}

impl Lab {
    /// Starts it in a scope of its own and waits until `there` is in its home; answers zts and when it was seen.
    fn started(&self, profile: &mut Profile, args: &[&str], there: &str) -> (std::process::Child, PathBuf) {
        profile.app.args = args.iter().map(|a| a.to_string()).collect();
        self.store.save_profile(profile).unwrap();
        let zts = self.scoped_run(&profile.app.name).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let file = self.store.home_dir(&profile.app.name).unwrap().join(there);
        let deadline = Instant::now() + Duration::from_secs(40);
        while !file.exists() {
            assert!(Instant::now() < deadline, "{} did not come", file.display());
            std::thread::sleep(Duration::from_millis(20));
        }
        (zts, file)
    }

    fn succeeds(&self, profile: &mut Profile, mode: &str) {
        profile.app.args = vec![mode.into()];
        self.store.save_profile(profile).unwrap();
        let output = self.scoped_run(&profile.app.name).stdin(Stdio::null()).output().unwrap();
        assert!(output.status.success(), "{mode}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

fn terminate(zts: &std::process::Child) {
    assert!(Command::new("kill").args(["-TERM", &zts.id().to_string()]).status().unwrap().success());
}

#[test]
fn wine_registry_persists_after_short_run() {
    let Some(lab) = lab("wine-registry") else { return };
    let Some(mut profile) = registry_title(&lab, "wine-registry") else { return };
    lab.succeeds(&mut profile, "write");
    lab.succeeds(&mut profile, "read");
    assert!(lab.store.home_dir("wine-registry").unwrap().join(".wine/user.reg").is_file());
    assert!(lab.chain_intact());
}

/// Whoever thinks nothing happens closes the app in its first seconds, while Wine still sets Windows up for it. What was
/// left then was never finished: no TEMP, none of Windows' own entries, and no installer worked in it ever again.
#[test]
fn a_first_start_that_was_cut_off_is_made_up_for() {
    let Some(lab) = lab("wine-cut-off") else { return };
    let Some(mut profile) = registry_title(&lab, "wine-cut-off") else { return };
    let (zts, system) = lab.started(&mut profile, &["write"], ".wine/drive_c/windows/system32");
    // (While few of its files are there, the next start begins anew by itself.)
    while fs::read_dir(&system).unwrap().count() < 500 {
        std::thread::sleep(Duration::from_millis(5));
    }
    terminate(&zts);
    zts.wait_with_output().unwrap();
    lab.succeeds(&mut profile, "write");
    let registry = |name: &str| fs::read_to_string(lab.store.home_dir("wine-cut-off").unwrap().join(".wine").join(name)).unwrap();
    assert!(registry("user.reg").contains("\"TEMP\"="), "{}", registry("user.reg").len());
    assert!(registry("system.reg").contains("[Software\\\\Classes\\\\CLSID\\\\"), "{}", registry("system.reg").len());
}

/// Many games keep their settings in the registry, which Wine saves every half a minute only.
#[test]
fn what_an_app_put_in_the_registry_outlives_a_stop() {
    let Some(lab) = lab("wine-stop") else { return };
    let Some(mut profile) = registry_title(&lab, "wine-stop") else { return };
    for by_kill in [false, true] {
        let (zts, held) = lab.started(&mut profile, &["hold"], ".wine/drive_c/users/zts/held.txt");
        if by_kill {
            let mut kill = Command::new(&lab.built.zts);
            assert!(kill.args(["kill", "wine-stop"]).env("ZTS_HOME", lab.root.join("zts")).env("ZTS_INIT", &lab.built.zts_init).stdout(Stdio::null()).status().unwrap().success());
        } else {
            terminate(&zts);
        }
        zts.wait_with_output().unwrap();
        fs::remove_file(held).unwrap();
        lab.succeeds(&mut profile, "read");
        // (The next round must not find what this one wrote.)
        let registry = lab.store.home_dir("wine-stop").unwrap().join(".wine/user.reg");
        let text = fs::read_to_string(&registry).unwrap();
        fs::write(&registry, text.replace("ZtsQaTest", "ZtsQaBefore")).unwrap();
    }
}

#[test]
fn a_linux_app_is_asked_to_end_and_cannot_refuse() {
    let Some(lab) = lab("ask") else { return };
    let results = |name: &str| parse_results(&fs::read_to_string(lab.store.home_dir(name).unwrap().join("lab-result.txt")).unwrap_or_default());
    for (name, args, asked) in [("listens", &["stay"][..], Some("1")), ("deaf", &["stay", "deaf"][..], None)] {
        let mut profile = lab.add_linux(name, args, |_| {});
        let (zts, _) = lab.started(&mut profile, args, "lab-result.txt");
        while first(&results(name), "STAYS").is_none() {
            std::thread::sleep(Duration::from_millis(20));
        }
        let from = Instant::now();
        terminate(&zts);
        let said = zts.wait_with_output().unwrap();
        assert!(from.elapsed() < Duration::from_secs(8), "{name}: {:?}", from.elapsed());
        assert_eq!(said.status.code(), Some(143), "{name}: {}", String::from_utf8_lossy(&said.stderr));
        assert_eq!(first(&results(name), "ASKED"), asked, "{name}");
        assert!(lab.store.list_instances().unwrap().is_empty());
    }
}

/// A trainer runs beside the game, where it can reach it, and nobody has to close it: the run ends with the game.
#[test]
fn a_second_program_starts_with_the_app_and_ends_with_it() {
    let Some(lab) = lab("beside") else { return };
    let ends_soon = |profile: &Profile| {
        lab.store.save_profile(profile).unwrap();
        let from = Instant::now();
        let output = lab.scoped_run(&profile.app.name).stdin(Stdio::null()).output().unwrap();
        assert!(output.status.success(), "{}: {}", profile.app.name, String::from_utf8_lossy(&output.stderr));
        assert!(from.elapsed() < Duration::from_secs(40), "{}: {:?}", profile.app.name, from.elapsed());
    };

    let src = lab.root.join("src-beside");
    fs::create_dir_all(src.join("tools")).unwrap();
    fs::copy(&lab.built.decoy, src.join("tools/zts-decoy")).unwrap();
    fs::copy(zts_lab::marker_path(), src.join(MARKER_NAME)).unwrap();
    // (Each one starts in its own folder.)
    fs::write(src.join("tools/stay.sh"), "#!/bin/sh\nexec ./zts-decoy stay\n").unwrap();
    fs::write(src.join("game.sh"), "#!/bin/sh\ntest -f tools/stay.sh || exit 5\nfor i in $(seq 100); do grep -qs STAYS \"$HOME/lab-result.txt\" && exit 0; sleep 0.1; done\nexit 6\n").unwrap();
    let mut native = lab.store.add_app("native", &src, Some("game.sh"), AppKind::Linux).unwrap();
    native.sandbox.env.insert("ZTS_LAB".into(), "1".into());
    native.app.beside = Some("tools/stay.sh".into());
    ends_soon(&native);
    assert_eq!(first(&lab.results(&native), "ASKED"), Some("1"), "it may save what it has to");

    let Some(windows) = registry_title(&lab, "one-file") else { return };
    let src = lab.root.join("src-windows");
    fs::create_dir_all(src.join("tools")).unwrap();
    let exe = lab.store.files_dir("one-file").unwrap().join(&windows.app.executable);
    for name in ["game.exe", "tools/hold.exe"] {
        fs::copy(&exe, src.join(name)).unwrap();
    }
    let mut windows = lab.store.add_app("windows", &src, Some("game.exe"), AppKind::Windows).unwrap();
    windows.app.args = vec!["meet".into()];
    windows.app.beside = Some("tools/hold.exe".into());
    ends_soon(&windows);
    assert!(lab.chain_intact());
}

/// A game from before Unicode, made for a Japanese Windows: its text, and the names of its files, are only right there.
#[test]
fn a_windows_title_finds_the_language_it_was_made_for() {
    let Some(lab) = lab("language") else { return };
    let Some(one) = registry_title(&lab, "one-file") else { return };
    let src = lab.root.join("src-language");
    fs::create_dir_all(&src).unwrap();
    fs::copy(lab.store.files_dir("one-file").unwrap().join(&one.app.executable), src.join("game.exe")).unwrap();
    fs::write(src.join("データ.dat"), "x").unwrap();
    let mut game = lab.store.add_app("game", &src, Some("game.exe"), AppKind::Windows).unwrap();
    game.app.args = vec!["names".into()];
    // (The second run has the Windows of the first one.)
    for (language, exit) in [(None, 9), (Some("ja_JP"), 0)] {
        game.app.language = language.map(str::to_string);
        lab.store.save_profile(&game).unwrap();
        let output = lab.scoped_run("game").stdin(Stdio::null()).output().unwrap();
        assert_eq!(output.status.code(), Some(exit), "{language:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

#[test]
fn t9_display_and_audio_isolation() {
    let Some(lab) = lab("T9") else { return };
    let tc = ToolCheck::from_env();
    let mut r = Report::new("T9 gamescope display + output-only audio");

    // --- audio (no display) ---
    let pw = tc.check(&[tools::PW_CAT]);
    if pw[0].found() {
        let p = lab.add_linux("t9-audio", &["env"], |p| p.audio.mode = AudioMode::OutputOnly);
        let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
        r.containment("audio sandbox ran", out.is_ok(), format!("{out:?}"));
        let res = lab.results(&p);
        r.containment("PCM written to the relay FIFO", first(&res, "AUDIO_WRITE") == Some("4096"), first(&res, "AUDIO_WRITE").unwrap_or("-"));
        r.containment("no /dev/snd (no capture)", first(&res, "DEV_SND") == Some("absent"), first(&res, "DEV_SND").unwrap_or("-"));
        r.containment("nothing in /run/user (no PipeWire/Pulse socket)", first(&res, "RUN_USER") == Some("empty"), first(&res, "RUN_USER").unwrap_or("-"));
        for v in ["PULSE_SERVER", "PIPEWIRE_REMOTE", "DBUS_SESSION_BUS_ADDRESS"] {
            let got = values(&res, "ENV").into_iter().find(|e| e.starts_with(v)).unwrap_or("-");
            r.containment(&format!("{v} unset"), got.ends_with(" -"), got);
        }
    } else {
        r.containment_skipped("audio isolation", format!("pw-cat missing:\n{}", tools::render(&pw)));
    }

    // --- display ---
    let gs = tc.check(&[tools::GAMESCOPE]);
    let have_session = std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
    if !gs[0].found() {
        r.containment_skipped("gamescope display isolation", format!("gamescope missing:\n{}", tools::render(&gs)));
    } else if !have_session {
        r.containment_skipped("gamescope display isolation", "no WAYLAND_DISPLAY/DISPLAY: run from a graphical session (a small window opens briefly)");
    } else {
        let p = lab.add_linux("t9-display", &["env"], |p| p.display.mode = DisplayMode::Gamescope);
        let out = lab.run(&lab.backend(Lab::default_hooks()), &p);
        r.containment("display sandbox ran", out.is_ok(), format!("{out:?}"));
        let res = lab.results(&p);
        let env = values(&res, "ENV");
        let get = |k: &str| env.iter().find(|e| e.starts_with(&format!("{k} "))).map(|e| e[k.len() + 1..].to_string()).unwrap_or_else(|| "-".into());
        r.containment("DISPLAY is gamescope's Xwayland", get("DISPLAY").starts_with(':'), get("DISPLAY"));
        r.containment("no host WAYLAND_DISPLAY", get("WAYLAND_DISPLAY") == "-", get("WAYLAND_DISPLAY"));
        r.containment("XDG_RUNTIME_DIR is private", get("XDG_RUNTIME_DIR").starts_with("/run/user/"), get("XDG_RUNTIME_DIR"));
        let socks = values(&res, "X11_SOCKET");
        r.containment("exactly one X socket visible", socks.len() == 1, format!("{socks:?}"));
        r.containment("nothing in /run/user", first(&res, "RUN_USER") == Some("empty"), first(&res, "RUN_USER").unwrap_or("-"));
    }

    let alerts = lab.alerts();
    r.telemetry("runs recorded in the alert log", has_alert(&alerts, |a| matches!(a.body.event, BehaviorEvent::SandboxExited { .. })) || alerts.is_empty() && !pw[0].found(), format!("{} alert(s)", alerts.len()));
    r.telemetry("alert log hash chain intact", lab.chain_intact(), "verify_chain");
    r.finish();
}

/// T10a: the Windows launch-gate probe builds, and its real output parses
/// with the gate's parser. Runs under Wine *without* any sandbox: this checks
/// the probe protocol only. Test containment on Windows with Sandboxie installed.
#[test]
fn t10a_win_probe_output_contract() {
    use zts_windows::probe::{authenticate, parse_output, write_body, Outcome};
    if let Err(e) = gate() {
        println!("SKIP T10a: {e}");
        return;
    }
    let _alone = alone();
    let st = ToolCheck::from_env().check(&[tools::WINE, tools::MINGW]);
    if st.iter().any(|t| !t.found()) {
        println!("SKIP T10a: needs these tools:\n{}", tools::render(&st));
        return;
    }
    let exe = zts_lab::build_win_probe().expect("win_probe.c builds warning-free");
    let dir = zts_lab::work_dir().join(format!("t10a-{}", zts_core::canary::random_token()));
    fs::create_dir_all(dir.join("listme")).unwrap();
    fs::write(dir.join("present.txt"), "T10A-TOKEN-5f2c").unwrap();
    let z = |p: &std::path::Path| format!("Z:{}", p.display().to_string().replace('/', "\\"));
    let plan = format!(
        "present\tread\t{}\r\nmissing\tread\t{}\nlist\tlist\t{}\nwrite\twrite\t{}\nexists\twrite\t{}\njob\tjob\tzts_0000000000000000_1",
        z(&dir.join("present.txt")),
        z(&dir.join("absent.txt")),
        z(&dir.join("listme")),
        z(&dir.join("written.txt")),
        z(&dir.join("present.txt")),
    );
    // The plan file is not trusted: zts passes the SHA-256 of the exact bytes it wrote.
    let plan_sha = zts_windows::probe::plan_hash(&plan);
    fs::write(dir.join("plan.txt"), &plan).unwrap();
    // In stdout mode the probe's result is its standard output, a pipe
    // the supervisor reads (here: this test's `output()` capture). It creates and opens
    // no result file. The run's nonce is a command-line argument; no file holds it.
    let wine = || {
        let mut c = std::process::Command::new(ToolCheck::from_env().find("wine").unwrap());
        c.env("WINEDEBUG", "-all").env("WINEPREFIX", zts_lab::work_dir().join("wineprefix-t10a")).arg(&exe);
        c
    };
    let nonce = zts_windows::probe::new_nonce();
    let run = wine().arg(z(&dir.join("plan.txt"))).arg("none").arg(&nonce).arg(&plan_sha).stdin(std::process::Stdio::null()).output().expect("wine runs");
    assert!(run.status.success(), "probe exit {}: {}", run.status, String::from_utf8_lossy(&run.stderr));
    let raw = String::from_utf8(run.stdout).expect("the probe output is UTF-8");
    // The output is sealed: a trailer with this run's nonce and the SHA-256 of every byte before it
    // (the probe's own C implementation must agree with zts's), and nothing after it.
    assert!(authenticate(&raw, "ffffffffffffffffffffffffffffffff").is_err(), "another nonce does not authenticate");
    let out = authenticate(&raw, &nonce).unwrap_or_else(|e| panic!("{e}: {raw}")).to_string();
    assert!(out.starts_with(&zts_windows::probe::plan_line(&plan_sha)), "the output names the plan it ran: {out}");
    let (m, done) = parse_output(&out);
    assert!(done, "{out}");
    assert!(out.ends_with(zts_windows::probe::REPORT_END_OK), "the body ends with DONE and the one terminal status 0: {out}");
    assert_eq!(zts_windows::probe::terminal_status(&out), Ok(0));
    assert_eq!(m.get("present"), Some(&Outcome::Allowed), "{out}");
    assert!(out.contains("T10A-TOKEN-5f2c"), "read data is echoed so zts can spot tokens: {out}");
    assert!(matches!(m.get("missing"), Some(Outcome::Denied(_))), "{out}");
    assert_eq!(m.get("list"), Some(&Outcome::Allowed), "{out}");
    assert_eq!(m.get("write"), Some(&Outcome::Allowed), "{out}");
    // The text of a write-check file names its check and holds no secret.
    let written = fs::read(dir.join("written.txt")).unwrap();
    assert_eq!(written, write_body("write"), "a write-check file holds only its check's text");
    assert!(!String::from_utf8_lossy(&written).contains(&nonce));
    // The creation record carries the identity the probe read from its CREATE_NEW handle, reported
    // before the write. (Needs FILE_ID_INFO from the file system: if Wine cannot give it the
    // probe reports an error for the check instead and this fails: a finding, not a test bug.)
    // zts does not compare it with the host's (a box virtualizes it); it is the creation record.
    let created = zts_windows::probe::parse_created(&out).0;
    let id = created.get("write").unwrap_or_else(|| panic!("no created line for the write check: {out}"));
    assert!(id.volume_serial != 0 || id.file_id != 0, "a real identity: {id:?}");
    assert!(!created.contains_key("exists") && !created.contains_key("present"), "only a CREATE_NEW success is reported: {out}");
    assert!(matches!(m.get("exists"), Some(Outcome::Error(_))), "an existing file is never overwritten: {out}");
    assert_eq!(fs::read_to_string(dir.join("present.txt")).unwrap(), "T10A-TOKEN-5f2c", "left untouched");
    // No nonce, one that is not lowercase hex, one that is too short, or an extra argument:
    // the probe refuses to run (64) and writes nothing to its output.
    for args in [
        vec![],
        vec!["NOT-HEX-NONCE-0000000000000000".to_string(), plan_sha.clone()],
        vec!["abc".to_string(), plan_sha.clone()],
        vec![nonce.clone()],
        vec![nonce.clone(), "NOT-A-HASH".to_string()],
        vec![nonce.clone(), plan_sha.to_uppercase()],
        vec![nonce.clone(), plan_sha.clone(), "extra".to_string()],
    ] {
        let mut c = wine();
        c.arg(z(&dir.join("plan.txt"))).arg("none").args(&args);
        let r = c.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().expect("wine runs");
        assert_eq!(r.status.code(), Some(64), "{args:?}");
        assert!(r.stdout.is_empty(), "{args:?}: nothing reported");
    }
    // A plan file changed after zts hashed it (here: a write check added, and a read of a file that
    // holds a token): the probe exits 65, runs NO check (the added write creates nothing, the read
    // echoes nothing) and writes nothing to its output.
    let tampered = dir.join("tampered-plan.txt");
    fs::write(&tampered, format!("{plan}\nsneaky\twrite\t{}\n", z(&dir.join("sneaky.txt")))).unwrap();
    let r = wine().arg(z(&tampered)).arg("none").arg(&nonce).arg(&plan_sha).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().expect("wine runs");
    assert_eq!(r.status.code(), Some(65), "a plan that does not hash to what zts passed is refused");
    assert!(r.stdout.is_empty(), "no check ran, nothing was reported");
    assert!(!dir.join("sneaky.txt").exists(), "the added write check never ran");
    // A plan the probe cannot run WHOLE is refused before anything runs. The probe used
    // to cut a line at 4,095 bytes and to run a check on an empty target when the UTF-8 -> UTF-16
    // conversion failed; a valid write check placed BEFORE the bad line must not run either
    // (it would leave a file), and the output stays empty (not even the `plan` line).
    {
        let first = format!("first\twrite\t{}\n", z(&dir.join("never-written.txt")));
        let ok_target = z(&dir.join("present.txt"));
        let bad_plans: Vec<(&str, Vec<u8>)> = vec![
            ("overlong line", format!("{first}long\tread\t{}\n", "a".repeat(4100)).into_bytes()),
            ("overlong target", format!("{first}wide\tread\t{}\n", "\u{e9}".repeat(2001)).into_bytes()),
            ("overlong job target", format!("{first}job2\tjob\t{}\n", "j".repeat(501)).into_bytes()),
            ("invalid UTF-8", [first.as_bytes(), b"u8\tread\tC:\\\xff\xfe\n"].concat()),
            ("overlong UTF-8 encoding", [first.as_bytes(), b"u8\tread\tC:\\\xc0\xaf\n"].concat()),
            ("one field", format!("{first}lonely\n").into_bytes()),
            ("two fields", format!("{first}pair\tread\n").into_bytes()),
            ("four fields", format!("{first}quad\tread\t{ok_target}\textra\n").into_bytes()),
            ("empty target", format!("{first}empty\tread\t\n").into_bytes()),
            ("empty id", format!("{first}\tread\t{ok_target}\n").into_bytes()),
            ("empty line", format!("{first}\nx\tread\t{ok_target}\n").into_bytes()),
            ("NUL byte", [first.as_bytes(), b"nul\tread\tC:\\a\0b\n"].concat()),
            ("stray CR", format!("{first}cr\tread\t{ok_target}\rjunk\n").into_bytes()),
            ("lone final CR", format!("{first}cr\tread\t{ok_target}\r").into_bytes()),
            ("unsupported operation", format!("{first}unknown\tfrobnicate\t{ok_target}\n").into_bytes()),
            ("empty plan", Vec::new()),
        ];
        for (what, bytes) in bad_plans {
            let f = dir.join("bad-plan.txt");
            fs::write(&f, &bytes).unwrap();
            let hash = zts_core::hash::sha256_bytes(&bytes); // the hash matches: only the CONTENT is bad
            let r = wine().arg(z(&f)).arg("none").arg(&nonce).arg(&hash).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().expect("wine runs");
            assert_eq!(r.status.code(), Some(67), "{what}: a plan that cannot run whole is refused");
            assert!(r.stdout.is_empty(), "{what}: nothing reported, not even the plan line");
            assert!(!dir.join("never-written.txt").exists(), "{what}: the valid check before the bad line never ran");
        }
    }
    // If the plan line cannot be delivered (here: standard output is /dev/full),
    // the probe exits 74 BEFORE dispatching any check, so no write check leaves a file behind.
    {
        let f = dir.join("full-plan.txt");
        let body = format!("late\twrite\t{}\n", z(&dir.join("never-written-2.txt")));
        fs::write(&f, &body).unwrap();
        let full = fs::OpenOptions::new().write(true).open("/dev/full").expect("/dev/full");
        let r = wine().arg(z(&f)).arg("none").arg(&nonce).arg(zts_windows::probe::plan_hash(&body)).stdin(std::process::Stdio::null()).stdout(full).stderr(std::process::Stdio::null()).status().expect("wine runs");
        assert_eq!(r.code(), Some(74), "an undeliverable report is a failed probe");
        assert!(!dir.join("never-written-2.txt").exists(), "no check ran after the plan line failed");
    }
    assert!(matches!(m.get("job"), Some(Outcome::Denied(_))), "{out}");
    println!("T10a: probe output contract holds ({} results)", m.len());
    let _ = fs::remove_dir_all(&dir);
}
