//! `zts` — Zero-Trust Sandbox Launcher CLI.

mod settings;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zts_core::backend::{LaunchPlan, LaunchRequest, SandboxBackend, SupervisorState};
use zts_core::policy::{Action, Severity};
use zts_core::preflight::{PreflightChecker, PreflightReport, Verified};
use zts_core::profile::AppKind;
use zts_core::store::{InstanceRecord, Store};
use zts_core::tools;
use zts_core::{Result, ZtsError, EX_UNAVAILABLE};

const USAGE: &str = "\
zts — Zero-Trust Sandbox (Linux bubblewrap, Windows Sandboxie-Plus)

USAGE:
  zts add <name> <file-or-dir> [--exe <relative path>] [--kind linux|windows] [--silent]
          [--window] [--sound] [--gpu]     Linux: what `zts settings` turns on (without them: none)
  zts add-mod <app> <mod-name> <file>
  zts verify <app> [--quick] [--json]      --quick reads only files changed since the last check
  zts run <app> [--dry-run] [--json] [--silent]
  zts programs <app> [--json]              programs an installer put inside the app's box
  zts programs <app> --use <path>          `zts run` starts this one from now on
  zts programs <app> --use-added           `zts run` starts the added file again
  zts settings <app> [--json]              Linux: the app's window, sound and graphics card
  zts settings <app> [--window on|off] [--size WxH] [--fullscreen on|off]
                     [--sound on|off] [--gpu on|off|<card>]
  zts list [--json]
  zts alerts [--app <name>] [-n <count>] [--verify] [--json]
  zts resume <instance-id|app>
  zts kill <instance-id|app>
  zts remove <app> --yes [--delete-box]    --delete-box: also what it saved and installed (Windows)
  zts doctor [--all]

SILENT MODE (set-and-forget; `zts add --silent`, `zts run --silent`, or `[policy] silent = true`):
  Containment is unchanged. Blocked network attempts and other non-critical events are only
  logged (`zts alerts`); a real threat (canary, lost monitor, raw socket, io_uring) always kills.
  Nothing is printed while the title runs except a critical event; a clean session ends with one
  line: zts: session clean (0 critical alerts, N blocked attempt(s) logged).

ENVIRONMENT:
  ZTS_HOME   Linux: put data, state and runtime under one directory.
             Windows: the store root (default %SystemDrive%\\zts\\<your SID>,
             created once by an admin, owned by you, protected access list)
  ZTS_INIT   Linux: path of the zts-init binary (default: next to zts)

EXIT CODES:
  0 ok · 3 sandbox killed by policy · 64 usage · 65 invalid profile / failed
  verification · 69 missing tool or unsupported platform · 77 permission";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            zts_core::say_err!("zts: {e}");
            ExitCode::from(e.exit_code().clamp(1, 255) as u8)
        }
    }
}

struct Flags {
    positional: Vec<String>,
    opts: Vec<(String, Option<String>)>,
}

impl Flags {
    /// `takes_value`: options that consume the next argument.
    fn parse(args: &[String], takes_value: &[&str], switches: &[&str]) -> Result<Flags> {
        let mut f = Flags { positional: Vec::new(), opts: Vec::new() };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                f.positional.extend(it.by_ref().cloned());
                break;
            } else if takes_value.contains(&a.as_str()) {
                let v = it.next().ok_or_else(|| ZtsError::Usage(format!("{a} needs a value")))?;
                f.opts.push((a.clone(), Some(v.clone())));
            } else if switches.contains(&a.as_str()) {
                f.opts.push((a.clone(), None));
            } else if a.starts_with('-') && a.len() > 1 {
                return Err(ZtsError::Usage(format!("unknown option {a}\n\n{USAGE}")));
            } else {
                f.positional.push(a.clone());
            }
        }
        Ok(f)
    }
    fn has(&self, k: &str) -> bool {
        self.opts.iter().any(|(o, _)| o == k)
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.opts.iter().rev().find(|(o, _)| o == k).and_then(|(_, v)| v.as_deref())
    }
    fn exactly(&self, n: usize, what: &str) -> Result<&[String]> {
        if self.positional.len() == n {
            Ok(&self.positional)
        } else {
            Err(ZtsError::Usage(format!("{what}\n\n{USAGE}")))
        }
    }
}

fn backend() -> Result<Box<dyn SandboxBackend>> {
    #[cfg(target_os = "linux")]
    {
        let init = zts_linux::LinuxBackend::locate_init()?;
        let exe = std::env::current_exe().ok();
        Ok(Box::new(zts_linux::LinuxBackend::new(init, exe)))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(zts_windows::sys::backend()?))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(ZtsError::Unsupported("zts supports Linux and Windows only".into()))
    }
}

/// A backend for reading instance state only (`zts list`). On Linux this
/// does not need `zts-init`, which only launches use: liveness and cgroup
/// state stay readable when the init binary is missing.
fn status_backend() -> Result<Box<dyn SandboxBackend>> {
    #[cfg(target_os = "linux")]
    {
        let init = zts_linux::LinuxBackend::locate_init().unwrap_or_default();
        Ok(Box::new(zts_linux::LinuxBackend::new(init, std::env::current_exe().ok())))
    }
    #[cfg(not(target_os = "linux"))]
    {
        backend()
    }
}

/// The store: the checked `%SystemDrive%\zts\<SID>` (or `ZTS_HOME`) on
/// Windows, the XDG layout (or `ZTS_HOME`) elsewhere.
fn open_store() -> Result<Store> {
    open_store_for(false)
}

/// `read_only`: the command (`zts run --dry-run`) must change nothing, so on
/// Windows the store's permissions are checked but never repaired.
fn open_store_for(read_only: bool) -> Result<Store> {
    #[cfg(windows)]
    {
        use zts_windows::layout::StoreAccess;
        zts_windows::sys::open_store(if read_only { StoreAccess::ReadOnly } else { StoreAccess::Mutating })
    }
    #[cfg(not(windows))]
    {
        let _ = read_only;
        Store::from_env()
    }
}

fn new_instance_id(app: &str) -> String {
    let app: String = app.chars().take(40).collect();
    format!("{app}-{}", &zts_core::canary::random_token()[..8])
}

fn dispatch(args: &[String]) -> Result<u8> {
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => {
            println!("{USAGE}");
            return Ok(64);
        }
    };
    match cmd {
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(0)
        }
        "-V" | "--version" => {
            println!("zts {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "add" => cmd_add(rest),
        "add-mod" => cmd_add_mod(rest),
        "verify" => cmd_verify(rest),
        "run" => cmd_run(rest),
        "programs" => cmd_programs(rest),
        "settings" => cmd_settings(rest),
        "list" => cmd_list(rest),
        "alerts" => cmd_alerts(rest),
        "resume" => cmd_control(rest, Control::Resume),
        "kill" => cmd_control(rest, Control::Kill),
        "remove" => cmd_remove(rest),
        "doctor" => cmd_doctor(rest),
        "__display-child" => cmd_display_child(rest),
        "__watchdog" => cmd_watchdog(rest),
        other => Err(ZtsError::Usage(format!("unknown command {other:?}\n\n{USAGE}"))),
    }
}

/// Internal (Windows): the process `zts run` leaves behind it to end the title if zts itself is killed.
fn cmd_watchdog(args: &[String]) -> Result<u8> {
    #[cfg(windows)]
    {
        let p = Flags::parse(args, &[], &[])?.exactly(1, "internal")?.to_vec();
        zts_windows::sys::watchdog(&p[0]).map(|_| 0)
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        Err(ZtsError::Unsupported("the watchdog is Windows-only".into()))
    }
}

fn cmd_add(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--exe", "--kind"], &["--silent", "--window", "--sound", "--gpu"])?;
    let p = f.exactly(2, "zts add <name> <file-or-dir> [--exe REL] [--kind linux|windows] [--silent] [--window] [--sound] [--gpu]")?;
    let silent = f.has("--silent");
    let (name, src) = (&p[0], PathBuf::from(&p[1]));
    let exe = f.get("--exe");
    let kind = match f.get("--kind") {
        Some("linux") => AppKind::Linux,
        Some("windows") => AppKind::Windows,
        Some(k) => return Err(ZtsError::Usage(format!("--kind must be linux or windows, not {k:?}"))),
        None => {
            let probe = exe.map(str::to_string).or_else(|| src.file_name().map(|n| n.to_string_lossy().into_owned()));
            if probe.map(|s| s.to_ascii_lowercase().ends_with(".exe")).unwrap_or(false) {
                AppKind::Windows
            } else {
                AppKind::Linux
            }
        }
    };
    // Judged before the (maybe very large) app is copied.
    let extras = add_extras(&f)?;
    let store = open_store()?;
    let mut profile = store.add_app_opts(name, &src, exe, kind, silent)?;
    if let Some(extras) = extras {
        profile = store.change_profile(name, extras)?;
    }
    println!("added {} ({:?}) entry={} sha256={}", profile.app.name, profile.app.kind, profile.app.executable, profile.app.sha256);
    if profile.policy.silent {
        println!("silent mode: on (set-and-forget; critical events still kill, everything else is only logged)");
    }
    println!("profile: {}", store.profile_path(name)?.display());
    let report = preflight(&store, name, Depth::EverythingAndRemember)?;
    print_preflight(&report);
    Ok(0)
}

/// The window, sound and graphics card `zts add` was asked for. A computer without a graphics card still gets the app:
/// it draws in software then, as without `--gpu`.
fn add_extras(f: &Flags) -> Result<Option<impl FnOnce(&mut zts_core::profile::Profile)>> {
    if !["--window", "--sound", "--gpu"].iter().any(|o| f.has(o)) {
        return Ok(None);
    }
    let cards = settings::cards()?;
    if f.has("--gpu") && cards.is_empty() {
        zts_core::say_err!("zts: note: no graphics card was found; the app draws in software");
    }
    let on = |o: &str| f.has(o).then_some(true);
    let gpu = (f.has("--gpu") && !cards.is_empty()).then(|| "on".to_string());
    settings::Changes { window: on("--window"), sound: on("--sound"), gpu, ..Default::default() }.resolve(&cards).map(Some)
}

fn cmd_settings(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--window", "--size", "--fullscreen", "--sound", "--gpu"], &["--json"])?;
    let app = &f.exactly(1, "zts settings <app> [--json] [--window on|off] [--size WxH] [--fullscreen on|off] [--sound on|off] [--gpu on|off|<card>]")?[0];
    let changes = settings::Changes::parse(|o| f.get(o).map(str::to_string))?;
    let cards = settings::cards()?;
    let store = open_store_for(changes.is_empty())?;
    let profile = if changes.is_empty() { store.load_profile(app)? } else { store.change_profile(app, changes.resolve(&cards)?)? };
    let now = settings::json(&profile, &cards);
    if f.has("--json") {
        println!("{now}");
        return Ok(0);
    }
    let on = |v: &serde_json::Value| if v.as_bool() == Some(true) { "on" } else { "off" };
    println!("window:     {} ({}x{}, fullscreen {})", on(&now["window"]), now["width"], now["height"], on(&now["fullscreen"]));
    println!("sound:      {} (the app can never record)", on(&now["sound"]));
    println!("gpu:        {}", now["gpu"].as_str().unwrap_or_default());
    for c in &cards {
        println!("  card {} {}{}", c.id, c.maker, if c.main { " (main)" } else { "" });
    }
    Ok(0)
}

fn cmd_add_mod(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &[])?;
    let p = f.exactly(3, "zts add-mod <app> <mod-name> <file>")?;
    let store = open_store()?;
    let profile = store.add_mod(&p[0], &p[1], Path::new(&p[2]))?;
    let m = profile.mods.iter().find(|m| m.name == p[1]).expect("just added");
    println!("added mod {} to {} ({} sha256={})", m.name, profile.app.name, m.path, m.sha256);
    Ok(0)
}

/// How much of the title's files a check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Depth {
    /// Every byte, whatever an earlier check found (`zts verify`).
    Everything,
    /// Every byte, and the result is remembered for the next launch (`zts add`).
    EverythingAndRemember,
    /// Only what changed since an earlier check (`zts verify --quick`, a dry run). Writes nothing.
    Changed,
    /// Only what changed, and the result is remembered (`zts run`).
    ChangedAndRemember,
}

fn preflight(store: &Store, app: &str, depth: Depth) -> Result<PreflightReport> {
    let known = matches!(depth, Depth::Changed | Depth::ChangedAndRemember).then(|| store.load_verified(app)).flatten();
    // Windows adds reparse-point and alternate-stream checks.
    #[cfg(windows)]
    let (report, stamps) = zts_windows::sys::preflight(store, app, known.as_ref())?;
    #[cfg(not(windows))]
    let (report, stamps) = core_preflight(store, app, known.as_ref())?;
    if matches!(depth, Depth::EverythingAndRemember | Depth::ChangedAndRemember) && report.passed() && known.as_ref() != Some(&stamps) {
        // Only the next launch's speed depends on it.
        if let Err(e) = store.save_verified(app, &stamps) {
            zts_core::say_err!("zts: warning: the result of the file check could not be kept, the next launch reads every file again: {e}");
        }
    }
    Ok(report)
}

#[cfg_attr(windows, allow(dead_code))]
fn core_preflight(store: &Store, app: &str, verified: Option<&Verified>) -> Result<(PreflightReport, Verified)> {
    let profile = store.load_profile(app)?;
    let manifest = store.load_manifest(app)?;
    PreflightChecker {
        profile: &profile,
        app_root: &store.files_dir(app)?,
        mods_root: &store.mods_dir(app)?,
        manifest: manifest.as_ref(),
        verified,
    }
    .run_recording()
}

fn print_preflight(r: &PreflightReport) {
    println!("executable: {}", r.executable.display());
    match &r.exe_sha256 {
        Some(h) if *h == r.expected_sha256 => println!("sha256:     {h} (matches profile)"),
        Some(h) => println!("sha256:     {h} (MISMATCH, expected {})", r.expected_sha256),
        None => println!("sha256:     unavailable"),
    }
    for p in &r.problems {
        println!("  [FAIL] {p}");
    }
    if let Some(pe) = &r.pe {
        println!("PE:         machine 0x{:04x}, {}-bit{}", pe.machine, if pe.is_64 { 64 } else { 32 }, if pe.is_dll { ", DLL" } else { "" });
        for f in &pe.findings {
            let tag = match f.severity {
                Severity::Info => "info",
                Severity::Warning => "WARN",
                Severity::Critical => "CRIT",
            };
            println!("  [{tag}] {}: {}", f.code, f.message);
        }
    }
    println!("preflight:  {}", if r.passed() { "PASSED" } else { "FAILED" });
}

fn cmd_verify(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--json", "--quick"])?;
    let p = f.exactly(1, "zts verify <app> [--quick] [--json]")?;
    let store = open_store_for(true)?;
    let r = preflight(&store, &p[0], if f.has("--quick") { Depth::Changed } else { Depth::Everything })?;
    if f.has("--json") {
        println!("{}", serde_json::to_string_pretty(&r).expect("serializes"));
    } else {
        print_preflight(&r);
    }
    r.into_result().map(|_| 0)
}

fn print_plan(plan: &LaunchPlan) {
    println!("instance: {}  backend: {}", plan.instance_id, plan.backend);
    println!("control:  {}", plan.control);
    println!("command:");
    for a in &plan.argv {
        println!("  {a}");
    }
    println!("mounts:");
    for m in &plan.mounts {
        println!("  {m}");
    }
    println!("sandbox environment (host environment is not inherited):");
    for (k, v) in &plan.sandbox_env {
        println!("  {k}={v}");
    }
    println!("monitors:");
    for m in &plan.monitors {
        println!("  {m}");
    }
    println!("notes:");
    for n in &plan.notes {
        println!("  {n}");
    }
}

fn cmd_run(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--dry-run", "--json", "--silent"])?;
    let p = f.exactly(1, "zts run <app> [--dry-run] [--json] [--silent]")?;
    let opts = RunOptions { dry_run: f.has("--dry-run"), json: f.has("--json"), silent: f.has("--silent") };
    let store = open_store_for(opts.dry_run)?;
    let backend = backend()?;
    run_title(&store, &*backend, &p[0], opts)
}

#[derive(Debug, Clone, Copy, Default)]
struct RunOptions {
    dry_run: bool,
    json: bool,
    /// `--silent`: run this once in silent mode, whatever the profile says (the profile on disk is not changed).
    silent: bool,
}

/// `zts run --silent`: the mode is read through the same validation as a stored `[policy] silent = true`, so a profile
/// that only logs a real threat is refused (with the key named) instead of being quietly overridden.
fn apply_run_override(profile: &mut zts_core::profile::Profile, silent: bool) -> Result<()> {
    if silent && !profile.policy.silent {
        profile.policy.silent = true;
        profile.validate()?;
    }
    Ok(())
}

/// The arrow between a decision and what was applied in `zts alerts`. Plain ASCII on Windows: a console or a
/// redirect read by Windows PowerShell 5.1 decodes zts's UTF-8 with the OEM code page, where `→` comes out garbled.
const ARROW: &str = if cfg!(windows) { "->" } else { "→" };

/// The line before the title starts. Silent mode prints nothing until something critical happens.
fn start_line(app: &str, instance: &str, silent: bool) -> Option<String> {
    (!silent).then(|| format!("zts: starting {app} as {instance} (offline, monitored)"))
}

/// The line after it ended: the old one, or in silent mode the one summary line.
fn end_line(out: &zts_core::backend::LaunchOutcome, instance: &str, silent: bool) -> String {
    if silent {
        return out.tally.summary();
    }
    format!(
        "zts: {} ended: exit={:?} signal={:?}, {} alert(s), strongest action: {}",
        instance,
        out.exit_code,
        out.signal,
        out.alerts,
        out.strongest_action.map(|a| a.to_string()).unwrap_or_else(|| "none".into())
    )
}

/// `zts run` for one title. The title's use lock is taken BEFORE its profile is read and kept until the run ends: the
/// preflight, the plan and the launch all describe one title, which a concurrent `zts remove` (and a new `zts add` of the
/// same name after it) cannot swap in between. A dry run changes nothing and takes no lock.
fn run_title(store: &Store, backend: &dyn SandboxBackend, app: &str, opts: RunOptions) -> Result<u8> {
    let RunOptions { dry_run, json, silent } = opts;
    let _use = if dry_run { None } else { Some(store.lock_use(app)?) };
    let mut profile = store.load_profile(app)?;
    apply_run_override(&mut profile, silent)?;
    let silent = profile.policy.silent;

    let report = preflight(store, app, if dry_run { Depth::Changed } else { Depth::ChangedAndRemember })?;
    let blocking = report.blocking();
    if !blocking.is_empty() {
        print_preflight(&report);
        return Err(ZtsError::Preflight(blocking));
    }
    if let Some(pe) = &report.pe {
        for w in pe.findings.iter().filter(|f| f.severity == Severity::Warning) {
            zts_core::say_err!("zts: preflight warning: {}: {}", w.code, w.message);
        }
    }

    let req = LaunchRequest { profile: &profile, store, instance_id: new_instance_id(&profile.app.name) };
    let plan = backend.plan(&req)?;
    if dry_run {
        if json {
            println!("{}", serde_json::to_string_pretty(&plan).expect("serializes"));
        } else {
            print_plan(&plan);
            println!("(dry run: nothing was started)");
        }
        return Ok(0);
    }
    let alerts = store.open_alert_log()?;
    if let Some(line) = start_line(&profile.app.name, &req.instance_id, silent) {
        zts_core::say_err!("{line}");
    }
    let out = backend.run(&req, plan, &alerts)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&out).expect("serializes"));
    }
    zts_core::say_err!("{}", end_line(&out, &req.instance_id, silent));
    Ok(run_exit_code(&out))
}

/// The exit code of `zts run`. A policy kill is 3. Otherwise the title's own code is forwarded when it fits a process
/// exit code (0..=255; a title's own 3 too, which the launcher tells apart through the alert log), and anything else
/// (a Windows NTSTATUS crash such as `0xC0000005`, which arrives as a negative number, or a code above 255) is 1: it
/// must never be read as success. A signal is 128 + its number; no code and no signal is 1.
fn run_exit_code(out: &zts_core::backend::LaunchOutcome) -> u8 {
    if out.strongest_action == Some(Action::Kill) {
        return 3;
    }
    match (out.exit_code, out.signal) {
        (Some(c), _) => u8::try_from(c).unwrap_or(1),
        (None, Some(s)) => u8::try_from(128 + s.clamp(0, 127)).unwrap_or(1),
        _ => 1,
    }
}

fn cmd_programs(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--use"], &["--json", "--use-added"])?;
    let app = &f.exactly(1, "zts programs <app> [--json | --use <path> | --use-added]")?[0];
    let choice = match (f.get("--use"), f.has("--use-added")) {
        (Some(_), true) => return Err(ZtsError::Usage("--use and --use-added exclude each other".into())),
        (Some(p), false) => Some(Some(p)),
        (None, true) => Some(None),
        (None, false) => None,
    };
    let store = open_store_for(choice.is_none())?;
    let backend = status_backend()?;
    if let Some(program) = choice {
        choose_program(&store, &*backend, app, program)?;
        println!("{app} now starts {}", program.unwrap_or("the added file"));
        return Ok(0);
    }
    let answer = programs_json(&store, &*backend, app)?;
    if f.has("--json") {
        println!("{answer}");
        return Ok(0);
    }
    let chosen = answer["chosen"].as_str();
    println!("{} {} (the added file)", if chosen.is_none() { "*" } else { " " }, answer["added"].as_str().unwrap_or_default());
    for p in answer["programs"].as_array().into_iter().flatten().filter_map(|p| p.as_str()) {
        println!("{} {p}", if chosen == Some(p) { "*" } else { " " });
    }
    println!("(* = what `zts run {app}` starts; change it with `zts programs {app} --use <path>`)");
    Ok(0)
}

/// What `zts programs --json` prints: the added file, the chosen program if any, and what is in the box to choose from.
fn programs_json(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<serde_json::Value> {
    let profile = store.load_profile(app)?;
    let programs = backend.installed_programs(store, &profile)?;
    Ok(serde_json::json!({ "added": profile.app.executable, "chosen": profile.app.program, "programs": programs }))
}

/// Makes `program` (or, with `None`, the added file) what `zts run` starts.
fn choose_program(store: &Store, backend: &dyn SandboxBackend, app: &str, program: Option<&str>) -> Result<()> {
    if let Some(p) = program {
        backend.check_program(store, &store.load_profile(app)?, p)?;
    }
    store.set_program(app, program).map(|_| ())
}

fn cmd_list(args: &[String]) -> Result<u8> {
    let flags = Flags::parse(args, &[], &["--json"])?;
    flags.exactly(0, "zts list [--json]")?;
    let store = open_store_for(true)?;
    let apps = store.list_apps()?;
    if flags.has("--json") {
        let apps: Vec<_> = apps.iter().map(|name| app_json(&store, name)).collect();
        let records = store.list_instances()?;
        let backend = (!records.is_empty()).then(status_backend);
        let instances: Vec<_> = records.iter().map(|record| {
            let state = match backend.as_ref().and_then(|b| b.as_ref().ok()) {
                Some(b) => instance_kind(b.supervisor_state(record), &b.control_state(record)),
                None => "unknown",
            };
            serde_json::json!({ "id": record.id, "app": record.app, "state": state })
        }).collect();
        println!("{}", serde_json::json!({ "apps": apps, "instances": instances }));
        return Ok(0);
    }
    println!("apps:");
    if apps.is_empty() {
        println!("  (none; add one with `zts add`)");
    }
    for a in &apps {
        match store.load_profile(a) {
            Ok(p) => println!(
                "  {:<24} {:<8} {} (mods: {}, display: {:?}, audio: {:?}, gpu: {:?}{})",
                a, format!("{:?}", p.app.kind).to_lowercase(), p.app.program.as_ref().unwrap_or(&p.app.executable), p.mods.len(), p.display.mode, p.audio.mode, p.gpu.mode,
                if p.policy.silent { ", silent" } else { "" }
            ),
            Err(e) => println!("  {a:<24} INVALID PROFILE: {e}"),
        }
    }
    let inst = store.list_instances()?;
    println!("running instances:");
    if inst.is_empty() {
        println!("  (none)");
    }
    let b = if inst.is_empty() { None } else { Some(status_backend()) };
    for i in &inst {
        let b = b.as_ref().expect("set when there are instances").as_ref().map(|b| &**b);
        println!("  {}", instance_line(i, b));
    }
    Ok(0)
}

/// One app of `zts list --json`. `silent` is false for a profile that cannot be read: nothing is claimed about it.
fn app_json(store: &Store, name: &str) -> serde_json::Value {
    let profile = store.load_profile(name).ok();
    serde_json::json!({
        "name": name,
        "kind": profile.as_ref().map(|p| p.app.kind),
        "silent": profile.as_ref().is_some_and(|p| p.policy.silent),
        "program": profile.as_ref().and_then(|p| p.app.program.as_deref()),
    })
}

fn instance_kind(supervisor: SupervisorState, state: &str) -> &'static str {
    match (supervisor, state) {
        (SupervisorState::Alive, "FROZEN") => "frozen",
        (SupervisorState::Alive, "running") => "running",
        (SupervisorState::Alive, "empty") => "starting",
        (SupervisorState::Gone, "empty") => "stale",
        (SupervisorState::Gone, "running" | "FROZEN" | "ORPHANED" | "ORPHANED (frozen)") => "orphaned",
        _ => "unknown",
    }
}

/// One `zts list` line; the backend judges liveness and state.
fn instance_line(i: &InstanceRecord, b: std::result::Result<&dyn SandboxBackend, &ZtsError>) -> String {
    let (alive, state) = match b {
        Ok(b) => (
            match b.supervisor_state(i) {
                SupervisorState::Alive => "alive".to_string(),
                SupervisorState::Gone => "GONE (stale)".to_string(),
                SupervisorState::Unknown(why) => format!("UNKNOWN ({why}; not treated as stale)"),
            },
            b.control_state(i),
        ),
        Err(e) => ("unknown".to_string(), format!("unknown ({e})")),
    };
    format!("{:<36} app={} supervisor={} {alive} state={state}", i.id, i.app, i.supervisor_pid)
}

/// UTC "YYYY-MM-DD HH:MM:SS" from unix milliseconds (civil-from-days).
fn fmt_ts(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, sod) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", sod / 3600, sod % 3600 / 60, sod % 60)
}

fn cmd_alerts(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--app", "-n"], &["--verify", "--json"])?;
    f.exactly(0, "zts alerts [--app NAME] [-n COUNT] [--verify] [--json]")?;
    // Reading alerts changes nothing: the store is opened read-only and a log
    // that does not exist yet is reported, not created.
    let store = open_store_for(true)?;
    let Some(log) = store.open_existing_alert_log()? else {
        println!("no alert log yet ({} does not exist)", store.alert_log_path().display());
        return Ok(0);
    };
    if f.has("--verify") {
        let problems = log.verify_chain()?;
        if problems.is_empty() {
            println!("alert log {} : hash chain intact", log.path().display());
            return Ok(0);
        }
        for p in &problems {
            println!("  [TAMPER] {p}");
        }
        return Err(ZtsError::Preflight(vec![format!("alert log chain broken ({} problem(s))", problems.len())]));
    }
    let n: usize = match f.get("-n") {
        Some(v) => v.parse().map_err(|_| ZtsError::Usage("-n needs a number".into()))?,
        None => 50,
    };
    let mut recs = log.read_all()?;
    if let Some(app) = f.get("--app") {
        recs.retain(|r| r.body.app == app);
    }
    let skip = recs.len().saturating_sub(n);
    for r in recs.into_iter().skip(skip) {
        if f.has("--json") {
            println!("{}", serde_json::to_string(&r).expect("serializes"));
            continue;
        }
        let b = &r.body;
        println!(
            "#{:<5} {} UTC  {:<20} {:<9} {:<18} {:<22} {} {ARROW} {}",
            b.seq,
            fmt_ts(b.ts_ms),
            b.app,
            format!("{:?}", b.decision.severity).to_lowercase(),
            b.event.kind(),
            b.decision.rule,
            b.decision.action,
            b.applied
        );
        let detail = serde_json::to_string(&b.event).expect("serializes");
        println!("        {} {detail}", b.sandbox_id);
    }
    Ok(0)
}

enum Control {
    Resume,
    Kill,
}

fn cmd_control(args: &[String], what: Control) -> Result<u8> {
    let f = Flags::parse(args, &[], &[])?;
    let p = f.exactly(1, "zts resume|kill <instance-id|app>")?;
    let store = open_store()?;
    let inst = store.find_instance(&p[0])?;
    let b = backend()?;
    match what {
        Control::Resume => {
            b.thaw(&inst)?;
            println!("resumed {} ({})", inst.id, b.resumed_note());
        }
        Control::Kill => {
            b.kill(&inst)?;
            println!("killed {} ({})", inst.id, b.killed_note());
            if removes_record_after_kill(&*b, &inst) {
                store.remove_instance(&inst.id);
            }
        }
    }
    Ok(0)
}

/// Whether the CLI deletes the instance record after a successful kill. A backend that reaps the
/// record itself (Windows: inside `kill()`, under the title's control lock) is never followed by an
/// unlocked delete here. Otherwise only a supervisor known to be gone makes the record stale: a
/// liveness query that fails keeps it.
fn removes_record_after_kill(b: &dyn SandboxBackend, inst: &InstanceRecord) -> bool {
    !b.kill_reaps_stale_record() && b.supervisor_state(inst) == SupervisorState::Gone
}

fn cmd_remove(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--yes", "--leave-box", "--delete-box"])?;
    let p = f.exactly(1, "zts remove <app> --yes [--delete-box | --leave-box]")?;
    if f.has("--leave-box") && f.has("--delete-box") {
        return Err(ZtsError::Usage("--leave-box and --delete-box exclude each other".into()));
    }
    if !f.has("--yes") {
        return Err(ZtsError::Usage(format!(
            "this deletes the stored copy of {:?} and its sandbox home (saves); re-run with --yes",
            p[0]
        )));
    }
    let store = open_store()?;
    match status_backend() {
        Ok(b) => remove_title(&store, &p[0], &*b, f.has("--delete-box"))?,
        // (Linux's `status_backend` never fails.)
        Err(e) => remove_without_backend(&store, &p[0], e, f.has("--leave-box"))?,
    }
    println!("removed {}", p[0]);
    Ok(0)
}

/// `zts remove` when the backend cannot start (Windows: Sandboxie-Plus is not usable). The title's id is the
/// only key to its box section, and it goes with the title, so by default nothing is removed and the error is
/// the backend's own. `--leave-box` says the section may stay behind in `Sandboxie.ini` (it can be deleted by
/// hand later); only then is the stored copy deleted.
fn remove_without_backend(store: &Store, app: &str, why: ZtsError, leave_box: bool) -> Result<()> {
    if !leave_box {
        let note = format!("{why}; {app:?} was not removed, because its Sandboxie box section could not be taken back and the title id needed for that goes with the title. Fix Sandboxie-Plus and run this again, or add --leave-box to delete the stored copy now and leave the section in Sandboxie.ini");
        return Err(match why {
            ZtsError::Unsupported(_) | ZtsError::ToolsMissing(_) => ZtsError::Unsupported(note),
            _ => ZtsError::Sandbox(note),
        });
    }
    zts_core::say_err!("zts: warning: {why}; the title's Sandboxie box section (if any) was left in Sandboxie.ini");
    store.remove_app(app)
}

/// Remove `app` from the store after the backend has taken back what it keeps outside it (Windows: the
/// title's `Sandboxie.ini` section). The store asks under its exclusive lock, once nothing runs.
///
/// `delete_box`: then also what the title wrote outside the store (its Sandboxie box folder). The title is out of the
/// library by then, so a folder that cannot be deleted is named for the user to delete; it does not bring the title back.
fn remove_title(store: &Store, app: &str, backend: &dyn SandboxBackend, delete_box: bool) -> Result<()> {
    // Its place is known by the title's id, which goes with the title. (A title half removed earlier has none.)
    let written = backend.title_box(store, app).ok().flatten();
    store.remove_app_with(app, &|| backend.release_title(store, app))?;
    match written {
        Some(b) if delete_box => (b.delete)().map_err(|e| ZtsError::Sandbox(format!("{app} was removed, but its box folder could not all be deleted ({e}); delete {} by hand", b.path))),
        Some(b) => {
            println!("its box folder (saves, installed programs) was left in place: {}", b.path);
            Ok(())
        }
        None => Ok(()),
    }
}

fn cmd_doctor(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--all"])?;
    f.exactly(0, "zts doctor [--all]")?;
    let all = f.has("--all");
    // The external tools are the Linux backend's; Windows needs only what
    // the platform checks below report (Sandboxie-Plus, groups, Sysmon).
    #[cfg(target_os = "linux")]
    let (required, optional) = {
        let tc = tools::ToolCheck::from_env();
        (tc.check(&[tools::BWRAP]), tc.check(&[tools::WINE, tools::WINESERVER, tools::GAMESCOPE, tools::PW_CAT, tools::CC, tools::MINGW]))
    };
    #[cfg(not(target_os = "linux"))]
    let (required, optional): (Vec<tools::ToolStatus>, Vec<tools::ToolStatus>) = (Vec::new(), Vec::new());
    if !required.is_empty() || !optional.is_empty() {
        println!("tools (required):");
        print!("{}", tools::render(&required));
        println!("tools ({}):", if all { "required by --all" } else { "optional: only needed for some profiles / the lab" });
        print!("{}", tools::render(&optional));
    }

    let mut failed = required.iter().any(|t| !t.found()) || (all && optional.iter().any(|t| !t.found()));
    println!("platform:");
    match backend() {
        Ok(b) => {
            for d in b.probe() {
                let tag = if d.ok { "ok" } else if d.required { "FAIL" } else { "warn" };
                println!("  [{tag:<4}] {:<44} {}", d.check, d.detail);
                failed |= !d.ok && d.required;
            }
        }
        Err(e) => {
            println!("  [FAIL] backend: {e}");
            failed = true;
        }
    }
    if failed {
        println!("doctor: NOT READY (exit {EX_UNAVAILABLE})");
        Ok(EX_UNAVAILABLE as u8)
    } else {
        println!("doctor: ready");
        Ok(0)
    }
}

fn cmd_display_child(args: &[String]) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        let p = Flags::parse(args, &[], &[])?.exactly(1, "internal")?.to_vec();
        zts_linux::display::display_child_main(Path::new(&p[0])).map(|code| code as u8)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        Err(ZtsError::Unsupported("display child is Linux-only".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zts_core::alert::AlertLog;

    fn ended(code: Option<i32>, signal: Option<i32>, strongest: Option<Action>) -> zts_core::backend::LaunchOutcome {
        zts_core::backend::LaunchOutcome { exit_code: code, signal, strongest_action: strongest, alerts: 0, tally: Default::default() }
    }

    #[test]
    fn a_title_that_crashed_never_ends_the_run_with_success() {
        // Windows NTSTATUS crash codes arrive as negative i32s; a clamp turned them into 0.
        for code in [0xC000_0135_u32 as i32, 0xC000_0005_u32 as i32, -1, 256, 65_536, i32::MAX] {
            assert_eq!(run_exit_code(&ended(Some(code), None, None)), 1, "{code:#x}");
        }
        assert_eq!(run_exit_code(&ended(Some(0), None, None)), 0);
        for code in [1, 2, 3, 42, 255] {
            assert_eq!(run_exit_code(&ended(Some(code), None, None)), code as u8, "{code}: forwarded unchanged");
        }
        assert_eq!(run_exit_code(&ended(Some(0), None, Some(Action::Kill))), 3, "a policy kill is always 3");
        assert_eq!(run_exit_code(&ended(None, Some(9), None)), 137);
        assert_eq!(run_exit_code(&ended(None, None, None)), 1);
    }

    #[derive(Default)]
    struct Fake {
        reaps: bool,
        refuse_release: bool,
        released: std::cell::RefCell<Vec<String>>,
        /// What an installer put in the box.
        programs: Vec<String>,
    }

    impl SandboxBackend for Fake {
        fn installed_programs(&self, _: &Store, _: &zts_core::profile::Profile) -> Result<Vec<String>> {
            Ok(self.programs.clone())
        }
        fn check_program(&self, _: &Store, _: &zts_core::profile::Profile, program: &str) -> Result<()> {
            if self.programs.iter().any(|p| p == program) { Ok(()) } else { Err(ZtsError::Usage(format!("{program} is not in this app's box"))) }
        }
        fn name(&self) -> &'static str {
            "fake"
        }
        fn required_tools(&self, _: &zts_core::profile::Profile) -> Vec<zts_core::tools::ToolRequirement> {
            vec![]
        }
        fn plan(&self, _: &LaunchRequest<'_>) -> Result<LaunchPlan> {
            unimplemented!()
        }
        fn run(&self, _: &LaunchRequest<'_>, _: LaunchPlan, _: &AlertLog) -> Result<zts_core::backend::LaunchOutcome> {
            unimplemented!()
        }
        fn freeze(&self, _: &InstanceRecord) -> Result<()> {
            Ok(())
        }
        fn thaw(&self, _: &InstanceRecord) -> Result<()> {
            Ok(())
        }
        fn kill(&self, _: &InstanceRecord) -> Result<()> {
            Ok(())
        }
        fn probe(&self) -> Vec<zts_core::backend::Diagnostic> {
            vec![]
        }
        fn supervisor_alive(&self, i: &InstanceRecord) -> bool {
            i.supervisor_started == Some(7)
        }
        fn control_state(&self, i: &InstanceRecord) -> String {
            format!("ORPHANED ({})", i.control)
        }
        fn kill_reaps_stale_record(&self) -> bool {
            self.reaps
        }
        fn release_title(&self, _: &Store, app: &str) -> Result<()> {
            self.released.borrow_mut().push(app.to_string());
            if self.refuse_release {
                return Err(ZtsError::Sandbox("the backend keeps the title".into()));
            }
            Ok(())
        }
    }

    fn rec(started: Option<u64>) -> InstanceRecord {
        InstanceRecord {
            id: "game-1234".into(),
            app: "game".into(),
            backend: "fake".into(),
            supervisor_pid: 42,
            control: "sbie:zts_t|job:zts_t_42".into(),
            started_ms: 0,
            supervisor_started: started,
        }
    }

    #[test]
    fn list_lines_come_from_the_backend() {
        let line = instance_line(&rec(Some(7)), Ok(&Fake::default()));
        assert!(line.contains("game-1234") && line.contains("app=game") && line.contains("supervisor=42 alive"), "{line}");
        assert!(line.contains("state=ORPHANED (sbie:zts_t|job:zts_t_42)"), "{line}");
        let line = instance_line(&rec(Some(8)), Ok(&Fake::default()));
        assert!(line.contains("GONE (stale)"), "{line}");
        let e = ZtsError::Unsupported("Sandboxie-Plus is not usable".into());
        let line = instance_line(&rec(Some(7)), Err(&e));
        assert!(line.contains("supervisor=42 unknown") && line.contains("state=unknown (") && line.contains("Sandboxie-Plus is not usable)"), "{line}");
    }

    #[test]
    fn the_cli_deletes_a_stale_record_after_kill_only_when_the_backend_does_not_do_it_under_its_lock() {
        // Linux (the backend does not reap): a supervisor known gone -> the CLI removes the record.
        assert!(removes_record_after_kill(&Fake::default(), &rec(Some(8))));
        // A supervisor that may still run keeps it.
        assert!(!removes_record_after_kill(&Fake::default(), &rec(Some(7))));
        // Windows (kill() reaps under lock_title_control): never an unlocked delete here.
        assert!(!removes_record_after_kill(&Fake { reaps: true, ..Fake::default() }, &rec(Some(8))));
    }

    /// A backend that, while `plan` and `run` execute, tries to remove the title being launched.
    struct Spy {
        store_root: std::path::PathBuf,
        removes: std::cell::RefCell<Vec<(&'static str, bool)>>,
        /// `profile.policy.silent` as `run` saw it.
        silent_seen: std::cell::RefCell<Vec<bool>>,
        tally: zts_core::policy::Tally,
    }

    impl Spy {
        fn new(store_root: std::path::PathBuf) -> Spy {
            Spy { store_root, removes: Default::default(), silent_seen: Default::default(), tally: Default::default() }
        }
    }

    impl Spy {
        fn try_remove(&self, at: &'static str, app: &str) {
            let store = Store::under(&self.store_root);
            self.removes.borrow_mut().push((at, store.remove_app(app).is_err()));
        }
    }

    impl SandboxBackend for Spy {
        fn name(&self) -> &'static str {
            "spy"
        }
        fn required_tools(&self, _: &zts_core::profile::Profile) -> Vec<zts_core::tools::ToolRequirement> {
            vec![]
        }
        fn plan(&self, req: &LaunchRequest<'_>) -> Result<LaunchPlan> {
            self.try_remove("plan", &req.profile.app.name);
            Ok(LaunchPlan { backend: "spy".into(), instance_id: req.instance_id.clone(), argv: vec![], sandbox_env: vec![], mounts: vec![], control: String::new(), monitors: vec![], notes: vec![] })
        }
        fn run(&self, req: &LaunchRequest<'_>, _: LaunchPlan, _: &AlertLog) -> Result<zts_core::backend::LaunchOutcome> {
            self.try_remove("run", &req.profile.app.name);
            self.silent_seen.borrow_mut().push(req.profile.policy.silent);
            Ok(zts_core::backend::LaunchOutcome { exit_code: Some(0), signal: None, strongest_action: None, alerts: 0, tally: self.tally })
        }
        fn freeze(&self, _: &InstanceRecord) -> Result<()> {
            Ok(())
        }
        fn thaw(&self, _: &InstanceRecord) -> Result<()> {
            Ok(())
        }
        fn kill(&self, _: &InstanceRecord) -> Result<()> {
            Ok(())
        }
        fn probe(&self) -> Vec<zts_core::backend::Diagnostic> {
            vec![]
        }
        fn supervisor_alive(&self, _: &InstanceRecord) -> bool {
            false
        }
        fn control_state(&self, _: &InstanceRecord) -> String {
            "empty".into()
        }
    }

    /// The preflight, the plan and the launch all work on one title: a `remove` (and an add of the same name after it)
    /// must not be able to swap it in between, so `zts run` holds the title's use lock from before it reads the
    /// profile until the run ends. A dry run changes nothing and holds none.
    #[test]
    fn a_launch_holds_the_title_against_remove_from_the_profile_read_to_the_end() {
        let root = std::env::temp_dir().join(format!("zts-cli-run-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();
        let spy = Spy::new(root.join("zts"));
        let opts = RunOptions::default();

        let code = run_title(&store, &spy, "demo", opts).unwrap();
        assert_eq!(code, 0);
        assert_eq!(*spy.removes.borrow(), [("plan", true), ("run", true)], "a remove during the launch was refused, both times");
        assert_eq!(store.list_apps().unwrap(), vec!["demo"]);

        // The lock is released when the launch ends: the title can be removed now.
        store.remove_app("demo").expect("the use lock is gone after the run");

        // A dry run takes no lock (it changes nothing, so a remove may go through meanwhile).
        store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();
        spy.removes.borrow_mut().clear();
        run_title(&store, &spy, "demo", RunOptions { dry_run: true, ..opts }).unwrap();
        assert_eq!(*spy.removes.borrow(), [("plan", false)], "the dry run's remove went through");
        assert!(store.list_apps().unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn silent_store(tag: &str) -> (std::path::PathBuf, Store) {
        let root = std::env::temp_dir().join(format!("zts-cli-{tag}-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        (root.clone(), Store::under(&root.join("zts")))
    }

    #[test]
    fn add_silent_stores_the_mode_in_the_profile_and_a_plain_add_does_not() {
        let (root, store) = silent_store("add-silent");
        let src = root.join("src");
        let plain = store.add_app_opts("plain", &src, Some("game.sh"), AppKind::Linux, false).unwrap();
        let quiet = store.add_app_opts("quiet", &src, Some("game.sh"), AppKind::Linux, true).unwrap();
        assert!(!plain.policy.silent && quiet.policy.silent);
        assert!(!store.load_profile("plain").unwrap().policy.silent);
        assert!(store.load_profile("quiet").unwrap().policy.silent, "stored, so every later run is silent");
        // Containment is the same profile either way: only the policy flag differs.
        let mut q = quiet.clone();
        q.policy.silent = false;
        assert_eq!((q.sandbox, q.display, q.gpu, q.audio), (plain.sandbox, plain.display, plain.gpu, plain.audio));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn run_silent_reaches_the_backend_without_changing_the_stored_profile() {
        let (root, store) = silent_store("run-silent");
        store.add_app("demo", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        let spy = Spy::new(root.join("zts"));
        run_title(&store, &spy, "demo", RunOptions::default()).unwrap();
        run_title(&store, &spy, "demo", RunOptions { silent: true, ..RunOptions::default() }).unwrap();
        assert_eq!(*spy.silent_seen.borrow(), [false, true], "`--silent` is a per-run override");
        assert!(!store.load_profile("demo").unwrap().policy.silent, "the profile on disk was not touched");

        // A title stored as silent is silent without the flag.
        store.add_app_opts("quiet", &root.join("src"), Some("game.sh"), AppKind::Linux, true).unwrap();
        spy.silent_seen.borrow_mut().clear();
        run_title(&store, &spy, "quiet", RunOptions::default()).unwrap();
        assert_eq!(*spy.silent_seen.borrow(), [true]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_run_override_follows_the_same_rules_as_a_stored_silent_profile() {
        let (root, store) = silent_store("run-silent-rules");
        store.add_app("demo", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        // A profile that only logs a canary hit cannot be run silently: silent would have to override it.
        let mut p = store.load_profile("demo").unwrap();
        p.policy.on_canary = Action::Log;
        let mut over = p.clone();
        let e = apply_run_override(&mut over, true).unwrap_err().to_string();
        assert!(e.contains("on_canary"), "{e}");
        let mut keep = p.clone();
        apply_run_override(&mut keep, false).unwrap();
        assert_eq!(keep, p, "no flag, no change");
        // A freezing canary is accepted (the engine makes it a kill) and the mode turns on.
        let mut freezing = store.load_profile("demo").unwrap();
        freezing.policy.on_canary = Action::Freeze;
        apply_run_override(&mut freezing, true).unwrap();
        assert!(freezing.policy.silent);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_silent_run_prints_nothing_to_start_and_one_line_to_end() {
        use zts_core::backend::LaunchOutcome;
        use zts_core::policy::Tally;
        let clean = LaunchOutcome { exit_code: Some(0), signal: None, strongest_action: Some(Action::Log), alerts: 5, tally: Tally { critical: 0, blocked: 3, other: 0 } };
        assert_eq!(start_line("demo", "demo-1", true), None);
        assert_eq!(start_line("demo", "demo-1", false).as_deref(), Some("zts: starting demo as demo-1 (offline, monitored)"));
        assert_eq!(end_line(&clean, "demo-1", true), "zts: session clean (0 critical alerts, 3 blocked attempt(s) logged)");
        // Not silent: the old line, unchanged.
        assert_eq!(end_line(&clean, "demo-1", false), "zts: demo-1 ended: exit=Some(0) signal=None, 5 alert(s), strongest action: log");
        // A killed silent session is never called clean, and still says what ended it.
        let killed = LaunchOutcome { exit_code: None, signal: Some(9), strongest_action: Some(Action::Kill), alerts: 2, tally: Tally { critical: 1, blocked: 0, other: 0 } };
        let line = end_line(&killed, "demo-1", true);
        assert!(!line.contains("clean") && line.contains("1 critical alert") && line.contains("zts alerts"), "{line}");
    }

    #[test]
    fn a_program_from_the_box_is_listed_chosen_and_taken_back() {
        let root = std::env::temp_dir().join(format!("zts-cli-programs-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("setup.exe"), b"MZ").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("setup.exe"), AppKind::Windows).unwrap();
        let game = "C:\\Games\\G\\game.exe";
        let b = Fake { programs: vec![game.into()], ..Fake::default() };
        assert_eq!(programs_json(&store, &b, "demo").unwrap(), serde_json::json!({ "added": "setup.exe", "chosen": null, "programs": [game] }));
        assert_eq!(app_json(&store, "demo")["program"], serde_json::Value::Null);

        let e = choose_program(&store, &b, "demo", Some("C:\\Games\\G\\other.exe")).unwrap_err().to_string();
        assert!(e.contains("is not in this app's box"), "{e}");
        assert_eq!(store.load_profile("demo").unwrap().app.program, None, "a refused choice is not stored");

        choose_program(&store, &b, "demo", Some(game)).unwrap();
        assert_eq!(programs_json(&store, &b, "demo").unwrap()["chosen"], serde_json::json!(game));
        assert_eq!(app_json(&store, "demo")["program"], serde_json::json!(game));

        // Going back asks the box nothing: it works after the program is gone.
        choose_program(&store, &Fake::default(), "demo", None).unwrap();
        assert_eq!(store.load_profile("demo").unwrap().app.program, None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn list_json_names_the_silent_titles() {
        let (root, store) = silent_store("list-silent");
        store.add_app("plain", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        store.add_app_opts("quiet", &root.join("src"), Some("game.sh"), AppKind::Linux, true).unwrap();
        assert_eq!(app_json(&store, "plain")["silent"], serde_json::json!(false));
        assert_eq!(app_json(&store, "quiet")["silent"], serde_json::json!(true));
        assert_eq!(app_json(&store, "quiet")["name"], serde_json::json!("quiet"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn remove_asks_the_backend_before_the_store_drops_the_title() {
        let root = std::env::temp_dir().join(format!("zts-cli-remove-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();

        let refusing = Fake { refuse_release: true, ..Fake::default() };
        let e = remove_title(&store, "demo", &refusing, false).unwrap_err().to_string();
        assert!(e.contains("the backend keeps the title"), "{e}");
        assert_eq!(store.list_apps().unwrap(), vec!["demo"], "a refusal leaves the title");

        let ok = Fake::default();
        remove_title(&store, "demo", &ok, false).unwrap();
        assert_eq!(*ok.released.borrow(), ["demo"]);
        assert!(store.list_apps().unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// When the backend cannot start, the title's id (the key to its box section) must not be thrown away by
    /// default: the remove is refused and nothing changes, unless the caller says the section may stay behind.
    #[test]
    fn a_backend_that_cannot_start_keeps_the_title_unless_the_box_is_left_on_purpose() {
        let root = std::env::temp_dir().join(format!("zts-cli-remove-nb-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();
        let down = || ZtsError::Unsupported("Sandboxie-Plus is not usable".into());

        let e = remove_without_backend(&store, "demo", down(), false).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("Sandboxie-Plus is not usable") && text.contains("--leave-box") && text.contains("demo"), "{text}");
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE, "still the backend's own exit code");
        assert_eq!(store.list_apps().unwrap(), vec!["demo"], "nothing was removed");

        remove_without_backend(&store, "demo", down(), true).unwrap();
        assert!(store.list_apps().unwrap().is_empty(), "--leave-box removes the stored copy");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn timestamps() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_ts(1_700_000_000_000), "2023-11-14 22:13:20");
    }

    #[test]
    fn flag_parsing() {
        let a: Vec<String> = ["x", "--exe", "a.exe", "y"].iter().map(|s| s.to_string()).collect();
        let f = Flags::parse(&a, &["--exe"], &[]).unwrap();
        assert_eq!(f.positional, ["x", "y"]);
        assert_eq!(f.get("--exe"), Some("a.exe"));
        assert!(Flags::parse(&["--bogus".to_string()], &[], &[]).is_err());
        assert!(Flags::parse(&["--exe".to_string()], &["--exe"], &[]).is_err());
    }
}
