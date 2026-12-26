//! `zts` — Zero-Trust Sandbox Launcher CLI.

mod edit;
mod icon;
mod saves;
mod settings;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use zts_core::dxvk;
use zts_core::backend::{LaunchPlan, LaunchRequest, SandboxBackend, SupervisorState};
use zts_core::pick::likeliest;
use zts_core::policy::{Action, Severity};
use zts_core::preflight::{PreflightChecker, PreflightReport, Verified};
use zts_core::profile::AppKind;
use zts_core::report::RunReport;
use zts_core::store::{InstanceRecord, Step, Store};
use zts_core::tools;
use zts_core::unpacked::{archive_for, gone_note};
use zts_core::{Result, ZtsError, EX_UNAVAILABLE};

const USAGE: &str = "\
zts — Zero-Trust Sandbox (Linux bubblewrap, Windows Sandboxie-Plus)

USAGE:
  zts add <name> <file, folder or archive> [--exe <relative path>] [--kind linux|windows] [--silent]
                                           (a folder without --exe: zts picks the likeliest program)
          [--with <file>]...               also copy this file from next to a single added file
          [--window] [--sound] [--gpu] [--controller]
                                           Linux: what `zts settings` turns on (without them: none)
                                           what an interrupted add leaves is taken away by the next
                                           zts add, run or doctor (or by `zts tidy` alone)
          [--password <password>]          of an archive (.zip .rar .7z .iso .tar.gz ..., also one in
                                           parts, or with another archive in it): zts unpacks it
  zts unpack <archive> [--password <password>]
                                           only unpacks it and prints the folder, for `zts add`; what
                                           is not added is taken away after a day
  zts put <app> <file, folder or archive>...
                                           copies them over the files of the app in its sandbox: an
                                           update, a patch, a mod (zts finds the folder they fit)
          [--into <folder>]                into this one: C:\\Games\\X, or one of the app's (Data\\Mods)
          [--added]                        they are among the files that were added with the app
          [--as-is] [--password <password>]  leaves an archive packed · opens one with a password
  zts put <app> --undo                     takes the last one back
  zts saves <app> [--json]                 the saved games and settings in the app's sandbox
  zts saves <app> --from <app or copy>     copies those of another app (an older version of the game)
                                           or of a copy into it; `zts put <app> --undo` takes it back
  zts saves <app> --to <folder>            copies them into a new folder there
  zts notes <app> [--json]                 the readme and other texts that came with the app
  zts edit <app> [--json]                  the settings files of the app that are text (steam_emu.ini)
  zts edit <app> <file>                    opens one in your editor and puts it back into the sandbox;
                                           `zts put <app> --undo` takes that back
          [--show | --from <file>]         only prints it · puts what is in your file in its place
  zts space [<app>] [--json]               how much room the apps take on the drive
  zts space <app> --free                   deletes the packed data of its installer, once the game is
                                           installed (to install it again, add the download again)
  zts icon <app> --to <file.png>           the picture of the app's program
  zts add-mod <app> <mod-name> <file>
  zts verify <app> [--quick] [--json]      --quick reads only files changed since the last check
  zts run <app> [--dry-run] [--json] [--silent] [--report FILE]
  zts run <app> --once <program>           starts another program this time, by its path or only its
                                           name: an update that was put into its box, or one of the
                                           added files (a .reg file: its entries go into the
                                           registry of the app's sandbox)
  zts run <app> -- <options>...            hands these to the program this time
  zts programs <app> [--json]              programs an installer put inside the app's box, and
                                           the ones in the added files
  zts programs <app> --use <path>          `zts run` starts this one from now on
  zts programs <app> --use-file <path>     ... or this one of the added files
  zts programs <app> --use-added           `zts run` starts the added file again
  zts programs <app> --args <options>      what it is started with from now on (none: an empty text)
  zts programs <app> --beside <program>    starts a second one with it each time and closes it with it:
                                           a trainer, a mod loader (none: an empty text)
  zts settings <app> [--json]              Linux: the app's window, sound, controllers and card
  zts settings <app> [--window on|off] [--size WxH] [--fullscreen on|off]
                     [--sound on|off] [--controller on|off] [--gpu on|off|<card>] [--dxvk on|off]
                     [--language ja|ar|ru|...]   (of the Windows an old game finds: letters it shows wrong come right)
  zts dxvk [<archive or folder>...]        Linux: takes the downloaded DXVK and VKD3D-Proton, with which
                                           DirectX games draw much faster (alone: what is there, and
                                           where to get them) · --remove: Wine's own draws again
  zts list [--json]
  zts alerts [--app <name>] [-n <count>] [--verify] [--json]
  zts resume <instance-id|app>
  zts kill <instance-id|app>
  zts remove <app> --yes [--delete-box]    --delete-box: also what it saved and installed (Windows)
  zts drive [--json]                       Windows: the drives that can hold apps
  zts drive <X:>                           Windows: keep apps, their saves and what they install on
                                           this drive from now on (each drive has its own apps)
  zts tidy [--unpacked [<folder>]]         takes away what an interrupted add left; --unpacked: also
                                           what was unpacked and not added (all of it, or this folder)
  zts apparmor                             Linux: the rule that lets zts make sandboxes on Ubuntu
                                           (`zts doctor` says when it is needed, and the command)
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
  0 ok · 3 sandbox killed by policy · 4 the archive needs a (different) password · 64 usage · 65 invalid profile / failed
  verification · 69 missing tool or unsupported platform · 77 permission";

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if zts_linux::display::is_xwayland_start(std::env::args_os().next(), std::env::var_os(zts_linux::display::XWAYLAND_VARIABLE)) {
        let e = zts_linux::display::xwayland_main(std::env::args_os().skip(1));
        zts_core::say_err!("zts: starting Xwayland: {e}");
        return ExitCode::from(127);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(help) = asks_for_help(&args).as_deref().and_then(help_on) {
        zts_core::say!("{}", help.trim_end());
        return ExitCode::SUCCESS;
    }
    match dispatch(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            zts_core::say_err!("zts: {}", to_the_point(&e.to_string(), args.first().map_or("", |command| command)));
            ExitCode::from(e.exit_code().clamp(1, 255) as u8)
        }
    }
}

/// What the help says about one command: the lines that begin with it and what is indented below them.
fn help_on(command: &str) -> Option<String> {
    let mut help = String::new();
    let mut about = false;
    for line in USAGE.lines().skip_while(|line| *line != "USAGE:").skip(1).take_while(|line| !line.is_empty()) {
        if let Some(rest) = line.strip_prefix("  zts ") {
            about = rest.split_whitespace().next() == Some(command);
        }
        if about {
            help += line;
            help.push('\n');
        }
    }
    (!help.is_empty()).then_some(help)
}

/// The command whose help is asked for: `zts help put`, `zts put --help`, `zts put game --help`. What comes after a
/// `--` is for the program, and what comes after an option may be its value.
fn asks_for_help(args: &[String]) -> Option<String> {
    let (command, rest) = args.split_first()?;
    if command == "help" {
        return rest.first().cloned();
    }
    let mut before = "";
    for arg in rest.iter().take_while(|arg| *arg != "--") {
        if (arg == "--help" || arg == "-h") && !before.starts_with('-') {
            return Some(command.clone());
        }
        before = arg;
    }
    None
}

/// What went wrong with the help for that command alone: the whole of it would push the error off the screen.
fn to_the_point(error: &str, command: &str) -> String {
    let Some(what) = error.strip_suffix(USAGE) else { return error.into() };
    let help = help_on(command).unwrap_or_default();
    format!("{}\n\n{help}`zts help` lists every command.", what.trim_end())
}

struct Flags {
    positional: Vec<String>,
    opts: Vec<(String, Option<String>)>,
    /// So many of the positional ones came before a `--`.
    dashes: Option<usize>,
}

impl Flags {
    /// `takes_value`: options that consume the next argument.
    fn parse(args: &[String], takes_value: &[&str], switches: &[&str]) -> Result<Flags> {
        let mut f = Flags { positional: Vec::new(), opts: Vec::new(), dashes: None };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                f.dashes = Some(f.positional.len());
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
    /// The values of an option that may be given more than once.
    fn all(&self, k: &str) -> Vec<String> {
        self.opts.iter().filter(|(o, _)| o == k).filter_map(|(_, v)| v.clone()).collect()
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
    let store = {
        use zts_windows::layout::StoreAccess;
        zts_windows::sys::open_store(if read_only { StoreAccess::ReadOnly } else { StoreAccess::Mutating })?
    };
    #[cfg(not(windows))]
    let store = Store::from_env()?;
    if !read_only {
        store.tidy();
    }
    Ok(store)
}

fn new_instance_id(app: &str) -> String {
    let app: String = app.chars().take(40).collect();
    format!("{app}-{}", &zts_core::canary::random_token()[..8])
}

fn dispatch(args: &[String]) -> Result<u8> {
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => {
            zts_core::say!("{USAGE}");
            return Ok(64);
        }
    };
    match cmd {
        "-h" | "--help" | "help" => {
            zts_core::say!("{USAGE}");
            Ok(0)
        }
        "-V" | "--version" => {
            zts_core::say!("zts {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "add" => cmd_add(rest),
        "unpack" => cmd_unpack(rest),
        "put" => cmd_put(rest),
        "saves" => saves::cmd_saves(rest),
        "icon" => icon::cmd_icon(rest),
        "edit" => edit::cmd_edit(rest),
        "notes" => cmd_notes(rest),
        "space" => cmd_space(rest),
        "add-mod" => cmd_add_mod(rest),
        "tidy" => cmd_tidy(rest),
        "verify" => cmd_verify(rest),
        "run" => cmd_run(rest),
        "programs" => cmd_programs(rest),
        "settings" => cmd_settings(rest),
        "dxvk" => cmd_dxvk(rest),
        "list" => cmd_list(rest),
        "alerts" => cmd_alerts(rest),
        "resume" => cmd_control(rest, Control::Resume),
        "kill" => cmd_control(rest, Control::Kill),
        "remove" => cmd_remove(rest),
        "drive" => cmd_drive(rest),
        "doctor" => cmd_doctor(rest),
        #[cfg(target_os = "linux")]
        "apparmor" => cmd_apparmor(rest),
        "__display-child" => cmd_display_child(rest),
        #[cfg(target_os = "linux")]
        zts_linux::display::SERVER_SUBCOMMAND => zts_linux::display::display_server_main(rest).map(|code| code as u8),
        #[cfg(target_os = "linux")]
        zts_linux::layer::SUBCOMMAND => Err(ZtsError::Sandbox(zts_linux::layer::main(rest).to_string())),
        "__watchdog" => cmd_watchdog(rest),
        #[cfg(windows)]
        zts_windows::sys::UNPACKER_SUBCOMMAND => zts_windows::sys::unpacker_main(rest),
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

/// On which drive the apps are (Windows).
fn cmd_drive(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--json"])?;
    if f.positional.len() > 1 || (f.has("--json") && !f.positional.is_empty()) {
        return Err(ZtsError::Usage(format!("zts drive [--json | <X:>]\n\n{USAGE}")));
    }
    #[cfg(windows)]
    {
        use zts_windows::{drives, sys};
        let Some(typed) = f.positional.first() else {
            let all = sys::list_drives()?;
            if f.has("--json") {
                zts_core::say!("{}", serde_json::to_string(&all).expect("serializes"));
            } else {
                all.iter().for_each(|drive| zts_core::say!("{drive}"));
            }
            return Ok(0);
        };
        let letter = drives::letter(typed).ok_or_else(|| ZtsError::Usage(format!("{} is no drive (write it like D:)", zts_core::quoted(typed))))?;
        sys::use_drive(letter)?;
        zts_core::say!("your apps are on {letter}: from now on. Apps you added on another drive stay there: `zts drive` with its letter shows them again");
        Ok(0)
    }
    #[cfg(not(windows))]
    Err(ZtsError::Unsupported("`zts drive` is for Windows; here ZTS_HOME=<folder> puts the apps somewhere else".into()))
}

/// `e`, with a drive that has room if the one in use is full.
fn or_another_drive(e: ZtsError) -> ZtsError {
    #[cfg(windows)]
    if let ZtsError::Io { context, source } = e {
        const FULL: [Option<i32>; 2] = [Some(112), Some(39)];
        let more = if FULL.contains(&source.raw_os_error()) { zts_windows::sys::list_drives().ok().and_then(|all| zts_windows::drives::roomier(&all)) } else { None };
        return ZtsError::Io { context: more.map_or(context.clone(), |more| format!("{context} ({more})")), source };
    }
    e
}

fn cmd_add(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--exe", "--kind", "--with", "--password"], &["--silent", "--window", "--sound", "--gpu", "--controller", "--progress"])?;
    let p = f.exactly(2, "zts add <name> <file, folder or archive> [--password PASSWORD] [--exe REL] [--with FILE]... [--kind linux|windows] [--silent] [--window] [--sound] [--gpu] [--controller]")?;
    let (name, mut src) = (&p[0], PathBuf::from(&p[1]));
    if let Some(real) = zts_core::store::behind_link(&src)? {
        zts_core::say_err!("zts: note: {} is a link: {} is added", src.display(), real.display());
        src = real;
    }
    let kind = match f.get("--kind") {
        Some("linux") => Some(AppKind::Linux),
        Some("windows") => Some(AppKind::Windows),
        Some(k) => return Err(ZtsError::Usage(format!("--kind must be linux or windows, not {k:?}"))),
        None => None,
    };
    // Judged before the (maybe very large) app is copied.
    let extras = add_extras(&f)?;
    let store = telling(open_store()?, f.has("--progress"));
    store.may_add()?;
    let unpacked = match archive_for(&src)? {
        Some(archive) if f.get("--exe").is_none() || src.is_file() => Some(store.unpack(&archive.first, f.get("--password"), &*unpacker()?).map_err(or_another_drive)?),
        _ => None,
    };
    if unpacked.is_none() && src.is_file() {
        is_no_app(&src, cfg!(windows))?;
    }
    let added = add_from(&f, &store, name, unpacked.as_deref().unwrap_or(&src), kind, extras);
    if let (Err(_), Some(folder)) = (&added, &unpacked) {
        zts_core::say_err!("zts: note: the unpacked files are kept for a day, so that `zts add {name}` can be tried again with this folder: {}", folder.display());
    }
    added
}

/// The programs that take archives apart, in the way of this platform.
fn unpacker() -> Result<Box<dyn zts_core::unpack::Host>> {
    #[cfg(target_os = "linux")]
    return Ok(Box::new(zts_linux::unpack::Unpacker::new(std::env::current_exe().ok().as_deref())?));
    #[cfg(windows)]
    return Ok(Box::new(zts_windows::sys::Unpacker::new()?));
    #[cfg(not(any(target_os = "linux", windows)))]
    Err(ZtsError::Unsupported("zts supports Linux and Windows only".into()))
}

/// `store`, telling how far a long step is: in lines for the launcher (`lines`), or on the terminal if there is one.
fn telling(store: Store, lines: bool) -> Store {
    if lines {
        store.with_progress(every_so_often(|line| {
            // (The launcher may be gone; the add goes on.)
            let _ = writeln!(std::io::stdout(), "{PROGRESS_LINE}{line}");
        }))
    } else if std::io::stderr().is_terminal() {
        store.with_progress(every_so_often(|line| {
            let mut words = line.split(' ');
            let step = words.next().unwrap_or_default();
            let percent = words.next().unwrap_or_default();
            let _ = write!(std::io::stderr(), "\r{step}… {percent}%{}", if percent == "100" { "\n" } else { "" });
        }))
    } else {
        store
    }
}

/// `zts put`: files of the user's go over the ones of an app in its sandbox.
fn cmd_put(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--into", "--password"], &["--added", "--as-is", "--undo", "--progress", "--json"])?;
    let how = "zts put <app> <file, folder or archive>... [--into FOLDER] [--added] [--as-is] [--password PASSWORD] [--json]\nzts put <app> --undo [--json]";
    let json = |what: serde_json::Result<String>| what.map(|text| zts_core::say!("{text}")).map_err(|e| ZtsError::Usage(e.to_string()));
    let Some((app, what)) = f.positional.split_first().filter(|(_, what)| what.is_empty() == f.has("--undo")) else {
        return Err(ZtsError::Usage(format!("{how}\n\n{USAGE}")));
    };
    let store = telling(open_store()?, f.has("--progress"));
    let backend = backend()?;
    if f.has("--undo") {
        let back = take_files_back(&store, &*backend, app)?;
        if f.has("--json") {
            return json(serde_json::to_string(&back)).map(|()| 0);
        }
        zts_core::say!("{} is as it was before: {} file(s) put back, {} new one(s) taken away", back.into, back.restored, back.removed);
        return Ok(0);
    }
    // (Before anything is unpacked.)
    store.load_profile(app)?;
    let mut sources = Vec::new();
    for what in what {
        let source = if f.has("--added") { of_the_added(&store, app, what)? } else { zts_core::put::Source { path: PathBuf::from(what), contents: false } };
        let real = zts_core::store::behind_link(&source.path)?.unwrap_or_else(|| source.path.clone());
        sources.push(match archive_for(&real)?.filter(|_| !f.has("--as-is")) {
            Some(archive) => {
                let path = store.unpack(&archive.first, f.get("--password"), &*unpacker()?).map_err(or_another_drive)?;
                zts_core::put::Source { path, contents: true }
            }
            // (One that `zts unpack` made for the launcher.)
            None => zts_core::put::Source { contents: store.unpacked_place(&real).is_some(), ..source },
        });
    }
    let gone: Vec<String> = sources.iter().filter_map(|s| gone_note(&store.gone_since_unpacked(&s.path))).collect();
    let mut done = put_files(&store, &*backend, app, &sources, f.get("--into"))?;
    done.warnings.splice(0..0, gone);
    sources.iter().for_each(|s| store.forget_unpacked(&s.path));
    if f.has("--json") {
        return json(serde_json::to_string(&done)).map(|()| 0);
    }
    zts_core::say!("put {} file(s) into {}, {} of them in place of another (`zts put {app} --undo` takes this back)", done.files, done.into, done.replaced);
    for program in &done.programs {
        zts_core::say!("  {program}");
    }
    done.warnings.iter().for_each(|w| zts_core::say_err!("zts: warning: {w}"));
    if !done.programs.is_empty() {
        zts_core::say!("(to start one of these programs once: `zts run {app} --once <path>`; with the app each time: `zts programs {app} --beside <path>`)");
    }
    Ok(0)
}

/// `zts notes`: what the maker of a download wrote for its user.
fn cmd_notes(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--json"])?;
    let app = &f.exactly(1, "zts notes <app> [--json]")?[0];
    let notes = open_store_for(true)?.notes(app)?;
    if f.has("--json") {
        zts_core::say!("{}", serde_json::to_string(&notes).map_err(|e| ZtsError::Usage(e.to_string()))?);
        return Ok(0);
    }
    if notes.is_empty() {
        zts_core::say!("no text to read came with {app}");
    }
    for note in &notes {
        zts_core::say!("== {}\n{}\n", zts_core::quoted(&note.name), note.text);
    }
    Ok(0)
}

fn cmd_space(args: &[String]) -> Result<u8> {
    use zts_core::disk::readable_size;
    let f = Flags::parse(args, &[], &["--json", "--free"])?;
    let json = |what: &serde_json::Value| zts_core::say!("{what}");
    if f.has("--free") {
        let app = &f.exactly(1, "zts space <app> --free [--json]")?[0];
        let freed = open_store()?.free_spare(app)?;
        if f.has("--json") {
            json(&serde_json::json!({ "freed": freed }));
        } else {
            zts_core::say!("{} freed: the packed data of the installer of {app}. To install it again, add the download again", readable_size(freed));
        }
        return Ok(0);
    }
    let store = open_store_for(true)?;
    let backend = status_backend()?;
    let room = |app: &str| store.room(app, &written_in(&store, &*backend, app)?);
    if let [app] = f.positional.as_slice() {
        let room = room(app)?;
        if f.has("--json") {
            json(&serde_json::json!(room));
            return Ok(0);
        }
        zts_core::say!("{app}: {} on the drive", readable_size(room.added + room.written));
        zts_core::say!("  {:>9}  the files that were added", readable_size(room.added));
        zts_core::say!("  {:>9}  what it installed and saved in its sandbox", readable_size(room.written));
        if room.spare > 0 {
            zts_core::say!("{} of the added files are the packed data of its installer, which is done; `zts space {app} --free` deletes them", readable_size(room.spare));
        }
        return Ok(0);
    }
    f.exactly(0, "zts space [<app>] [--free] [--json]")?;
    let mut rooms = Vec::new();
    for app in store.list_apps()? {
        match room(&app) {
            Ok(room) => rooms.push((app, room)),
            Err(e) => zts_core::say_err!("zts: warning: {app}: {e}"),
        }
    }
    if f.has("--json") {
        json(&serde_json::json!(rooms.into_iter().collect::<std::collections::BTreeMap<_, _>>()));
        return Ok(0);
    }
    rooms.sort_by_key(|(_, room)| std::cmp::Reverse(room.added + room.written));
    for (app, room) in &rooms {
        let free = if room.spare > 0 { format!("  ({} can be freed: `zts space {app} --free`)", readable_size(room.spare)) } else { String::new() };
        zts_core::say!("{:>9}  {app}{free}", readable_size(room.added + room.written));
    }
    zts_core::say!("{:>9}  all apps", readable_size(rooms.iter().map(|(_, room)| room.added + room.written).sum()));
    Ok(0)
}

/// The folders that hold what `app` wrote: in the store, and the box that the backend keeps for it.
fn written_in(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<Vec<PathBuf>> {
    let its_box = backend.title_box(store, app)?.map(|b| PathBuf::from(b.path));
    Ok([store.home_dir(app)?, store.changes_dir(app)?].into_iter().chain(its_box).collect())
}

fn put_files(store: &Store, backend: &dyn SandboxBackend, app: &str, sources: &[zts_core::put::Source], into: Option<&str>) -> Result<zts_core::put::Done> {
    store.while_it_does_not_run(app, || {
        let profile = store.load_profile(app)?;
        let place = match into {
            Some(whole) if zts_core::programs::is_in_the_box(whole) => backend.place_of(store, &profile, whole)?,
            Some(below) => {
                let below: Vec<String> = zts_core::programs::inside(below, profile.app.kind).split('/').filter(|part| !part.is_empty()).map(String::from).collect();
                let place = backend.place_of(store, &profile, &backend.start_folder(store, &profile)?)?.within(&below)?;
                // (Once more as a whole: the names in it are checked there.)
                backend.place_of(store, &profile, &place.name_of(&place.folder))?
            }
            None => backend.place_of(store, &profile, &backend.start_folder(store, &profile)?)?,
        };
        zts_core::put::put(sources, &place, into.is_some(), &|done, total| store.tell(Step::Copying, done, total))
    })
}

fn take_files_back(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<zts_core::put::Back> {
    store.while_it_does_not_run(app, || {
        let profile = store.load_profile(app)?;
        let place = backend.place_of(store, &profile, &backend.start_folder(store, &profile)?);
        // (Its own folder may take no files, and the box has some all the same.)
        let kept = place.or_else(|e| backend.place_of(store, &profile, "C:\\").map_err(|_| e))?.kept;
        // (`C:` alone is no folder; its root is.)
        let root = |named: &str| if named.ends_with(':') { format!("{named}\\") } else { named.to_string() };
        zts_core::put::take_back(&kept, &|named| backend.place_of(store, &profile, &root(named)))
    })
}

/// A file or folder among the ones that were added with the app: a download often brings an update next to its setup.
fn of_the_added(store: &Store, app: &str, path: &str) -> Result<zts_core::put::Source> {
    let path = zts_core::programs::inside(path, store.load_profile(app)?.app.kind);
    zts_core::profile::validate_relative_path(&path).map_err(|e| ZtsError::Usage(format!("{path}: {e}")))?;
    Ok(zts_core::put::Source { path: store.files_dir(app)?.join(path), contents: false })
}

fn cmd_unpack(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--password"], &["--progress"])?;
    let archive = PathBuf::from(&f.exactly(1, "zts unpack <archive> [--password PASSWORD]")?[0]);
    let archive = zts_core::store::behind_link(&archive)?.unwrap_or(archive);
    let first = archive_for(&archive)?.map_or(archive, |a| a.first);
    let store = telling(open_store()?, f.has("--progress"));
    store.may_add()?;
    let folder = store.unpack(&first, f.get("--password"), &*unpacker()?).map_err(or_another_drive)?;
    zts_core::say!("unpacked {}", folder.display());
    Ok(0)
}

/// Adds the file or folder `src` with the options of `zts add`.
fn add_from(f: &Flags, store: &Store, name: &str, src: &Path, kind: Option<AppKind>, extras: Option<impl FnOnce(&mut zts_core::profile::Profile)>) -> Result<u8> {
    let silent = f.has("--silent");
    if let Some(gone) = gone_note(&store.gone_since_unpacked(src)) {
        zts_core::say_err!("zts: warning: {gone}");
    }
    let picked = if src.is_dir() && f.get("--exe").is_none() { Some(likeliest(src, name, kind)?) } else { None };
    let exe = f.get("--exe").or(picked.as_ref().map(|p| p.path.as_str()));
    let program = exe.map(str::to_string).unwrap_or_else(|| src.file_name().unwrap_or_default().to_string_lossy().into_owned());
    let kind = kind.unwrap_or(if zts_core::programs::windows_file(&program).is_some() { AppKind::Windows } else { AppKind::Linux });
    if cfg!(windows) {
        no_linux_program(src, &program, kind)?;
        not_too_old(src, exe)?;
    }
    #[cfg(target_os = "linux")]
    starts_here(src, exe, kind)?;
    let mut profile = store.add_app_parts(name, src, &f.all("--with"), exe, kind, silent).map_err(or_another_drive)?;
    if let Some(extras) = extras {
        profile = store.change_profile(name, extras)?;
    }
    // The add has just read every byte of the copy.
    let report = preflight(store, name, Depth::ChangedAndRemember)?;
    zts_core::say!("added {} ({:?}) entry={} sha256={}", profile.app.name, profile.app.kind, profile.app.executable, profile.app.sha256);
    if let Some(picked) = &picked {
        zts_core::say!("{picked}");
    }
    if profile.policy.silent {
        zts_core::say!("silent mode: on (set-and-forget; critical events still kill, everything else is only logged)");
    }
    zts_core::say!("profile: {}", store.profile_path(name)?.display());
    print_preflight(&report);
    let drivers = zts_core::needs::driver_note(&store.added_drivers(name)?);
    // (The launcher asks before the add.)
    let around = zts_core::around::after_add(src, &profile.app.executable, &f.all("--with"), users_folder().as_deref()).filter(|_| !f.has("--progress"));
    let language = wrong_letters_note(store, &profile)?;
    for warning in long_paths_warning(&store.too_long_paths(name)?).into_iter().chain(drivers).chain(around).chain(language) {
        zts_core::say_err!("zts: warning: {warning}");
    }
    Ok(0)
}

/// What to know about an old game of another language. (Windows cannot give one app a language.)
fn wrong_letters_note(store: &Store, profile: &zts_core::profile::Profile) -> Result<Option<String>> {
    if !cfg!(target_os = "linux") || profile.app.kind != AppKind::Windows || profile.app.language.is_some() {
        return Ok(None);
    }
    let files = store.load_manifest(&profile.app.name)?.map(|m| m.files).unwrap_or_default();
    Ok(zts_core::language::of_names(files.keys().map(String::as_str)).map(|l| {
        format!("its files have {0} names. If it shows wrong letters, choose {0} as its Windows language in Settings, or with `zts settings {1} --language {2}`", l.name, profile.app.name, l.id)
    }))
}

/// Refuses a file that is certainly not an app, by its name, and says what to do instead.
fn is_no_app(file: &Path, windows: bool) -> Result<()> {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    // (On Linux a .desktop file is read: the answer names the program that it starts.)
    match zts_core::programs::not_a_program(&name).filter(|_| windows || !name.to_lowercase().ends_with(".desktop")) {
        Some(what) => Err(ZtsError::Unsupported(format!("{name}: {}", what.instead(windows)))),
        None => Ok(()),
    }
}

/// The program that an add of `src` was told to start.
fn chosen(src: &Path, exe: Option<&str>, kind: AppKind) -> PathBuf {
    match exe.filter(|_| src.is_dir()) {
        Some(exe) => src.join(zts_core::programs::inside(exe, kind)),
        None => src.to_path_buf(),
    }
}

/// Refuses a program from before Windows 95, which 64-bit Windows does not start.
fn not_too_old(src: &Path, exe: Option<&str>) -> Result<()> {
    let program = chosen(src, exe, AppKind::Windows);
    match zts_core::old::of_file(&program).or(zts_core::old::is_for_dos(&program).then_some(zts_core::old::Old::Dos)) {
        Some(old) => Err(ZtsError::Unsupported(format!("{}: {}", program.file_name().unwrap_or_default().to_string_lossy(), old.not_on_windows()))),
        None => Ok(()),
    }
}

/// Refuses what Linux cannot start here, with the reason a launch would give. (What is not there at all is the store's to
/// say.)
#[cfg(target_os = "linux")]
fn starts_here(src: &Path, exe: Option<&str>, kind: AppKind) -> Result<()> {
    let program = chosen(src, exe, kind);
    if !program.is_file() {
        return Ok(());
    }
    if kind == AppKind::Windows {
        return zts_linux::dos::start_here(&program).transpose().map(|_| ()).map_err(ZtsError::Unsupported);
    }
    zts_linux::starter::start_here(&program).map(|_| ()).map_err(|why| {
        let hint = if why.ends_with("is not a program that Linux can start") { format!(". {}", instead_of(&program, false)) } else { String::new() };
        ZtsError::Unsupported(why + &hint)
    })
}

/// What to choose instead of a file that is no program.
fn instead_of(file: &Path, windows: bool) -> String {
    zts_core::around::instead_of(file, users_folder().as_deref(), windows)
}

fn users_folder() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

/// Refuses, on Windows, what is no Windows program.
fn no_linux_program(src: &Path, program: &str, kind: AppKind) -> Result<()> {
    if kind == AppKind::Windows {
        return Ok(());
    }
    Err(ZtsError::Unsupported(format!("{program} is not a program that Windows can start. {}", instead_of(src, true))))
}

fn long_paths_warning(paths: &[String]) -> Option<String> {
    let longest = paths.iter().max_by_key(|p| p.chars().count())?;
    Some(format!(
        "{} file(s) of this app lie so deep in its folders that Windows programs may not find them in zts's copy (the longest: {longest}). If the app does not start, add the folder inside that holds the program itself",
        paths.len()
    ))
}

/// How a line of `zts add --progress` begins; then come the step (`unpacking`, `copying`, `checking`) and the percent that are done.
const PROGRESS_LINE: &str = "progress ";

/// Hands `<step> <percent>` to `say` when the percent has changed.
fn every_so_often(say: impl Fn(&str) + Send + Sync + 'static) -> impl Fn(Step, u64, u64) + Send + Sync + 'static {
    let last = std::sync::Mutex::new(None);
    move |step, done, total| {
        let percent = (u128::from(done) * 100 / u128::from(total.max(1))) as u8;
        let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
        // (Several threads tell; one that is late says nothing new.)
        if last.is_none_or(|(s, p)| s != step || percent > p || (percent == 0 && p == 100)) {
            *last = Some((step, percent));
            let step = match step {
                Step::Unpacking => "unpacking",
                Step::Copying => "copying",
                Step::Checking => "checking",
            };
            say(&format!("{step} {percent}"));
        }
    }
}

/// `zts tidy`: opening the store for a change has taken away what an interrupted add left.
/// `--unpacked`: also the files of an archive that wait to be added.
fn cmd_tidy(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--unpacked"])?;
    if !f.has("--unpacked") {
        f.exactly(0, "zts tidy [--unpacked [FOLDER]]")?;
    }
    let store = open_store()?;
    match &f.positional[..] {
        [] if f.has("--unpacked") => store.tidy_unpacked(std::time::Duration::ZERO),
        folders => folders.iter().for_each(|folder| store.forget_unpacked(Path::new(folder))),
    }
    Ok(0)
}

/// The window, sound, controllers and graphics card `zts add` was asked for. A computer without a graphics card still gets the app:
/// it draws in software then, as without `--gpu`.
fn add_extras(f: &Flags) -> Result<Option<impl FnOnce(&mut zts_core::profile::Profile)>> {
    if !["--window", "--sound", "--gpu", "--controller"].iter().any(|o| f.has(o)) {
        return Ok(None);
    }
    let cards = settings::cards()?;
    if f.has("--gpu") && cards.is_empty() {
        zts_core::say_err!("zts: note: no graphics card was found; the app draws in software");
    }
    let on = |o: &str| f.has(o).then_some(true);
    let gpu = (f.has("--gpu") && !cards.is_empty()).then(|| "on".to_string());
    settings::Changes { window: on("--window"), sound: on("--sound"), controller: on("--controller"), gpu, ..Default::default() }.resolve(&cards).map(Some)
}

fn cmd_settings(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--window", "--size", "--fullscreen", "--sound", "--controller", "--gpu", "--dxvk", "--language"], &["--json"])?;
    let app = &f.exactly(1, "zts settings <app> [--json] [--window on|off] [--size WxH] [--fullscreen on|off] [--sound on|off] [--controller on|off] [--gpu on|off|<card>] [--dxvk on|off] [--language <language>]")?[0];
    let changes = settings::Changes::parse(|o| f.get(o).map(str::to_string))?;
    let cards = settings::cards()?;
    let store = open_store_for(changes.is_empty())?;
    let profile = if changes.is_empty() { store.load_profile(app)? } else { store.change_profile(app, changes.resolve(&cards)?)? };
    let mut now = settings::json(&profile, &cards);
    let there = dxvk::there(&store.dxvk_dir());
    now["dxvk_there"] = serde_json::json!({ "dx11": there.0, "dx12": there.1 });
    if f.has("--json") {
        zts_core::say!("{now}");
        return Ok(0);
    }
    let on = |v: &serde_json::Value| if v.as_bool() == Some(true) { "on" } else { "off" };
    zts_core::say!("window:     {} ({}x{}, fullscreen {})", on(&now["window"]), now["width"], now["height"], on(&now["fullscreen"]));
    zts_core::say!("sound:      {} (the app can never record)", on(&now["sound"]));
    zts_core::say!("controller: {} (connect it before the app starts; it cannot vibrate)", on(&now["controller"]));
    zts_core::say!("gpu:        {}", now["gpu"].as_str().unwrap_or_default());
    for c in &cards {
        zts_core::say!("  card {} {}{}", c.id, c.maker, if c.main { " (main)" } else { "" });
    }
    if profile.app.kind == AppKind::Windows {
        zts_core::say!("dxvk:       {} (faster DirectX on a card{})", on(&now["dxvk"]), if there.0 { "" } else { "; `zts dxvk` says how to get it" });
        let language = zts_core::language::find(now["language"].as_str().unwrap_or_default()).map(|l| l.name).unwrap_or_default();
        zts_core::say!("language:   {language} (what the app's Windows speaks: for old games that show wrong letters)");
    }
    Ok(0)
}

/// `zts dxvk`: what draws DirectX for the Windows apps of this computer.
fn cmd_dxvk(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--remove", "--json"])?;
    if !cfg!(target_os = "linux") {
        return Err(ZtsError::Unsupported("DXVK is for Linux: Windows has DirectX itself".into()));
    }
    if f.has("--remove") && !f.positional.is_empty() {
        return Err(ZtsError::Usage(format!("zts dxvk <archive or folder>... | zts dxvk --remove\n\n{USAGE}")));
    }
    let store = open_store_for(f.positional.is_empty() && !f.has("--remove"))?;
    if f.has("--remove") && !dxvk::remove(&store)? {
        zts_core::say!("there was no DXVK to remove");
    }
    for what in &f.positional {
        let what = Path::new(what);
        let real = zts_core::store::behind_link(what)?.unwrap_or_else(|| what.to_path_buf());
        let folder = match archive_for(&real)? {
            Some(archive) => store.unpack(&archive.first, None, &*unpacker()?)?,
            None => real,
        };
        let brought = dxvk::bring(&store, &folder);
        store.forget_unpacked(&folder);
        let brought = brought?;
        if !f.has("--json") {
            zts_core::say!("took {} from {}", brought.join(", "), what.display());
        }
    }
    let (dx11, dx12) = dxvk::there(&store.dxvk_dir());
    if f.has("--json") {
        zts_core::say!("{}", serde_json::json!({ "dx11": dx11, "dx12": dx12 }));
        return Ok(0);
    }
    let line = |what: &str, there, file: &str, from: &str| zts_core::say!("{what}: {}", if there { "fast (on a graphics card with a Vulkan driver)".to_string() } else { format!("Wine's own; for the fast one get {file} from {from} and run `zts dxvk <that file>`") });
    line("DirectX 8 to 11", dx11, "dxvk-....tar.gz", dxvk::DXVK);
    line("DirectX 12     ", dx12, "vkd3d-proton-....tar.zst", dxvk::VKD3D);
    if dx12 != dx11 {
        zts_core::say!("(take both: a game for DirectX 12 does not start with only one of them)");
    }
    Ok(0)
}

fn cmd_add_mod(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &[])?;
    let p = f.exactly(3, "zts add-mod <app> <mod-name> <file>")?;
    let store = open_store()?;
    let profile = store.add_mod(&p[0], &p[1], Path::new(&p[2]))?;
    let m = profile.mods.iter().find(|m| m.name == p[1]).expect("just added");
    zts_core::say!("added mod {} to {} ({} sha256={})", m.name, profile.app.name, m.path, m.sha256);
    Ok(0)
}

/// How much of the title's files a check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Depth {
    /// Every byte, whatever an earlier check found (`zts verify`).
    Everything,
    /// Only what changed since an earlier check (`zts verify --quick`, a dry run). Writes nothing.
    Changed,
    /// Only what changed, and the result is remembered (`zts run`, and `zts add`, which has just read everything).
    ChangedAndRemember,
}

fn preflight(store: &Store, app: &str, depth: Depth) -> Result<PreflightReport> {
    let known = matches!(depth, Depth::Changed | Depth::ChangedAndRemember).then(|| store.load_verified(app)).flatten();
    // Windows adds reparse-point and alternate-stream checks.
    #[cfg(windows)]
    let (report, stamps) = zts_windows::sys::preflight(store, app, known.as_ref())?;
    #[cfg(not(windows))]
    let (report, stamps) = core_preflight(store, app, known.as_ref())?;
    if matches!(depth, Depth::ChangedAndRemember) && report.passed() && known.as_ref() != Some(&stamps) {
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
    zts_core::say!("executable: {}", r.executable.display());
    match &r.exe_sha256 {
        Some(h) if *h == r.expected_sha256 => zts_core::say!("sha256:     {h} (matches profile)"),
        Some(h) => zts_core::say!("sha256:     {h} (MISMATCH, expected {})", r.expected_sha256),
        None => zts_core::say!("sha256:     unavailable"),
    }
    for p in &r.problems {
        zts_core::say!("  [FAIL] {p}");
    }
    if let Some(pe) = &r.pe {
        if pe.machine != 0 {
            zts_core::say!("PE:         machine 0x{:04x}, {}-bit{}", pe.machine, if pe.is_64 { 64 } else { 32 }, if pe.is_dll { ", DLL" } else { "" });
        }
        for f in &pe.findings {
            let tag = match f.severity {
                Severity::Info => "info",
                Severity::Warning => "WARN",
                Severity::Critical => "CRIT",
            };
            zts_core::say!("  [{tag}] {}: {}", f.code, f.message);
        }
    }
    zts_core::say!("preflight:  {}", if r.passed() { "PASSED" } else { "FAILED" });
}

fn cmd_verify(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &[], &["--json", "--quick"])?;
    let p = f.exactly(1, "zts verify <app> [--quick] [--json]")?;
    let store = open_store_for(true)?;
    let r = preflight(&store, &p[0], if f.has("--quick") { Depth::Changed } else { Depth::Everything })?;
    if f.has("--json") {
        zts_core::say!("{}", serde_json::to_string_pretty(&r).expect("serializes"));
    } else {
        print_preflight(&r);
    }
    r.into_result().map(|_| 0)
}

fn print_plan(plan: &LaunchPlan) {
    zts_core::say!("instance: {}  backend: {}", plan.instance_id, plan.backend);
    zts_core::say!("control:  {}", plan.control);
    zts_core::say!("command:");
    for a in &plan.argv {
        zts_core::say!("  {a}");
    }
    zts_core::say!("mounts:");
    for m in &plan.mounts {
        zts_core::say!("  {m}");
    }
    zts_core::say!("sandbox environment (host environment is not inherited):");
    for (k, v) in &plan.sandbox_env {
        zts_core::say!("  {k}={v}");
    }
    zts_core::say!("monitors:");
    for m in &plan.monitors {
        zts_core::say!("  {m}");
    }
    zts_core::say!("notes:");
    for n in &plan.notes {
        zts_core::say!("  {n}");
    }
}

fn cmd_run(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--report", "--once"], &["--dry-run", "--json", "--silent"])?;
    let (app, args) = run_options(&f)?;
    let opts = RunOptions { dry_run: f.has("--dry-run"), json: f.has("--json"), silent: f.has("--silent"), once: f.get("--once"), args };
    reported(f.get("--report").map(Path::new), |report| {
        let store = open_store_for(opts.dry_run)?;
        let backend = backend()?;
        run_title(&store, &*backend, app, opts, report)
    })
}

/// The app of `zts run`, and what follows `--`: the arguments of its program for this run.
fn run_options(f: &Flags) -> Result<(&str, Option<&[String]>)> {
    match (f.positional.as_slice(), f.dashes) {
        ([app, args @ ..], Some(1)) => Ok((app, Some(args))),
        ([app], _) => Ok((app, None)),
        _ => Err(ZtsError::Usage(format!("zts run <app> [--once <program>] [--dry-run] [--json] [--silent] [--report FILE] [-- <options of the program>...]\n\n{USAGE}"))),
    }
}

/// Does `run`, then writes what became of it to `file` (`--report`, for the launcher). A report that cannot be written
/// changes nothing about the run.
fn reported(file: Option<&Path>, run: impl FnOnce(&mut RunReport) -> Result<u8>) -> Result<u8> {
    let mut report = RunReport::default();
    let result = run(&mut report);
    if let Some(file) = file {
        report.error = result.as_ref().err().map(ToString::to_string);
        if let Err(e) = report.save(file) {
            zts_core::say_err!("zts: warning: the report {} could not be written: {e}", file.display());
        }
    }
    result
}

#[derive(Debug, Clone, Copy, Default)]
struct RunOptions<'a> {
    dry_run: bool,
    json: bool,
    /// `--silent`: run this once in silent mode, whatever the profile says (the profile on disk is not changed).
    silent: bool,
    /// `--once`: start this program instead (an update, a patch, a settings tool); the profile on disk is not changed.
    once: Option<&'a str>,
    /// What the program is started with this time.
    args: Option<&'a [String]>,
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

/// `zts run --once`: `program` is what this run starts, one in the box (a whole path, as `zts programs` prints it) or one
/// of the added files. It is checked as one that is chosen for good.
fn start_once(store: &Store, backend: &dyn SandboxBackend, profile: &mut zts_core::profile::Profile, program: &str) -> Result<()> {
    let app = profile.app.name.clone();
    let program = &whole_path(store, backend, &app, program)?;
    if zts_core::programs::is_in_the_box(program) {
        backend.check_program(store, profile, program)?;
        profile.app.start_program(Some(program.to_string()));
    } else {
        store.added_program(&app, program)?.put_into(profile);
    }
    profile.app.beside = None;
    profile.validate()
}

/// The program of the app that `typed` names, by its whole path or only the end of it.
fn whole_path(store: &Store, backend: &dyn SandboxBackend, app: &str, typed: &str) -> Result<String> {
    if zts_core::programs::is_in_the_box(typed) {
        return Ok(typed.to_string());
    }
    let mut all = store.added_programs(app)?;
    all.extend(store.added_registry_files(app)?);
    all.extend(backend.installed_programs(store, &store.load_profile(app)?).unwrap_or_default());
    Ok(zts_core::programs::by_name(&all, typed)?.unwrap_or_else(|| typed.to_string()))
}

fn start_with(profile: &mut zts_core::profile::Profile, args: &[String]) -> Result<()> {
    profile.app.set_started_args(args.to_vec());
    profile.validate()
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

/// What is known about why the app ended with an error, for the terminal.
fn why_line(report: &RunReport, silent: bool) -> Option<String> {
    let why = report.why_it_ended().filter(|_| !silent && !report.policy_stop)?;
    Some(format!("zts: the app ended with an error: {why}"))
}

/// `zts run` for one title. The title's use lock is taken BEFORE its profile is read and kept until the run ends: the
/// preflight, the plan and the launch all describe one title, which a concurrent `zts remove` (and a new `zts add` of the
/// same name after it) cannot swap in between. A dry run changes nothing and takes no lock.
fn run_title(store: &Store, backend: &dyn SandboxBackend, app: &str, opts: RunOptions<'_>, report: &mut RunReport) -> Result<u8> {
    let RunOptions { dry_run, json, silent, once, args } = opts;
    let _use = if dry_run { None } else { Some(store.lock_use(app)?) };
    let mut profile = store.load_profile(app)?;
    apply_run_override(&mut profile, silent)?;
    if let Some(program) = once {
        start_once(store, backend, &mut profile, program)?;
    }
    if let Some(args) = args {
        start_with(&mut profile, args)?;
    }
    let silent = profile.policy.silent;

    let checked = preflight(store, app, if dry_run { Depth::Changed } else { Depth::ChangedAndRemember })?;
    let blocking = checked.blocking();
    if !blocking.is_empty() {
        print_preflight(&checked);
        return Err(ZtsError::Preflight(blocking));
    }
    if let Some(pe) = &checked.pe {
        for w in pe.findings.iter().filter(|f| f.severity == Severity::Warning) {
            zts_core::say_err!("zts: preflight warning: {}: {}", w.code, w.message);
        }
    }

    let req = LaunchRequest { profile: &profile, store, instance_id: new_instance_id(&profile.app.name) };
    let plan = backend.plan(&req)?;
    if dry_run {
        if json {
            zts_core::say!("{}", serde_json::to_string_pretty(&plan).expect("serializes"));
        } else {
            print_plan(&plan);
            zts_core::say!("(dry run: nothing was started)");
        }
        return Ok(0);
    }
    let alerts = store.open_alert_log()?;
    if let Some(line) = start_line(&profile.app.name, &req.instance_id, silent) {
        zts_core::say_err!("{line}");
    }
    let out = backend.run(&req, plan, &alerts)?;
    if json {
        zts_core::say!("{}", serde_json::to_string_pretty(&out).expect("serializes"));
    }
    zts_core::say_err!("{}", end_line(&out, &req.instance_id, silent));
    let code = run_exit_code(&out);
    *report = RunReport { error: None, exit_code: out.exit_code, signal: out.signal, policy_stop: out.strongest_action == Some(Action::Kill), ran_ms: Some(out.ran_ms), clue: out.clue, hint: out.hint, videos: out.videos, internet: out.tally.internet, autostart: out.tally.autostart };
    if out.ran_ms < SOON_MS && !report.policy_stop {
        let drivers = store.added_drivers(app).unwrap_or_default();
        let outside = zts_core::needs::driver_note(&drivers).or_else(|| zts_core::needs::outside(files_of(store, backend, &profile).iter().map(String::as_str)));
        report.hint = match (report.hint.take(), outside) {
            (Some(pc), Some(outside)) => Some(format!("{pc}. {}", zts_core::report::sentence(&outside))),
            (pc, outside) => pc.or(outside),
        };
    }
    if let Some(missed) = report.what_it_missed().filter(|_| !silent) {
        zts_core::say_err!("zts: note: {missed}");
    }
    if let Some(line) = why_line(report, silent) {
        zts_core::say_err!("{line}");
    }
    Ok(code)
}

/// An app that ends sooner than this may never have started as it should.
const SOON_MS: u64 = 60_000;

/// The names of the files that were added, and of the programs that were installed in the box.
fn files_of(store: &Store, backend: &dyn SandboxBackend, profile: &zts_core::profile::Profile) -> Vec<String> {
    let mut all: Vec<String> = store.load_manifest(&profile.app.name).ok().flatten().map(|m| m.files.into_keys().collect()).unwrap_or_default();
    all.extend(backend.installed_programs(store, profile).unwrap_or_default());
    all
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
    let f = Flags::parse(args, &["--use", "--use-file", "--args", "--beside"], &["--json", "--use-added"])?;
    let app = &f.exactly(1, "zts programs <app> [--json | --use <path> | --use-file <path> | --use-added] [--args <options>] [--beside <program>]")?[0];
    let args = f.get("--args").map(zts_core::programs::words).transpose()?;
    // (Which of the two lists a program is from is in its path.)
    let (typed, added) = match (f.get("--use"), f.get("--use-file"), f.has("--use-added")) {
        (typed @ Some(_), None, false) | (None, typed, false) => (typed, false),
        (None, None, true) => (None, true),
        _ => return Err(ZtsError::Usage("--use, --use-file and --use-added exclude each other".into())),
    };
    let beside = f.get("--beside");
    let store = open_store_for(typed.is_none() && !added && args.is_none() && beside.is_none())?;
    let backend = status_backend()?;
    let typed = typed.map(|typed| whole_path(&store, &*backend, app, typed)).transpose()?;
    let choice = match typed.as_deref() {
        Some(program) if zts_core::programs::is_in_the_box(program) => Some(Start::InBox(program)),
        Some(file) => Some(Start::OfTheAdded(file)),
        None => added.then_some(Start::Added),
    };
    let mut changed = choice.map(|program| choose_program(&store, &*backend, app, program)).transpose()?;
    if let Some(args) = args {
        changed = Some(store.change_profile(app, |p| p.app.set_started_args(args))?);
    }
    if let Some(typed) = beside {
        changed = Some(choose_beside(&store, &*backend, app, typed)?);
    }
    if let Some(profile) = changed {
        zts_core::say!("{app} now starts {}", start_command(&profile.app));
        return Ok(0);
    }
    let answer = programs_json(&store, &*backend, app)?;
    if f.has("--json") {
        zts_core::say!("{answer}");
        return Ok(0);
    }
    let chosen = answer["chosen"].as_str();
    zts_core::say!("{} {} (the added file)", if chosen.is_none() { "*" } else { " " }, answer["added"].as_str().unwrap_or_default());
    for p in answer["programs"].as_array().into_iter().flatten().filter_map(|p| p.as_str()) {
        zts_core::say!("{} {p}", if chosen == Some(p) { "*" } else { " " });
    }
    zts_core::say!("(* = what `zts run {app}` starts; change it with `zts programs {app} --use <path>`)");
    if let Some(beside) = answer["beside"].as_str() {
        zts_core::say!("(started with it: {beside}; `zts programs {app} --beside \"\"` leaves it out again)");
    }
    let others: Vec<_> = answer["files"].as_array().into_iter().flatten().filter_map(|p| p.as_str()).filter(|p| Some(*p) != answer["added"].as_str()).collect();
    if !others.is_empty() {
        zts_core::say!("\nother programs in the added files (`zts programs {app} --use-file <path>`):");
        others.iter().for_each(|p| zts_core::say!("  {p}"));
    }
    let registry: Vec<_> = answer["registry"].as_array().into_iter().flatten().filter_map(|p| p.as_str()).collect();
    if !registry.is_empty() {
        zts_core::say!("\nregistry entries that came with it (`zts run {app} --once <path>` brings them into its sandbox):");
        registry.iter().for_each(|p| zts_core::say!("  {p}"));
    }
    Ok(0)
}

/// What a run starts, and with what.
fn start_command(app: &zts_core::profile::AppSection) -> String {
    let started = format!("{} {}", app.started(), zts_core::programs::as_typed(app.started_args()));
    let beside = app.beside.as_ref().map(|beside| format!(", and {beside} beside it")).unwrap_or_default();
    format!("{}{beside}", started.trim_end())
}

/// What `zts run` starts.
#[derive(Clone, Copy)]
enum Start<'a> {
    /// A program that an installer put in the box.
    InBox(&'a str),
    /// Another program of the added files.
    OfTheAdded(&'a str),
    /// The added file as it is set already.
    Added,
}

/// What `zts programs --json` prints: the added file, the chosen program if any, what is in the box to choose from, and
/// the programs among the added files (each list with the likeliest game first).
fn programs_json(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<serde_json::Value> {
    let profile = store.load_profile(app)?;
    let programs = zts_core::programs::best_first(backend.installed_programs(store, &profile)?, app);
    Ok(serde_json::json!({ "added": profile.app.executable, "chosen": profile.app.program, "args": profile.app.started_args(), "options": zts_core::programs::as_typed(profile.app.started_args()), "programs": programs, "files": store.added_programs(app)?, "extras": store.added_extras(app)?, "registry": store.added_registry_files(app)?, "beside": profile.app.beside }))
}

/// Makes the program that `typed` names one that is started with the app each time (empty: none is).
fn choose_beside(store: &Store, backend: &dyn SandboxBackend, app: &str, typed: &str) -> Result<zts_core::profile::Profile> {
    let beside = match typed {
        "" => None,
        typed => {
            let program = whole_path(store, backend, app, typed)?;
            if zts_core::programs::is_in_the_box(&program) {
                backend.check_program(store, &store.load_profile(app)?, &program)?;
                Some(program)
            } else {
                Some(store.added_program(app, &program)?.path().to_string())
            }
        }
    };
    store.change_profile(app, |p| p.app.beside = beside)
}

fn choose_program(store: &Store, backend: &dyn SandboxBackend, app: &str, start: Start<'_>) -> Result<zts_core::profile::Profile> {
    match start {
        Start::InBox(program) => {
            backend.check_program(store, &store.load_profile(app)?, program)?;
            store.set_program(app, Some(program))
        }
        Start::OfTheAdded(file) => store.set_added_program(app, file),
        Start::Added => store.set_program(app, None),
    }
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
        let backend = backend.as_ref().and_then(|b| b.as_ref().ok()).map(|b| &**b);
        let instances: Vec<_> = records.iter().map(|record| instance_json(record, backend)).collect();
        zts_core::say!("{}", serde_json::json!({ "apps": apps, "instances": instances }));
        return Ok(0);
    }
    zts_core::say!("apps:");
    if apps.is_empty() {
        zts_core::say!("  (none; add one with `zts add`)");
    }
    for a in &apps {
        match store.load_profile(a) {
            Ok(p) => zts_core::say!(
                "  {:<24} {:<8} {} (mods: {}, display: {:?}, audio: {:?}, gpu: {:?}{})",
                a, format!("{:?}", p.app.kind).to_lowercase(), p.app.started(), p.mods.len(), p.display.mode, p.audio.mode, p.gpu.mode,
                if p.policy.silent { ", silent" } else { "" }
            ),
            Err(e) => zts_core::say!("  {a:<24} INVALID PROFILE: {e}"),
        }
    }
    let inst = store.list_instances()?;
    zts_core::say!("running instances:");
    if inst.is_empty() {
        zts_core::say!("  (none)");
    }
    let b = if inst.is_empty() { None } else { Some(status_backend()) };
    for i in &inst {
        let b = b.as_ref().expect("set when there are instances").as_ref().map(|b| &**b);
        zts_core::say!("  {}", instance_line(i, b));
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
        "entry": profile.as_ref().map(|p| p.app.executable.as_str()),
        "program": profile.as_ref().and_then(|p| p.app.program.as_deref()),
        "spare": store.spare(name).unwrap_or(0),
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

/// One instance of `zts list --json`. `None`: there is no backend that could look.
fn instance_json(i: &InstanceRecord, b: Option<&dyn SandboxBackend>) -> serde_json::Value {
    let state = b.map_or("unknown", |b| instance_kind(b.supervisor_state(i), &b.control_state(i)));
    serde_json::json!({ "id": i.id, "app": i.app, "state": state, "programs": b.map(|b| b.running_programs(i)).unwrap_or_default() })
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
    let programs = b.map(|b| b.running_programs(i)).unwrap_or_default();
    let programs = if programs.is_empty() { String::new() } else { format!(" programs={}", programs.join(", ")) };
    format!("{:<36} app={} supervisor={} {alive} state={state}{programs}", i.id, i.app, i.supervisor_pid)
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
        zts_core::say!("no alert log yet ({} does not exist)", store.alert_log_path().display());
        return Ok(0);
    };
    if f.has("--verify") {
        let problems = log.verify_chain()?;
        if problems.is_empty() {
            zts_core::say!("alert log {} : hash chain intact", log.path().display());
            return Ok(0);
        }
        for p in &problems {
            zts_core::say!("  [TAMPER] {p}");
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
            zts_core::say!("{}", serde_json::to_string(&r).expect("serializes"));
            continue;
        }
        let b = &r.body;
        zts_core::say!(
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
        zts_core::say!("        {} {detail}", b.sandbox_id);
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
            zts_core::say!("resumed {} ({})", inst.id, b.resumed_note());
        }
        Control::Kill => {
            end_run(&store, &*b, &inst)?;
            zts_core::say!("killed {} ({})", inst.id, b.killed_note());
        }
    }
    Ok(0)
}

/// End the run `inst`, and drop its record if nobody else does.
fn end_run(store: &Store, b: &dyn SandboxBackend, inst: &InstanceRecord) -> Result<()> {
    b.kill(inst)?;
    if removes_record_after_kill(b, inst) {
        store.remove_instance(&inst.id);
    } else {
        wait_for_run(store, b, inst);
    }
    Ok(())
}

/// Until the zts of a run that was ended has cleared up after it, its title counts as running: whoever goes on to remove
/// it or to add another would be refused. Not for long: that zts may have a question of its own open.
fn wait_for_run(store: &Store, b: &dyn SandboxBackend, inst: &InstanceRecord) {
    const CLEARS_UP_WITHIN: Duration = Duration::from_secs(10);
    // The record goes shortly before the process. (One that ended can also be there until its parent looks.)
    const ENDS_AFTER_RECORD: Duration = Duration::from_millis(500);
    let mut until = Instant::now() + CLEARS_UP_WITHIN;
    let mut recorded = true;
    while Instant::now() < until && b.supervisor_state(inst) == SupervisorState::Alive {
        if recorded && store.list_instances().is_ok_and(|all| all.iter().all(|i| i.id != inst.id)) {
            recorded = false;
            until = until.min(Instant::now() + ENDS_AFTER_RECORD);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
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
    zts_core::say!("removed {}", p[0]);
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
/// `delete_box`: also what the title wrote outside the store (its Sandboxie box folder). The title's id is the only key
/// to it, so it goes while the title still has one: a remove that stops halfway is run again and finds it again. A folder
/// that cannot be deleted does not keep the title in the library; it is named for the user to delete.
fn remove_title(store: &Store, app: &str, backend: &dyn SandboxBackend, delete_box: bool) -> Result<()> {
    // The run of a zts that is gone is watched by nobody; what may be left of it ends with the app.
    for left in store.list_instances()?.iter().filter(|i| i.app == app) {
        if backend.supervisor_state(left) == SupervisorState::Gone {
            end_run(store, backend, left)?;
        }
    }
    let written = match backend.title_box(store, app) {
        Ok(b) => b,
        // No title of that name, or one that an earlier remove stopped just short of finishing: its box went before its id.
        Err(ZtsError::NotFound(_)) => None,
        // The box would be forgotten with the title.
        Err(e) if delete_box => return Err(e),
        Err(_) => None,
    };
    let left = std::cell::RefCell::new(None);
    store.remove_app_with(app, &|| {
        backend.release_title(store, app)?;
        if let Some(b) = written.as_ref().filter(|_| delete_box) {
            *left.borrow_mut() = (b.delete)().err();
        }
        Ok(())
    })?;
    match (written, left.into_inner()) {
        (Some(b), Some(e)) => Err(ZtsError::Sandbox(format!("{app} was removed, but its box folder could not all be deleted ({e}); delete {} by hand", b.path))),
        (Some(b), None) if !delete_box => {
            zts_core::say!("its box folder (saves, installed programs) was left in place: {}", b.path);
            Ok(())
        }
        _ => Ok(()),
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
        (tc.check(&[tools::BWRAP]), tc.check(&[tools::WINE, tools::WINESERVER, tools::CC, tools::MINGW]))
    };
    #[cfg(not(target_os = "linux"))]
    let (required, optional): (Vec<tools::ToolStatus>, Vec<tools::ToolStatus>) = (Vec::new(), Vec::new());
    if !required.is_empty() || !optional.is_empty() {
        zts_core::say!("tools (required):");
        zts_core::policy::say_stdout(&tools::render(&required));
        zts_core::say!("tools ({}):", if all { "required by --all" } else { "optional: only needed for some profiles / the lab" });
        zts_core::policy::say_stdout(&tools::render(&optional));
    }

    // An add that was cut off is no fault of the setup, and the launcher asks here before it lets anything start.
    let there = open_store_for(true).map(|store| {
        store.tidy();
        dxvk::there(&store.dxvk_dir())
    });
    let mut failed = required.iter().any(|t| !t.found()) || (all && optional.iter().any(|t| !t.found()));
    zts_core::say!("platform:");
    match backend() {
        Ok(b) => {
            for d in b.probe() {
                let tag = if d.ok { "ok" } else if d.required { "FAIL" } else { "warn" };
                zts_core::say!("  [{tag:<4}] {:<44} {}", d.check, d.detail);
                failed |= !d.ok && d.required;
            }
        }
        Err(e) => {
            zts_core::say!("  [FAIL] backend: {e}");
            failed = true;
        }
    }
    if cfg!(target_os = "linux") {
        let (tag, says) = match there.unwrap_or_default() {
            (true, true) => ("ok", "DXVK and VKD3D-Proton"),
            (true, false) => ("warn", "DXVK; VKD3D-Proton (DirectX 12) is missing: `zts dxvk` says how to get it"),
            (false, _) => ("warn", "Wine's own, which is slow: `zts dxvk` says how to get DXVK"),
        };
        zts_core::say!("  [{tag:<4}] {:<44} {says}", "DirectX of Windows games");
    }
    if failed {
        zts_core::say!("doctor: NOT READY (exit {EX_UNAVAILABLE})");
        Ok(EX_UNAVAILABLE as u8)
    } else {
        zts_core::say!("doctor: ready");
        Ok(0)
    }
}

/// The AppArmor profile for this copy of zts; `zts doctor` says when it is needed and where it goes.
#[cfg(target_os = "linux")]
fn cmd_apparmor(args: &[String]) -> Result<u8> {
    Flags::parse(args, &[], &[])?.exactly(0, "zts apparmor")?;
    let me = std::env::current_exe().map_err(|e| ZtsError::io("finding this program", e))?;
    zts_core::policy::say_stdout(&zts_linux::allowed::apparmor_profile(&me).map_err(ZtsError::Unsupported)?);
    Ok(0)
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
        zts_core::backend::LaunchOutcome { exit_code: code, signal, strongest_action: strongest, alerts: 0, tally: Default::default(), ran_ms: 0, clue: None, hint: None, videos: None }
    }

    /// It would be copied and could never start there.
    #[test]
    fn windows_refuses_a_program_for_dos_before_it_is_copied() {
        let dir = std::env::temp_dir().join(format!("zts-old-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/GAME.COM"), [0xb4, 0x4c, 0xcd, 0x21]).unwrap();
        std::fs::write(dir.join("game.exe"), "MZ").unwrap();
        for (src, exe) in [(dir.clone(), Some("bin/GAME.COM")), (dir.clone(), Some(r"bin\GAME.COM")), (dir.join("bin/GAME.COM"), None)] {
            let why = not_too_old(&src, exe).unwrap_err().to_string();
            assert!(why.contains("GAME.COM") && why.contains("DOSBox"), "{why}");
        }
        std::fs::write(dir.join("bin/GO.BAT"), "GAME").unwrap();
        assert!(not_too_old(&dir, Some("bin/GO.BAT")).unwrap_err().to_string().contains("GO.BAT"), "Windows would run the script, and nothing in it");
        assert!(not_too_old(&dir, Some("game.exe")).is_ok(), "what else is wrong with it, the check says");
        assert!(not_too_old(&dir, Some("gone.exe")).is_ok() && not_too_old(&dir.join("game.exe"), None).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_linux_cannot_start_is_refused_before_it_is_copied() {
        let dir = std::env::temp_dir().join(format!("zts-cli-starts-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("readme.txt"), "hello").unwrap();
        std::fs::write(dir.join("start.sh"), "#!/bin/sh\n").unwrap();
        let e = starts_here(&dir.join("readme.txt"), None, AppKind::Linux).unwrap_err().to_string();
        assert!(e.contains("readme.txt is not a program that Linux can start. Choose start.sh, which lies next to it"), "{e}");
        assert!(starts_here(&dir, Some("./readme.txt"), AppKind::Linux).is_err());
        assert!(starts_here(&dir, Some("start.sh"), AppKind::Linux).is_ok());
        // Not this check's business: a Windows program, a file that is not there, a folder without a program named.
        assert!(starts_here(&dir.join("readme.txt"), None, AppKind::Windows).is_ok());
        assert!(starts_here(&dir, Some("gone"), AppKind::Linux).is_ok());
        assert!(starts_here(&dir, None, AppKind::Linux).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn windows_starts_no_linux_program() {
        let e = no_linux_program(Path::new("Game.bin"), "Game.bin", AppKind::Linux).unwrap_err().to_string();
        assert!(e.contains("Game.bin is not a program that Windows can start") && e.contains(".exe"), "{e}");
        assert!(no_linux_program(Path::new("game.exe"), "game.exe", AppKind::Windows).is_ok());
    }

    #[test]
    fn what_is_no_app_is_answered_with_what_to_do_instead() {
        for windows in [false, true] {
            for (name, says) in [("Game.torrent", "torrent"), ("Game.zip.crdownload", "not finished"), ("Game.rar.!qB", "not finished"), ("Game.nrg", "disc"), ("game.apk", "package"), ("Game.lnk", "shortcut")] {
                let e = is_no_app(Path::new("/dl").join(name).as_path(), windows).unwrap_err().to_string();
                assert!(e.contains(name) && e.contains(says), "{e}");
            }
            for name in ["game", "game.exe", "game.x86_64", "setup.sh", "game.jar"] {
                assert!(is_no_app(Path::new("/dl").join(name).as_path(), windows).is_ok(), "{name}");
            }
        }
        // Linux has a better answer: it reads which program the shortcut starts.
        assert!(is_no_app(Path::new("/dl/game.desktop"), false).is_ok());
    }

    #[test]
    fn the_help_for_one_command_is_what_the_whole_help_says_about_it() {
        let put = help_on("put").unwrap();
        assert!(put.starts_with("  zts put <app> <file, folder or archive>..."), "{put}");
        assert!(put.contains("[--into <folder>]") && put.contains("zts put <app> --undo"), "{put}");
        assert!(!put.contains("zts saves <app> [--json]") && !put.contains("EXIT CODES"), "{put}");
        assert!(!help_on("add").unwrap().contains("add-mod"));
        let last = help_on("doctor").unwrap();
        assert!(last.trim_end().ends_with("[--all]"), "{last}");
        assert!(help_on("nonsense").is_none() && help_on("").is_none() && help_on("SILENT").is_none());
    }

    #[test]
    fn a_command_is_asked_for_its_help() {
        let asked = |args: &[&str]| asks_for_help(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        for args in [&["add", "--help"] as &[&str], &["put", "-h"], &["put", "game", "--help"], &["help", "put"]] {
            assert_eq!(asked(args).as_deref(), Some(if args.contains(&"add") { "add" } else { "put" }), "{args:?}");
        }
        // Not zts's: what the program itself is given, and the value of an option.
        for args in [&["run", "game", "--", "--help"] as &[&str], &["programs", "game", "--args", "--help"], &["put", "game", "x.zip"], &["help"], &[]] {
            assert_eq!(asked(args), None, "{args:?}");
        }
    }

    #[test]
    fn a_mistake_is_answered_with_the_help_for_that_command_alone() {
        let e = dispatch(&["put".into(), "game".into(), "--nonsense".into()]).unwrap_err().to_string();
        let said = to_the_point(&e, "put");
        assert!(said.contains("unknown option --nonsense") && said.contains("zts put <app> --undo"), "{said}");
        assert!(!said.contains("zts settings") && said.contains("`zts help`"), "{said}");
        let e = dispatch(&["pit".into()]).unwrap_err().to_string();
        let said = to_the_point(&e, "pit");
        assert!(said.contains("\"pit\"") && said.contains("`zts help`") && said.lines().count() < 4, "{said}");
        // An error that never showed the help is left as it is.
        assert_eq!(to_the_point("no app \"game\"", "put"), "no app \"game\"");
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
    pub struct Fake {
        reaps: bool,
        running: Vec<String>,
        kill_fails: bool,
        refuse_release: bool,
        released: std::cell::RefCell<Vec<String>>,
        /// What an installer put in the box.
        programs: Vec<String>,
        title_box: FakeBox,
        /// The folder that is drive C of the box.
        pub drive_c: PathBuf,
    }

    /// The box folder of the fake backend's title: there is none, its place cannot be told, or it is there and its
    /// deletion works or fails.
    #[derive(Default)]
    enum FakeBox {
        #[default]
        No,
        Unknown,
        Deletes,
        Stuck,
    }

    impl SandboxBackend for Fake {
        fn title_box(&self, store: &Store, app: &str) -> Result<Option<zts_core::backend::TitleBox<'_>>> {
            let there = store.list_apps()?.iter().any(|a| a == app);
            assert!(there, "asked while the title is complete");
            let delete: Box<dyn Fn() -> Result<()> + '_> = match self.title_box {
                FakeBox::No => return Ok(None),
                FakeBox::Unknown => return Err(ZtsError::Sandbox("the box cannot be found".into())),
                FakeBox::Stuck => Box::new(|| Err(ZtsError::Sandbox("a file is in use".into()))),
                FakeBox::Deletes => {
                    let profile = store.profile_path(app)?;
                    let log = &self.released;
                    Box::new(move || {
                        log.borrow_mut().push(format!("box deleted, title {}", if profile.exists() { "still there" } else { "gone" }));
                        Ok(())
                    })
                }
            };
            Ok(Some(zts_core::backend::TitleBox { path: "C:\\Sandbox\\x".into(), delete }))
        }
        fn installed_programs(&self, _: &Store, _: &zts_core::profile::Profile) -> Result<Vec<String>> {
            Ok(self.programs.clone())
        }
        fn check_program(&self, _: &Store, _: &zts_core::profile::Profile, program: &str) -> Result<()> {
            if self.programs.iter().any(|p| p == program) { Ok(()) } else { Err(ZtsError::Usage(format!("{program} is not in this app's box"))) }
        }
        fn start_folder(&self, _: &Store, _: &zts_core::profile::Profile) -> Result<String> {
            Ok("C:\\Games\\G\\bin".into())
        }
        fn save_folders(&self, _: &Store, _: &zts_core::profile::Profile) -> Result<Vec<(zts_core::saves::Spot, String)>> {
            Ok(vec![(zts_core::saves::Spot::Home, "C:\\users\\me".into())])
        }
        fn place_of(&self, _: &Store, profile: &zts_core::profile::Profile, folder: &str) -> Result<zts_core::put::Place> {
            zts_core::profile::validate_windows_path(folder).map_err(ZtsError::Usage)?;
            let folder = folder[3..].split('\\').filter(|f| !f.is_empty()).map(String::from).collect();
            // (A drive C of the title's own, if there is one.)
            let root = Some(self.drive_c.join(&profile.app.name)).filter(|own| own.is_dir()).unwrap_or(self.drive_c.clone());
            Ok(zts_core::put::Place { named: "C:".into(), folder, floor: 1, under: None, kind: AppKind::Windows, kept: root.with_extension("kept"), root })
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
            if self.kill_fails { Err(ZtsError::Sandbox("it does not end".into())) } else { Ok(()) }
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
        fn running_programs(&self, _: &InstanceRecord) -> Vec<String> {
            self.running.clone()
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
    fn the_list_names_the_programs_that_run() {
        let runs = Fake { running: vec!["game.exe".into(), "svhelper.exe".into()], ..Fake::default() };
        assert!(instance_line(&rec(Some(7)), Ok(&runs)).ends_with("programs=game.exe, svhelper.exe"));
        assert!(!instance_line(&rec(Some(7)), Ok(&Fake::default())).contains("programs="));
        let json = instance_json(&rec(Some(7)), Some(&runs));
        assert_eq!((&json["id"], &json["app"], &json["programs"]), (&"game-1234".into(), &"game".into(), &serde_json::json!(["game.exe", "svhelper.exe"])));
        assert_eq!(instance_json(&rec(Some(7)), None)["state"], "unknown");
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

    /// `zts kill` and then `zts remove` or `zts add`: the run that was ended still clears up for a second, and the title was
    /// refused as a running one.
    #[test]
    fn a_kill_returns_when_the_run_has_cleared_up() {
        let root = std::env::temp_dir().join(format!("zts-cli-kill-{}", zts_core::canary::random_token()));
        let store = Store::under(&root);
        let (running, stale) = (rec(Some(7)), rec(Some(8)));
        store.write_instance(&running).unwrap();
        let from = Instant::now();
        let took = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                store.remove_instance(&running.id);
            });
            end_run(&store, &Fake::default(), &running).unwrap();
            from.elapsed()
        });
        assert!((Duration::from_millis(300)..Duration::from_secs(3)).contains(&took), "{took:?}");
        assert!(store.list_instances().unwrap().is_empty());

        store.write_instance(&stale).unwrap();
        end_run(&store, &Fake::default(), &stale).unwrap();
        assert!(store.list_instances().unwrap().is_empty(), "nobody clears up after a run whose zts is gone");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A backend that, while `plan` and `run` execute, tries to remove the title being launched.
    struct Spy {
        store_root: std::path::PathBuf,
        removes: std::cell::RefCell<Vec<(&'static str, bool)>>,
        /// `profile.policy.silent` as `run` saw it.
        silent_seen: std::cell::RefCell<Vec<bool>>,
        tally: zts_core::policy::Tally,
        ran_ms: u64,
    }

    impl Spy {
        fn new(store_root: std::path::PathBuf) -> Spy {
            Spy { store_root, removes: Default::default(), silent_seen: Default::default(), tally: Default::default(), ran_ms: 4321 }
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
            Ok(zts_core::backend::LaunchOutcome { exit_code: Some(0), signal: None, strongest_action: None, alerts: 0, tally: self.tally, ran_ms: self.ran_ms, clue: Some("libfoo.so is missing".into()), hint: None, videos: None })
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

        let code = run_title(&store, &spy, "demo", opts, &mut RunReport::default()).unwrap();
        assert_eq!(code, 0);
        assert_eq!(*spy.removes.borrow(), [("plan", true), ("run", true)], "a remove during the launch was refused, both times");
        assert_eq!(store.list_apps().unwrap(), vec!["demo"]);

        // The lock is released when the launch ends: the title can be removed now.
        store.remove_app("demo").expect("the use lock is gone after the run");

        // A dry run takes no lock (it changes nothing, so a remove may go through meanwhile).
        store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();
        spy.removes.borrow_mut().clear();
        run_title(&store, &spy, "demo", RunOptions { dry_run: true, ..opts }, &mut RunReport::default()).unwrap();
        assert_eq!(*spy.removes.borrow(), [("plan", false)], "the dry run's remove went through");
        assert!(store.list_apps().unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The launcher has no terminal: what became of a run, and why a refused one was refused, is in the report file.
    #[test]
    fn a_report_says_what_became_of_a_run() {
        let (root, store) = silent_store("report");
        store.add_app("demo", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        let spy = Spy::new(root.join("zts"));
        let file = root.join("run.json");
        let go = |app: &str| reported(Some(&file), |report| run_title(&store, &spy, app, RunOptions::default(), report));

        assert_eq!(go("demo").unwrap(), 0);
        let ended = RunReport { exit_code: Some(0), ran_ms: Some(4321), clue: Some("libfoo.so is missing".into()), ..RunReport::default() };
        assert_eq!(RunReport::load(&file), Some(ended));

        let error = go("nobody").unwrap_err().to_string();
        assert_eq!(RunReport::load(&file), Some(RunReport { error: Some(error), ..RunReport::default() }), "it replaces the last run's");

        // A file that cannot be written does not fail the run, and a run without the option writes none.
        assert_eq!(reported(Some(&root.join("no/such/folder.json")), |r| run_title(&store, &spy, "demo", RunOptions::default(), r)).unwrap(), 0);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(reported(None, |r| run_title(&store, &spy, "demo", RunOptions::default(), r)).unwrap(), 0);
        assert!(!file.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_report_says_what_the_app_tried() {
        let (root, store) = silent_store("tried");
        store.add_app("demo", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        let mut report = RunReport::default();
        let tally = zts_core::policy::Tally { internet: 57, autostart: 1, ..Default::default() };
        run_title(&store, &Spy { tally, ..Spy::new(root.join("zts")) }, "demo", RunOptions::default(), &mut report).unwrap();
        assert_eq!((report.internet, report.autostart), (57, 1));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A copy for Steam closes at once in a sandbox, and nothing on the screen says why.
    #[test]
    fn an_app_that_ends_at_once_is_told_what_the_sandbox_cannot_give_it() {
        let (root, store) = silent_store("outside");
        std::fs::write(root.join("src/steam_api64.dll"), b"MZ").unwrap();
        store.add_app("demo", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        let hint = |ran_ms: u64| {
            let mut report = RunReport::default();
            run_title(&store, &Spy { ran_ms, ..Spy::new(root.join("zts")) }, "demo", RunOptions::default(), &mut report).unwrap();
            report.hint
        };
        assert!(hint(900).is_some_and(|h| h.contains("Steam")));
        assert_eq!(hint(SOON_MS), None, "it ran: whatever ended it was something else");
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
        run_title(&store, &spy, "demo", RunOptions::default(), &mut RunReport::default()).unwrap();
        run_title(&store, &spy, "demo", RunOptions { silent: true, ..RunOptions::default() }, &mut RunReport::default()).unwrap();
        assert_eq!(*spy.silent_seen.borrow(), [false, true], "`--silent` is a per-run override");
        assert!(!store.load_profile("demo").unwrap().policy.silent, "the profile on disk was not touched");

        // A title stored as silent is silent without the flag.
        store.add_app_opts("quiet", &root.join("src"), Some("game.sh"), AppKind::Linux, true).unwrap();
        spy.silent_seen.borrow_mut().clear();
        run_title(&store, &spy, "quiet", RunOptions::default(), &mut RunReport::default()).unwrap();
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
        let clean = LaunchOutcome { exit_code: Some(0), signal: None, strongest_action: Some(Action::Log), alerts: 5, tally: Tally { critical: 0, blocked: 3, other: 0, ..Tally::default() }, ran_ms: 0, clue: None, hint: None, videos: None };
        assert_eq!(start_line("demo", "demo-1", true), None);
        assert_eq!(start_line("demo", "demo-1", false).as_deref(), Some("zts: starting demo as demo-1 (offline, monitored)"));
        assert_eq!(end_line(&clean, "demo-1", true), "zts: session clean (0 critical alerts, 3 blocked attempt(s) logged)");
        // Not silent: the old line, unchanged.
        assert_eq!(end_line(&clean, "demo-1", false), "zts: demo-1 ended: exit=Some(0) signal=None, 5 alert(s), strongest action: log");
        // A killed silent session is never called clean, and still says what ended it.
        let killed = LaunchOutcome { exit_code: None, signal: Some(9), strongest_action: Some(Action::Kill), alerts: 2, tally: Tally { critical: 1, blocked: 0, other: 0, ..Tally::default() }, ran_ms: 0, clue: None, hint: None, videos: None };
        let line = end_line(&killed, "demo-1", true);
        assert!(!line.contains("clean") && line.contains("1 critical alert") && line.contains("zts alerts"), "{line}");
    }

    #[test]
    fn the_terminal_hears_why_an_app_ended() {
        let missing = RunReport { exit_code: Some(53), clue: Some("a.dll is missing".into()), ..RunReport::default() };
        assert_eq!(why_line(&missing, false).as_deref(), Some("zts: the app ended with an error: a.dll is missing"));
        assert_eq!(why_line(&missing, true), None, "a silent run has its one line");
        assert_eq!(why_line(&RunReport { policy_stop: true, ..missing }, false), None, "zts ended it, and said so");
        assert_eq!(why_line(&RunReport { exit_code: Some(0), hint: Some("x".into()), ..RunReport::default() }, false), None);
    }

    #[test]
    fn progress_is_told_once_per_percent_and_step() {
        let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let to = said.clone();
        let tell = every_so_often(move |line| to.lock().unwrap().push(line.to_string()));
        for (step, done) in [(Step::Copying, 1), (Step::Copying, 2), (Step::Copying, 500), (Step::Copying, 1000), (Step::Checking, 400), (Step::Checking, 390), (Step::Checking, 1000)] {
            tell(step, done, 1000);
        }
        tell(Step::Copying, 0, 0);
        assert_eq!(*said.lock().unwrap(), ["copying 0", "copying 50", "copying 100", "checking 40", "checking 100", "copying 0"]);
    }

    #[test]
    fn a_program_from_the_box_is_listed_chosen_and_taken_back() {
        let root = std::env::temp_dir().join(format!("zts-cli-programs-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("setup.exe"), b"MZ").unwrap();
        std::fs::write(src.join("portable.exe"), b"MZ2").unwrap();
        std::fs::write(src.join("setup-1.bin"), b"packed").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("setup.exe"), AppKind::Windows).unwrap();
        let game = "C:\\Games\\G\\game.exe";
        let b = Fake { programs: vec![game.into()], ..Fake::default() };
        assert_eq!(programs_json(&store, &b, "demo").unwrap(), serde_json::json!({ "added": "setup.exe", "chosen": null, "args": [], "options": "", "programs": [game], "files": ["portable.exe", "setup.exe"], "extras": [], "registry": [], "beside": null }));
        assert_eq!(app_json(&store, "demo")["program"], serde_json::Value::Null);
        assert_eq!(app_json(&store, "demo")["spare"], serde_json::json!(0));

        let e = choose_program(&store, &b, "demo", Start::InBox("C:\\Games\\G\\other.exe")).unwrap_err().to_string();
        assert!(e.contains("is not in this app's box"), "{e}");
        assert_eq!(store.load_profile("demo").unwrap().app.program, None, "a refused choice is not stored");

        choose_program(&store, &b, "demo", Start::InBox(game)).unwrap();
        assert_eq!(programs_json(&store, &b, "demo").unwrap()["chosen"], serde_json::json!(game));
        assert_eq!(app_json(&store, "demo")["program"], serde_json::json!(game));
        assert_eq!(app_json(&store, "demo")["spare"], serde_json::json!(6), "the installer is done with its data");

        // Going back asks the box nothing: it works after the program is gone.
        choose_program(&store, &Fake::default(), "demo", Start::Added).unwrap();
        assert_eq!(store.load_profile("demo").unwrap().app.program, None);

        // So does another program of the added files.
        store.set_program("demo", Some(game)).unwrap();
        choose_program(&store, &Fake::default(), "demo", Start::OfTheAdded("portable.exe")).unwrap();
        let after = programs_json(&store, &Fake::default(), "demo").unwrap();
        assert_eq!((&after["added"], &after["chosen"]), (&serde_json::json!("portable.exe"), &serde_json::Value::Null));
        assert!(choose_program(&store, &b, "demo", Start::OfTheAdded("gone.exe")).unwrap_err().to_string().contains("not a program in the added files"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A trainer beside the game: an added file, or one that was put into the box.
    #[test]
    fn a_second_program_is_named_for_every_run_and_left_out_of_a_single_one() {
        let root = std::env::temp_dir().join(format!("zts-cli-beside-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(src.join("tools")).unwrap();
        for file in ["game.exe", "tools/Trainer.exe", "tools/fix.reg", "other.exe"] {
            std::fs::write(src.join(file), file).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("game.exe"), AppKind::Windows).unwrap();
        let boxed = "C:\\Games\\G\\loader.exe";
        let b = Fake { programs: vec![boxed.into()], ..Fake::default() };
        let choose = |typed: &str| choose_beside(&store, &b, "demo", typed).map(|p| p.app.beside);
        assert_eq!(choose("tools\\Trainer.exe").unwrap().as_deref(), Some("tools/Trainer.exe"));
        assert_eq!(choose("trainer.exe").unwrap().as_deref(), Some("tools/Trainer.exe"), "its name is enough");
        assert_eq!(programs_json(&store, &b, "demo").unwrap()["beside"], serde_json::json!("tools/Trainer.exe"));
        assert_eq!(start_command(&store.load_profile("demo").unwrap().app), "game.exe, and tools/Trainer.exe beside it");
        assert_eq!(choose("loader.exe").unwrap().as_deref(), Some(boxed));
        for bad in ["gone.exe", "C:\\Games\\G\\gone.exe", "fix.reg", "game.exe"] {
            assert!(choose(bad).is_err(), "{bad}");
        }
        assert_eq!(store.load_profile("demo").unwrap().app.beside.as_deref(), Some(boxed), "a refused choice changes nothing");

        // An update, a settings tool: what is started once is started alone.
        let mut p = store.load_profile("demo").unwrap();
        start_once(&store, &b, &mut p, "other.exe").unwrap();
        assert_eq!(p.app.beside, None);
        assert_eq!(choose("").unwrap(), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn another_program_starts_once_and_the_profile_stays_as_it_is() {
        let root = std::env::temp_dir().join(format!("zts-cli-once-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(src.join("tools")).unwrap();
        std::fs::write(src.join("game.exe"), b"MZ").unwrap();
        std::fs::write(src.join("tools/patch.exe"), b"MZ2").unwrap();
        std::fs::write(src.join("tools/language fix.reg"), "REGEDIT4").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("game.exe"), AppKind::Windows).unwrap();
        store.change_profile("demo", |p| p.app.args = vec!["-windowed".into()]).unwrap();
        let stored = store.load_profile("demo").unwrap();
        let update = "C:\\Games\\G\\update.exe";
        let b = Fake { programs: vec![update.into()], ..Fake::default() };
        let once = |program: &str| {
            let mut p = store.load_profile("demo").unwrap();
            start_once(&store, &b, &mut p, program).map(|()| p.app)
        };

        // What an installer put in the box, or the user did.
        let p = once(update).unwrap();
        assert_eq!(p.program.as_deref(), Some(update));
        assert!(once("C:\\Games\\G\\gone.exe").unwrap_err().to_string().contains("is not in this app's box"));

        // Another of the added files: with its own hash, and without the arguments that were given for the game.
        let p = once("tools\\patch.exe").unwrap();
        assert_eq!((p.executable.as_str(), &p.program, p.args.len()), ("tools/patch.exe", &None, 0));
        assert_ne!(p.sha256, stored.app.sha256);
        assert_eq!(once("Patch.exe").unwrap(), p, "its name is enough");
        assert_eq!(once("update.exe").unwrap().program.as_deref(), Some(update));
        assert!(once("tools\\gone.exe").unwrap_err().to_string().contains("not a program in the added files"));

        // Entries for the registry are imported once; no app starts with them.
        assert_eq!(once("tools\\language fix.reg").unwrap().executable, "tools/language fix.reg");
        assert_eq!(programs_json(&store, &b, "demo").unwrap()["registry"], serde_json::json!(["tools/language fix.reg"]));
        let boxed = "C:\\Games\\G\\fix.reg";
        let b = Fake { programs: vec![boxed.into()], ..Fake::default() };
        for start in [Start::OfTheAdded("tools\\language fix.reg"), Start::InBox(boxed)] {
            assert!(choose_program(&store, &b, "demo", start).unwrap_err().to_string().contains("--once"));
        }
        assert_eq!(store.load_profile("demo").unwrap().app, stored.app);

        // The game itself with other options.
        let mut p = store.load_profile("demo").unwrap();
        start_with(&mut p, &["-dx11".into()]).unwrap();
        assert_eq!(p.app.started_args(), &["-dx11"]);

        assert_eq!(store.load_profile("demo").unwrap(), stored, "nothing of this is kept");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_follows_two_dashes_is_for_the_program() {
        let parse = |line: &str| run_options(&Flags::parse(&line.split(' ').map(String::from).collect::<Vec<_>>(), &["--once"], &["--silent"]).unwrap()).map(|(app, args)| (app.to_string(), args.map(<[String]>::to_vec)));
        assert_eq!(parse("demo --silent").unwrap(), ("demo".into(), None));
        assert_eq!(parse("demo --once a.exe -- -dx11 --silent").unwrap(), ("demo".into(), Some(vec!["-dx11".into(), "--silent".into()])));
        assert_eq!(parse("demo --").unwrap(), ("demo".into(), Some(vec![])));
        assert_eq!(parse("-- demo").unwrap(), ("demo".into(), None));
        assert!(parse("demo dx11").is_err() && parse("--silent").is_err());
    }

    #[test]
    fn files_are_put_where_the_app_is_and_taken_back() {
        let root = std::env::temp_dir().join(format!("zts-cli-put-{}", zts_core::canary::random_token()));
        for (file, text) in [("src/game.exe", "MZ"), ("src/Extras/map/a.pak", "from the download"), ("box/Games/G/bin/game.exe", "old"), ("get/bin/game.exe", "new"), ("get/mod.zip", "PK")] {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), text).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &root.join("src"), Some("game.exe"), AppKind::Windows).unwrap();
        let b = Fake { drive_c: root.join("box"), ..Fake::default() };
        let from = |path: &str| vec![zts_core::put::Source { path: root.join(path), contents: false }];
        let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap_or_default();

        // Play starts C:\\Games\\G\\bin\\game.exe; the new files are laid out from the folder above it.
        let done = put_files(&store, &b, "demo", &from("get/bin"), None).unwrap();
        assert_eq!((done.into.as_str(), done.replaced), ("C:\\Games\\G\\bin", 1));
        assert_eq!(read("box/Games/G/bin/game.exe"), "new");
        assert_eq!(take_files_back(&store, &b, "demo").unwrap().restored, 1);
        assert_eq!(read("box/Games/G/bin/game.exe"), "old");

        // Into a folder that is named: a whole path, or one from the app's folder down.
        for (into, there) in [("Mods", "C:\\Games\\G\\bin\\Mods"), ("..\\x", ""), ("C:\\Games\\G\\Mods", "C:\\Games\\G\\Mods"), ("My Mods/new", "C:\\Games\\G\\bin\\My Mods\\new")] {
            match put_files(&store, &b, "demo", &from("get/mod.zip"), Some(into)) {
                Ok(done) => assert_eq!((done.into.as_str(), done.replaced), (there, 0)),
                Err(e) => assert!(there.is_empty(), "{into}: {e}"),
            }
        }

        // What came with the download is there already.
        let extras = of_the_added(&store, "demo", "Extras\\map").unwrap();
        std::fs::create_dir_all(root.join("box/Games/G/Content/Paks")).unwrap();
        let done = put_files(&store, &b, "demo", &from("get/mod.zip"), Some("Content/Paks/~mods")).unwrap();
        assert_eq!(done.into, "C:\\Games\\G\\Content\\Paks\\~mods", "not a new Content next to the program in bin");
        take_files_back(&store, &b, "demo").unwrap();
        assert!(put_files(&store, &b, "demo", &from("get/mod.zip"), Some("..\\..\\x")).is_err());
        put_files(&store, &b, "demo", &[extras], None).unwrap();
        assert_eq!(read("box/Games/G/bin/map/a.pak"), "from the download");
        assert!(of_the_added(&store, "demo", "../..").is_err());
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

    /// zts that was killed (or lost its terminal) leaves the record of its run. Nobody watches that run any more, so
    /// removing the app ends what may be left of it; a run whose zts is there is still refused.
    #[test]
    fn remove_ends_what_a_dead_zts_left_and_refuses_a_live_run() {
        let root = std::env::temp_dir().join(format!("zts-cli-remove-left-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        store.add_app("game", &src, Some("game.sh"), AppKind::Linux).unwrap();

        store.write_instance(&rec(Some(7))).unwrap();
        let e = remove_title(&store, "game", &Fake::default(), false).unwrap_err().to_string();
        assert!(e.contains("running instance"), "{e}");
        store.write_instance(&rec(Some(8))).unwrap();
        let stuck = Fake { kill_fails: true, ..Fake::default() };
        let e = remove_title(&store, "game", &stuck, false).unwrap_err().to_string();
        assert!(e.contains("it does not end"), "{e}");
        assert_eq!((store.list_apps().unwrap().len(), store.list_instances().unwrap().len()), (1, 1), "nothing was changed");

        remove_title(&store, "game", &Fake::default(), false).unwrap();
        assert!(store.list_apps().unwrap().is_empty() && store.list_instances().unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The title's id is the only key to its box folder. The box goes while the title still has it, so a remove that
    /// stops halfway and is run again never leaves the box behind without a word; and a box whose place cannot be told
    /// refuses the remove instead of being forgotten.
    #[test]
    fn the_box_folder_goes_before_the_title_and_is_never_forgotten() {
        let root = std::env::temp_dir().join(format!("zts-cli-remove-box-{}", zts_core::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.sh"), b"#!/bin/sh\n").unwrap();
        let store = Store::under(&root.join("zts"));
        let add = || store.add_app("demo", &src, Some("game.sh"), AppKind::Linux).unwrap();
        let log = |b: &Fake| b.released.borrow().clone();

        add();
        let unknown = Fake { title_box: FakeBox::Unknown, ..Fake::default() };
        let e = remove_title(&store, "demo", &unknown, true).unwrap_err().to_string();
        assert!(e.contains("the box cannot be found"), "{e}");
        assert_eq!((store.list_apps().unwrap(), log(&unknown)), (vec!["demo".to_string()], vec![]), "nothing was changed");

        let there = Fake { title_box: FakeBox::Deletes, ..Fake::default() };
        remove_title(&store, "demo", &there, true).unwrap();
        assert_eq!(log(&there), ["demo", "box deleted, title still there"]);
        assert!(store.list_apps().unwrap().is_empty());

        // A box that cannot be deleted does not keep the title, but it is named.
        add();
        let stuck = Fake { title_box: FakeBox::Stuck, ..Fake::default() };
        let e = remove_title(&store, "demo", &stuck, true).unwrap_err().to_string();
        assert!(e.contains("demo was removed, but its box folder") && e.contains("C:\\Sandbox\\x"), "{e}");
        assert!(store.list_apps().unwrap().is_empty());

        // Not asked for: left alone, and a box whose place is unknown does not matter.
        for title_box in [FakeBox::Deletes, FakeBox::Unknown] {
            add();
            let left = Fake { title_box, ..Fake::default() };
            remove_title(&store, "demo", &left, false).unwrap();
            assert_eq!(log(&left), ["demo"]);
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_an_app_wrote_lies_in_the_store_and_in_its_box() {
        let (root, store) = silent_store("space");
        store.add_app("demo", &root.join("src"), Some("game.sh"), AppKind::Linux).unwrap();
        let its_own = vec![store.home_dir("demo").unwrap(), store.changes_dir("demo").unwrap()];
        assert_eq!(written_in(&store, &Fake::default(), "demo").unwrap(), its_own);
        let boxed = Fake { title_box: FakeBox::Deletes, ..Fake::default() };
        assert_eq!(written_in(&store, &boxed, "demo").unwrap(), [its_own, vec!["C:\\Sandbox\\x".into()]].concat());
        // Half of the answer is none.
        assert!(written_in(&store, &Fake { title_box: FakeBox::Unknown, ..Fake::default() }, "demo").is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_option_given_twice_keeps_both_values() {
        let args: Vec<String> = ["game", "setup.exe", "--with", "fg-01.bin", "--with", "fg-02.bin"].map(String::from).into();
        let f = Flags::parse(&args, &["--with"], &[]).unwrap();
        assert_eq!(f.all("--with"), ["fg-01.bin", "fg-02.bin"]);
        assert_eq!(f.positional, ["game", "setup.exe"]);
    }

    /// The launcher offers "Install" for a title whose added file is an installer, and the list of programs starts with
    /// the likeliest one.
    #[test]
    fn the_list_names_the_added_file_and_the_programs_come_likeliest_first() {
        let (root, store) = silent_store("list-entry");
        std::fs::write(root.join("src").join("setup.exe"), b"MZ").unwrap();
        store.add_app("demo", &root.join("src"), Some("setup.exe"), AppKind::Windows).unwrap();
        assert_eq!(app_json(&store, "demo")["entry"], serde_json::json!("setup.exe"));
        let b = Fake { programs: vec!["C:\\Games\\Some Game\\Config.exe".into(), "C:\\Games\\Some Game\\Some Game.exe".into()], ..Fake::default() };
        assert_eq!(programs_json(&store, &b, "demo").unwrap()["programs"][0], serde_json::json!("C:\\Games\\Some Game\\Some Game.exe"));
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
