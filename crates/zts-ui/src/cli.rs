use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zts_core::profile::AppKind;

use crate::view::Settings;

/// Runs `command` with its output captured and gives up after `limit`: the process is killed and reaped, and the answer
/// is an error. Both pipes are drained on their own threads so a chatty process cannot stall on a full pipe.
pub(crate) fn output_within(command: Command, limit: Duration) -> Result<Output, String> {
    static LIVE: std::sync::OnceLock<Arc<AtomicUsize>> = std::sync::OnceLock::new();
    output_within_budget(command, limit, LIVE.get_or_init(Default::default), MAX_LIVE_READERS)
}

/// How many reader threads may be blocked at once, across all looks. A reader that a descendant of `zts` keeps blocked
/// cannot be interrupted; it ends when that descendant lets go of the pipe. Each look uses two (stdout and stderr).
const MAX_LIVE_READERS: usize = 8;

/// One reader thread's place in the budget; given back when the thread ends.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// [`output_within`] with its own budget of reader threads (`live` counts them, at most `cap`): over it, the look is
/// refused before a process is started, so a descendant that outlives its `zts` cannot make threads and pipe handles
/// pile up with every refresh.
pub(crate) fn output_within_budget(mut command: Command, limit: Duration, live: &Arc<AtomicUsize>, cap: usize) -> Result<Output, String> {
    const STARTING: &str = "Could not start zts. Check that the desktop tools are installed.";
    if live.fetch_add(2, Ordering::SeqCst) + 2 > cap {
        live.fetch_sub(2, Ordering::SeqCst);
        return Err(UNANSWERED.into());
    }
    // Both places are taken; they are handed to the readers, or given back here if the process never starts.
    let (out_place, err_place) = (Live(live.clone()), Live(live.clone()));
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_| STARTING.to_string())?;
    let (stdout, stderr) = (drain(child.stdout.take(), out_place), drain(child.stderr.take(), err_place));
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        // The readers end when the pipes close with the process; a grandchild that kept one open is not waited for.
        return Err(UNANSWERED.into());
    };
    // The process is gone, so what it wrote is already in the pipes. A descendant that kept a pipe open past that is
    // given [`READER_GRACE`] and no more; an answer that is not whole is no answer.
    let read = |rx: std::sync::mpsc::Receiver<Vec<u8>>| rx.recv_timeout(READER_GRACE).map_err(|_| UNANSWERED.to_string());
    Ok(Output { status, stdout: read(stdout)?, stderr: read(stderr)? })
}

/// Each reader hands its bytes over a channel, so that waiting for them can be bounded too.
fn drain(pipe: Option<impl Read + Send + 'static>, place: Live) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    drain_into(pipe, place, move |bytes| {
        let _ = tx.send(bytes);
    });
    rx
}

/// Reads `pipe` to its end on a thread of its own and hands the bytes to `deliver`. The reader's place in the budget goes
/// back as soon as the read has ended (it is no longer blocked), BEFORE the bytes are delivered: whoever has the answer can
/// then rely on the budget being whole again, and a look started right away is not refused for a place that is already free.
fn drain_into(pipe: Option<impl Read + Send + 'static>, place: Live, deliver: impl FnOnce(Vec<u8>) + Send + 'static) {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        drop(place);
        deliver(bytes);
    });
}

const UNANSWERED: &str = "zts did not answer in time.";

/// How long the output of a process that has already ended may still take to arrive.
const READER_GRACE: Duration = Duration::from_millis(500);

/// What Play starts.
#[derive(Clone, Copy, Debug)]
pub enum Start<'a> {
    /// A program that an installer put in the title's box.
    InBox(&'a str),
    /// Another program of the added files, relative to them.
    OfTheAdded(&'a str),
    /// The added file as it is set already.
    Added,
}

pub enum Request<'a> {
    List,
    Doctor,
    Alerts,
    /// `quick`: only the files changed since the last check are read.
    Verify { name: &'a str, quick: bool },
    /// `silent`: the title is stored in quiet (silent) mode. `extras`: see [`add_extras`]. `parts`: files next to a single
    /// `source` that are copied with it.
    Add { name: &'a str, source: &'a Path, executable: &'a str, kind: AppKind, silent: bool, extras: &'a [&'static str], parts: &'a [String] },
    /// Takes away what an add that was ended left.
    Tidy,
    /// `silent`: this run only is quiet (`zts run --silent`); the profile is not changed.
    /// `report`: where zts writes what became of the run (see [`zts_core::report`]).
    Play { name: &'a str, silent: bool, report: Option<&'a Path> },
    Kill(&'a str),
    Resume(&'a str),
    /// The programs an installer put inside the title's box, and which one Play starts.
    Programs(&'a str),
    /// What Play starts from now on.
    Choose { name: &'a str, start: Start<'a> },
    /// The title's window, sound and graphics card (Linux).
    Settings(&'a str),
    Set { name: &'a str, settings: &'a Settings },
    /// Deletes the stored copy and its saves and what it installed (`zts remove --yes --delete-box`).
    Remove(&'a str),
    /// The drives that can hold apps, and which one does (Windows).
    Drives,
    UseDrive(&'a str),
}

impl Request<'_> {
    pub fn arguments(&self) -> Vec<OsString> {
        let strings: Vec<&str> = match self {
            Self::List => vec!["list", "--json"],
            Self::Doctor => vec!["doctor"],
            Self::Alerts => vec!["alerts", "-n", "100", "--json"],
            Self::Verify { name, quick: true } => vec!["verify", "--quick", "--json", "--", name],
            Self::Verify { name, quick: false } => vec!["verify", "--json", "--", name],
            Self::Play { name, silent, report } => {
                let mut args = vec![OsString::from("run")];
                if *silent {
                    args.push("--silent".into());
                }
                if let Some(file) = report {
                    args.extend(["--report".into(), file.as_os_str().to_owned()]);
                }
                args.extend(["--", name].map(OsString::from));
                return args;
            }
            Self::Tidy => vec!["tidy"],
            Self::Kill(id) => vec!["kill", "--", id],
            Self::Resume(id) => vec!["resume", "--", id],
            Self::Programs(name) => vec!["programs", "--json", "--", name],
            Self::Choose { name, start: Start::InBox(program) } => vec!["programs", "--use", program, "--", name],
            Self::Choose { name, start: Start::OfTheAdded(file) } => vec!["programs", "--use-file", file, "--", name],
            Self::Choose { name, start: Start::Added } => vec!["programs", "--use-added", "--", name],
            Self::Remove(name) => vec!["remove", "--yes", "--delete-box", "--", name],
            Self::Drives => vec!["drive", "--json"],
            Self::UseDrive(drive) => vec!["drive", drive],
            Self::Settings(name) => vec!["settings", "--json", "--", name],
            Self::Set { name, settings } => {
                let on = |v: bool| if v { "on" } else { "off" };
                let size = format!("{}x{}", settings.width, settings.height);
                let mut args = vec!["settings", "--window", on(settings.window), "--size", &size, "--fullscreen", on(settings.fullscreen), "--sound", on(settings.sound)];
                // A device list written by hand is not one of the choices: it stays as it is.
                if settings.gpu != "custom" {
                    args.extend(["--gpu", &settings.gpu]);
                }
                args.extend(["--", name]);
                return args.into_iter().map(Into::into).collect();
            }
            Self::Add { name, source, executable, kind, silent, extras, parts } => {
                let kind = match kind { AppKind::Linux => "linux", AppKind::Windows => "windows" };
                let mut args: Vec<OsString> = ["add", "--progress", "--kind", kind, "--exe", executable].map(OsString::from).into();
                if *silent {
                    args.push("--silent".into());
                }
                args.extend(extras.iter().map(OsString::from));
                args.extend(parts.iter().flat_map(|part| ["--with", part].map(OsString::from)));
                args.extend(["--", name].map(OsString::from));
                args.push(source.as_os_str().into());
                return args;
            }
        };
        strings.into_iter().map(Into::into).collect()
    }
}

/// What a title added from the launcher gets on Linux, where the command line's default is none of it: an app without
/// a window cannot be used from here. On Windows an app uses the desktop's own, and `zts add` knows no such options.
pub fn add_extras(linux: bool, gpu: bool) -> &'static [&'static str] {
    match (linux, gpu) {
        (false, _) => &[],
        (true, false) => &["--window", "--sound"],
        (true, true) => &["--window", "--sound", "--gpu"],
    }
}

#[derive(Clone)]
pub struct Cli {
    executable: PathBuf,
}

impl Cli {
    pub fn beside(ui_exe: &Path) -> Result<Self, String> {
        let dir = ui_exe.parent().ok_or("Could not find the zts installation folder.")?;
        #[cfg(windows)]
        let executable = dir.join("zts.exe");
        #[cfg(not(windows))]
        let executable = {
            let installed = dir.join("zts-bin");
            if installed.is_file() { installed } else { dir.join("zts") }
        };
        Ok(Self { executable })
    }

    pub fn command(&self, request: Request<'_>) -> Command {
        // Let systemd grant the same delegated cgroup that the documented Linux CLI uses.
        let mut command = if cfg!(target_os = "linux") && matches!(request, Request::Doctor | Request::Play { .. }) {
            let mut scope = Command::new("/usr/bin/systemd-run");
            scope.args(["--user", "--scope", "--quiet", "--property=Delegate=yes", "--"]).arg(&self.executable);
            scope
        } else {
            Command::new(&self.executable)
        };
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        command.args(request.arguments()).stdin(Stdio::null());
        command
    }

    pub fn output(&self, request: Request<'_>) -> Result<Output, String> {
        if !self.executable.is_file() {
            return Err("Install the zts command-line tools alongside this app.".into());
        }
        self.command(request).output().map_err(|_| "Could not start zts. Check that the desktop tools are installed.".into())
    }

    /// [`Cli::output`] that gives up after `limit`: the process is ended and the answer is an error. For the looks the
    /// launcher takes while it holds its one mutex (`zts alerts` waits for a lock on the alert log without a limit).
    pub fn output_within(&self, request: Request<'_>, limit: Duration) -> Result<Output, String> {
        if !self.executable.is_file() {
            return Err("Install the zts command-line tools alongside this app.".into());
        }
        output_within(self.command(request), limit)
    }

    pub fn play(&self, name: &str, silent: bool, report: Option<&Path>) -> Result<std::process::Child, String> {
        if !self.executable.is_file() {
            return Err("Install the zts command-line tools alongside this app.".into());
        }
        // Null streams keep the supervisor independent of the UI lifetime.
        self.command(Request::Play { name, silent, report }).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| not_started(&e))
    }
}

impl Cli {
    /// [`Cli::play`] in the user's terminal, where the app can ask its questions.
    pub fn play_in_terminal(&self, name: &str, report: Option<&Path>) -> Result<std::process::Child, String> {
        if !self.executable.is_file() {
            return Err("Install the zts command-line tools alongside this app.".into());
        }
        let run = self.command(Request::Play { name, silent: false, report });
        let Some(mut terminal) = crate::terminal::command_in(std::env::var_os("PATH").as_deref(), &run) else {
            return Err(format!("No terminal program was found on this computer. Install one (for example xterm), or run this command in a text console: zts run {name}"));
        };
        terminal.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| format!("Could not open a terminal: {e}"))
    }
}

/// How far `zts add` is: what it is doing (`copying`, `checking`) and the percent of it that are done.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Progress {
    pub step: String,
    pub percent: u8,
}

fn parse_progress(line: &str) -> Option<Progress> {
    let (step, percent) = line.strip_prefix("progress ")?.split_once(' ')?;
    Some(Progress { step: step.into(), percent: percent.trim_end().parse().ok().filter(|p| *p <= 100)? })
}

/// The add that is running, if one is: a big app takes minutes, and the wrong folder may have been picked.
#[derive(Default)]
pub struct Adding(Mutex<Slot>);

#[derive(Default)]
struct Slot {
    child: Option<Child>,
    cancelled: bool,
}

impl Adding {
    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Ends the add; [`Cli::add`] then answers that it was cancelled.
    pub fn cancel(&self) {
        let mut slot = self.slot();
        if let Some(child) = &mut slot.child {
            slot.cancelled = child.kill().is_ok();
        }
    }
}

impl Cli {
    /// Runs `zts add`, telling how far it is. `None`: it was cancelled, and what it had copied is taken away again.
    pub fn add(&self, request: Request<'_>, adding: &Adding, tell: &dyn Fn(Progress)) -> Result<Option<Output>, String> {
        if !self.executable.is_file() {
            return Err("Install the zts command-line tools alongside this app.".into());
        }
        let mut child = {
            let mut slot = adding.slot();
            if slot.child.is_some() {
                return Err("Another app is being added. Wait until it is done.".into());
            }
            let child = self.command(request).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_| "Could not start zts. Check that the desktop tools are installed.")?;
            slot.cancelled = false;
            slot.child.insert(child).stdout.take().zip(slot.child.as_mut().and_then(|c| c.stderr.take()))
        };
        let (out, mut err) = child.take().ok_or("Could not read what zts answered.")?;
        let errors = std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = err.read_to_end(&mut text);
            text
        });
        let mut stdout = Vec::new();
        for line in std::io::BufRead::split(std::io::BufReader::new(out), b'\n').map_while(Result::ok) {
            match std::str::from_utf8(&line).ok().and_then(parse_progress) {
                Some(progress) => tell(progress),
                None => stdout.extend(line.into_iter().chain(*b"\n")),
            }
        }
        let stderr = errors.join().unwrap_or_default();
        // The process has closed its output, so it is ending: this is no long wait while the slot is held.
        let mut slot = adding.slot();
        let status = slot.child.take().ok_or("Could not read what zts answered.")?.wait().map_err(|e| format!("Could not add this app: {e}"))?;
        if std::mem::take(&mut slot.cancelled) && !status.success() {
            drop(slot);
            let _ = self.output(Request::Tidy);
            return Ok(None);
        }
        Ok(Some(Output { status, stdout, stderr }))
    }
}

/// Why `zts run` itself did not start.
fn not_started(error: &std::io::Error) -> String {
    if cfg!(target_os = "linux") && error.kind() == std::io::ErrorKind::NotFound {
        return "This computer has no systemd (/usr/bin/systemd-run), which zts needs to watch and stop an app.".into();
    }
    format!("Could not start the protected app: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_preserves_metacharacters_in_a_single_path_argument() {
        let src = Path::new("folder name & other (copy)");
        let args = Request::Add {
            name: "my-app",
            source: src,
            executable: "bin/my app.exe",
            kind: AppKind::Windows,
            silent: false,
            extras: &[],
            parts: &[],
        }.arguments();
        assert_eq!(args, ["add", "--progress", "--kind", "windows", "--exe", "bin/my app.exe", "--", "my-app", "folder name & other (copy)"]);
    }

    #[test]
    fn a_chosen_program_is_one_argument() {
        let args = Request::Choose { name: "my-app", start: Start::InBox("C:\\Program Files\\A & B\\game.exe") }.arguments();
        assert_eq!(args, ["programs", "--use", "C:\\Program Files\\A & B\\game.exe", "--", "my-app"]);
        assert_eq!(Request::Choose { name: "my-app", start: Start::Added }.arguments(), ["programs", "--use-added", "--", "my-app"]);
        assert_eq!(Request::Choose { name: "my-app", start: Start::OfTheAdded("bin/a b.exe") }.arguments(), ["programs", "--use-file", "bin/a b.exe", "--", "my-app"]);
        assert_eq!(Request::Programs("my-app").arguments(), ["programs", "--json", "--", "my-app"]);
    }

    /// `zts alerts` waits for a shared lock on the alert log and has no time limit of its own, and the launcher asks it
    /// while it holds its one mutex: a look that never ends would freeze every command of the window and the watcher
    /// of a minimized title. A bounded look gives up, ends the process and says so.
    #[cfg(unix)]
    #[test]
    fn a_look_that_takes_too_long_is_ended_and_reported() {
        use std::time::{Duration, Instant};
        // Its own budget: the slow command holds both readers until it is ended, and the process-wide budget is shared
        // with the tests that drive `Ui` through a fake zts.
        let live = Arc::new(AtomicUsize::new(0));
        let output_within = |command, limit| output_within_budget(command, limit, &live, MAX_LIVE_READERS);
        let mut quick = Command::new("sh");
        quick.args(["-c", "printf done"]);
        let out = output_within(quick, Duration::from_secs(10)).expect("a quick command answers");
        assert_eq!(out.stdout, b"done");
        assert!(out.status.success());

        let mut slow = Command::new("sh");
        slow.args(["-c", "sleep 30"]);
        let started = Instant::now();
        let err = output_within(slow, Duration::from_millis(300)).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10), "it did not wait for the command: {:?}", started.elapsed());
        assert!(err.contains("did not answer"), "{err}");

        // output larger than a pipe buffer is still read (the reader must not stall on a full pipe)
        let mut big = Command::new("sh");
        big.args(["-c", "head -c 300000 /dev/zero"]);
        assert_eq!(output_within(big, Duration::from_secs(10)).unwrap().stdout.len(), 300_000);
    }

    /// The look is bounded by the process ending AND by its pipes closing: a descendant that outlives the process and
    /// keeps its output open would hold the readers (and the launcher's mutex with them) for as long as it lives.
    #[cfg(unix)]
    #[test]
    fn a_descendant_that_keeps_the_output_open_does_not_hold_the_look() {
        use std::time::{Duration, Instant};
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 4 & echo started"]);
        let started = Instant::now();
        // Its own budget: the descendant keeps both readers blocked for 4 s after this test, and the process-wide budget
        // is shared with the tests that drive `Ui` through a fake zts.
        let live = Arc::new(AtomicUsize::new(0));
        let err = output_within_budget(cmd, Duration::from_secs(20), &live, MAX_LIVE_READERS).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3), "it waited for the descendant: {:?}", started.elapsed());
        assert!(err.contains("did not answer"), "{err}");
    }

    /// A reader thread that a descendant keeps blocked cannot be interrupted, so repeated looks would pile up threads and
    /// pipe handles for as long as that descendant lives. The number of stuck readers is capped: a look that would go
    /// over it is refused before it starts anything, and the budget is whole again when the descendant ends.
    #[cfg(unix)]
    #[test]
    fn readers_a_descendant_keeps_blocked_are_capped_and_given_back() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let live = Arc::new(AtomicUsize::new(0));
        let mut first = Command::new("sh");
        first.args(["-c", "sleep 2 & echo started"]);
        assert!(output_within_budget(first, Duration::from_secs(20), &live, 2).is_err(), "the descendant holds the pipes past the grace");
        assert_eq!(live.load(Ordering::SeqCst), 2, "both readers are still blocked");

        // over the cap: refused before anything is started (a command that cannot start would say so in another way)
        let refused = output_within_budget(Command::new("/nonexistent/zts"), Duration::from_secs(20), &live, 2).unwrap_err();
        assert!(refused.contains("did not answer"), "{refused}");
        assert_eq!(live.load(Ordering::SeqCst), 2, "a refused look takes nothing");

        // the descendant ends, the readers end, the budget is whole again
        let waited = Instant::now();
        while live.load(Ordering::SeqCst) != 0 {
            assert!(waited.elapsed() < Duration::from_secs(10), "the readers never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut last = Command::new("sh");
        last.args(["-c", "printf done"]);
        assert_eq!(output_within_budget(last, Duration::from_secs(10), &live, 2).unwrap().stdout, b"done");
        assert_eq!(live.load(Ordering::SeqCst), 0, "a look that finished gives its readers back");
    }

    /// A reader gives its place back BEFORE it hands its bytes over, so whoever has the answer can rely on the budget being whole
    /// again. (It used to send first: for a moment the caller held the answer while its two places were still counted, so a look
    /// started right away could be refused and an assertion on the counter could fail.) The hand-over is a closure here, so the test
    /// reads the counter at the very moment the bytes are delivered, with no race to win.
    #[test]
    fn a_reader_gives_its_place_back_before_it_delivers_its_bytes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let live = Arc::new(AtomicUsize::new(1));
        let seen = Arc::new(AtomicUsize::new(usize::MAX));
        let (seen_there, live_there) = (seen.clone(), live.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        drain_into(Some(std::io::Cursor::new(b"abc".to_vec())), Live(live.clone()), move |bytes| {
            seen_there.store(live_there.load(Ordering::SeqCst), Ordering::SeqCst);
            let _ = tx.send(bytes);
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), b"abc");
        assert_eq!(seen.load(Ordering::SeqCst), 0, "the bytes were delivered while the reader's place was still counted");
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    /// Quiet mode is `--silent` on `add` (stored in the profile) and on `run` (this run only); remove is `remove --yes --delete-box`.
    /// Every option comes before the `--`, so an app name is never read as one.
    #[test]
    fn quiet_mode_and_remove_are_options_before_the_separator() {
        assert_eq!(Request::Play { name: "my-app", silent: true, report: None }.arguments(), ["run", "--silent", "--", "my-app"]);
        assert_eq!(Request::Remove("my-app").arguments(), ["remove", "--yes", "--delete-box", "--", "my-app"]);
        let src = Path::new("folder");
        let quiet = Request::Add { name: "my-app", source: src, executable: "a.exe", kind: AppKind::Windows, silent: true, extras: &[], parts: &[] }.arguments();
        assert_eq!(quiet, ["add", "--progress", "--kind", "windows", "--exe", "a.exe", "--silent", "--", "my-app", "folder"]);
        let plain = Request::Add { name: "my-app", source: src, executable: "a.exe", kind: AppKind::Windows, silent: false, extras: &[], parts: &[] }.arguments();
        assert!(!plain.contains(&OsString::from("--silent")), "{plain:?}");
    }

    #[test]
    fn an_app_added_on_linux_gets_a_window_and_sound_and_the_card_only_when_asked() {
        let add = |extras| Request::Add { name: "g", source: Path::new("f"), executable: "a.exe", kind: AppKind::Windows, silent: false, extras, parts: &[] }.arguments();
        assert_eq!(add(add_extras(true, true)), ["add", "--progress", "--kind", "windows", "--exe", "a.exe", "--window", "--sound", "--gpu", "--", "g", "f"]);
        assert!(!add(add_extras(true, false)).contains(&"--gpu".into()));
        assert_eq!(add_extras(false, true), [""; 0], "zts on Windows refuses these options");
    }

    #[test]
    fn settings_are_options_and_a_hand_written_device_list_is_left_alone() {
        let mut s = Settings { window: true, width: 1920, height: 1080, fullscreen: true, sound: false, gpu: "renderD128".into(), cards: vec![] };
        assert_eq!(
            Request::Set { name: "g", settings: &s }.arguments(),
            ["settings", "--window", "on", "--size", "1920x1080", "--fullscreen", "on", "--sound", "off", "--gpu", "renderD128", "--", "g"]
        );
        s.gpu = "custom".into();
        assert!(!Request::Set { name: "g", settings: &s }.arguments().contains(&"--gpu".into()));
    }

    #[test]
    fn user_values_are_always_positional() {
        assert_eq!(Request::Play { name: "my-app", silent: false, report: None }.arguments(), ["run", "--", "my-app"]);
        assert_eq!(Request::Play { name: "my-app", silent: true, report: Some(Path::new("/run/a b.json")) }.arguments(), ["run", "--silent", "--report", "/run/a b.json", "--", "my-app"]);
        assert_eq!(Request::Kill("my-app-a123").arguments(), ["kill", "--", "my-app-a123"]);
        assert_eq!(Request::Resume("my-app-a123").arguments(), ["resume", "--", "my-app-a123"]);
    }
}
