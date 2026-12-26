//! Isolated display through a nested gamescope, or through an X server of the app's own where there is no gamescope
//! ([`screens`]).
//!
//! gamescope runs *outside* the sandbox as a trusted host client; it starts
//! `zts __display-child <spec>`, which looks up gamescope's own Xwayland
//! display, binds only that one X socket into the sandbox and execs bwrap.
//! The sandbox never sees the host Wayland socket, the host X server or
//! anything else under `/run/user`. Abstract X sockets are unreachable
//! because the sandbox has its own network namespace. That Xwayland is
//! started without MIT-SHM, through which it would map the shared memory
//! of the user's own programs for a client that names its number.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zts_core::profile::DisplaySection;
use zts_core::tools::{self, ToolRequirement};
use zts_core::{Result, ZtsError};

use crate::cgroup::{own_cgroup_dir, Cgroup, ENDS_WITHIN};
use crate::sys::{deaf_to_end_requests, EndRequests};

pub const SUBCOMMAND: &str = "__display-child";
pub const SERVER_SUBCOMMAND: &str = "__display-server";

/// What the user's session can show windows of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub wayland: bool,
    pub x11: bool,
}

impl Session {
    pub fn from_env() -> Session {
        let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        Session { wayland: set("WAYLAND_DISPLAY"), x11: set("DISPLAY") }
    }
}

/// A program that shows the app on a display of its own, in one window of the user's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    /// Scales the picture and gives the app a window manager: the best one for games.
    Gamescope(PathBuf),
    /// Xwayland or Xephyr as a plain X server ("rootful"). Several distributions have no gamescope package.
    XServer(PathBuf),
}

/// What can be used on this computer, the best one first.
pub fn screens(find: impl Fn(&str) -> Option<PathBuf>, session: Session) -> Vec<Screen> {
    let server = |usable: bool, name: &str| usable.then(|| find(name)).flatten().map(Screen::XServer);
    let all = [find("gamescope").map(Screen::Gamescope), server(session.wayland, "Xwayland"), server(session.x11, "Xephyr")];
    all.into_iter().flatten().collect()
}

/// What to install where nothing of it is there. (gamescope is not everywhere to be had.)
pub fn to_install(session: Session) -> ToolRequirement {
    match session {
        Session { wayland: true, .. } => tools::XWAYLAND,
        Session { x11: true, .. } => tools::XEPHYR,
        _ => tools::GAMESCOPE,
    }
}

/// For `zts doctor`: whether an app can have a window here, and what shows it.
pub fn check(screens: &[Screen], session: Session) -> (bool, String) {
    match screens.first().map(Screen::name) {
        Some("Xephyr") => (true, XEPHYR_IS_SLOW.into()),
        Some("gamescope") => (true, "gamescope".into()),
        Some(other) => (true, format!("{other} (gamescope is better for games, on systems that have it)")),
        None if session == (Session { wayland: false, x11: false }) => (false, "no desktop here to show them on".into()),
        None => (false, format!("nothing to show them with; install: {}", to_install(session).install_hint())),
    }
}

pub const XEPHYR_IS_SLOW: &str = "Xephyr: 3D is slow in it; gamescope or signing in to a Wayland session is better for games";

impl Screen {
    pub fn name(&self) -> &str {
        let (Screen::Gamescope(program) | Screen::XServer(program)) = self;
        program.file_name().and_then(|n| n.to_str()).unwrap_or("?")
    }

    /// The command that opens it and has `zts` start what `spec_path` says in it.
    pub fn argv(&self, d: &DisplaySection, shown: Shown, zts: &Path, spec_path: &Path) -> Vec<String> {
        let (zts, spec) = (zts.display().to_string(), spec_path.display().to_string());
        match self {
            Screen::Gamescope(program) => gamescope_argv(program, d, shown, vec![zts, SUBCOMMAND.into(), spec]),
            Screen::XServer(program) => {
                let shape = if shown.fullscreen(d) { "fullscreen" } else { "window" };
                vec![zts, SERVER_SUBCOMMAND.into(), spec, program.display().to_string(), d.width.to_string(), d.height.to_string(), shape.into()]
            }
        }
    }
}

/// What a window is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    App,
    /// The program that runs beside it. Its display is as large as the app's (all programs of one Wine take that size from
    /// the one that asks first), but its window is smaller.
    Second,
}

impl Shown {
    fn fullscreen(self, d: &DisplaySection) -> bool {
        d.fullscreen && self == Shown::App
    }
}

/// The widest window for a second program.
const SECOND_WIDTH: u32 = 960;

pub fn gamescope_argv(gamescope: &Path, d: &DisplaySection, shown: Shown, child: Vec<String>) -> Vec<String> {
    let (width, height) = match shown {
        Shown::Second if d.width > SECOND_WIDTH => (SECOND_WIDTH, (u64::from(d.height) * u64::from(SECOND_WIDTH) / u64::from(d.width)).max(1) as u32),
        _ => (d.width, d.height),
    };
    let mut v = vec![
        gamescope.display().to_string(),
        "-W".into(),
        width.to_string(),
        "-H".into(),
        height.to_string(),
        "-w".into(),
        d.width.to_string(),
        "-h".into(),
        d.height.to_string(),
        "--xwayland-count".into(),
        "1".into(),
    ];
    if let Some(r) = d.refresh {
        v.extend(["-r".into(), r.to_string()]);
    }
    if shown.fullscreen(d) {
        v.push("-f".into());
    }
    v.push("--".into());
    v.extend(child);
    v
}

/// What `zts __display-child` is to do with its display. Written by the supervisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplayTask {
    /// Start the app in it.
    App(DisplayChildSpec),
    /// Only write into this file which one it is: the app's second program is shown there ([`open_second`]).
    SayName(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayChildSpec {
    /// bwrap argv up to (not including) the `--` that precedes the command.
    pub bwrap_options: Vec<String>,
    pub command: Vec<String>,
    /// The display for the app's second program, if it has one of its own.
    pub beside: Option<String>,
}

/// `:N` / `:N.S` → (N, /tmp/.X11-unix/XN). Remote or odd displays are refused.
pub fn x11_socket_for(display: &str) -> Result<(u32, PathBuf)> {
    let rest = display
        .strip_prefix(':')
        .ok_or_else(|| ZtsError::Sandbox(format!("DISPLAY {display:?} is not a local display")))?;
    let num = rest.split('.').next().unwrap_or("");
    if num.is_empty() || num.len() > 4 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZtsError::Sandbox(format!("DISPLAY {display:?} is not of the form :N")));
    }
    let n: u32 = num.parse().map_err(|_| ZtsError::Sandbox("bad display number".into()))?;
    Ok((n, PathBuf::from(format!("/tmp/.X11-unix/X{n}"))))
}

/// Set for `zts-init` where Vulkan programs cannot show anything on the app's display (see [`look_at`]).
pub const NO_VULKAN: &str = "ZTS_NO_VULKAN";

/// Set for `zts-init`: the display of the app's second program.
pub const DISPLAY_BESIDE: &str = "ZTS_DISPLAY_BESIDE";

/// Final bwrap argv for the display child, given gamescope's DISPLAY.
pub fn display_child_argv(spec: &DisplayChildSpec, display: &str, shows_vulkan: bool) -> Result<Vec<String>> {
    let mut argv = spec.bwrap_options.clone();
    argv.extend(["--dir", "/tmp/.X11-unix"].map(String::from));
    // (The window of the second program may be closed already.)
    for (how, display, variable) in [("--bind", Some(display), "DISPLAY"), ("--bind-try", spec.beside.as_deref(), DISPLAY_BESIDE)] {
        let Some(display) = display else { continue };
        let (n, sock) = x11_socket_for(display)?;
        let s = sock.display().to_string();
        argv.extend([how.into(), s.clone(), s, "--setenv".into(), variable.into(), format!(":{n}")]);
    }
    if !shows_vulkan {
        argv.extend(["--setenv", NO_VULKAN, "1"].map(String::from));
    }
    argv.push("--".into());
    argv.extend(spec.command.iter().cloned());
    Ok(argv)
}

/// The variable that tells gamescope (wlroots) which program to start as its X server; zts names itself.
pub const XWAYLAND_VARIABLE: &str = "WLR_XWAYLAND";

/// Whether this process was started by gamescope as its X server.
pub fn is_xwayland_start(arg0: Option<OsString>, variable: Option<OsString>) -> bool {
    variable.is_some() && arg0.is_some_and(|name| name == "Xwayland")
}

/// Becomes the real Xwayland, without the extension [`look_at`] is about. Returns only if it cannot.
pub fn xwayland_main(args: impl IntoIterator<Item = OsString>) -> std::io::Error {
    Command::new("Xwayland").args(xwayland_args(args)).env_remove(XWAYLAND_VARIABLE).exec()
}

fn xwayland_args(given: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    given.into_iter().chain(["-extension", SHARED_MEMORY].map(Into::into)).collect()
}

const SHARED_MEMORY: &str = "MIT-SHM";

/// How [`start_x_server`] starts `program`, whose `-help` is `help`: an option it does not know keeps it from starting.
fn x_server_args(program: &Path, help: &str, width: u32, height: u32, fullscreen: bool, number_to: RawFd) -> Vec<String> {
    let knows = |option: &str| help.lines().any(|l| l.split_whitespace().next() == Some(option));
    let size = format!("{width}x{height}");
    let mut args: Vec<String> = Vec::new();
    if program.ends_with("Xephyr") {
        args.extend(if fullscreen { vec!["-fullscreen".into()] } else { vec!["-screen".into(), size] });
    } else {
        if knows("-geometry") {
            args.extend(["-geometry".into(), size]);
        }
        // A desktop that leaves the frame to the program (GNOME) shows none otherwise: no way to move or close it.
        args.extend([if fullscreen { "-fullscreen" } else { "-decorate" }].into_iter().filter(|o| knows(o)).map(String::from));
    }
    args.extend(["-displayfd".into(), number_to.to_string()]);
    args.extend(["-noreset", "-nolisten", "tcp", "-extension", SHARED_MEMORY].map(String::from));
    args
}

/// A display for the app's second program, in a window of its own. It ends with this value.
#[derive(Debug)]
pub struct Second {
    screen: Child,
    pub display: String,
}

impl Drop for Second {
    fn drop(&mut self) {
        let _ = self.screen.kill();
        let _ = self.screen.wait();
    }
}

/// Opens the first of `screens` that works. gamescope shows one window at a time, so a second program in the display of the
/// first would hide it, or be hidden by it. `name_file` is where the screen's `zts` writes its display
/// ([`DisplayTask::SayName`]); `usable` looks at that display.
pub fn open_second(screens: &[(String, Vec<String>)], name_file: &Path, start: impl Fn(&[String]) -> std::io::Result<Child>, usable: impl Fn(&str) -> Result<()>) -> Option<Second> {
    for (_, argv) in screens {
        let _ = std::fs::remove_file(name_file);
        let Ok(screen) = start(argv) else { continue };
        let mut second = Second { screen, display: String::new() };
        let began = Instant::now();
        while began.elapsed() < SECOND_STARTS && matches!(second.screen.try_wait(), Ok(None)) {
            if let Some(display) = std::fs::read_to_string(name_file).ok().filter(|name| !name.trim().is_empty()) {
                second.display = display.trim().to_string();
                if usable(&second.display).is_ok() {
                    return Some(second);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    None
}

/// Whether the X server of `display` may show anything of a sandboxed app (see [`look_at`]).
pub fn usable(display: &str) -> Result<()> {
    look_at(&x11_socket_for(display)?.1).map(|_| ())
}

/// How long the window of the second program may take to open.
const SECOND_STARTS: Duration = Duration::from_secs(10);

/// How long an X server may take to start.
const SERVER_STARTS: Duration = Duration::from_secs(20);

/// What `program -help` says: at most 64 KB of it, and what came within two seconds.
fn help_of(program: &Path) -> std::io::Result<String> {
    let (mut said, theirs) = std::io::pipe()?;
    let mut help = Command::new(program).arg("-help").stdin(Stdio::null()).stdout(theirs.try_clone()?).stderr(theirs).spawn()?;
    let (mut text, mut part, began) = (Vec::new(), [0u8; 4096], Instant::now());
    while text.len() < 64 << 10 {
        let left = Duration::from_secs(2).saturating_sub(began.elapsed());
        if crate::sys::poll_one(&said, libc::POLLIN, left)? == 0 {
            break;
        }
        match said.read(&mut part)? {
            0 => break,
            n => text.extend_from_slice(&part[..n]),
        }
    }
    let _ = help.kill();
    help.wait()?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// Starts the X server `program` in a window of the user's session: the server, and the `DISPLAY` it chose.
fn start_x_server(program: &Path, width: u32, height: u32, fullscreen: bool) -> Result<(Child, String)> {
    let name = program.display();
    let help = help_of(program).map_err(|e| ZtsError::io(format!("starting {name}"), e))?;
    let (mut number, theirs) = std::io::pipe().map_err(|e| ZtsError::io("making a pipe", e))?;
    let (words, its_words) = std::io::pipe().map_err(|e| ZtsError::io("making a pipe", e))?;
    let fd = theirs.as_raw_fd();
    let mut server = Command::new(program);
    server.args(x_server_args(program, &help, width, height, fullscreen, fd)).stdin(Stdio::null()).stderr(its_words);
    // SAFETY: only fcntl(2) between fork and exec: the server gets this one end of the pipe.
    unsafe {
        server.pre_exec(move || crate::sys::cvt(libc::fcntl(fd, libc::F_SETFD, 0)).map(|_| ()));
    }
    let started = server.spawn().map_err(|e| ZtsError::io(format!("starting {name}"), e));
    // (The command holds the other end of its pipe.)
    drop((server, theirs));
    let mut server = started?;
    let words = last_words(words);
    let mut said = String::new();
    let began = Instant::now();
    while !said.ends_with('\n') {
        let left = SERVER_STARTS.saturating_sub(began.elapsed());
        let ready = crate::sys::poll_one(&number, libc::POLLIN, left).map_err(|e| ZtsError::io(format!("waiting for {name}"), e))?;
        let mut byte = [0u8; 1];
        // (The end of the pipe: it closed its side without a number.)
        if ready == 0 || number.read(&mut byte).map_err(|e| ZtsError::io(format!("waiting for {name}"), e))? == 0 {
            let _ = server.kill();
            let how = server.wait().map(|s| s.to_string()).unwrap_or_default();
            let what = if ready == 0 { "did not start in time".to_string() } else { format!("ended before it could show a window ({how})") };
            let words = words.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
            return Err(ZtsError::Sandbox(format!("{name} {what}\n{words}").trim_end().into()));
        }
        said.push(byte[0] as char);
    }
    Ok((server, format!(":{}", said.trim())))
}

/// The end of what comes through `pipe`, once that is over. An X server says a lot that means nothing, among it what
/// kept it from starting.
fn last_words(mut pipe: std::io::PipeReader) -> std::sync::mpsc::Receiver<String> {
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut text, mut part) = (Vec::new(), [0u8; 4096]);
        while let Ok(n @ 1..) = pipe.read(&mut part) {
            text.extend_from_slice(&part[..n]);
            text.drain(..text.len().saturating_sub(part.len()));
        }
        let _ = tell.send(String::from_utf8_lossy(&text).into_owned());
    });
    told
}

/// Entry point of `zts __display-server <spec.json> <program> <width> <height> <fullscreen|window>`; answers the app's
/// exit code.
pub fn display_server_main(args: &[String]) -> Result<i32> {
    let [spec, program, width, height, shape] = args else { return Err(ZtsError::Usage("internal".into())) };
    let size = |n: &str| n.parse().map_err(|_| ZtsError::Usage("internal: size".into()));
    let (mut server, display) = start_x_server(Path::new(program), size(width)?, size(height)?, shape == "fullscreen")?;
    let asked = end_requests()?;
    let ended = run_and_say(Path::new(spec), &display, &mut || asked.signal().is_some() || !matches!(server.try_wait(), Ok(None)));
    let _ = server.kill();
    let _ = server.wait();
    ended
}

/// Asks the X server at `sock` whether it has MIT-SHM, and refuses it if it does: the server runs outside the sandbox, and
/// with this extension a client has it map any System V shared memory of the user by its number. Answers whether it can
/// show what is drawn with Vulkan (DRI3); in Xephyr such a window stays black.
fn look_at(sock: &Path) -> Result<bool> {
    let ask = || -> std::io::Result<[bool; 2]> {
        let (mut x, _) = XClient::connect(sock)?;
        let mut has = |extension: &str| {
            // QueryExtension: opcode, length in words, length of the name, the name padded to a word.
            let words = 2 + extension.len().div_ceil(4);
            let mut query = vec![98, 0, words as u8, 0, extension.len() as u8, 0, 0, 0];
            query.extend_from_slice(extension.as_bytes());
            query.resize(4 * words, 0);
            Ok::<_, std::io::Error>(x.ask(&query)?[8] != 0)
        };
        Ok([has(SHARED_MEMORY)?, has("DRI3")?])
    };
    match ask() {
        Ok([false, shows_vulkan]) => Ok(shows_vulkan),
        Ok([true, _]) => Err(ZtsError::Sandbox(
            "the X server for the app's window shares the memory of this computer's programs (MIT-SHM) and could not be started without that, so no app is started in it; update gamescope or Xwayland".into(),
        )),
        Err(e) => Err(ZtsError::io(format!("asking the X server {} about shared memory", sock.display()), e)),
    }
}

/// A connection to an X server, for a few plain questions.
struct XClient(UnixStream);

impl XClient {
    /// The connection, and what the server says about itself.
    fn connect(sock: &Path) -> std::io::Result<(XClient, Vec<u8>)> {
        let mut x = UnixStream::connect(sock)?;
        x.set_read_timeout(Some(X_ANSWERS))?;
        x.set_write_timeout(Some(X_ANSWERS))?;
        // Little-endian, protocol 11.0, no authorization data.
        x.write_all(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
        let mut head = [0u8; 8];
        x.read_exact(&mut head)?;
        let mut about = vec![0u8; usize::from(u16::from_le_bytes([head[6], head[7]])) * 4];
        x.read_exact(&mut about)?;
        if head[0] != 1 {
            return Err(std::io::Error::other("it refused the connection"));
        }
        Ok((XClient(x), about))
    }

    /// The whole answer to `request`, of at least 32 bytes.
    fn ask(&mut self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.write_all(request)?;
        let mut answer = vec![0u8; 32];
        // (Some events go to everybody.)
        while answer[0] != 1 {
            self.0.read_exact(&mut answer)?;
            if answer[0] == 0 {
                return Err(std::io::Error::other("it gave no answer"));
            }
        }
        let more = u32_at(&answer, 4).filter(|words| *words <= 1 << 16).ok_or_else(|| std::io::Error::other("its answer is too long"))?;
        answer.resize(32 + more as usize * 4, 0);
        self.0.read_exact(&mut answer[32..])?;
        Ok(answer)
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Waits until the X server at `sock` shows a window. `false`: none came within `limit`, or `goes_on` said that none will.
pub fn window_shows(sock: &Path, limit: Duration, goes_on: &mut dyn FnMut() -> bool) -> bool {
    let until = Instant::now() + limit;
    let Ok((mut x, about)) = XClient::connect(sock) else { return false };
    // The first screen comes after the vendor's name (padded) and the pixmap formats.
    let at = |i: usize| about.get(i).copied().map_or(0, usize::from);
    let Some(root) = u32_at(&about, 32 + (at(16) + (at(17) << 8)).div_ceil(4) * 4 + at(21) * 8) else { return false };
    let mut shows = || -> std::io::Result<bool> {
        let mut about_window = |opcode: u8, window: u32| x.ask(&[[opcode, 0, 2, 0], window.to_le_bytes()].concat());
        let tree = about_window(15, root)?; // QueryTree
        for child in tree[32..].as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w)) {
            // GetWindowAttributes: its map state is 2 once it can be seen. (One that is gone by now is an error.)
            if about_window(3, child).is_ok_and(|a| a[26] == 2) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    while Instant::now() < until && goes_on() {
        match shows() {
            Ok(false) => std::thread::sleep(Duration::from_millis(50)),
            answer => return answer.unwrap_or(false),
        }
    }
    false
}

/// How long the X server may take for one answer.
const X_ANSWERS: Duration = Duration::from_secs(10);

/// Where the display child leaves the app's exit code, next to its spec (outside the sandbox).
fn exit_file(spec_path: &Path) -> PathBuf {
    spec_path.with_extension("exit")
}

/// The app's own exit code, once the display child has seen it end. gamescope ends with 0 whatever its child did.
/// `None`: the app was ended from outside, by closing the window for example.
pub fn app_exit_code(spec_path: &Path) -> Option<i32> {
    std::fs::read_to_string(exit_file(spec_path)).ok()?.trim().parse().ok()
}

/// Before each start, so that the code is that of this one.
pub fn forget_exit_code(spec_path: &Path) {
    let _ = std::fs::remove_file(exit_file(spec_path));
}

/// Entry point of `zts __display-child <spec.json>`; answers the app's exit code.
pub fn display_child_main(spec_path: &Path) -> Result<i32> {
    let display = std::env::var("DISPLAY").map_err(|_| ZtsError::Sandbox("gamescope did not provide DISPLAY".into()))?;
    let asked = end_requests()?;
    run_and_say(spec_path, &display, &mut || asked.signal().is_some())
}

/// gamescope passes the end of its window on as a signal, and waits.
fn end_requests() -> Result<EndRequests> {
    EndRequests::catch().map_err(|e| ZtsError::io("handling signals", e))
}

/// Runs the app and leaves its exit code for [`app_exit_code`]. Once its window is `closed`, the app ends too, without a
/// code of its own.
fn run_and_say(spec_path: &Path, display: &str, closed: &mut dyn FnMut() -> bool) -> Result<i32> {
    let r = run_app(spec_path, display, closed);
    // An app that could not be started did not end well either.
    if let Some(code) = r.as_ref().map_or(Some(125), |code| *code) {
        std::fs::write(exit_file(spec_path), code.to_string()).map_err(|e| ZtsError::io("writing the exit code", e))?;
    }
    r.map(|code| code.unwrap_or(0))
}

/// The app's exit code; `None`: its window was closed.
fn run_app(spec_path: &Path, display: &str, closed: &mut dyn FnMut() -> bool) -> Result<Option<i32>> {
    use std::os::unix::process::ExitStatusExt;
    let s = std::fs::read_to_string(spec_path).map_err(|e| ZtsError::io("reading display spec", e))?;
    let spec = match serde_json::from_str(&s).map_err(|e| ZtsError::Sandbox(format!("display spec: {e}")))? {
        DisplayTask::App(spec) => spec,
        DisplayTask::SayName(file) => {
            let part = file.with_extension("part");
            std::fs::write(&part, display).and_then(|()| std::fs::rename(&part, &file)).map_err(|e| ZtsError::io(format!("writing {}", file.display()), e))?;
            while !closed() {
                std::thread::sleep(Duration::from_millis(50));
            }
            return Ok(None);
        }
    };
    let (_, sock) = x11_socket_for(display)?;
    let ft = std::fs::symlink_metadata(&sock).map_err(|e| ZtsError::io(format!("{}", sock.display()), e))?;
    if !ft.file_type().is_socket() {
        return Err(ZtsError::Sandbox(format!("{} is not a socket", sock.display())));
    }
    let argv = display_child_argv(&spec, display, look_at(&sock)?)?;
    let (prog, args) = argv.split_first().ok_or_else(|| ZtsError::Sandbox("empty argv".into()))?;
    // bwrap --clearenv drops gamescope's environment inside the sandbox; it dies with this process.
    let mut app = Command::new(prog);
    app.args(args);
    deaf_to_end_requests(&mut app);
    let mut app = app.spawn().map_err(|e| ZtsError::io(format!("exec {prog}"), e))?;
    let mut last_moment = None;
    let status = loop {
        if let Some(status) = app.try_wait().map_err(|e| ZtsError::io("waiting for the app", e))? {
            break status;
        }
        match last_moment {
            None if closed() => {
                // This process is in the sandbox's cgroup, too.
                let told = own_cgroup_dir().and_then(Cgroup::existing).is_ok_and(|sandbox| sandbox.ask_to_end());
                last_moment = Some(Instant::now() + if told { ENDS_WITHIN } else { Duration::ZERO });
            }
            Some(moment) if Instant::now() >= moment => {
                let _ = app.kill();
                let _ = app.wait();
                return Ok(None);
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if last_moment.is_some() {
        return Ok(None);
    }
    Ok(Some(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parsing() {
        assert_eq!(x11_socket_for(":1").unwrap(), (1, PathBuf::from("/tmp/.X11-unix/X1")));
        assert_eq!(x11_socket_for(":12.0").unwrap().0, 12);
        for bad in ["host:0", ":", ":a", "", ":1/../../x", ":99999"] {
            assert!(x11_socket_for(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_gamescope_socket_is_bound() {
        let mut spec = DisplayChildSpec { bwrap_options: vec!["/usr/bin/bwrap".into(), "--unshare-net".into()], command: vec!["/run/zts/init".into()], beside: None };
        let a = display_child_argv(&spec, ":3", true).unwrap();
        let j = a.join(" ");
        assert!(j.contains("--bind /tmp/.X11-unix/X3 /tmp/.X11-unix/X3"));
        assert!(j.contains("--setenv DISPLAY :3 -- /run/zts/init"));
        assert!(!j.contains("WAYLAND"));
        assert!(display_child_argv(&spec, ":3", false).unwrap().join(" ").ends_with("--setenv ZTS_NO_VULKAN 1 -- /run/zts/init"));
        // The second program's window is on a display of its own, which may be closed before the app starts.
        spec.beside = Some(":4".into());
        let j = display_child_argv(&spec, ":3", true).unwrap().join(" ");
        assert!(j.contains("--bind /tmp/.X11-unix/X3 /tmp/.X11-unix/X3 --setenv DISPLAY :3"), "{j}");
        assert!(j.contains("--bind-try /tmp/.X11-unix/X4 /tmp/.X11-unix/X4 --setenv ZTS_DISPLAY_BESIDE :4"), "{j}");
        spec.beside = Some("other:0".into());
        assert!(display_child_argv(&spec, ":3", true).is_err());
    }

    /// Two programs of one app: gamescope shows one window at a time, so each gets a display of its own.
    #[test]
    fn the_second_program_gets_a_window_of_its_own() {
        let file = std::env::temp_dir().join(format!("zts-second-{}", std::process::id()));
        let says = |display: &str| vec!["/bin/sh".to_string(), "-c".into(), format!("echo {display} > {}; exec sleep 20", file.display())];
        let start = |argv: &[String]| Command::new(&argv[0]).args(&argv[1..]).spawn();
        let screens = |argv: &[Vec<String>]| argv.iter().map(|a| ("x".to_string(), a.clone())).collect::<Vec<_>>();
        let open = |all: &[Vec<String>]| open_second(&screens(all), &file, start, |display| if display == ":7" { Ok(()) } else { Err(ZtsError::Sandbox("shares memory".into())) });
        let began = Instant::now();
        let ends = vec!["/bin/false".to_string()];
        let absent = vec!["/nonexistent/gamescope".to_string()];
        let second = open(&[absent.clone(), ends.clone(), says(":6"), says(":7")]).expect("the last one can be used");
        assert_eq!(second.display, ":7");
        drop(second);
        assert!(open(&[absent, ends, says(":6")]).is_none(), "the app then shows both in one window");
        assert!(open(&[]).is_none());
        assert!(began.elapsed() < Duration::from_secs(10), "one that ended is not waited for");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_display_that_is_only_named_is_named_until_it_is_closed() {
        let dir = std::env::temp_dir();
        let (spec, name) = (dir.join(format!("zts-named-{}.json", std::process::id())), dir.join(format!("zts-named-{}", std::process::id())));
        std::fs::write(&spec, serde_json::to_string(&DisplayTask::SayName(name.clone())).unwrap()).unwrap();
        let mut looks = 0;
        let mut closed = || {
            looks += 1;
            assert_eq!(std::fs::read_to_string(&name).unwrap(), ":9");
            looks > 2
        };
        assert_eq!(run_app(&spec, ":9", &mut closed).unwrap(), None);
        for f in [spec, name] {
            std::fs::remove_file(f).unwrap();
        }
    }

    /// gamescope hides how the app ended; an app that could not even start looked like a clean end.
    #[test]
    fn the_apps_exit_code_reaches_the_supervisor() {
        let spec = std::env::temp_dir().join(format!("zts-display-{}.json", std::process::id()));
        assert_eq!(app_exit_code(&spec), None, "ended from outside: nothing was written");
        std::fs::write(exit_file(&spec), "125").unwrap();
        assert_eq!(app_exit_code(&spec), Some(125));
        std::fs::remove_file(exit_file(&spec)).unwrap();
    }

    /// An X server that answers one client: the setup, then whether it has MIT-SHM and DRI3.
    fn x_server(tag: &str, has: [bool; 2]) -> PathBuf {
        use std::io::{Read, Write};
        let sock = std::env::temp_dir().join(format!("zts-x-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut hello = [0u8; 12];
            client.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            // Accepted, with 5 words of what a client needs to know.
            client.write_all(&[1, 0, 11, 0, 0, 0, 5, 0]).unwrap();
            client.write_all(&[7; 20]).unwrap();
            for (question, has_it) in [&b"\x62\0\x04\0\x07\0\0\0MIT-SHM\0"[..], b"\x62\0\x03\0\x04\0\0\0DRI3"].into_iter().zip(has) {
                let mut ask = vec![0u8; question.len()];
                client.read_exact(&mut ask).unwrap();
                assert_eq!(ask, question);
                let mut answer = [0u8; 32];
                (answer[0], answer[8]) = (1, u8::from(has_it));
                client.write_all(&answer).unwrap();
            }
        });
        sock
    }

    /// With MIT-SHM a program hands the X server the number of a System V segment and has its content drawn. The server is
    /// outside the sandbox, so the number means a segment of the user's own programs: a boxed program could read and
    /// write them. The app starts only on a server that does not have it, whatever started that server.
    #[test]
    fn an_x_server_that_maps_the_hosts_shared_memory_is_refused() {
        let refused = look_at(&x_server("shm", [true, true])).unwrap_err().to_string();
        assert!(refused.contains("MIT-SHM"), "{refused}");
        assert!(look_at(&x_server("plain", [false, true])).unwrap());
        assert!(!look_at(&x_server("xephyr", [false, false])).unwrap(), "a window that is drawn with Vulkan stays black there");
        assert!(look_at(Path::new("/nonexistent/X0")).is_err(), "not asked is not answered");
    }

    /// The game is to be the last one that shows a window: that one is in front and gets the keys.
    #[test]
    fn a_window_is_waited_for() {
        use std::io::{Read, Write};
        let sock = std::env::temp_dir().join(format!("zts-x-window-{}", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client.read_exact(&mut [0u8; 12]).unwrap();
            // A vendor of 5 letters and one pixmap format, then the root window: 0x3fb.
            let mut setup = vec![0u8; 32 + 8 + 8 + 40];
            (setup[16], setup[21]) = (5, 1);
            setup[48..52].copy_from_slice(&0x3fbu32.to_le_bytes());
            client.write_all(&[1, 0, 11, 0, 0, 0, (setup.len() / 4) as u8, 0]).unwrap();
            client.write_all(&setup).unwrap();
            let (mut looks, mut ask) = (0, [0u8; 8]);
            while client.read_exact(&mut ask).is_ok() {
                let window = u32::from_le_bytes(ask[4..].try_into().unwrap());
                let mut answer = vec![0u8; 32];
                answer[0] = 1;
                match ask[0] {
                    15 => {
                        assert_eq!(window, 0x3fb);
                        looks += 1;
                        // (An event that everybody gets comes in between.)
                        client.write_all(&[[34].as_slice(), &[0; 31]].concat()).unwrap();
                        (answer[4], answer[16]) = (2, 2);
                        answer.extend([7u32, 8].iter().flat_map(|w| w.to_le_bytes()));
                    }
                    3 => {
                        answer[4] = 3;
                        answer[26] = if window == 8 && looks > 2 { 2 } else { 0 };
                        answer.extend([0; 12]);
                    }
                    other => panic!("{other}"),
                }
                client.write_all(&answer).unwrap();
            }
        });
        let began = Instant::now();
        assert!(window_shows(&sock, Duration::from_secs(20), &mut || true));
        assert!(began.elapsed() < Duration::from_secs(10));
        assert!(!window_shows(&sock, Duration::from_millis(100), &mut || true), "nobody answers any more");
        assert!(!window_shows(&sock, Duration::from_secs(20), &mut || false), "the program has ended");
        assert!(!window_shows(Path::new("/nonexistent/X0"), Duration::from_secs(20), &mut || true));
        assert!(began.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn xwayland_is_started_without_shared_memory() {
        let given = [":1", "-rootless", "-wm", "36"].map(Into::into);
        assert_eq!(xwayland_args(given), [":1", "-rootless", "-wm", "36", "-extension", "MIT-SHM"].map(std::ffi::OsString::from));
        assert!(is_xwayland_start(Some("Xwayland".into()), Some("/x/zts".into())));
        assert!(!is_xwayland_start(Some("/usr/bin/zts".into()), Some("/x/zts".into())), "a user who has WLR_XWAYLAND set still gets zts");
        assert!(!is_xwayland_start(Some("Xwayland".into()), None));
    }

    /// Ubuntu 24.04, Mint 22 and Debian 13 have no gamescope to install. The X servers they do have can show an app in a
    /// window of its own as well.
    #[test]
    fn an_app_gets_its_window_without_gamescope_too() {
        let found = |have: &'static [&'static str]| move |name: &str| have.contains(&name).then(|| PathBuf::from("/usr/bin").join(name));
        let names = |have, session| screens(found(have), session).iter().map(|s| s.name().to_string()).collect::<Vec<_>>();
        let (wayland, x11, both, none) = (Session { wayland: true, x11: false }, Session { wayland: false, x11: true }, Session { wayland: true, x11: true }, Session { wayland: false, x11: false });
        assert_eq!(names(&["gamescope", "Xwayland", "Xephyr"], both), ["gamescope", "Xwayland", "Xephyr"], "the best one first");
        assert_eq!(names(&["Xwayland", "Xephyr"], wayland), ["Xwayland"], "Xephyr draws on an X server");
        assert_eq!(names(&["Xwayland", "Xephyr"], x11), ["Xephyr"], "Xwayland draws on a Wayland one");
        assert!(names(&["Xwayland", "Xephyr"], none).is_empty());
        assert!(names(&[], both).is_empty());

        assert_eq!(to_install(wayland).binary, "Xwayland");
        assert_eq!(to_install(x11).binary, "Xephyr");
        assert_eq!(to_install(none).binary, "gamescope", "the only one that needs no session");
    }

    #[test]
    fn doctor_says_what_shows_the_windows() {
        let on = |have: &[&str], wayland, x11| {
            let session = Session { wayland, x11 };
            check(&screens(|name| have.contains(&name).then(|| PathBuf::from("/usr/bin").join(name)), session), session)
        };
        assert_eq!(on(&["gamescope", "Xwayland"], true, true), (true, "gamescope".into()));
        let (ok, xwayland) = on(&["Xwayland"], true, true);
        assert!(ok && xwayland.starts_with("Xwayland") && xwayland.contains("gamescope"), "{xwayland}");
        let (ok, xephyr) = on(&["Xephyr"], false, true);
        assert!(ok && xephyr.contains("3D") && xephyr.contains("Wayland"), "{xephyr}");
        let (ok, none) = on(&[], true, false);
        assert!(!ok && none.contains("install") && none.contains("wayland"), "{none}");
        let (ok, console) = on(&["Xwayland"], false, false);
        assert!(!ok && console.contains("desktop"), "{console}");
    }

    #[test]
    fn an_x_server_of_its_own_is_started_with_what_it_knows() {
        let args = |program: &str, help: &str, fullscreen| x_server_args(Path::new(program), help, 1280, 720, fullscreen, 5).join(" ");
        let always = "-displayfd 5 -noreset -nolisten tcp -extension MIT-SHM";
        let new = "-fullscreen  run fullscreen when rootful\n-geometry WxH  set size\n-decorate  add decorations\n";
        assert_eq!(args("/usr/bin/Xwayland", new, false), format!("-geometry 1280x720 -decorate {always}"));
        assert_eq!(args("/usr/bin/Xwayland", new, true), format!("-geometry 1280x720 -fullscreen {always}"));
        assert_eq!(args("/usr/bin/Xwayland", "-displayfd fd\n", false), always, "an old one is not given what it refuses to start with");
        assert_eq!(args("/usr/bin/Xephyr", "-screen WIDTHxHEIGHT\n-fullscreen\n-title\n", false), format!("-screen 1280x720 {always}"));
        assert_eq!(args("/usr/bin/Xephyr", "-screen WIDTHxHEIGHT\n-fullscreen\n-title\n", true), format!("-fullscreen {always}"));
    }

    /// (Written by a program of its own: this process never has it open for writing, so no other test's program can
    /// hold it like that when it is to be started, "Text file busy".)
    fn script(tag: &str, text: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("zts-server-{tag}-{}", std::process::id()));
        let write = Command::new("/bin/sh").args(["-c", "printf '%s\\n' '#!/bin/sh' \"$2\" > \"$1\" && chmod 755 \"$1\"", "sh"]).arg(&path).arg(text).status();
        assert!(write.unwrap().success());
        path
    }

    /// The server says its number when it can be used. One that ends instead must not be waited for.
    #[test]
    fn a_server_is_used_when_it_says_its_number() {
        let says = script("says", r#"[ "$1" = -help ] && exit; while [ "$1" != -displayfd ]; do shift; done; eval "echo 7 >&$2"; sleep 5"#);
        let (mut server, display) = start_x_server(&says, 640, 480, false).unwrap();
        assert_eq!(display, ":7");
        server.kill().unwrap();
        server.wait().unwrap();
        let ends = script("ends", r#"[ "$1" = -help ] && exit; echo "Fatal server error: no screen" >&2; exit 3"#);
        let began = std::time::Instant::now();
        let e = start_x_server(&ends, 640, 480, false).unwrap_err().to_string();
        assert!(e.contains("ended") && e.contains("zts-server-ends") && e.contains("Fatal server error: no screen"), "{e}");
        assert!(began.elapsed() < Duration::from_secs(5));
        // One whose answer to `-help` never ends must not fill the memory either (this very test once did, with 8 GB).
        let talks = script("talks", r#"[ "$1" = -help ] && while :; do echo more; done; exit 3"#);
        let e = start_x_server(&talks, 640, 480, false).unwrap_err().to_string();
        assert!(e.contains("ended"), "{e}");
        for f in [says, ends, talks] {
            std::fs::remove_file(f).unwrap();
        }
    }

    #[test]
    fn gamescope_args() {
        let d = DisplaySection { refresh: Some(60), fullscreen: true, ..DisplaySection::default() };
        let a = gamescope_argv(Path::new("/usr/bin/gamescope"), &d, Shown::App, vec!["child".into()]);
        assert_eq!(a.join(" "), "/usr/bin/gamescope -W 1280 -H 720 -w 1280 -h 720 --xwayland-count 1 -r 60 -f -- child");
        // All programs of one Wine take the size of the screen from the one that asks first, so it is the same for both;
        // the second window is only drawn smaller, and never over the whole screen.
        let second = |width, height| gamescope_argv(Path::new("/usr/bin/gamescope"), &DisplaySection { width, height, ..d.clone() }, Shown::Second, vec!["child".into()]).join(" ");
        assert_eq!(second(1920, 1080), "/usr/bin/gamescope -W 960 -H 540 -w 1920 -h 1080 --xwayland-count 1 -r 60 -- child");
        assert_eq!(second(800, 600), "/usr/bin/gamescope -W 800 -H 600 -w 800 -h 600 --xwayland-count 1 -r 60 -- child");
        let xwayland = Screen::XServer("/usr/bin/Xwayland".into()).argv(&d, Shown::Second, Path::new("/zts"), Path::new("/s.json")).join(" ");
        assert_eq!(xwayland, "/zts __display-server /s.json /usr/bin/Xwayland 1280 720 window");
    }
}
