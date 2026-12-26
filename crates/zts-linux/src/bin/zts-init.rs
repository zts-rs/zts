//! `zts-init`: first program inside the sandbox.
//!
//! `zts-init --ctl <socket> [option <value>]… -- <program> [args…]` (the options: `zts_linux::init`)
//!
//! 1. connect to the supervisor's control socket (before any filter exists),
//! 2. install the seccomp user-notify filter and send the listener fd
//!    (or an error code if the kernel refused),
//! 3. wait for "go"; anything else → exit without running the program,
//! 4. close the socket and the listener (CLOEXEC as well), give up writing to
//!    what the program may only look at, have Wine set its folder up if that is
//!    not done yet, start the program, and before it the one that is to run
//!    beside it (a trainer),
//! 5. stay until it and every program it left running have ended (a launcher
//!    closes itself once the game runs), then end the one beside it and let
//!    Wine save its registry.
//!
//! Asked to end (SIGTERM, Ctrl+C, a closed terminal) it passes that on to a
//! Linux program, has Wine save its registry, and ends after a few seconds at
//! most. The sandbox ends with it.
//!
//! If the title has a terminal, that becomes its controlling one (`/dev/tty`).
//!
//! Run as `xdg-open` (zts puts it in that place) it only says that a web page
//! was not opened: a browser in the sandbox has no network, and it would read
//! the decoys at its own place and end the title.
//!
//! The program can therefore never run unmonitored unless the supervisor
//! explicitly allowed it (lab test hook), and it never holds the listener.

/// Set once somebody asked for the end: how it ends is up to the thread that heard it.
#[cfg(target_os = "linux")]
static ENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The thread that was asked to end does so in a moment; nothing is started or saved beside it.
#[cfg(target_os = "linux")]
fn wait_if_ending() {
    while ENDING.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::park();
    }
}

/// How long a Linux program may take to end when it is asked to.
#[cfg(target_os = "linux")]
const PROGRAM_ENDS_WITHIN: std::time::Duration = std::time::Duration::from_secs(3);

/// How long Wine may take to set its folder up. The app is started then in any case.
#[cfg(target_os = "linux")]
const SET_UP_WITHIN: std::time::Duration = std::time::Duration::from_secs(120);

/// From now on [`END_REQUESTS`](zts_linux::sys::END_REQUESTS) wait until a thread asks for them.
#[cfg(target_os = "linux")]
fn hold_end_requests() -> libc::sigset_t {
    // SAFETY: plain calls on a set of our own, before there is a second thread.
    unsafe {
        let mut held: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut held);
        for signal in zts_linux::sys::END_REQUESTS {
            // bwrap ignores them.
            libc::signal(signal, libc::SIG_DFL);
            libc::sigaddset(&mut held, signal);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &held, std::ptr::null_mut());
        held
    }
}

/// How long the app waits for the window of the program that runs beside it.
#[cfg(target_os = "linux")]
const SECOND_SHOWS_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// A program to which these signals mean what they always do: what is held here would be held in it as well.
#[cfg(target_os = "linux")]
fn command(program: &std::ffi::OsStr) -> std::process::Command {
    use std::os::unix::process::CommandExt;

    let mut command = std::process::Command::new(program);
    // SAFETY: only system calls on a set of its own between fork and exec.
    unsafe {
        command.pre_exec(|| {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            zts_linux::sys::cvt(libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut())).map(|_| ())
        });
    }
    command.env_remove(zts_linux::display::DISPLAY_BESIDE);
    command
}

#[cfg(target_os = "linux")]
fn end_when_asked(held: libc::sigset_t, wineserver: Option<std::ffi::OsString>) -> std::io::Result<()> {
    use std::sync::atomic::Ordering;

    let listen = move || {
        let mut signal = 0;
        // SAFETY: both are ours.
        while unsafe { libc::sigwait(&held, &mut signal) } != 0 {}
        ENDING.store(true, Ordering::SeqCst);
        if let Some(server) = wineserver {
            // (Its server ends what still runs.)
            if let Err(e) = shutdown_wine(&server) {
                zts_core::say_err!("zts-init: Wine registry shutdown: {e}");
            }
        } else {
            end_linux_programs();
        }
        std::process::exit(128 + signal);
    };
    std::thread::Builder::new().spawn(listen).map(|_| ())
}

/// Asks every program that is left to end, and gives it a moment for that.
#[cfg(target_os = "linux")]
fn end_linux_programs() {
    // SAFETY: to every process of the sandbox but this one and bwrap.
    unsafe { libc::kill(-1, libc::SIGTERM) };
    let last_moment = std::time::Instant::now() + PROGRAM_ENDS_WITHIN;
    while std::time::Instant::now() < last_moment && !zts_linux::leftover::programs(std::path::Path::new("/proc"), std::process::id()).is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Has Wine make its folder complete, and saves it.
#[cfg(target_os = "linux")]
fn set_up_wine(wine: &std::ffi::OsStr, wineserver: &std::ffi::OsStr) -> std::io::Result<()> {
    use std::io;
    use std::process::Stdio;

    // (What it has to say is not about the app.)
    let mut boot = command(wine).args(["wineboot", "--init"]).env("WINEDEBUG", "-all").stdin(Stdio::null()).stdout(Stdio::null()).spawn()?;
    let last_moment = std::time::Instant::now() + SET_UP_WITHIN;
    let status = loop {
        if let Some(status) = boot.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= last_moment {
            let _ = boot.kill();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "wineboot did not end"));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // (It can report success when its server was told to end below it.)
    if ENDING.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "asked to end before that was done"));
    }
    if !status.success() {
        return Err(io::Error::other(format!("wineboot returned {status}")));
    }
    shutdown_wine(wineserver)
}

#[cfg(target_os = "linux")]
fn shutdown_wine(wineserver: &std::ffi::OsStr) -> std::io::Result<()> {
    use std::io;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(5);
    // SIGINT gives wineserver a chance to save the registry. An unqualified
    // `-k` can escalate to SIGKILL before the save finishes.
    for arg in ["-k2", "-w"] {
        let mut helper = std::process::Command::new(wineserver);
        // (gamescope asks every process below it to end when its window is closed.)
        zts_linux::sys::deaf_to_end_requests(&mut helper);
        let mut helper = helper
            .arg(arg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        loop {
            if let Some(status) = helper.try_wait()? {
                if arg == "-w" && !status.success() {
                    return Err(io::Error::other(format!("wineserver wait returned {status}")));
                }
                break;
            }
            if Instant::now() >= deadline {
                let _ = helper.kill();
                // The outer supervisor will kill the whole cgroup.
                return Err(io::Error::new(io::ErrorKind::TimedOut, "wineserver shutdown timed out"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn main() {
    use std::ffi::OsString;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt;
    use std::time::Duration;
    use zts_linux::fdpass::{send_with_fd, MSG_ERROR, MSG_NOTIFY_FD, REPLY_GO};
    use zts_linux::init::{Told, USAGE};
    use zts_linux::seccomp::install_notify_filter;

    fn fail(msg: impl std::fmt::Display) -> ! {
        zts_core::say_err!("zts-init: {msg}");
        std::process::exit(125);
    }

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if std::env::args_os().next().is_some_and(|me| std::path::Path::new(&me).ends_with("xdg-open")) {
        let what = args.first().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
        zts_core::say_err!("zts: the app wanted to open {what:?}; zts keeps it offline, so nothing was opened");
        return;
    }
    let Some((told, cmd)) = Told::parse(&args) else { fail(format!("usage: {USAGE}")) };
    let ctl = &told.ctl;
    let held = hold_end_requests();

    // The title's own terminal (zts gives it one when it is started from one) is what `/dev/tty` means to it.
    // SAFETY: plain system calls; bwrap made this process the leader of a new session.
    unsafe {
        if let Some(fd) = (0..=1).find(|fd| libc::isatty(*fd) == 1) {
            libc::ioctl(fd, libc::TIOCSCTTY, 0);
        }
    }

    let mut sock = UnixStream::connect(ctl).unwrap_or_else(|e| fail(format!("connect {}: {e}", ctl.to_string_lossy())));
    let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));

    match install_notify_filter() {
        Ok(listener) => {
            if let Err(e) = send_with_fd(&sock, &[MSG_NOTIFY_FD], listener.as_raw_fd()) {
                fail(format!("sending listener: {e}"));
            }
            // Our copy must be gone before exec: whoever holds the listener could answer its own notifications.
            drop(listener);
        }
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(libc::ENOSYS);
            let mut msg = vec![MSG_ERROR];
            msg.extend_from_slice(&errno.to_ne_bytes());
            if let Err(e) = sock.write_all(&msg) {
                fail(format!("reporting seccomp failure: {e}"));
            }
        }
    }

    let mut reply = [0u8; 1];
    if let Err(e) = sock.read_exact(&mut reply) {
        fail(format!("no reply from supervisor ({e}); not starting the program"));
    }
    if reply[0] != REPLY_GO {
        fail("supervisor refused the launch; not starting the program");
    }
    drop(sock);
    if let Some(folder) = &told.read_only {
        zts_linux::landlock::read_only(folder).unwrap_or_else(|e| fail(format!("keeping the program from writing to {}: {e}", folder.display())));
    }

    // (Threads and programs that are started from here on are watched like the program itself.)
    end_when_asked(held, told.wineserver.clone()).unwrap_or_else(|e| fail(format!("listening for signals: {e}")));
    let prefix = std::env::var_os("WINEPREFIX").map(std::path::PathBuf::from).filter(|_| told.wineserver.is_some());
    if let (Some(folder), Some(server)) = (&prefix, &told.wineserver) {
        let set_up = || {
            zts_core::say_err!("zts: Windows is being set up for this app; that takes a few seconds, and only once");
            set_up_wine(&cmd[0], server)
        };
        // (Wine works on its own libraries.)
        let whole = zts_linux::prefix::is_whole(folder);
        let ready = (if whole { Ok(()) } else { zts_linux::prefix::draw_with(folder, None) }).and_then(|()| zts_linux::prefix::set_up(folder, set_up));
        if let Err(e) = ready {
            zts_core::say_err!("zts-init: Wine could not set up {}: {e}", folder.display());
        }
        let dxvk = told.dxvk.as_deref().filter(|_| std::env::var_os(zts_linux::display::NO_VULKAN).is_none());
        if let Err(e) = zts_linux::prefix::draw_with(folder, dxvk) {
            zts_core::say_err!("zts-init: choosing what draws DirectX: {e}");
        }
        if let Some(Err(e)) = told.disc.as_deref().map(|disc| zts_linux::prefix::show_disc(folder, disc)) {
            zts_core::say_err!("zts-init: the app will not find its disc in a drive: {e}");
        }
    }

    wait_if_ending();
    // (A game without its trainer is still a game.)
    let mut beside = told.beside.as_ref().and_then(|beside| {
        let mut program = command(&beside.command[0]);
        program.args(&beside.command[1..]).current_dir(&beside.folder).stdin(std::process::Stdio::null());
        // (gamescope shows one window at a time, so it has a display of its own.)
        let display = [zts_linux::display::DISPLAY_BESIDE, "DISPLAY"].iter().find_map(|name| std::env::var(name).ok());
        if let Some(display) = &display {
            program.env("DISPLAY", display);
        }
        let mut started = program.spawn();
        // The program that shows its window last gets the keys, and that is to be the app.
        if let (Ok(started), Some((_, display))) = (&mut started, display.and_then(|d| zts_linux::display::x11_socket_for(&d).ok())) {
            zts_linux::display::window_shows(&display, SECOND_SHOWS_WITHIN, &mut || matches!(started.try_wait(), Ok(None)));
        }
        started.map_err(|e| zts_core::say_err!("zts-init: {} could not be started with the app: {e}", beside.command.last().unwrap_or(&beside.command[0]).to_string_lossy())).ok()
    });
    let status = command(&cmd[0])
        .args(&cmd[1..])
        .status()
        .unwrap_or_else(|e| fail(format!("exec {}: {e}", cmd[0].to_string_lossy())));
    // One look can miss a program that is being started by one that ends at the same moment, so two in a row count.
    let mut quiet = 0;
    while quiet < 2 {
        let mut left = zts_linux::leftover::programs(std::path::Path::new("/proc"), std::process::id());
        left.retain(|pid| beside.as_ref().is_none_or(|beside| beside.id() != *pid));
        quiet = if left.is_empty() { quiet + 1 } else { 0 };
        std::thread::sleep(Duration::from_millis(if left.is_empty() { 50 } else { 500 }));
    }
    wait_if_ending();
    // Both helpers stay in the same monitored, killable sandbox as Wine.
    // Policy kills and explicit kills still act on the cgroup immediately.
    if let Some(server) = &told.wineserver {
        // (Wine starts no app before it has done its own work on the folder.)
        let saved = shutdown_wine(server).and_then(|()| prefix.as_deref().map_or(Ok(()), zts_linux::prefix::note_whole));
        if let Err(e) = saved {
            zts_core::say_err!("zts-init: Wine registry shutdown: {e}");
        }
    } else if beside.as_mut().is_some_and(|beside| matches!(beside.try_wait(), Ok(None))) {
        end_linux_programs();
    }
    if let Some(signal) = status.signal() {
        // SAFETY: restore the default disposition before re-raising the
        // signal, so the launcher sees the target's termination status.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
        std::process::exit(128 + signal);
    }
    std::process::exit(status.code().unwrap_or(125));
}

#[cfg(not(target_os = "linux"))]
fn main() {
    zts_core::say_err!("zts-init only runs on Linux");
    std::process::exit(69);
}
