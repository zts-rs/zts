//! `zts-init`: first program inside the sandbox.
//!
//! `zts-init --ctl <socket> -- <program> [args…]`
//!
//! 1. connect to the supervisor's control socket (before any filter exists),
//! 2. install the seccomp user-notify filter and send the listener fd
//!    (or an error code if the kernel refused),
//! 3. wait for "go"; anything else → exit without running the program,
//! 4. close the socket and the listener (CLOEXEC as well), start the program,
//! 5. stay until it and every program it left running have ended (a launcher
//!    closes itself once the game runs), then let Wine save its registry.
//!
//! If the title has a terminal, that becomes its controlling one (`/dev/tty`).
//!
//! Run as `xdg-open` (zts puts it in that place) it only says that a web page
//! was not opened: a browser in the sandbox has no network, and it would read
//! the decoys at its own place and end the title.
//!
//! The program can therefore never run unmonitored unless the supervisor
//! explicitly allowed it (lab test hook), and it never holds the listener.

#[cfg(target_os = "linux")]
fn shutdown_wine(wineserver: &std::ffi::OsStr) -> std::io::Result<()> {
    use std::io;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(5);
    // SIGINT gives wineserver a chance to save the registry. An unqualified
    // `-k` can escalate to SIGKILL before the save finishes.
    for arg in ["-k2", "-w"] {
        let mut helper = Command::new(wineserver)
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
    let (ctl, wineserver, cmd) = match args.as_slice() {
        [flag, ctl, dd, cmd @ ..] if flag == "--ctl" && dd == "--" && !cmd.is_empty() => (ctl, None, cmd),
        [flag, ctl, wine_flag, server, dd, cmd @ ..]
            if flag == "--ctl" && wine_flag == "--wineserver" && dd == "--" && !cmd.is_empty() =>
        {
            (ctl, Some(server), cmd)
        }
        _ => fail("usage: zts-init --ctl <socket> [--wineserver <path>] -- <program> [args…]"),
    };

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

    let status = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .status()
        .unwrap_or_else(|e| fail(format!("exec {}: {e}", cmd[0].to_string_lossy())));
    // One look can miss a program that is being started by one that ends at the same moment, so two in a row count.
    let mut quiet = 0;
    while quiet < 2 {
        let left = zts_linux::leftover::programs(std::path::Path::new("/proc"), std::process::id());
        quiet = if left.is_empty() { quiet + 1 } else { 0 };
        std::thread::sleep(Duration::from_millis(if left.is_empty() { 50 } else { 500 }));
    }
    // Both helpers stay in the same monitored, killable sandbox as Wine.
    // Policy kills and explicit kills still act on the cgroup immediately.
    if let Some(server) = wineserver {
        if let Err(e) = shutdown_wine(server) {
            zts_core::say_err!("zts-init: Wine registry shutdown: {e}");
        }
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
