//! A terminal of its own for a title that is started from one.
//!
//! The title never gets the terminal of the user: whoever holds that can read what is typed into it, also for the shell
//! once `zts run … &` is in the background. zts hands on what the title writes to its own terminal, and what is typed as
//! long as zts itself is in the foreground (installers for Linux ask their questions this way).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// How much of the end of what was written is kept.
const KEPT: usize = 32 * 1024;
const LOOK: Duration = Duration::from_millis(100);

pub struct Terminal {
    over: Arc<AtomicBool>,
    writes: Option<JoinHandle<Vec<u8>>>,
    typing: Option<JoinHandle<()>>,
}

impl Terminal {
    /// The title's end of a new terminal, and what connects it with the user's one: `shown` is written to, `typed` (if
    /// there is one) is read while `may_type` says so.
    pub fn open(typed: Option<File>, shown: File, may_type: impl Fn() -> bool + Send + 'static) -> io::Result<(File, Self)> {
        let (ours, theirs) = pair()?;
        let over = Arc::new(AtomicBool::new(false));
        let (ended, size_of) = (Arc::clone(&over), shown.try_clone()?);
        copy_size(&size_of, &ours);
        let from = ours.try_clone()?;
        let writes = std::thread::Builder::new().name("zts-tty-out".into()).spawn(move || show(from, shown, &size_of, &ended))?;
        let mut terminal = Self { over: Arc::clone(&over), writes: Some(writes), typing: None };
        if let Some(typed) = typed {
            let ended = Arc::clone(&over);
            terminal.typing = Some(std::thread::Builder::new().name("zts-tty-in".into()).spawn(move || hand_on(&typed, ours, may_type, &ended))?);
        }
        Ok((theirs, terminal))
    }

    /// Whether what the user types reaches the title.
    pub fn is_typed(&self) -> bool {
        self.typing.is_some()
    }

    /// The end of what the title wrote, once it has ended. The user's terminal is as it was before.
    pub fn end(mut self) -> String {
        String::from_utf8_lossy(&self.stop()).into_owned()
    }

    fn stop(&mut self) -> Vec<u8> {
        self.over.store(true, Ordering::SeqCst);
        if let Some(typing) = self.typing.take() {
            let _ = typing.join();
        }
        self.writes.take().and_then(|w| w.join().ok()).unwrap_or_default()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Whether what is typed into the terminal `fd` is meant for this process: it is in the foreground there, or the terminal
/// is not one that has a shell in it.
pub fn in_foreground(fd: RawFd) -> bool {
    // SAFETY: plain system calls without memory.
    let (group, own) = unsafe { (libc::tcgetpgrp(fd), libc::getpgrp()) };
    group == own || (group == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY))
}

/// A new terminal: the end that is read and written for the user, and the one a program is given.
fn pair() -> io::Result<(File, File)> {
    // SAFETY: checked system calls; `name` is a buffer of the length that is passed.
    unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let ours = File::from_raw_fd(fd);
        let mut name = [0 as libc::c_char; 128];
        if libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 || libc::ptsname_r(fd, name.as_mut_ptr(), name.len()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let path = std::ffi::CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned();
        let theirs = OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOCTTY).open(path)?;
        Ok((ours, theirs))
    }
}

fn size(of: &File) -> Option<libc::winsize> {
    let mut size = MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: TIOCGWINSZ fills one `winsize`.
    (unsafe { libc::ioctl(of.as_raw_fd(), libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0).then(|| unsafe { size.assume_init() })
}

/// The title's terminal is as large as the user's.
fn copy_size(from: &File, to: &File) {
    if let (Some(want), Some(have)) = (size(from), size(to)) {
        if (want.ws_row, want.ws_col) != (have.ws_row, have.ws_col) {
            // SAFETY: TIOCSWINSZ reads one `winsize`.
            unsafe { libc::ioctl(to.as_raw_fd(), libc::TIOCSWINSZ, &want) };
        }
    }
}

/// Waits up to [`LOOK`] for something to read.
fn readable(fd: RawFd) -> bool {
    let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut poll, 1, LOOK.as_millis() as i32) > 0 && poll.revents & libc::POLLIN != 0 }
}

/// Hands on what the title writes until it is `over` and nothing is left, and gives the end of it.
fn show(mut from: File, mut to: File, size_of: &File, over: &AtomicBool) -> Vec<u8> {
    let mut kept: Vec<u8> = Vec::new();
    let mut new = [0u8; 16 * 1024];
    loop {
        let last = over.load(Ordering::SeqCst);
        copy_size(size_of, &from);
        if !readable(from.as_raw_fd()) {
            if last {
                return kept;
            }
            // (Without a program at the other end there is nothing to wait for either.)
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let Ok(n) = from.read(&mut new) else { continue };
        // Nobody may be looking any more.
        let _ = to.write_all(&new[..n]);
        kept.extend_from_slice(&new[..n]);
        kept.drain(..kept.len().saturating_sub(KEPT));
    }
}

/// Hands on what is typed until it is `over`, one key at a time: what a line is, and what is shown of it, is decided by the
/// title's own terminal. Ctrl-C stays with zts, which ends the title.
fn hand_on(typed: &File, mut to: File, may_type: impl Fn() -> bool, over: &AtomicBool) {
    // With these held back, a terminal that is another job's answers with an error and does not stop zts, which watches
    // the title.
    // SAFETY: a signal set of this thread only.
    unsafe {
        let mut set = MaybeUninit::<libc::sigset_t>::zeroed();
        libc::sigemptyset(set.as_mut_ptr());
        libc::sigaddset(set.as_mut_ptr(), libc::SIGTTIN);
        libc::sigaddset(set.as_mut_ptr(), libc::SIGTTOU);
        libc::pthread_sigmask(libc::SIG_BLOCK, set.as_ptr(), std::ptr::null_mut());
    }
    let mut keys: Option<Keys> = None;
    let mut new = [0u8; 1024];
    while !over.load(Ordering::SeqCst) {
        if !may_type() {
            // The shell has set the terminal up for itself.
            if let Some(keys) = keys.take() {
                std::mem::forget(keys);
            }
            std::thread::sleep(LOOK);
            continue;
        }
        if keys.is_none() {
            keys = Keys::of(typed.as_raw_fd());
        }
        if !readable(typed.as_raw_fd()) {
            continue;
        }
        match (&*typed).read(&mut new) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&new[..n]).is_err() {
                    break;
                }
            }
            Err(_) => std::thread::sleep(LOOK),
        }
    }
    if !may_type() {
        std::mem::forget(keys);
    }
}

/// The user's terminal while it gives every key at once and shows none by itself; dropping this puts it back.
struct Keys {
    fd: RawFd,
    before: libc::termios,
}

impl Keys {
    fn of(fd: RawFd) -> Option<Self> {
        let mut before = MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: tcgetattr fills one `termios`, tcsetattr reads one.
        unsafe {
            if libc::tcgetattr(fd, before.as_mut_ptr()) != 0 {
                return None;
            }
            let before = before.assume_init();
            let mut keys = before;
            keys.c_lflag &= !(libc::ICANON | libc::ECHO | libc::IEXTEN);
            keys.c_iflag &= !(libc::ICRNL | libc::INLCR | libc::IXON);
            keys.c_cc[libc::VMIN] = 1;
            keys.c_cc[libc::VTIME] = 0;
            (libc::tcsetattr(fd, libc::TCSANOW, &keys) == 0).then_some(Self { fd, before })
        }
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        // SAFETY: `before` came from tcgetattr on the same terminal.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.before) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};
    use std::time::Instant;

    /// The user's terminal: what they see and type, and the end that zts was started with.
    struct User {
        screen: File,
        zts: File,
        seen: String,
    }

    impl User {
        fn new() -> Self {
            let (screen, zts) = pair().unwrap();
            User { screen, zts, seen: String::new() }
        }
        fn types(&mut self, keys: &str) {
            self.screen.write_all(keys.as_bytes()).unwrap();
        }
        fn sees(&mut self, what: &str) -> bool {
            let end = Instant::now() + Duration::from_secs(5);
            while Instant::now() < end {
                if self.seen.contains(what) {
                    return true;
                }
                let mut new = [0u8; 4096];
                if readable(self.screen.as_raw_fd()) {
                    let n = self.screen.read(&mut new).unwrap();
                    self.seen.push_str(&String::from_utf8_lossy(&new[..n]));
                }
            }
            false
        }
        fn modes(&self) -> (libc::tcflag_t, libc::tcflag_t) {
            let mut t = MaybeUninit::<libc::termios>::zeroed();
            // SAFETY: tcgetattr fills one `termios`.
            let t = unsafe {
                assert_eq!(libc::tcgetattr(self.zts.as_raw_fd(), t.as_mut_ptr()), 0);
                t.assume_init()
            };
            (t.c_lflag, t.c_iflag)
        }
        /// `script` in a terminal of its own.
        fn runs(&self, script: &str, may_type: impl Fn() -> bool + Send + 'static) -> (Child, Terminal) {
            let (theirs, terminal) = Terminal::open(Some(self.zts.try_clone().unwrap()), self.zts.try_clone().unwrap(), may_type).unwrap();
            let child = Command::new("bash").args(["-c", script]).stdin(theirs.try_clone().unwrap()).stdout(theirs.try_clone().unwrap()).stderr(theirs).spawn().unwrap();
            (child, terminal)
        }
    }

    /// `Do you accept the license?`: an installer that asks in text gets its answer, and the user sees what they type.
    #[test]
    fn a_question_is_answered_from_the_keyboard() {
        let mut user = User::new();
        let before = user.modes();
        let (mut child, terminal) = user.runs("read -p 'License? ' x; echo \"got <$x>\"; read -s -n1 -p 'Key? ' k; echo \"key <$k>\"", || true);
        assert!(user.sees("License? "), "{}", user.seen);
        user.types("yes\r");
        assert!(user.sees("got <yes>"), "{}", user.seen);
        assert_eq!(user.seen.matches("yes").count(), 2, "shown once as typed, once as answered: {}", user.seen);
        assert!(user.sees("Key? "), "{}", user.seen);
        user.types("q");
        assert!(user.sees("key <q>"), "a single key needs no Enter: {}", user.seen);
        assert!(child.wait().unwrap().success());
        assert!(terminal.end().contains("got <yes>"));
        assert_eq!(user.modes(), before, "the user's terminal is as it was");
    }

    /// A title can neither open nor read the terminal zts was started from.
    #[test]
    fn the_title_has_another_terminal_than_the_user() {
        let mut user = User::new();
        let (mut child, terminal) = user.runs("readlink /proc/self/fd/0 /proc/self/fd/1 /proc/self/fd/2; echo done", || true);
        assert!(user.sees("done"), "{}", user.seen);
        child.wait().unwrap();
        let theirs = std::fs::read_link(format!("/proc/self/fd/{}", user.zts.as_raw_fd())).unwrap().display().to_string();
        let said = terminal.end();
        assert!(said.contains("/dev/pts/") && !said.lines().any(|l| l.trim() == theirs), "{said} {theirs}");
    }

    /// `zts run game &`, then a password for something else: it is typed for the shell.
    #[test]
    fn what_is_typed_while_zts_is_in_the_background_stays_with_the_shell() {
        let mut user = User::new();
        let before = user.modes();
        let (mut child, terminal) = user.runs("read -t 1 x; echo \"got <$x>\"", || false);
        user.types("password\n");
        assert!(user.sees("got <>"), "{}", user.seen);
        child.wait().unwrap();
        drop(terminal);
        assert_eq!(user.modes(), before);
        let mut line = [0u8; 64];
        let n = (&user.zts).read(&mut line).unwrap();
        assert_eq!(&line[..n], b"password\n");
    }

    #[test]
    fn the_size_is_the_user_s_and_what_was_written_last_is_not_lost() {
        let mut user = User::new();
        let screen = user.screen.as_raw_fd();
        // SAFETY: TIOCSWINSZ reads one `winsize`.
        let resize = |rows, cols| unsafe { libc::ioctl(screen, libc::TIOCSWINSZ, &libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 }) };
        resize(31, 97);
        let (mut child, terminal) = user.runs("stty size; read x; stty size; seq 1 5000; echo THE END", || true);
        assert!(user.sees("31 97"), "{}", user.seen);
        resize(40, 120);
        std::thread::sleep(Duration::from_millis(400));
        user.types("\r");
        assert!(user.sees("40 120") && user.sees("THE END"), "{}", user.seen);
        child.wait().unwrap();
        assert!(terminal.end().trim_end().ends_with("THE END"));
    }
}
