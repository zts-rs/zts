//! Small libc helpers.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

pub fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn cvt_long(r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn cstring(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

/// poll() a single fd. Returns revents (0 on timeout). Retries on EINTR.
pub fn poll_one(fd: &impl AsRawFd, events: libc::c_short, timeout: Duration) -> io::Result<libc::c_short> {
    poll_raw(fd.as_raw_fd(), events, timeout)
}

pub fn poll_raw(fd: RawFd, events: libc::c_short, timeout: Duration) -> io::Result<libc::c_short> {
    let mut pfd = libc::pollfd { fd, events, revents: 0 };
    let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    loop {
        let r = unsafe { libc::poll(&mut pfd, 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok(if r == 0 { 0 } else { pfd.revents });
    }
}

pub fn mkfifo(path: &Path, mode: libc::mode_t) -> io::Result<()> {
    let c = cstring(path)?;
    cvt(unsafe { libc::mkfifo(c.as_ptr(), mode) }).map(|_| ())
}

pub fn getuid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn getgid() -> u32 {
    unsafe { libc::getgid() }
}

/// `true` if a process with this pid exists in our pid namespace.
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
    r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// The signals that ask a program to end: Ctrl+C, `kill` or signing out, a closed terminal.
pub const END_REQUESTS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Has the program of `cmd` ignore [`END_REQUESTS`]. For bwrap: with it ends the whole sandbox at once, and then the app
/// in there cannot save anything. `zts-init` listens to them instead, and whoever started bwrap ends it in the end.
pub fn deaf_to_end_requests(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: only signal(2) between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            for signal in END_REQUESTS {
                if libc::signal(signal, libc::SIG_IGN) == libc::SIG_ERR {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

static ASKED_TO_END: AtomicI32 = AtomicI32::new(0);

extern "C" fn note_request(signal: libc::c_int) {
    ASKED_TO_END.store(signal, Ordering::SeqCst);
}

/// While it lives, the signals that ask a program to end (Ctrl+C, a closed terminal, `kill`, signing out) are noted
/// instead of ending it on the spot. One that is ignored (`nohup`) stays ignored.
pub struct EndRequests {
    before: Vec<(libc::c_int, libc::sigaction)>,
}

impl EndRequests {
    pub fn catch() -> io::Result<EndRequests> {
        ASKED_TO_END.store(0, Ordering::SeqCst);
        let mut asked = EndRequests { before: Vec::new() };
        for signal in END_REQUESTS {
            // SAFETY: plain sigaction(2) calls on zeroed structures; the handler only stores to an atomic.
            unsafe {
                let mut before: libc::sigaction = std::mem::zeroed();
                cvt(libc::sigaction(signal, std::ptr::null(), &mut before))?;
                if before.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut noted: libc::sigaction = std::mem::zeroed();
                noted.sa_sigaction = note_request as extern "C" fn(libc::c_int) as usize;
                noted.sa_flags = libc::SA_RESTART;
                cvt(libc::sigaction(signal, &noted, std::ptr::null_mut()))?;
                asked.before.push((signal, before));
            }
        }
        Ok(asked)
    }

    /// The signal that asked, if one did.
    pub fn signal(&self) -> Option<libc::c_int> {
        Some(ASKED_TO_END.load(Ordering::SeqCst)).filter(|s| *s != 0)
    }
}

impl Drop for EndRequests {
    fn drop(&mut self) {
        for (signal, before) in &self.before {
            // SAFETY: puts back what sigaction(2) returned for this signal.
            unsafe { libc::sigaction(*signal, before, std::ptr::null_mut()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The app must end with zts, and its record with it: a signal that would end zts on the spot is only noted.
    #[test]
    fn a_request_to_end_is_noted_and_does_not_end_zts() {
        for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            // (A shell that runs the tests in the background has them ignore Ctrl+C.)
            unsafe { libc::signal(signal, libc::SIG_DFL) };
            let asked = EndRequests::catch().unwrap();
            assert_eq!(asked.signal(), None);
            unsafe { libc::raise(signal) };
            assert_eq!(asked.signal(), Some(signal));
        }
    }
}
