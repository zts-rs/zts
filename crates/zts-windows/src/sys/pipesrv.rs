//! The supervisor's control pipe: one user-only, local-only instance, created
//! with `FILE_FLAG_FIRST_PIPE_INSTANCE` so nobody can squat the name first.
//! Clients connect with `SECURITY_IDENTIFICATION` so a fake server could not
//! act as them.

use std::io;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use super::{last_code, last_error, wide, win_error, Handle, Local};
use crate::pipe::{self, PipeRequest, ReplyWait};
use crate::platform::{ControlRequest, ControlServer, CONTROL_REPLY_GRACE};

const MAX_LINE: usize = 512;
/// How long a client gets to read a written reply and close.
const REPLY_READ_MS: u32 = 2000;

/// The client side reads synchronously (its handle is not overlapped).
fn read_line(h: &Handle) -> io::Result<String> {
    let mut buf = [0u8; MAX_LINE];
    let mut n = 0u32;
    // SAFETY: valid handle and buffer.
    if unsafe { ReadFile(h.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, null_mut()) } == 0 {
        return Err(last_error("reading the control pipe"));
    }
    Ok(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

fn write_all(h: &Handle, s: &str) -> io::Result<()> {
    let mut n = 0u32;
    // SAFETY: valid handle and buffer.
    if unsafe { WriteFile(h.0, s.as_ptr(), s.len() as u32, &mut n, null_mut()) } == 0 || n as usize != s.len() {
        return Err(last_error("writing the control pipe"));
    }
    Ok(())
}

pub struct Server {
    /// Set once, by `drop`: a manual-reset event every wait of the server thread also waits on (connect, read, the
    /// supervisor's answer, write, the retry pause), so a stop that arrives before, during or between operations is
    /// never lost and the thread always ends promptly.
    stop: Arc<Handle>,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer for Server {}

impl Server {
    pub fn start(name: &str, owner_sid: &str, tx: Sender<ControlRequest>) -> io::Result<Server> {
        let sddl = wide(&format!("D:P(A;;GA;;;{owner_sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: valid SDDL; freed by `Local`.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
            return Err(last_error("building the pipe's access list"));
        }
        let _sd = Local(sd);
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let w = wide(name);
        // SAFETY: valid name and attributes.
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX_LINE as u32,
                MAX_LINE as u32,
                0,
                &sa,
            )
        };
        let pipe = Handle::new(h, &format!("creating {name} (is another supervisor running?)"))?;
        let stop = Arc::new(new_event("CreateEvent(control pipe stop)")?);
        let done = new_event("CreateEvent(control pipe I/O)")?;
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new().name("zts-control-pipe".into()).spawn(move || serve(pipe, done, stop2, tx))?;
        Ok(Server { stop, thread: Some(thread) })
    }
}

/// A fresh manual-reset, initially clear event.
fn new_event(what: &str) -> io::Result<Handle> {
    // SAFETY: default security, manual reset, not signalled, unnamed.
    Handle::new(unsafe { CreateEventW(null(), 1, 0, null()) }, what)
}

fn is_set(event: &Handle) -> bool {
    // SAFETY: a valid event handle.
    unsafe { WaitForSingleObject(event.0, 0) == WAIT_OBJECT_0 }
}

/// How one overlapped operation on the server pipe ended.
enum Io {
    /// Completed; the byte count.
    Done(u32),
    /// The server is stopping; the operation was ended and awaited.
    Stopped,
    /// Failed with this Windows error code.
    Failed(u32),
}

/// [`overlapped_for`] with no time limit, ended by `stop`.
fn overlapped(pipe: &Handle, done: &Handle, stop: &Handle, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> Io {
    overlapped_for(pipe, done, Some(stop), INFINITE, start)
}

/// Start ONE overlapped operation on `pipe` (`start` gets the OVERLAPPED and returns the API's BOOL) and wait for it,
/// for `stop` if given, or until `wait_ms` has passed. A wait that ends without the operation (stopped, timed out or
/// failed) ends it with `CancelIoEx` and waits until the kernel is done with it, so the buffer and the OVERLAPPED are
/// never left in use.
fn overlapped_for(pipe: &Handle, done: &Handle, stop: Option<&Handle>, wait_ms: u32, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> Io {
    if stop.is_some_and(is_set) {
        return Io::Stopped;
    }
    // SAFETY: zeroed POD; the event is ours and outlives the operation (it is awaited on every path below).
    let mut ov: OVERLAPPED = unsafe { zeroed() };
    ov.hEvent = done.0;
    // SAFETY: valid event handle.
    unsafe { ResetEvent(done.0) };
    let mut n = 0u32;
    if start(&mut ov) == 0 {
        let code = last_code();
        if code != ERROR_IO_PENDING {
            return Io::Failed(code);
        }
        let handles = [done.0, stop.map_or(done.0, |s| s.0)];
        // Without a stop event only the first handle is waited on.
        let count = if stop.is_some() { 2 } else { 1 };
        // SAFETY: `count` valid event handles.
        let w = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, wait_ms) };
        if w != WAIT_OBJECT_0 {
            let wait_error = last_code(); // only meaningful if the wait itself failed
            // SAFETY: the operation above is the only one in flight on this handle.
            unsafe { CancelIoEx(pipe.0, &ov) };
            // SAFETY: waits for the cancelled (or just completed) operation.
            unsafe { GetOverlappedResult(pipe.0, &ov, &mut n, 1) };
            return if w == WAIT_OBJECT_0 + 1 { Io::Stopped } else { Io::Failed(wait_error) };
        }
    }
    // SAFETY: the operation has completed (synchronously, or its event was signalled).
    if unsafe { GetOverlappedResult(pipe.0, &ov, &mut n, 1) } == 0 {
        return Io::Failed(last_code());
    }
    Io::Done(n)
}

fn serve(pipe: Handle, done: Handle, stop: Arc<Handle>, tx: Sender<ControlRequest>) {
    loop {
        // SAFETY: a valid overlapped server handle; `ov` is owned by `overlapped` until the connect is over.
        let connected = match overlapped(&pipe, &done, &stop, |ov| unsafe { ConnectNamedPipe(pipe.0, ov) }) {
            // A client that connected before the call answers ERROR_PIPE_CONNECTED.
            Io::Done(_) | Io::Failed(ERROR_PIPE_CONNECTED) => true,
            Io::Stopped => return,
            Io::Failed(_) => false,
        };
        if connected {
            let Some(reply) = handle_one(&pipe, &done, &stop, &tx) else {
                // SAFETY: valid pipe handle; nothing is in flight on it.
                unsafe { DisconnectNamedPipe(pipe.0) };
                return;
            };
            let line = pipe::format_reply(&reply);
            // The request was carried out, so its answer is written even if the server is being stopped: bounded, and
            // deliberately not ended by `stop` (a short reply into the pipe's buffer completes at once unless the
            // client is gone, which fails the write).
            // SAFETY: `line` and the OVERLAPPED outlive the write (`overlapped_for` awaits it on every path).
            let wrote = overlapped_for(&pipe, &done, None, REPLY_READ_MS, |ov| unsafe { WriteFile(pipe.0, line.as_ptr(), line.len() as u32, null_mut(), ov) });
            if let Io::Done(_) = wrote {
                // `DisconnectNamedPipe` discards what the client has not read. The client closes its end after it
                // has read the reply, which ends this read. Bounded, and deliberately not ended by `stop`: the
                // answer to the last request before the supervisor exits must arrive too.
                let mut end = [0u8; 1];
                let b = end.as_mut_ptr();
                // SAFETY: `end` and the OVERLAPPED outlive the read (`overlapped_for` awaits it on every path).
                let _ = overlapped_for(&pipe, &done, None, REPLY_READ_MS, |ov| unsafe { ReadFile(pipe.0, b, 1, null_mut(), ov) });
            }
        }
        // SAFETY: valid pipe handle; nothing is in flight on it.
        unsafe { DisconnectNamedPipe(pipe.0) };
        // A connect that failed is retried after a pause that a stop ends at once.
        // SAFETY: a valid event handle.
        if !connected && unsafe { WaitForSingleObject(stop.0, 100) } == WAIT_OBJECT_0 {
            return;
        }
    }
}

/// One request from the connected client. `None` = the server is stopping (nothing is written back).
fn handle_one(pipe: &Handle, done: &Handle, stop: &Handle, tx: &Sender<ControlRequest>) -> Option<Result<String, String>> {
    let mut client_pid = 0u32;
    // SAFETY: valid connected pipe.
    if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut client_pid) } == 0 {
        return Some(Err("refused: cannot identify the caller".into()));
    }
    // A client that connects and then sends nothing (or stalls mid-request) holds this read only until the stop.
    let mut buf = [0u8; MAX_LINE];
    let read = {
        let b = buf.as_mut_ptr();
        // SAFETY: `buf` and the OVERLAPPED outlive the read (`overlapped` awaits it on every path).
        overlapped(pipe, done, stop, |ov| unsafe { ReadFile(pipe.0, b, MAX_LINE as u32, null_mut(), ov) })
    };
    let line = match read {
        Io::Done(n) => String::from_utf8_lossy(&buf[..n as usize]).into_owned(),
        Io::Stopped => return None,
        Io::Failed(code) => return Some(Err(win_error("reading the control pipe", code).to_string())),
    };
    let req = match pipe::parse_request(&line) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
    };
    let (rtx, rrx) = mpsc::channel();
    // One deadline for both ends: the supervisor refuses the request unapplied once it has passed, and this server
    // waits a grace period longer, so a request the loop started before the deadline is still answered.
    let r = ControlRequest::new(req, client_pid, rtx);
    let wait_until = r.deadline + CONTROL_REPLY_GRACE;
    if tx.send(r).is_err() {
        return Some(Err("the supervisor is shutting down".to_string()));
    }
    match pipe::await_reply(&rrx, wait_until, || is_set(stop)) {
        ReplyWait::Answer(r) => Some(r),
        // Past the grace, the loop may still be working on it: say so instead of implying nothing happened.
        ReplyWait::TimedOut => Some(Err("the supervisor did not answer in time; the request may still have been carried out (`zts status` shows the state)".to_string())),
        ReplyWait::Stopped => None,
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // SAFETY: a valid event handle; the thread sees it in whatever wait it is in, or before its next one.
        unsafe { SetEvent(self.stop.0) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn connect(name: &str, wait_ms: u32) -> io::Result<Handle> {
    let w = wide(name);
    for _ in 0..2 {
        // SAFETY: valid name; identification-level impersonation only.
        let h = unsafe { CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, null_mut()) };
        match Handle::new(h, &format!("connecting to {name}")) {
            Ok(h) => return Ok(h),
            Err(_) if last_code() == ERROR_PIPE_BUSY => {
                // SAFETY: valid name.
                unsafe { WaitNamedPipeW(w.as_ptr(), wait_ms) };
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, format!("{name} stayed busy")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `DisconnectNamedPipe` discards what has not been read, so a client that reads a moment after the reply was
    /// written must still get it.
    #[test]
    fn a_reply_the_client_reads_late_still_arrives() {
        let name = format!("\\\\.\\pipe\\zts_test_reply_{}", std::process::id());
        let (tx, rx) = mpsc::channel::<ControlRequest>();
        let _server = Server::start(&name, &crate::sys::hostinfo::user_sid().unwrap(), tx).unwrap();
        let supervisor = std::thread::spawn(move || rx.recv().unwrap().reply.send(Ok("late reply".into())).unwrap());
        let h = connect(&name, 5000).unwrap();
        let mode = PIPE_READMODE_MESSAGE;
        // SAFETY: valid handle; only the read mode is changed.
        assert!(unsafe { SetNamedPipeHandleState(h.0, &mode, null(), null()) } != 0);
        write_all(&h, "status\n").unwrap();
        supervisor.join().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let reply = read_line(&h).unwrap();
        assert!(reply.contains("late reply"), "{reply:?}");
    }
}

/// One request; returns the raw reply line.
pub fn request(name: &str, req: PipeRequest) -> io::Result<String> {
    let h = connect(name, 5000)?;
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: valid handle; only the read mode is changed.
    if unsafe { SetNamedPipeHandleState(h.0, &mode, null(), null()) } == 0 {
        return Err(last_error("SetNamedPipeHandleState"));
    }
    let line = match req {
        PipeRequest::Freeze => "freeze\n",
        PipeRequest::Resume => "resume\n",
        PipeRequest::Status => "status\n",
    };
    write_all(&h, line)?;
    read_line(&h)
}
