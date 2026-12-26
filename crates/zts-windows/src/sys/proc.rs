//! Processes and job objects: creation times, suspend/resume (ntdll), thread
//! suspend counts, launching into a job at creation, exit codes.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, SYNCHRONIZE};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation, OpenJobObjectW, QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, InitializeProcThreadAttributeList, OpenProcess,
    OpenEventW, OpenThread, ResetEvent, ResumeThread, SetEvent, SetPriorityClass, SuspendThread, TerminateProcess, UpdateProcThreadAttribute, WaitForMultipleObjects, WaitForSingleObject, INFINITE, CREATE_NO_WINDOW, HIGH_PRIORITY_CLASS, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, PROC_THREAD_ATTRIBUTE_JOB_LIST, QueryFullProcessImageNameW, STARTUPINFOEXW,
    THREAD_SUSPEND_RESUME, CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use super::{last_code, last_error, wide, Handle, Local};
use crate::ctl::{JobCtl, Liveness, ProcessCtl};
use crate::helpers::Spawned;
use crate::platform::{JobLimits, ProcId};
use crate::wire;

const JOB_OBJECT_ALL_ACCESS: u32 = 0x1F_001F;
/// `JobObjectFreezeInformation` (not in windows-sys 0.59).
const JOB_OBJECT_FREEZE_INFORMATION_CLASS: i32 = 18;

#[repr(C)]
struct JobFreezeInformation {
    /// Bit 0: FreezeOperation.
    flags: u32,
    freeze: u8,
    swap: u8,
    reserved: [u8; 2],
    wake_high: u32,
    wake_low: u32,
}

fn filetime(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn open_process(pid: u32, access: u32) -> io::Result<Handle> {
    // SAFETY: plain open by pid.
    Handle::new(unsafe { OpenProcess(access, 0, pid) }, &format!("OpenProcess {pid}"))
}

fn handle_creation_time(h: HANDLE) -> io::Result<u64> {
    // SAFETY: zeroed POD out-parameters, valid handle.
    unsafe {
        let (mut c, mut e, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) = (zeroed(), zeroed(), zeroed(), zeroed());
        if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) == 0 {
            return Err(last_error("GetProcessTimes"));
        }
        Ok(filetime(c))
    }
}

/// Open `pid` and confirm it is still the process created at `created`.
fn open_checked(pid: u32, created: u64, access: u32) -> io::Result<Handle> {
    let h = open_process(pid, access | PROCESS_QUERY_LIMITED_INFORMATION)?;
    if handle_creation_time(h.0)? != created {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("process {pid} exited (its id was reused)")));
    }
    Ok(h)
}

type NtProcFn = unsafe extern "system" fn(HANDLE) -> i32;

fn ntdll_fn(name: &[u8]) -> io::Result<NtProcFn> {
    let ntdll = wide("ntdll.dll");
    // SAFETY: ntdll is always loaded; `name` is NUL-terminated.
    unsafe {
        let m = GetModuleHandleW(ntdll.as_ptr());
        match GetProcAddress(m, name.as_ptr()) {
            // SAFETY: NtSuspendProcess/NtResumeProcess take one handle and return NTSTATUS.
            Some(f) => Ok(std::mem::transmute::<unsafe extern "system" fn() -> isize, NtProcFn>(f)),
            None => Err(io::Error::other(format!("ntdll has no {}", String::from_utf8_lossy(&name[..name.len() - 1])))),
        }
    }
}

pub fn current() -> ProcId {
    // SAFETY: no preconditions; the pseudo-handle needs no close.
    let pid = unsafe { GetCurrentProcessId() };
    let created = handle_creation_time(unsafe { GetCurrentProcess() }).unwrap_or(0);
    ProcId { pid, created }
}

/// zts's threads wait nearly all the time; when one has something to read, it goes before every thread of a program at
/// normal priority. A program zts starts gets the normal class (`CreateProcessW` hands on only a LOWER one).
pub fn go_first() -> io::Result<()> {
    // SAFETY: the pseudo-handle of this process.
    if unsafe { SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS) } == 0 {
        return Err(last_error("SetPriorityClass"));
    }
    Ok(())
}

/// Process control, plus the handles of the processes zts started (so their
/// exit codes can be read without racing pid reuse).
#[derive(Default)]
pub struct Procs {
    started: Mutex<HashMap<(u32, u64), Handle>>,
}

/// `ERROR_INVALID_PARAMETER`: what `OpenProcess` says for a pid that does not exist.
const ERROR_INVALID_PARAMETER: i32 = 87;

impl ProcessCtl for Procs {
    fn liveness(&self, pid: u32, created: u64) -> Liveness {
        // SYNCHRONIZE: a process that has exited still answers GetProcessTimes
        // (with the same creation time) while anything holds a handle to it,
        // so only the wait tells running from exited.
        // SAFETY: plain open by pid.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            let code = super::last_code();
            return if code == ERROR_INVALID_PARAMETER as u32 { Liveness::Exited } else { Liveness::Indeterminate(format!("OpenProcess {pid}: Windows error {code}")) };
        }
        let h = Handle(raw);
        match handle_creation_time(h.0) {
            Ok(c) if c != created => return Liveness::Exited,
            Ok(_) => {}
            Err(e) => return Liveness::Indeterminate(e.to_string()),
        }
        match wait_handle(h.0, 0) {
            Ok(None) => Liveness::Alive,
            Ok(Some(_)) => Liveness::Exited,
            Err(e) => Liveness::Indeterminate(e.to_string()),
        }
    }
    fn creation_time(&self, pid: u32) -> io::Result<u64> {
        let h = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        handle_creation_time(h.0)
    }
    fn image_path(&self, pid: u32) -> io::Result<String> {
        PinnedProc::open(pid)?.image_path()
    }
    fn suspend(&self, pid: u32, created: u64) -> io::Result<()> {
        let h = open_checked(pid, created, PROCESS_SUSPEND_RESUME)?;
        // SAFETY: valid handle with suspend rights.
        let st = unsafe { ntdll_fn(b"NtSuspendProcess\0")?(h.0) };
        if st < 0 {
            return Err(io::Error::other(format!("NtSuspendProcess {pid}: status {st:#x}")));
        }
        Ok(())
    }
    fn resume(&self, pid: u32, created: u64) -> io::Result<()> {
        let h = open_checked(pid, created, PROCESS_SUSPEND_RESUME)?;
        // SAFETY: valid handle with resume rights.
        let st = unsafe { ntdll_fn(b"NtResumeProcess\0")?(h.0) };
        if st < 0 {
            return Err(io::Error::other(format!("NtResumeProcess {pid}: status {st:#x}")));
        }
        Ok(())
    }
    fn thread_suspend_counts(&self, pid: u32, created: u64) -> io::Result<Vec<u32>> {
        // Hold the process open so its id cannot be reused while we look.
        let _p = open_checked(pid, created, 0)?;
        // SAFETY: snapshot of all threads.
        let snap = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }, "CreateToolhelp32Snapshot")?;
        // SAFETY: zeroed POD with its size set.
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut counts = Vec::new();
        // SAFETY: valid snapshot and entry.
        let mut more = unsafe { Thread32First(snap.0, &mut te) } != 0;
        while more {
            if te.th32OwnerProcessID == pid {
                // SAFETY: open by thread id.
                let t = Handle::new(unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID) }, "OpenThread")?;
                // SuspendThread returns the previous count; ResumeThread undoes our +1.
                // SAFETY: valid thread handle.
                let prev = unsafe { SuspendThread(t.0) };
                if prev == u32::MAX {
                    return Err(last_error("SuspendThread"));
                }
                // SAFETY: valid thread handle.
                unsafe { ResumeThread(t.0) };
                counts.push(prev);
            }
            // SAFETY: valid snapshot and entry.
            more = unsafe { Thread32Next(snap.0, &mut te) } != 0;
        }
        Ok(counts)
    }
}

/// The most report zts keeps (the probe's is a few KB).
const CAPTURE_LIMIT: usize = 1 << 20;

/// What the probe sent over the report pipe, read on a thread of its own so a full pipe never
/// blocks the probe. The lifecycle (the reader never starts before setup is confirmed, a cancel is
/// never lost, drop always cancels and joins) is the platform-neutral
/// [`crate::capture::CaptureThread`]; the pipe under it is [`ReportReader`].
pub type Capture = crate::capture::CaptureThread;

/// The server end of one probe run's report pipe (see [`crate::platform::ReportServer`]).
pub struct ReportPipe {
    handle: Arc<Handle>,
    path: String,
}

impl crate::platform::ReportServer for ReportPipe {
    fn pipe_path(&self) -> &str {
        &self.path
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Reserve the report pipe: an unguessable name from the OS generator, a single instance created
/// with `FILE_FLAG_FIRST_PIPE_INSTANCE` (a name that is taken FAILS instead of joining the other
/// pipe), local clients only, and a protected access list that names only the user and SYSTEM.
/// Overlapped, so connecting and reading can both be cancelled.
pub fn open_report_pipe(owner_sid: &str) -> io::Result<ReportPipe> {
    let path = crate::boxcfg::report_pipe_path(&zts_core::canary::random_hex(crate::boxcfg::REPORT_PIPE_TOKEN_LEN / 2));
    crate::boxcfg::report_pipe_grant(&path).map_err(io::Error::other)?; // the name has exactly the shape the grant allows
    let sddl = wide(&format!("D:P(A;;GA;;;{owner_sid})(A;;GA;;;SY)"));
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: valid SDDL; freed by `Local`.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(last_error("building the report pipe's access list"));
    }
    let _sd = Local(sd);
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    let w = wide(&path);
    // SAFETY: valid name and attributes.
    let handle = Handle::new(
        unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                64 * 1024,
                0,
                &sa,
            )
        },
        "reserving the report pipe",
    )?;
    Ok(ReportPipe { handle: Arc::new(handle), path })
}

impl ReportPipe {
    /// Start waiting for the probe on a thread of its own (parked until [`Capture::start`]): it
    /// waits for ONE client, hands that client's pid to `bind` (which must confirm it is the
    /// probe, in this run's box) BEFORE reading a byte, then reads to EOF. Connecting, binding and
    /// reading are all ended by the capture's cancel (a timeout cancels and joins it).
    pub fn capture(&self, bind: impl FnOnce(u32) -> Result<(), String> + Send + 'static, state: Arc<crate::capture::ReportState>) -> io::Result<Capture> {
        let cancel = Arc::new(new_event("CreateEvent(cancel)")?);
        let reader = ReportReader { pipe: self.handle.clone(), done: new_event("CreateEvent(read)")?, cancel: cancel.clone(), bind: Some(Box::new(bind)), state: state.clone() };
        crate::capture::CaptureThread::spawn(reader, CAPTURE_LIMIT, move || {
            // Giving the report up is one decision with the go-ahead: abandon first, so a check that
            // finishes right now can no longer authorize the byte, then wake every wait.
            state.abandon();
            // SAFETY: a valid event handle kept alive by the Arc this closure owns.
            unsafe { SetEvent(cancel.0) };
        })
    }
}

type Bind = Box<dyn FnOnce(u32) -> Result<(), String> + Send + 'static>;

/// The report pipe's reader. Every wait is on the operation's own event AND a manual-reset cancel
/// event (a persistent signal, so a cancel that arrives before, during or between operations is
/// never lost), and a pending operation is then ended with `CancelIoEx` and awaited, so the
/// buffer and the OVERLAPPED are never left in use.
struct ReportReader {
    pipe: Arc<Handle>,
    /// Signalled by the operation's completion (manual-reset, reset before each one).
    done: Handle,
    /// Set by the canceller: stays set.
    cancel: Arc<Handle>,
    /// Until the first client has connected and been checked.
    bind: Option<Bind>,
    /// Connected / go-ahead decision, shared with the waiter and the cancel.
    state: Arc<crate::capture::ReportState>,
}

impl ReportReader {
    /// Wait for the one client (`ConnectNamedPipe`, overlapped; a client that connected before the
    /// call answers `ERROR_PIPE_CONNECTED`). `Ok(false)` = cancelled first.
    fn connect(&mut self) -> io::Result<bool> {
        // SAFETY: valid event handle.
        if unsafe { WaitForSingleObject(self.cancel.0, 0) } == WAIT_OBJECT_0 {
            return Ok(false);
        }
        // SAFETY: zeroed POD; the event is ours and outlives the operation (it is awaited below).
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = self.done.0;
        // SAFETY: valid event handle.
        unsafe { ResetEvent(self.done.0) };
        // SAFETY: a valid overlapped server handle; `ov` stays alive until the connect completed or was cancelled and awaited.
        if unsafe { ConnectNamedPipe(self.pipe.0, &mut ov) } != 0 {
            return Ok(true);
        }
        match super::last_code() {
            ERROR_PIPE_CONNECTED => return Ok(true),
            ERROR_IO_PENDING => {}
            code => return Err(super::win_error("waiting for the probe to connect to the report pipe", code)),
        }
        let handles = [self.done.0, self.cancel.0];
        // SAFETY: two valid event handles.
        let w = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        let mut n = 0u32;
        if w == WAIT_OBJECT_0 {
            // SAFETY: the connect completed.
            return if unsafe { GetOverlappedResult(self.pipe.0, &ov, &mut n, 1) } != 0 {
                Ok(true)
            } else {
                match super::last_code() {
                    ERROR_PIPE_CONNECTED => Ok(true),
                    code => Err(super::win_error("connecting the report pipe", code)),
                }
            };
        }
        let wait_error = super::last_code(); // only meaningful if the wait itself failed
        // Cancelled (or the wait failed): end the connect and wait until the kernel is done with `ov`.
        // SAFETY: the connect above is the only operation on this handle.
        unsafe { CancelIoEx(self.pipe.0, &ov) };
        // SAFETY: waits for the cancelled (or just completed) connect.
        unsafe { GetOverlappedResult(self.pipe.0, &ov, &mut n, 1) };
        if w == WAIT_OBJECT_0 + 1 {
            Ok(false)
        } else {
            Err(super::win_error("waiting for the probe to connect", wait_error))
        }
    }
}

impl ReportReader {
    /// Disconnect the connected client (see [`disconnect`]).
    fn release_client(&self) {
        disconnect(&self.pipe);
    }

    /// Send the one-byte go-ahead (`REPORT_ACK`). `Ok(false)` = cancelled first.
    fn write_ack(&mut self) -> io::Result<bool> {
        let byte = [crate::probe::REPORT_ACK];
        // SAFETY: zeroed POD; the event is ours and outlives the write (it is awaited below).
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = self.done.0;
        // SAFETY: valid event handle.
        unsafe { ResetEvent(self.done.0) };
        let mut n = 0u32;
        // SAFETY: valid overlapped handle; `byte` and `ov` stay alive until the write completed or was cancelled and awaited.
        let ok = unsafe { WriteFile(self.pipe.0, byte.as_ptr(), 1, null_mut(), &mut ov) };
        if ok == 0 {
            let code = super::last_code();
            if code != ERROR_IO_PENDING {
                return Err(super::win_error("sending the go-ahead to the probe", code));
            }
            let handles = [self.done.0, self.cancel.0];
            // SAFETY: two valid event handles.
            let w = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if w != WAIT_OBJECT_0 {
                let wait_error = super::last_code();
                // SAFETY: the write above is the only operation in flight on this handle.
                unsafe { CancelIoEx(self.pipe.0, &ov) };
                // SAFETY: waits for the cancelled (or just completed) write.
                unsafe { GetOverlappedResult(self.pipe.0, &ov, &mut n, 1) };
                return if w == WAIT_OBJECT_0 + 1 { Ok(false) } else { Err(super::win_error("waiting to send the go-ahead", wait_error)) };
            }
        }
        // SAFETY: the write has completed.
        if unsafe { GetOverlappedResult(self.pipe.0, &ov, &mut n, 1) } == 0 {
            return Err(last_error("sending the go-ahead to the probe"));
        }
        if n != 1 {
            return Err(io::Error::other("the go-ahead to the probe was not written whole"));
        }
        Ok(true)
    }
}

impl crate::capture::PipeReader for ReportReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<crate::capture::ReadStep> {
        use crate::capture::ReadStep;
        if let Some(bind) = self.bind.take() {
            if !self.connect()? {
                return Ok(ReadStep::Cancelled);
            }
            // Something is connected: its report is in flight from here on, whether or not it passes the
            // check below (the waiter gives a connected probe the whole deadline).
            self.state.mark_connected();
            let mut pid = 0u32;
            // SAFETY: a connected server handle and a valid out-pointer.
            if unsafe { GetNamedPipeClientProcessId(self.pipe.0, &mut pid) } == 0 {
                let e = last_error("GetNamedPipeClientProcessId");
                self.release_client();
                return Err(e);
            }
            // Nothing the client sends is read before it is known to be the probe. The check runs on
            // a thread of its own and is waited for only until the cancel signal: a driver query that
            // never returns cannot hold this reader (and so the run's deadline) hostage. The check
            // and the cancel meet at the go-ahead gate (`ReportState`): the byte is sent only if the
            // gate was taken for it, and a client that is not authorized (refused, or the report
            // abandoned) is disconnected at once, so a refused probe, blocked on that byte, exits
            // now instead of at the deadline.
            let cancel = self.cancel.clone();
            let pipe = self.pipe.clone();
            let end = crate::capture::bind_then_authorize(
                move || bind(pid),
                &self.state,
                move || {
                    // SAFETY: a valid event handle kept alive by the Arc this closure owns.
                    unsafe { WaitForSingleObject(cancel.0, 0) == WAIT_OBJECT_0 }
                },
                std::time::Duration::from_millis(25),
                move || disconnect(&pipe),
            );
            match end {
                crate::capture::BindEnd::Authorized => {}
                crate::capture::BindEnd::Cancelled => return Ok(ReadStep::Cancelled),
                crate::capture::BindEnd::Rejected(why) => return Err(io::Error::other(why)),
            }
            // The client is verified and the gate is ours: let it send. (It is blocked on this byte, so it
            // is alive and unchanged until now.)
            if !self.write_ack()? {
                return Ok(ReadStep::Cancelled);
            }
        }
        // SAFETY: valid event handle.
        if unsafe { WaitForSingleObject(self.cancel.0, 0) } == WAIT_OBJECT_0 {
            return Ok(ReadStep::Cancelled);
        }
        // SAFETY: zeroed POD; the event is ours and outlives the read (it is awaited below).
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = self.done.0;
        // SAFETY: valid event handle.
        unsafe { ResetEvent(self.done.0) };
        let mut n = 0u32;
        // SAFETY: valid overlapped handle; `buf` and `ov` stay alive until the read has completed or
        // been cancelled and awaited on every path below.
        let ok = unsafe { ReadFile(self.pipe.0, buf.as_mut_ptr(), buf.len() as u32, null_mut(), &mut ov) };
        if ok == 0 {
            let code = super::last_code();
            if matches!(code, ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) {
                return Ok(ReadStep::Eof);
            }
            if code != ERROR_IO_PENDING {
                return Err(super::win_error("reading the probe's report", code));
            }
            let handles = [self.done.0, self.cancel.0];
            // SAFETY: two valid event handles.
            let w = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if w != WAIT_OBJECT_0 {
                let wait_error = super::last_code(); // only meaningful if the wait itself failed
                // Cancelled (or the wait failed): end the read and wait until the kernel is done with `buf` and `ov`.
                // SAFETY: the read above is the only one on this handle.
                unsafe { CancelIoEx(self.pipe.0, &ov) };
                // SAFETY: waits for the cancelled (or just completed) read.
                let got = unsafe { GetOverlappedResult(self.pipe.0, &ov, &mut n, 1) };
                if w != WAIT_OBJECT_0 + 1 {
                    return Err(super::win_error("waiting for the probe's report", wait_error));
                }
                if got == 0 {
                    let code = super::last_code();
                    return match code {
                        ERROR_OPERATION_ABORTED => Ok(ReadStep::Cancelled),
                        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => Ok(ReadStep::Eof),
                        c => Err(super::win_error("reading the probe's report", c)),
                    };
                }
                // The read completed before the cancel took effect: its bytes count; the next read sees the cancel.
                return Ok(ReadStep::Data(n as usize));
            }
        }
        // SAFETY: the read has completed (synchronously, or its event was signalled).
        if unsafe { GetOverlappedResult(self.pipe.0, &ov, &mut n, 1) } == 0 {
            let code = super::last_code();
            if matches!(code, ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) {
                return Ok(ReadStep::Eof);
            }
            return Err(super::win_error("reading the probe's report", code));
        }
        // A successful zero-byte read can follow a zero-byte write. The reader keeps draining.
        Ok(ReadStep::Data(n as usize))
    }
}

/// End the connection to the client of a server pipe handle with nothing in flight on it (the
/// connect has completed, no read or write has started): the client's next read or write fails
/// with a broken pipe, so a probe waiting for the go-ahead byte learns at once that it was refused.
fn disconnect(pipe: &Handle) {
    // SAFETY: a valid pipe server handle; no overlapped operation is pending on it at the call sites.
    unsafe { DisconnectNamedPipe(pipe.0) };
}

/// A fresh manual-reset, initially clear event.
fn new_event(what: &str) -> io::Result<Handle> {
    // SAFETY: default security, manual reset, not signalled, unnamed.
    Handle::new(unsafe { CreateEventW(null(), 1, 0, null()) }, what)
}

/// A process pinned by ONE handle (`PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`): while it
/// is held the pid cannot be reused, so the Sandboxie box query by pid, the image path and the
/// wait for exit all concern the same process.
pub struct PinnedProc {
    h: Handle,
}

impl PinnedProc {
    pub fn open(pid: u32) -> io::Result<PinnedProc> {
        Ok(PinnedProc { h: open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)? })
    }

    /// The executable image (`QueryFullProcessImageNameW`, Win32 path), read from the pinned handle.
    pub fn image_path(&self) -> io::Result<String> {
        let mut buf = vec![0u16; 4096];
        let mut len = buf.len() as u32;
        // SAFETY: a valid process handle and a buffer of `len` UTF-16 units.
        if unsafe { QueryFullProcessImageNameW(self.h.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            return Err(last_error("QueryFullProcessImageNameW"));
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    /// Wait up to `ms` for the process to end. `true` = it has exited.
    pub fn wait_exit(&self, ms: u32) -> io::Result<bool> {
        Ok(wait_handle(self.h.0, ms)?.is_some())
    }
}

impl Procs {
    /// `CreateProcessW(app, argv)` with the job `job_name` assigned at
    /// creation. `env: None` = a minimal system environment (never the host's).
    pub fn spawn_in_job(&self, app: &str, argv: &[String], cwd: &str, env: Option<&[(String, String)]>, job_name: &str) -> io::Result<ProcId> {
        let job = Job::open(job_name)?;
        match self.spawn(app, argv, cwd, env, Some(&job)) {
            Spawned::Started(id) => Ok(id),
            Spawned::NotStarted(e) => Err(e),
            // The process is in the job (kill-on-close), so the caller's job
            // handling still ends it; the failure is reported as it is.
            Spawned::Unnamed { pid, error } => Err(io::Error::other(format!("process {pid} was started but could not be identified: {error}"))),
        }
    }

    /// A process outside any zts job (Sandboxie's own tools), minimal environment.
    pub fn spawn_plain(&self, app: &str, argv: &[String]) -> Spawned {
        let dir = crate::winpath::parent(app).unwrap_or_else(|| "C:\\".into());
        self.spawn(app, argv, &dir, None, None)
    }

    fn spawn(&self, app: &str, argv: &[String], cwd: &str, env: Option<&[(String, String)]>, job: Option<&Job>) -> Spawned {
        let env_vec;
        let env = match env {
            Some(e) => e,
            None => match minimal_env() {
                Ok(v) => {
                    env_vec = v;
                    &env_vec
                }
                Err(e) => return Spawned::NotStarted(e),
            },
        };
        let mut block = match wire::env_block(env) {
            Ok(b) => b,
            Err(e) => return Spawned::NotStarted(io::Error::other(e)),
        };
        let mut cmd = wide(&wire::command_line(argv));
        let (app_w, cwd_w) = (wide(app), wide(cwd));

        // No standard handles and no inherited handles at all: Start.exe carries nothing of the
        // boxed process's stdio, and nothing of zts's must reach it.
        let attr_count = u32::from(job.is_some()).max(1);
        let mut size = 0usize;
        // SAFETY: size query for the attributes used.
        unsafe { InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut size) };
        let mut attrs = vec![0u8; size];
        let list = attrs.as_mut_ptr() as *mut c_void;
        // SAFETY: buffer of `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(list, attr_count, 0, &mut size) } == 0 {
            return Spawned::NotStarted(last_error("InitializeProcThreadAttributeList"));
        }
        let jobs: [HANDLE; 1] = [job.map_or(null_mut(), |j| j.0 .0)];
        let result = (|| {
            // SAFETY: `jobs` outlives CreateProcessW below.
            if job.is_some() && unsafe { UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST as usize, jobs.as_ptr() as *const c_void, size_of::<[HANDLE; 1]>(), null_mut(), null()) } == 0 {
                return Spawned::NotStarted(last_error("UpdateProcThreadAttribute(JOB_LIST)"));
            }
            // SAFETY: zeroed POD with its size set.
            let mut si: STARTUPINFOEXW = unsafe { zeroed() };
            si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            si.lpAttributeList = list;
            // SAFETY: zeroed POD out-parameter.
            let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
            // SAFETY: every pointer is valid for the call; only the listed handles (if any) are inherited.
            let ok = unsafe {
                CreateProcessW(
                    app_w.as_ptr(),
                    cmd.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    block.as_mut_ptr() as *const c_void,
                    cwd_w.as_ptr(),
                    &si.StartupInfo,
                    &mut pi,
                )
            };
            if ok == 0 {
                return Spawned::NotStarted(last_error(&format!("starting {app}")));
            }
            // From here a process EXISTS. Whatever goes wrong next must not read as
            // "nothing was started".
            let process = Handle(pi.hProcess);
            drop(Handle(pi.hThread));
            let created = match handle_creation_time(process.0) {
                Ok(c) => c,
                Err(e) => {
                    // It cannot be named, so no journal entry can describe it: end it
                    // through the handle CreateProcessW gave us and wait for it. Only a
                    // confirmed exit lets the caller treat the start as not having happened.
                    // SAFETY: the process handle returned by CreateProcessW (full access).
                    let ended = unsafe { TerminateProcess(process.0, 1) } != 0 || matches!(wait_handle(process.0, 0), Ok(Some(_)));
                    return match (ended, wait_handle(process.0, 5_000)) {
                        (true, Ok(Some(_))) => Spawned::NotStarted(io::Error::other(format!("process {} was started, could not be identified ({e}), and was ended", pi.dwProcessId))),
                        _ => Spawned::Unnamed { pid: pi.dwProcessId, error: e },
                    };
                }
            };
            let id = ProcId { pid: pi.dwProcessId, created };
            self.started.lock().unwrap_or_else(|e| e.into_inner()).insert((id.pid, id.created), process);
            Spawned::Started(id)
        })();
        // SAFETY: initialised above.
        unsafe { DeleteProcThreadAttributeList(list) };
        result
    }

    /// End a process this `Procs` started (a helper that must not outlive its
    /// caller). A process that already exited is fine.
    pub fn terminate_started(&self, p: ProcId) -> io::Result<()> {
        let map = self.started.lock().unwrap_or_else(|e| e.into_inner());
        let Some(h) = map.get(&(p.pid, p.created)) else { return Ok(()) };
        // SAFETY: a process handle we own, created with full access.
        if unsafe { TerminateProcess(h.0, 1) } == 0 && self.exit_code_locked(h.0)?.is_none() {
            return Err(last_error("TerminateProcess"));
        }
        Ok(())
    }

    fn exit_code_locked(&self, h: HANDLE) -> io::Result<Option<i32>> {
        wait_handle(h, 0)
    }

    /// `None` while it runs.
    pub fn exit_code(&self, p: ProcId) -> io::Result<Option<i32>> {
        self.wait(p, 0)
    }

    /// Wait up to `ms`; `None` = still running.
    pub fn wait(&self, p: ProcId, ms: u32) -> io::Result<Option<i32>> {
        let map = self.started.lock().unwrap_or_else(|e| e.into_inner());
        let h = match map.get(&(p.pid, p.created)) {
            Some(h) => h.0,
            None => {
                drop(map);
                // Not ours: open it (checked against its creation time).
                let h = open_checked(p.pid, p.created, SYNCHRONIZE)?;
                return wait_handle(h.0, ms);
            }
        };
        drop(map);
        wait_handle(h, ms)
    }
}

/// The watchdog process (see [`crate::platform::Watchdog`]); dropping this closes the handle, nothing more.
pub struct WatchdogProc {
    process: Handle,
    /// The instance it watches: the name of the event it signals once it is armed.
    instance: String,
}

/// The session-local event a watchdog creates, and keeps open for as long as it lives, once it is armed. An object of
/// this name exists exactly while an armed watchdog does, so finding it also proves the watchdog is alive.
fn armed_event_name(instance: &str) -> Vec<u16> {
    wide(&format!("Local\\zts-watchdog-{instance}"))
}

/// Called by the watchdog process itself (see [`crate::platform::Platform::watchdog_armed`]). The handle is kept for
/// the rest of the process's life on purpose. A name that is already taken is refused: nothing else may claim it.
pub fn arm_watchdog(instance: &str) -> io::Result<()> {
    let name = armed_event_name(instance);
    // SAFETY: default security, manual reset, not signalled, a NUL-terminated name.
    let h = unsafe { CreateEventW(null(), 1, 0, name.as_ptr()) };
    let h = Handle::new(h, "CreateEventW(watchdog armed)")?;
    if last_code() == ERROR_ALREADY_EXISTS {
        return Err(io::Error::other("the watchdog's event name is already taken by another process"));
    }
    std::mem::forget(h);
    Ok(())
}

impl crate::platform::Watchdog for WatchdogProc {
    fn is_running(&self) -> io::Result<bool> {
        Ok(wait_handle(self.process.0, 0)?.is_none())
    }
    fn is_armed(&self) -> io::Result<bool> {
        let name = armed_event_name(&self.instance);
        // SAFETY: a NUL-terminated name; SYNCHRONIZE is all that is asked for.
        let h = unsafe { OpenEventW(SYNCHRONIZE, 0, name.as_ptr()) };
        if h.is_null() {
            return match last_code() {
                ERROR_FILE_NOT_FOUND => Ok(false),
                _ => Err(last_error("OpenEventW(watchdog armed)")),
            };
        }
        drop(Handle(h));
        Ok(true)
    }
    fn disarm(self: Box<Self>) -> io::Result<()> {
        // SAFETY: the process handle CreateProcessW returned (full access).
        if unsafe { TerminateProcess(self.process.0, 0) } == 0 && wait_handle(self.process.0, 0)?.is_none() {
            return Err(last_error("ending the watchdog"));
        }
        match wait_handle(self.process.0, 5_000)? {
            Some(_) => Ok(()),
            None => Err(io::Error::new(io::ErrorKind::TimedOut, "the watchdog is still running 5 s after it was ended")),
        }
    }
}

/// Start the watchdog. It gets nothing of this process's but its environment: no handles (a copy of a lock file's
/// would keep the title locked, one of an output pipe would keep the caller's reader waiting), no standard streams,
/// no console of ours (Ctrl+C or closing the window must not take it along) and no job of ours. If zts itself runs
/// in a job that lets processes leave, the watchdog leaves it too.
pub fn spawn_watchdog(app: &str, argv: &[String], instance: &str) -> io::Result<WatchdogProc> {
    let app_w = wide(app);
    let dir = wide(&crate::winpath::parent(app).unwrap_or_else(|| "C:\\".into()));
    let start = |flags: u32| -> io::Result<PROCESS_INFORMATION> {
        let mut cmd = wide(&wire::command_line(argv));
        // SAFETY: zeroed POD with its size set; the three standard handles stay null.
        let mut si: STARTUPINFOW = unsafe { zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        // SAFETY: zeroed POD out-parameter.
        let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
        // SAFETY: every pointer is valid for the call; no handle is inherited; a null environment is zts's own.
        let ok = unsafe { CreateProcessW(app_w.as_ptr(), cmd.as_mut_ptr(), null(), null(), 0, flags, null(), dir.as_ptr(), &si, &mut pi) };
        if ok == 0 {
            return Err(last_error("starting the watchdog"));
        }
        Ok(pi)
    };
    let flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    // The first attempt fails if a job zts is in does not let processes leave it.
    let pi = start(flags | CREATE_BREAKAWAY_FROM_JOB).or_else(|_| start(flags))?;
    drop(Handle(pi.hThread));
    Ok(WatchdogProc { process: Handle(pi.hProcess), instance: instance.to_string() })
}

/// See [`crate::platform::Platform::wait_for_exit`].
pub fn wait_for_exit(pid: u32, created: u64) -> io::Result<()> {
    // SAFETY: plain open by pid.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        let code = super::last_code();
        return if code == ERROR_INVALID_PARAMETER as u32 { Ok(()) } else { Err(super::win_error("opening the supervisor", code)) };
    }
    // Held through the wait, so the id cannot be reused under it.
    let h = Handle(raw);
    if handle_creation_time(h.0)? != created {
        return Ok(()); // the id names another process: ours is gone
    }
    match wait_handle(h.0, INFINITE)? {
        Some(_) => Ok(()),
        None => Err(io::Error::other(format!("waiting for process {pid} returned early"))),
    }
}

/// See [`crate::ctl::SbieCtl::end_box_process`]: open `pid` (TERMINATE + query + SYNCHRONIZE) and hold that
/// handle, so the id cannot be reused, while `box_of` asks Sandboxie which box the process is in;
/// `TerminateProcess` only if that is `box_name`.
pub(crate) fn end_pinned(pid: u32, box_name: &str, box_of: impl FnOnce() -> io::Result<Option<String>>) -> io::Result<crate::ctl::DirectEnd> {
    use crate::ctl::DirectEnd;
    use windows_sys::Win32::System::Threading::PROCESS_TERMINATE;
    // SAFETY: plain open by pid.
    let raw = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        let code = super::last_code();
        return if code == ERROR_INVALID_PARAMETER as u32 { Ok(DirectEnd::Gone) } else { Err(super::win_error(&format!("OpenProcess {pid} to end it"), code)) };
    }
    let h = Handle(raw);
    if wait_handle(h.0, 0)?.is_some() {
        return Ok(DirectEnd::Gone);
    }
    match box_of()? {
        Some(b) if b.eq_ignore_ascii_case(box_name) => {}
        other => return Ok(DirectEnd::NotInBox(other)),
    }
    // SAFETY: valid handle with terminate rights, held since before the box was asked.
    if unsafe { TerminateProcess(h.0, 1) } == 0 {
        return Err(last_error(&format!("TerminateProcess {pid}")));
    }
    Ok(DirectEnd::Ended)
}

fn wait_handle(h: HANDLE, ms: u32) -> io::Result<Option<i32>> {
    // SAFETY: valid process handle.
    match unsafe { WaitForSingleObject(h, ms) } {
        WAIT_OBJECT_0 => {
            let mut code = 0u32;
            // SAFETY: valid handle; the process has exited.
            if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                return Err(last_error("GetExitCodeProcess"));
            }
            Ok(Some(code as i32))
        }
        WAIT_TIMEOUT => Ok(None),
        _ => Err(last_error("WaitForSingleObject")),
    }
}

/// [`wire::helper_env`] for this machine's Windows folder.
fn minimal_env() -> io::Result<Vec<(String, String)>> {
    wire::helper_env(&super::hostinfo::windows_dir()?).map_err(io::Error::other)
}

/// A named job object (`Local\<name>`, hidden from the box by `ClosedIpcPath`).
pub struct Job(Handle, String);

impl Job {
    /// Kill-on-close, no breakaway, access for `owner_sid` only.
    pub fn create(name: &str, owner_sid: &str, limits: JobLimits) -> io::Result<Job> {
        let sddl = wide(&format!("D:P(A;;GA;;;{owner_sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: valid SDDL; `sd` is freed by `Local`.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
            return Err(last_error("building the job's access list"));
        }
        let _sd = Local(sd);
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let n = wide(&format!("Local\\{name}"));
        // SAFETY: valid attributes and name.
        let h = Handle::new(unsafe { CreateJobObjectW(&sa, n.as_ptr()) }, &format!("CreateJobObjectW {name}"))?;
        if super::last_code() == windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("job {name} already exists")));
        }
        // SAFETY: zeroed POD.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(m) = limits.memory_bytes {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = usize::try_from(m).unwrap_or(usize::MAX);
        }
        if let Some(n) = limits.active_processes {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = n;
        }
        // SAFETY: valid handle and struct.
        if unsafe { SetInformationJobObject(h.0, JobObjectExtendedLimitInformation, &info as *const _ as *const c_void, size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) } == 0 {
            return Err(last_error("setting job limits"));
        }
        Ok(Job(h, name.to_string()))
    }

    /// Puts a running process of ours into the job. (Its handle is still held by who started it, so the id is its own.)
    pub fn add(&self, pid: u32) -> io::Result<()> {
        let p = open_process(pid, PROCESS_SET_QUOTA | PROCESS_TERMINATE)?;
        // SAFETY: valid handles.
        if unsafe { AssignProcessToJobObject(self.0 .0, p.0) } == 0 {
            return Err(last_error("AssignProcessToJobObject"));
        }
        Ok(())
    }

    pub fn open(name: &str) -> io::Result<Job> {
        let n = wide(&format!("Local\\{name}"));
        // SAFETY: valid name.
        let h = Handle::new(unsafe { OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, 0, n.as_ptr()) }, &format!("OpenJobObjectW {name}"))?;
        Ok(Job(h, name.to_string()))
    }
}

impl JobCtl for Job {
    fn name(&self) -> &str {
        &self.1
    }
    fn set_frozen(&self, frozen: bool) -> io::Result<()> {
        let info = JobFreezeInformation { flags: 1, freeze: u8::from(frozen), swap: 0, reserved: [0; 2], wake_high: 0, wake_low: 0 };
        // SAFETY: valid handle and struct.
        if unsafe { SetInformationJobObject(self.0 .0, JOB_OBJECT_FREEZE_INFORMATION_CLASS, &info as *const _ as *const c_void, size_of::<JobFreezeInformation>() as u32) } == 0 {
            return Err(last_error("job freeze"));
        }
        Ok(())
    }
    fn contains(&self, pid: u32) -> io::Result<bool> {
        let p = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut r = 0;
        // SAFETY: valid handles.
        if unsafe { IsProcessInJob(p.0, self.0 .0, &mut r) } == 0 {
            return Err(last_error("IsProcessInJob"));
        }
        Ok(r != 0)
    }
    fn terminate(&self) -> io::Result<()> {
        // SAFETY: valid handle.
        if unsafe { TerminateJobObject(self.0 .0, 1) } == 0 {
            return Err(last_error("TerminateJobObject"));
        }
        Ok(())
    }
    fn active_processes(&self) -> io::Result<u32> {
        // SAFETY: a valid job handle (created or opened with full access) and a zeroed struct of the size the class takes.
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        let ok = unsafe { QueryInformationJobObject(self.0 .0, JobObjectBasicAccountingInformation, &mut info as *mut _ as *mut c_void, size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32, null_mut()) };
        if ok == 0 {
            return Err(last_error("QueryInformationJobObject"));
        }
        Ok(info.ActiveProcesses)
    }
}
