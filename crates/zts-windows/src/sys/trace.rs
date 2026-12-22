//! ETW: one real-time session `zts-<tid>` with Microsoft-Windows-Kernel-Process
//! and Microsoft-Windows-Kernel-File, read on its own thread. Loss counters come
//! from `ControlTraceW(QUERY)`. Sysmon: an `EvtSubscribe` pull subscription.
//!
//! See `crate::wire` for the event layouts. Provider access is checked at startup.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_NO_MORE_ITEMS, ERROR_WMI_INSTANCE_NOT_FOUND, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_32_BIT_HEADER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::EventLog::{EvtClose, EvtNext, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeToFutureEvents, EVT_HANDLE};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use super::{wide, Handle};
use crate::monitors::{EtwEvent, EtwFilter, EtwSource, LossCounters, SysmonEvent, SysmonSource};
use crate::wire;

const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
/// WINEVENT_KEYWORD_PROCESS.
const KW_PROCESS: u64 = 0x10;
/// KERNEL_FILE_KEYWORD_CREATE | _CREATE_NEW_FILE: events 12 and 30, which carry
/// the file name. _FILENAME (0x10, NameCreate) is left off: it adds volume and
/// no open that those two do not report.
const KW_FILE: u64 = 0x80 | 0x1000;
const LEVEL_INFO: u8 = 4;
/// Events queued between the ETW thread and the monitor; a full queue is loss.
const QUEUE: usize = 65_536;
const NAME_BYTES: usize = 1024;

#[repr(C)]
struct Props {
    p: EVENT_TRACE_PROPERTIES,
    name: [u8; NAME_BYTES],
}

fn props() -> Box<Props> {
    // SAFETY: zeroed POD.
    let mut b: Box<Props> = Box::new(unsafe { zeroed() });
    b.p.Wnode.BufferSize = size_of::<Props>() as u32;
    b.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    b.p.Wnode.ClientContext = 1; // QPC timestamps
    b.p.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    b
}

fn enable_providers(control: CONTROLTRACE_HANDLE) -> Result<(), String> {
    for (name, g, kw) in [("Microsoft-Windows-Kernel-Process", KERNEL_PROCESS, KW_PROCESS), ("Microsoft-Windows-Kernel-File", KERNEL_FILE, KW_FILE)] {
        // SAFETY: valid handle and GUID.
        let r = unsafe { EnableTraceEx2(control, &g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, LEVEL_INFO, kw, 0, 0, null()) };
        if r != 0 {
            return Err(crate::monitors::provider_refused(name, r));
        }
    }
    Ok(())
}

/// `zts doctor`: whether THIS account can start a session and turn both providers on, tried for real with a session of
/// its own that is stopped at once. Group membership does not answer that (see [`crate::monitors::provider_refused`]).
pub fn check_providers() -> Result<(), String> {
    let session = format!("zts-doctor-{}", std::process::id());
    let name = wide(&session);
    let mut control = CONTROLTRACE_HANDLE { Value: 0 };
    let mut p = props();
    p.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    // SAFETY: `p` is sized for the (short) name; `name` is NUL-terminated.
    let r = unsafe { StartTraceW(&mut control, name.as_ptr(), &mut p.p) };
    if r != 0 {
        return Err(format!("StartTraceW {session}: Windows error {r} (is the user in Performance Log Users?)"));
    }
    let enabled = enable_providers(control);
    let mut q = props();
    // SAFETY: valid control handle.
    let s = unsafe { ControlTraceW(control, null(), &mut q.p, EVENT_TRACE_CONTROL_STOP) };
    enabled?;
    if s != 0 {
        return Err(format!("the test session {session} could not be stopped: Windows error {s}"));
    }
    Ok(())
}

/// `ControlTraceW` on a session found by name; `Ok(false)` = there is no session of that name.
fn control_by_name(session: &str, code: u32) -> std::io::Result<bool> {
    let name = wide(session);
    let mut q = props();
    // SAFETY: `name` is NUL-terminated; `q` has room for the names `ControlTraceW` writes back.
    match unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, name.as_ptr(), &mut q.p, code) } {
        0 => Ok(true),
        ERROR_WMI_INSTANCE_NOT_FOUND => Ok(false),
        e => Err(std::io::Error::from_raw_os_error(e as i32)),
    }
}

pub fn session_running(session: &str) -> std::io::Result<bool> {
    control_by_name(session, EVENT_TRACE_CONTROL_QUERY)
}

pub fn stop_session(session: &str) -> std::io::Result<()> {
    control_by_name(session, EVENT_TRACE_CONTROL_STOP).map(|_| ())
}

struct Ctx {
    tx: SyncSender<EtwEvent>,
    filter: EtwFilter,
    overflow: std::sync::atomic::AtomicU64,
    /// Events the session delivered that decoded (wanted or not).
    read: std::sync::atomic::AtomicU64,
    /// Records of an event the monitor depends on that did not decode (an unknown layout or version).
    undecoded: std::sync::atomic::AtomicU64,
    /// Per critical kind (`wire::CRITICAL_KINDS`): records that decoded, and records that did not. A kind seen but
    /// never decoded leaves the monitor blind to it, which no count of other records can make up for.
    kind_decoded: [std::sync::atomic::AtomicU64; 2],
    kind_undecoded: [std::sync::atomic::AtomicU64; 2],
}

unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record; UserContext is our boxed `Ctx`.
    let r = unsafe { &*rec };
    let ctx = unsafe { &*(r.UserContext as *const Ctx) };
    // SAFETY: UserData holds UserDataLength bytes.
    let data = if r.UserData.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(r.UserData as *const u8, r.UserDataLength as usize) } };
    let h = &r.EventHeader;
    let d = &h.EventDescriptor;
    let ptr = if u32::from(h.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
    let process_provider = guid_eq(&h.ProviderId, &KERNEL_PROCESS);
    let (ev, expected) = if process_provider {
        let ev = match d.Id {
            wire::PROCESS_START => wire::parse_process_start(d.Version, data).map(|(pid, created, ppid, image)| EtwEvent::ProcessStart { pid, ppid, created, image }),
            wire::PROCESS_STOP => wire::parse_process_stop(data).map(|pid| EtwEvent::ProcessStop { pid }),
            _ => None,
        };
        (ev, wire::process_event_is_expected(d.Id))
    } else if guid_eq(&h.ProviderId, &KERNEL_FILE) {
        (wire::parse_file_name(d.Id, d.Version, ptr, data).map(|path| EtwEvent::FileCreate { pid: h.ProcessId, path }), wire::file_event_is_expected(d.Id))
    } else {
        (None, false)
    };
    // Readiness counts what was DECODED: the session's own header records and records of a layout this build cannot
    // read would otherwise make a stream that shows the monitor nothing look healthy. A record of an event the
    // monitor depends on that does not decode is counted apart and named in the diagnostics.
    if expected || ev.is_some() {
        if let Some(slot) = wire::critical_slot(process_provider, d.Id) {
            let counts = if ev.is_some() { &ctx.kind_decoded } else { &ctx.kind_undecoded };
            // Release: whoever reads this count with Acquire also sees every decode counted before it.
            counts[slot].fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }
    match (&ev, expected) {
        (Some(_), _) => {
            ctx.read.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        (None, true) => {
            ctx.undecoded.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        (None, false) => {}
    }
    if let Some(ev) = ev {
        if ctx.filter.wants(&ev) && ctx.tx.try_send(ev).is_err() {
            ctx.overflow.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

pub struct EtwSession {
    name: Vec<u16>,
    control: CONTROLTRACE_HANDLE,
    rx: Receiver<EtwEvent>,
    ctx: *const Ctx,
    thread: Option<JoinHandle<u32>>,
    stopped: bool,
}

// SAFETY: the raw `ctx` pointer is only dereferenced for its atomic counter;
// the context lives until the processing thread is joined in `drop`.
unsafe impl Send for EtwSession {}

impl EtwSession {
    pub fn start(session: &str, filter: EtwFilter) -> Result<EtwSession, String> {
        let name = wide(session);
        if name.len() * 2 > NAME_BYTES {
            return Err("ETW session name too long".into());
        }
        let mut control = CONTROLTRACE_HANDLE { Value: 0 };
        let mut p = props();
        p.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.p.FlushTimer = 1;
        p.p.BufferSize = 256; // KB
        p.p.MinimumBuffers = 64;
        p.p.MaximumBuffers = 512;
        // SAFETY: `p` is sized for the name; `name` is NUL-terminated.
        let mut r = unsafe { StartTraceW(&mut control, name.as_ptr(), &mut p.p) };
        if r == ERROR_ALREADY_EXISTS {
            // A session left by a crashed supervisor of this title: stop it and retry.
            let _ = stop_session(session);
            // SAFETY: as above.
            r = unsafe { StartTraceW(&mut control, name.as_ptr(), &mut p.p) };
        }
        if r != 0 {
            return Err(format!("StartTraceW {session}: Windows error {r} (is the user in Performance Log Users?)"));
        }
        let stop = |control| {
            let mut q = props();
            // SAFETY: valid control handle.
            unsafe { ControlTraceW(control, null(), &mut q.p, EVENT_TRACE_CONTROL_STOP) };
        };
        if let Err(e) = enable_providers(control) {
            stop(control);
            return Err(e);
        }
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let ctx = Box::into_raw(Box::new(Ctx { tx, filter, overflow: Default::default(), read: Default::default(), undecoded: Default::default(), kind_decoded: Default::default(), kind_undecoded: Default::default() }));
        // SAFETY: zeroed POD; the callback and context stay valid until CloseTrace.
        let mut lf: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
        let mut lname = name.clone();
        lf.LoggerName = lname.as_mut_ptr();
        lf.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.Anonymous2.EventRecordCallback = Some(on_event);
        lf.Context = ctx as *mut c_void;
        // SAFETY: valid logfile struct.
        let th: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&mut lf) };
        if th.Value == u64::MAX {
            stop(control);
            // SAFETY: reclaim the context we leaked above.
            drop(unsafe { Box::from_raw(ctx) });
            return Err(format!("OpenTraceW: Windows error {}", super::last_code()));
        }
        let thread = std::thread::Builder::new()
            .name("zts-etw".into())
            .spawn(move || {
                // SAFETY: valid trace handle; blocks until the session stops.
                let r = unsafe { ProcessTrace(&th, 1, null(), null()) };
                // SAFETY: our handle.
                unsafe { CloseTrace(th) };
                r
            })
            .map_err(|e| e.to_string())?;
        Ok(EtwSession { name, control, rx, ctx, thread: Some(thread), stopped: false })
    }
}

impl EtwSession {
    /// `ProcessTrace` returned (or the worker is gone): no more events can arrive.
    fn worker_finished(&self) -> bool {
        self.thread.as_ref().map(|t| t.is_finished()).unwrap_or(true)
    }
}

impl EtwSource for EtwSession {
    fn next_event(&mut self, timeout: Duration) -> Result<Option<EtwEvent>, String> {
        match self.rx.recv_timeout(timeout) {
            Ok(e) => Ok(Some(e)),
            // The callback context keeps the sender alive until drop, so the
            // channel never disconnects: a finished worker is the stream end.
            Err(RecvTimeoutError::Timeout) if self.worker_finished() => Err("the ETW stream ended (ProcessTrace returned)".into()),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err("the ETW stream ended (ProcessTrace returned)".into()),
        }
    }

    fn loss_counters(&mut self) -> Result<LossCounters, String> {
        if self.worker_finished() {
            return Err("the ETW stream ended (ProcessTrace returned)".into());
        }
        let mut q = props();
        // SAFETY: valid handle and properties buffer.
        let r = unsafe { ControlTraceW(self.control, null(), &mut q.p, EVENT_TRACE_CONTROL_QUERY) };
        if r != 0 {
            return Err(format!("the ETW session is gone (ControlTraceW QUERY: Windows error {r})"));
        }
        // SAFETY: `ctx` lives until drop.
        let overflow = unsafe { (*self.ctx).overflow.load(std::sync::atomic::Ordering::Relaxed) };
        Ok(LossCounters { events_lost: u64::from(q.p.EventsLost), buffers_lost: u64::from(q.p.RealTimeBuffersLost) + u64::from(q.p.LogBuffersLost), queue_dropped: overflow })
    }

    fn flush(&mut self) -> Result<(), String> {
        let mut q = props();
        // SAFETY: valid handle and properties buffer.
        let r = unsafe { ControlTraceW(self.control, null(), &mut q.p, EVENT_TRACE_CONTROL_FLUSH) };
        if r != 0 {
            return Err(format!("ControlTraceW FLUSH: Windows error {r}"));
        }
        Ok(())
    }

    fn poke(&mut self) {
        // Opening any file is a Kernel-File create event; our own image is always there to read.
        let _ = std::env::current_exe().and_then(std::fs::File::open);
    }

    fn delivered(&mut self) -> u64 {
        // SAFETY: `ctx` lives until drop.
        unsafe { (*self.ctx).read.load(std::sync::atomic::Ordering::Relaxed) }
    }

    fn blind_kinds(&mut self) -> Vec<&'static str> {
        let load = |a: &[std::sync::atomic::AtomicU64; 2]| [a[0].load(std::sync::atomic::Ordering::Acquire), a[1].load(std::sync::atomic::Ordering::Acquire)];
        // SAFETY: `ctx` lives until drop.
        let ctx = unsafe { &*self.ctx };
        // The undecoded counts first, then the decoded ones. The counters only grow, so "blind" then means: an
        // undecodable record was seen, and not one record of that kind had decoded by the time of the later read.
        // Read the other way round, a valid record arriving between the two reads would be missing from `decoded`
        // while an undecodable one that came in the same gap is in `undecoded`, and a healthy session looks blind.
        let undecoded = load(&ctx.kind_undecoded);
        let decoded = load(&ctx.kind_decoded);
        wire::blind_kinds(decoded, undecoded)
    }

    fn describe(&mut self) -> String {
        let read = self.delivered();
        // SAFETY: `ctx` lives until drop.
        let undecoded = unsafe { (*self.ctx).undecoded.load(std::sync::atomic::Ordering::Relaxed) };
        let mut q = props();
        // SAFETY: valid handle and properties buffer.
        let r = unsafe { ControlTraceW(self.control, null(), &mut q.p, EVENT_TRACE_CONTROL_QUERY) };
        if r != 0 {
            return format!("[{read} event(s) decoded, {undecoded} of an expected kind not decodable; ControlTraceW QUERY: Windows error {r}]");
        }
        let p = &q.p;
        format!(
            "[{read} event(s) decoded, {undecoded} of an expected kind not decodable; {} buffer(s) of {} KB, {} free, {}..{} allowed, {} written]",
            p.NumberOfBuffers, p.BufferSize, p.FreeBuffers, p.MinimumBuffers, p.MaximumBuffers, p.BuffersWritten
        )
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            let mut q = props();
            // SAFETY: valid handle.
            unsafe { ControlTraceW(self.control, self.name.as_ptr(), &mut q.p, EVENT_TRACE_CONTROL_STOP) };
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // SAFETY: ProcessTrace has returned; no callback can run any more.
        drop(unsafe { Box::from_raw(self.ctx as *mut Ctx) });
    }
}

// ---------------------------------------------------------------------------
// Sysmon.

const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
const SYSMON_QUERY: &str = "*[System[(EventID=4 or EventID=12 or EventID=13 or EventID=14 or EventID=16)]]";

pub struct SysmonLog {
    signal: Handle,
    sub: EVT_HANDLE,
    service: String,
}

// SAFETY: event-log handles may be used from any thread.
unsafe impl Send for SysmonLog {}

impl SysmonLog {
    /// `None` = Sysmon is not installed (neither service name exists).
    pub fn open() -> Result<Option<SysmonLog>, String> {
        let service = match ["Sysmon64", "Sysmon"].into_iter().find(|s| super::sbie::service_running(s).is_ok()) {
            Some(s) => s.to_string(),
            None => return Ok(None),
        };
        // SAFETY: manual-reset off, initially unsignalled, unnamed.
        let signal = Handle::new(unsafe { CreateEventW(null(), 0, 0, null()) }, "CreateEventW").map_err(|e| e.to_string())?;
        let (c, q) = (wide(SYSMON_CHANNEL), wide(SYSMON_QUERY));
        // SAFETY: valid strings and event handle; pull mode (no callback).
        let sub = unsafe { EvtSubscribe(0, signal.0, c.as_ptr(), q.as_ptr(), 0, null(), None, EvtSubscribeToFutureEvents) };
        if sub == 0 {
            return Err(format!("subscribing to {SYSMON_CHANNEL}: Windows error {} (is the user in Event Log Readers?)", super::last_code()));
        }
        Ok(Some(SysmonLog { signal, sub, service }))
    }
}

impl SysmonSource for SysmonLog {
    fn service_running(&mut self) -> Result<bool, String> {
        super::sbie::service_running(&self.service).map_err(|e| e.to_string())
    }

    fn next_event(&mut self, timeout: Duration) -> Result<Option<SysmonEvent>, String> {
        loop {
            let mut ev: EVT_HANDLE = 0;
            let mut n = 0u32;
            // SAFETY: valid subscription; one handle out.
            if unsafe { EvtNext(self.sub, 1, &mut ev, 0, 0, &mut n) } == 0 {
                let code = super::last_code();
                if code != ERROR_NO_MORE_ITEMS {
                    return Err(format!("EvtNext: Windows error {code}"));
                }
                // SAFETY: valid event handle.
                return match unsafe { WaitForSingleObject(self.signal.0, timeout.as_millis().min(u128::from(u32::MAX)) as u32) } {
                    WAIT_OBJECT_0 => continue,
                    _ => Ok(None),
                };
            }
            let xml = render(ev);
            // SAFETY: our event handle.
            unsafe { EvtClose(ev) };
            let xml = xml?;
            return match wire::parse_sysmon_xml(&xml) {
                Some(e) => Ok(Some(e)),
                None => Err("a Sysmon event could not be read".into()),
            };
        }
    }
}

fn render(ev: EVT_HANDLE) -> Result<String, String> {
    let (mut used, mut props) = (0u32, 0u32);
    // SAFETY: size query.
    unsafe { EvtRender(0, ev, EvtRenderEventXml, 0, null_mut(), &mut used, &mut props) };
    let mut buf = vec![0u16; used as usize / 2 + 1];
    // SAFETY: buffer of the queried size.
    if unsafe { EvtRender(0, ev, EvtRenderEventXml, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut c_void, &mut used, &mut props) } == 0 {
        return Err(format!("EvtRender: Windows error {}", super::last_code()));
    }
    Ok(super::from_wide(&buf))
}

impl Drop for SysmonLog {
    fn drop(&mut self) {
        // SAFETY: our subscription.
        unsafe { EvtClose(self.sub) };
    }
}
