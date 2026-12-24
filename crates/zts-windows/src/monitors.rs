//! Windows behaviour monitors. Each runs on its own thread through
//! `zts_core::monitor::spawn_monitor`, so an error or a panic becomes
//! `MonitorLost` (fail-closed). The event sources are traits; the real ones
//! (ETW, Sandboxie's trace log, the box registry, folders, volumes, Sysmon)
//! are in `sys`.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zts_core::monitor::{AddressFamily, BehaviorEvent, BehaviorMonitor, EventSink, SOCK_RAW};

use crate::ctl::SbieCtl;
use crate::host::{FileId, FileIdentity};
use crate::winpath;

/// How often the ETW loss counters are checked (`ControlTraceW` QUERY).
pub const LOSS_CHECK_EVERY: Duration = Duration::from_millis(500);
/// How often the Sysmon service state is checked.
pub const SYSMON_CHECK_EVERY: Duration = Duration::from_millis(500);

// ---------------------------------------------------------------------------
// ETW: Kernel-Process + Kernel-File in one real-time session `zts-<tid>`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwEvent {
    ProcessStart { pid: u32, ppid: u32, created: u64, image: String },
    ProcessStop { pid: u32 },
    /// Kernel-File Create (no requested access is reported, so any open counts).
    FileCreate { pid: u32, path: String },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LossCounters {
    /// Lost by the kernel session.
    pub events_lost: u64,
    pub buffers_lost: u64,
    /// Read from the session but not queued: the monitor fell behind.
    pub queue_dropped: u64,
}

/// The real-time ETW session of the title `tid`. The name is machine-wide, and the session outlives a
/// supervisor that is killed.
pub fn session_name(tid: &str) -> String {
    format!("zts-{tid}")
}

/// What `zts doctor` says about a group the account needs. `active`: the group is in this sign-in's token, which is what
/// counts. `listed`: the account is in the group itself, and Windows reads that at the next sign-in only. `fix`: who adds it.
pub fn membership(active: bool, listed: bool, why: &str, fix: &str) -> String {
    match (active, listed) {
        (true, _) => "member".into(),
        (false, true) => format!("added, but this sign-in is older: sign out and in again, or restart Windows ({why})"),
        (false, false) => format!("not a member: {why} ({fix}; sign out and in again)"),
    }
}

/// Why Windows did not turn a trace provider on. Error 5 is a permission: current Windows 11 admits only SYSTEM and
/// Administrators to the kernel providers, so membership of Performance Log Users is not enough by itself until the
/// installer has allowed that group (once, as an administrator).
pub fn provider_refused(provider: &str, code: u32) -> String {
    let fix = if code == 5 { ": run install-windows-ui.ps1 once from an elevated PowerShell, it allows the Performance Log Users group to turn this provider on" } else { "" };
    format!("{provider}: Windows error {code}{fix}")
}

/// What of the ETW stream is worth queueing. Kernel-File reports every open on
/// the machine; the monitor only acts on an open of a decoy.
#[derive(Debug, Clone, Default)]
pub struct EtwFilter {
    decoys: BTreeSet<String>,
}

impl EtwFilter {
    /// `decoys` as in [`MonitorPlan`](crate::platform::MonitorPlan): (path, canary id).
    pub fn new(decoys: &[(String, String)]) -> Self {
        EtwFilter { decoys: decoys.iter().map(|(p, _)| winpath::fold(p)).collect() }
    }

    pub fn wants(&self, ev: &EtwEvent) -> bool {
        match ev {
            EtwEvent::FileCreate { path, .. } => self.decoys.contains(&winpath::fold(path)),
            EtwEvent::ProcessStart { .. } | EtwEvent::ProcessStop { .. } => true,
        }
    }
}

pub trait EtwSource: Send {
    /// `Err` = the stream ended (`ProcessTrace` returned, or the session was stopped).
    fn next_event(&mut self, timeout: Duration) -> Result<Option<EtwEvent>, String>;
    fn loss_counters(&mut self) -> Result<LossCounters, String>;
    /// How many events the session has handed to zts, wanted or not.
    fn delivered(&mut self) -> u64;
    /// Make the host produce an event, so that a quiet host cannot look like a
    /// session that delivers nothing.
    fn poke(&mut self) {}
    /// The session's statistics, added to a loss reason.
    fn describe(&mut self) -> String {
        String::new()
    }
    /// The kinds of record the monitor cannot do without that the session has delivered but that never decoded
    /// (see `wire::blind_kinds`).
    fn blind_kinds(&mut self) -> Vec<&'static str> {
        Vec::new()
    }
    /// Hand what the session's buffers hold to the consumer now (`EVENT_TRACE_CONTROL_FLUSH`), instead of at the
    /// session's next flush tick.
    fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// `ready` takes the loss baseline once the counters stand still this long.
const SETTLE: Duration = Duration::from_millis(1000);
/// How many such intervals `ready` waits before it gives up.
const SETTLE_ROUNDS: usize = 15;

/// `[policy.windows] exec_allow`, matched by file identity, never by string.
#[derive(Clone)]
pub struct ExecAllow {
    entries: Vec<(FileId, String)>,
    ident: Arc<dyn FileIdentity>,
}

impl ExecAllow {
    /// `resolved`: (host path the entry names, the entry as written in the profile).
    /// Entries whose file can't be opened are dropped (they match nothing).
    pub fn new(ident: Arc<dyn FileIdentity>, resolved: &[(String, String)]) -> Self {
        let entries = resolved.iter().filter_map(|(path, label)| ident.identity(path).map(|id| (id, label.clone()))).collect();
        ExecAllow { entries, ident }
    }

    /// What the `Exec` event carries: the allowlist entry if the image *is*
    /// that file, otherwise the image path (marked if only the name matches).
    pub fn label(&self, image: &str) -> String {
        if let Some(id) = self.ident.identity(image) {
            if let Some((_, label)) = self.entries.iter().find(|(i, _)| *i == id) {
                return label.clone();
            }
        }
        if self.entries.iter().any(|(_, l)| winpath::eq(l, image)) {
            return format!("{image} (file identity does not match the allowlist)");
        }
        image.to_string()
    }
}

pub struct WindowsMonitor<S: EtwSource> {
    source: S,
    box_name: String,
    sbie: Arc<dyn SbieCtl>,
    /// (folded path, canary id) for every alias of every decoy.
    decoys: Vec<(String, String)>,
    exec: ExecAllow,
    tracked: BTreeSet<u32>,
    loss_check_every: Duration,
    settle: Duration,
    /// The loss counters `ready` settled on, before the title started.
    base: Option<LossCounters>,
    /// Decoy opens of a process that was not attributable when they arrived (see [`PendingOpen`]), oldest first.
    pending: VecDeque<PendingOpen>,
    pending_window: Duration,
    /// The two clocks, read once per turn of the loop; replaceable in tests.
    clock: Arc<dyn Fn() -> ClockReading + Send + Sync>,
    /// The previous reading, to see whether the wall clock was stepped between two turns.
    last_reading: Option<ClockReading>,
    /// Until this monotonic time the wall clock is not believed: it was stepped (see [`ClockReading`]).
    wall_untrusted_until: u64,
    /// How long the last read after the stop may take ([`FINAL_READ`]).
    final_read: Duration,
}

/// The longest the ETW monitor keeps reading after the stop. The session is flushed first, so what the title did is in
/// the consumer's queue by then; the kernel-process provider also delivers every other process on the host, so the
/// queue of a busy host is never empty and the read ends on time, not on an empty queue.
const FINAL_READ: Duration = Duration::from_millis(1500);
/// A gap this long in the queue during the last read ends it early.
const FINAL_READ_QUIET: Duration = Duration::from_millis(100);

/// A reading of both clocks, in 100 ns units. The wall clock (a FILETIME, 100 ns since 1601) is the unit of a process's
/// creation time, and can be set back or forward; the monotonic one only ever advances, at the real rate. Over any
/// interval the two advance alike unless the wall clock was stepped, which is how a step is told from time passing.
#[derive(Debug, Clone, Copy)]
pub struct ClockReading {
    pub wall: u64,
    pub mono: u64,
}

/// Now, on both clocks. The wall clock is a FILETIME: 100 ns units since 1601-01-01, 11 644 473 600 s before the Unix epoch.
fn system_clock() -> ClockReading {
    static ANCHOR: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let anchor = *ANCHOR.get_or_init(Instant::now);
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    ClockReading {
        wall: (d.as_secs() + 11_644_473_600) * 10_000_000 + u64::from(d.subsec_nanos()) / 100,
        mono: u64::try_from(anchor.elapsed().as_nanos() / 100).unwrap_or(u64::MAX),
    }
}

/// How far the wall clock may differ from the monotonic one between two turns of the loop (at most 100 ms apart) before
/// it counts as stepped. The real difference is the clock's slew (a few ppm to 0.05 %), far below this.
const CLOCK_STEP_TOLERANCE: u64 = 500_000; // 50 ms

/// How far a process's creation time may lie after the moment its decoy open was seen before it is a different
/// process. A process cannot open anything before it exists, so a start created later than the open is a reuse of the
/// pid; the slack covers the coarse system clock (about 16 ms) and nothing else.
const CREATED_SLACK: u64 = 1_000_000; // 100 ms

/// How many unresolved decoy opens are kept, and for how long. An open is unresolved when its process's start has not
/// been seen and Sandboxie no longer knows the process (a short-lived child). Bounded both ways: a pid is reused, and
/// anything on the host that opens a decoy path (an antivirus scan, say) is unresolved too.
pub const PENDING_MAX: usize = 64;
pub const PENDING_WINDOW: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct PendingOpen {
    at: Instant,
    /// The wall-clock time (FILETIME) the open was seen.
    seen_ft: u64,
    pid: u32,
    path: String,
    canary: String,
}

impl<S: EtwSource> WindowsMonitor<S> {
    /// `roots`: pids zts started (their children are boxed processes even if
    /// the box query races with a short-lived process).
    pub fn new(source: S, box_name: &str, sbie: Arc<dyn SbieCtl>, decoys: Vec<(String, String)>, exec: ExecAllow, roots: &[u32]) -> Self {
        WindowsMonitor {
            source,
            box_name: box_name.to_string(),
            sbie,
            decoys: decoys.into_iter().map(|(p, id)| (winpath::fold(&p), id)).collect(),
            exec,
            tracked: roots.iter().copied().collect(),
            loss_check_every: LOSS_CHECK_EVERY,
            settle: SETTLE,
            base: None,
            pending: VecDeque::new(),
            pending_window: PENDING_WINDOW,
            clock: Arc::new(system_clock),
            last_reading: None,
            wall_untrusted_until: 0,
            final_read: FINAL_READ,
        }
    }

    pub fn with_final_read(mut self, d: Duration) -> Self {
        self.final_read = d;
        self
    }

    pub fn with_pending_window(mut self, d: Duration) -> Self {
        self.pending_window = d;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> ClockReading + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_loss_check_every(mut self, d: Duration) -> Self {
        self.loss_check_every = d;
        self
    }

    pub fn with_settle(mut self, d: Duration) -> Self {
        self.settle = d;
        self
    }
}

impl<S: EtwSource> BehaviorMonitor for WindowsMonitor<S> {
    fn name(&self) -> &str {
        "etw"
    }
    /// Waits until the session really delivers events, then takes the loss
    /// baseline, before the title starts: from here on every loss counts. A
    /// session that has just started may drop a burst; nothing of the title
    /// exists yet, so the baseline is taken once the counters stand still.
    fn ready(&mut self) -> Result<(), String> {
        let unusable = |e: String| format!("the ETW session is not usable: {e}");
        let mut seen = self.source.loss_counters().map_err(unusable)?;
        let mut blind = Vec::new();
        for _ in 0..SETTLE_ROUNDS {
            self.source.poke();
            std::thread::sleep(self.settle);
            let now = self.source.loss_counters().map_err(unusable)?;
            // Decoded records of one kind do not stand in for another: a stream that shows the monitor file opens
            // but never a process start leaves it blind to every exec and to which process is the title's. A kind
            // that is blind right now may only be one undecodable record at the head of the first buffer, so the
            // session is not ready while it is blind, and is refused for it only if it is still blind when the
            // window ends.
            blind = self.source.blind_kinds();
            if now == seen && self.source.delivered() > 0 && blind.is_empty() {
                self.base = Some(now);
                return Ok(());
            }
            seen = now;
        }
        if !blind.is_empty() {
            return Err(format!(
                "the ETW session delivers {} record(s) this Windows build's layout cannot decode, so zts would not see them {}",
                blind.join(" and "),
                self.source.describe()
            ));
        }
        let why = if self.source.delivered() == 0 {
            "the ETW session delivered no event, so zts would not see the title"
        } else {
            "the ETW session keeps losing events before the title has started"
        };
        Err(format!("{why} ({seen:?}) {}", self.source.describe()))
    }
    fn run(&mut self, sink: &EventSink) -> Result<(), String> {
        let lost = |e: String| format!("ETW loss counters unavailable: {e}");
        let base = match self.base {
            Some(b) => b,
            None => self.source.loss_counters().map_err(lost)?,
        };
        let started = Instant::now();
        let mut last = Instant::now();
        loop {
            if sink.should_stop() {
                return self.read_to_the_end(sink, base, started);
            }
            let ev = match self.source.next_event(Duration::from_millis(100)) {
                Err(_) if sink.should_stop() => return Ok(()),
                Err(e) => return Err(format!("ETW event stream ended: {e}")),
                Ok(ev) => ev,
            };
            // Both clocks are read once per turn, after the wait, so that a step is seen within 100 ms of when it
            // happened and an event is dated by the turn that handles it.
            let reading = (self.clock)();
            self.observe(reading);
            if let Some(ev) = ev {
                self.handle(ev, reading, sink);
            }
            if last.elapsed() >= self.loss_check_every {
                self.check_loss(base, started)?;
                last = Instant::now();
            }
        }
    }
}

impl<S: EtwSource> WindowsMonitor<S> {
    /// The stop came (the box is empty): a title that opened a decoy and exited at once may have its events still in
    /// the session's buffers or in zts's queue. The session is flushed, the queue is read until it stays empty for
    /// [`FINAL_READ_QUIET`] or [`Self::with_final_read`] has passed, and the loss counters are checked one last time,
    /// so a loss between the last periodic check and the stop is not missed either.
    fn read_to_the_end(&mut self, sink: &EventSink, base: LossCounters, started: Instant) -> Result<(), String> {
        // A flush that fails only means the session's own flush tick (one second) delivers the rest.
        let _ = self.source.flush();
        let end = Instant::now() + self.final_read;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match self.source.next_event(FINAL_READ_QUIET.min(left)) {
                Ok(Some(ev)) => {
                    let reading = (self.clock)();
                    self.observe(reading);
                    self.handle(ev, reading, sink);
                }
                // An empty queue or a stream that ended with the stop: everything delivered was read.
                Ok(None) | Err(_) => break,
            }
        }
        self.check_loss(base, started)
    }

    fn check_loss(&mut self, base: LossCounters, started: Instant) -> Result<(), String> {
        let c = self.source.loss_counters().map_err(|e| format!("ETW loss counters unavailable: {e}"))?;
        if c.events_lost > base.events_lost || c.buffers_lost > base.buffers_lost || c.queue_dropped > base.queue_dropped {
            return Err(format!(
                "ETW lost {} event(s) and {} real-time buffer(s), zts's own queue dropped {}, during the session ({} ms in; {} event(s) lost before it) {}",
                c.events_lost.saturating_sub(base.events_lost),
                c.buffers_lost.saturating_sub(base.buffers_lost),
                c.queue_dropped.saturating_sub(base.queue_dropped),
                started.elapsed().as_millis(),
                base.events_lost,
                self.source.describe()
            ));
        }
        Ok(())
    }
}

impl<S: EtwSource> WindowsMonitor<S> {
    /// Notes a step of the wall clock: the two clocks disagreed about how much time passed since the last turn. A
    /// creation time taken before the step cannot be compared with a reading taken after it (or the other way round)
    /// for as long as an open that is waiting for its start can have been seen, so the wall clock is not believed for
    /// one pending window.
    fn observe(&mut self, now: ClockReading) {
        if let Some(prev) = self.last_reading {
            let wall = i128::from(now.wall) - i128::from(prev.wall);
            let mono = i128::from(now.mono) - i128::from(prev.mono);
            if (wall - mono).unsigned_abs() > u128::from(CLOCK_STEP_TOLERANCE) {
                let window = u64::try_from(self.pending_window.as_nanos() / 100).unwrap_or(u64::MAX);
                self.wall_untrusted_until = now.mono.saturating_add(window);
            }
        }
        self.last_reading = Some(now);
    }

    fn handle(&mut self, ev: EtwEvent, now: ClockReading, sink: &EventSink) {
        let window = self.pending_window;
        let now_ft = now.wall;
        let wall_trusted = now.mono >= self.wall_untrusted_until;
        self.pending.retain(|p| p.at.elapsed() < window);
        match ev {
            EtwEvent::ProcessStart { pid, ppid, created, image } => {
                // The box query is the source of truth; a process that already
                // exited counts as boxed when its parent is.
                let in_box = match self.sbie.process_box(pid) {
                    Ok(Some(b)) => b.eq_ignore_ascii_case(&self.box_name),
                    _ => self.tracked.contains(&ppid),
                };
                if in_box {
                    self.tracked.insert(pid);
                    sink.emit(BehaviorEvent::Exec { pid, path: self.exec.label(&image) });
                } else {
                    // A new start replaces the previous occupant even if its stop has not arrived.
                    self.tracked.remove(&pid);
                }
                // Opens this process made before its start was seen are now attributable: boxed, they are the
                // title's; not boxed, they are the host's and are dropped.
                // A process cannot open anything before it exists: a start whose creation time lies after the moment the
                // open was seen is a LATER process that got the same pid, and the open is not its own. A creation time
                // that cannot be believed (zero, or in the future) decides nothing: the open is attributed as before. So
                // does a wall clock that was stepped lately: the creation time and the moment the open was seen may
                // have been read on either side of the step.
                let reused = |seen_ft: u64| wall_trusted && created > seen_ft.saturating_add(CREATED_SLACK) && created <= now_ft.saturating_add(CREATED_SLACK);
                let mut kept = VecDeque::with_capacity(self.pending.len());
                for p in std::mem::take(&mut self.pending) {
                    if p.pid != pid {
                        kept.push_back(p);
                    } else if in_box && !reused(p.seen_ft) {
                        sink.emit(BehaviorEvent::CanaryAccess { path: p.path, canary: p.canary, access: "open".into() });
                    }
                }
                self.pending = kept;
            }
            EtwEvent::ProcessStop { pid } => {
                self.tracked.remove(&pid);
            }
            EtwEvent::FileCreate { pid, path } => {
                let f = winpath::fold(&path);
                let Some((_, id)) = self.decoys.iter().find(|(p, _)| *p == f) else { return };
                // The open can arrive before the process's start (buffers are per processor), so a pid not
                // seen yet is asked for.
                let boxed = self.tracked.contains(&pid) || matches!(self.sbie.process_box(pid), Ok(Some(b)) if b.eq_ignore_ascii_case(&self.box_name));
                if boxed {
                    sink.emit(BehaviorEvent::CanaryAccess { path, canary: id.clone(), access: "open".into() });
                } else {
                    // Maybe a short-lived child that is gone already: its start (not seen yet) decides. The same
                    // process opening the same decoy again (a scanner) is one entry, refreshed: its repeats must not
                    // push out the open of a child that is still waiting for its start.
                    self.pending.retain(|p| !(p.pid == pid && p.canary == *id));
                    if self.pending.len() >= PENDING_MAX {
                        self.pending.pop_front();
                    }
                    self.pending.push_back(PendingOpen { at: Instant::now(), seen_ft: now_ft, pid, path, canary: id.clone() });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sandboxie's trace log: denied opens.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceKind {
    File,
    Pipe,
    Ipc,
    Key,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRecord {
    pub pid: u32,
    pub kind: TraceKind,
    pub path: String,
    pub denied: bool,
}

pub trait SbieTraceSource: Send {
    /// Turn the driver's trace log on, and make sure it is. It is off until
    /// somebody asks for it, and a read then fails. There is no way to turn it
    /// off: other readers (another title, SandMan) share it.
    fn enable(&mut self) -> Result<(), String>;
    /// `Err` = the trace log could not be read or lost entries.
    fn next_record(&mut self, timeout: Duration) -> Result<Option<TraceRecord>, String>;
}

/// Path classes of denied opens that are alerts. Every path is listed in
/// each form the trace may report (DOS and `\Device\…`).
#[derive(Debug, Clone, Default)]
pub struct TraceClasses {
    pub network: Vec<String>,
    /// The raw-IP devices (a subset of what `network` names): a denied open is a raw socket, not a connect.
    pub raw: Vec<String>,
    pub dns: Vec<String>,
    /// (tree, class) for credential stores (Steam's folder included), the store's private\, sibling titles and boxes.
    pub closed: Vec<(String, String)>,
}

/// Credential stores under a profile: (relative path, class).
pub const CREDENTIAL_STORES: &[(&str, &str)] = &[
    (".ssh", "ssh"),
    (".gnupg", "gnupg"),
    ("AppData\\Roaming\\Microsoft\\Credentials", "credentials"),
    ("AppData\\Local\\Microsoft\\Credentials", "credentials"),
    ("AppData\\Roaming\\Microsoft\\Protect", "dpapi-protect"),
    ("AppData\\Local\\Microsoft\\Vault", "vault"),
    ("AppData\\Local\\Google\\Chrome\\User Data", "browser"),
    ("AppData\\Local\\Microsoft\\Edge\\User Data", "browser"),
    ("AppData\\Local\\BraveSoftware", "browser"),
    ("AppData\\Roaming\\Mozilla\\Firefox", "browser"),
    ("AppData\\Roaming\\discord", "messenger"),
    ("AppData\\Roaming\\Telegram Desktop", "messenger"),
    ("AppData\\Roaming\\Signal", "messenger"),
    ("AppData\\Roaming\\Bitcoin", "wallet"),
    ("AppData\\Roaming\\Exodus", "wallet"),
];

/// Turn a denied open into an alert, or `None` for "log only".
pub fn classify_denied(rec: &TraceRecord, classes: &TraceClasses) -> Option<BehaviorEvent> {
    if !rec.denied {
        return None;
    }
    let p = rec.path.as_str();
    let f = winpath::fold(p);
    match rec.kind {
        TraceKind::Ipc => {
            if classes.dns.iter().any(|d| winpath::within(p, d)) {
                return Some(BehaviorEvent::Connect {
                    pid: rec.pid,
                    family: AddressFamily::Unknown,
                    addr: Some(format!("dns via {p}")),
                    loopback: false,
                });
            }
        }
        _ => {
            // A raw-IP device is checked before the general network list that also names it: a raw socket is
            // never merely a connect (`socket.raw_or_unusual` → `on_raw_socket`, kill).
            if classes.raw.iter().any(|r| winpath::within(p, r)) {
                return Some(BehaviorEvent::Socket { pid: rec.pid, family: AddressFamily::Unknown, sock_type: SOCK_RAW });
            }
            if classes.network.iter().any(|n| f.starts_with(&winpath::fold(n))) {
                return Some(BehaviorEvent::Connect { pid: rec.pid, family: AddressFamily::Unknown, addr: None, loopback: false });
            }
        }
    }
    classes.closed.iter().find(|(tree, _)| winpath::within(p, tree)).map(|(_, class)| BehaviorEvent::CanaryAccess {
        path: p.to_string(),
        canary: format!("closed:{class}"),
        access: "open (denied by Sandboxie)".into(),
    })
}

pub struct SbieTraceMonitor<S: SbieTraceSource> {
    source: S,
    box_name: String,
    sbie: Arc<dyn SbieCtl>,
    classes: TraceClasses,
    /// How long `read_to_the_end` keeps polling after the box reports empty so async SbieSvc/SbieDrv trace records
    /// from a short-lived process are not missed.
    stop_settle: Duration,
    /// Denied opens that are only logged (counted, reported at exit).
    pub other_denied: Arc<AtomicUsize>,
}

/// Grace window after the box empties during which `SbieTraceMonitor` keeps draining late SbieDrv trace records.
const TRACE_STOP_SETTLE: Duration = if cfg!(test) { Duration::ZERO } else { Duration::from_millis(400) };

impl<S: SbieTraceSource> SbieTraceMonitor<S> {
    pub fn new(source: S, box_name: &str, sbie: Arc<dyn SbieCtl>, classes: TraceClasses) -> Self {
        SbieTraceMonitor { source, box_name: box_name.into(), sbie, classes, stop_settle: TRACE_STOP_SETTLE, other_denied: Arc::default() }
    }

    #[cfg(test)]
    pub fn with_stop_settle(mut self, settle: Duration) -> Self {
        self.stop_settle = settle;
        self
    }
}

/// Source name of this monitor: its alerts are `prevented`.
pub const SBIE_TRACE: &str = "sbie-trace";
/// Records `ready` reads past before it gives up on reaching the end of the log.
const TRACE_BACKLOG_LIMIT: usize = 100_000;

impl<S: SbieTraceSource> BehaviorMonitor for SbieTraceMonitor<S> {
    fn name(&self) -> &str {
        SBIE_TRACE
    }
    /// Turns the log on and reads to its end, before the title starts. What it
    /// holds by then is not the title's: the log is shared and stays on, so it
    /// has earlier runs and this launch's own probe opening closed paths.
    fn ready(&mut self) -> Result<(), String> {
        let failed = |e: String| format!("Sandboxie trace log: {e}");
        self.source.enable().map_err(failed)?;
        for _ in 0..TRACE_BACKLOG_LIMIT {
            if self.source.next_record(Duration::ZERO).map_err(failed)?.is_none() {
                return Ok(());
            }
        }
        Err(failed(format!("it keeps filling: still not at its end after {TRACE_BACKLOG_LIMIT} records")))
    }
    fn run(&mut self, sink: &EventSink) -> Result<(), String> {
        loop {
            if sink.should_stop() {
                return self.read_to_the_end(sink);
            }
            match self.source.next_record(Duration::from_millis(200)) {
                Err(_) if sink.should_stop() => return self.read_to_the_end(sink),
                Err(e) => return Err(format!("Sandboxie trace log: {e}")),
                Ok(None) => {}
                Ok(Some(rec)) => self.consider(rec, sink),
            }
        }
    }
}

/// Reads the trace log away on a thread of its own while it lives. The log stays on after a run and holds 2 MB; when
/// nobody reads it, it fills up, and Sandboxie puts a window in front of the user ("SBIE1242 Monitor buffer overflow").
/// The programs zts itself runs in the box before the title starts write more than that. None of it is the title's:
/// [`SbieTraceMonitor`] reads past the same records in `ready`.
pub struct TraceDrain {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TraceDrain {
    /// The log is not turned on for this. While it is off a read fails, and it is tried again: the box's first program
    /// or another reader may turn it on.
    pub fn start(mut source: impl SbieTraceSource + 'static) -> std::io::Result<TraceDrain> {
        const PAUSE: Duration = Duration::from_millis(20);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new().name("trace-drain".into()).spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                if source.next_record(PAUSE).is_err() {
                    std::thread::sleep(PAUSE);
                }
            }
        })?;
        Ok(TraceDrain { stop, thread: Some(thread) })
    }
}

impl Drop for TraceDrain {
    /// Returns once nothing is read any more: the next record may be the title's.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl<S: SbieTraceSource> SbieTraceMonitor<S> {
    /// The stop came (the box is empty): a title that touched a closed path and exited at once may have its denial
    /// still in flight between SbieDll/SbieSvc and the driver's log. Drain everything queued and keep polling through
    /// `stop_settle`, bounded by `TRACE_BACKLOG_LIMIT` records so a flooding log is a loss, never a hang.
    fn read_to_the_end(&mut self, sink: &EventSink) -> Result<(), String> {
        let deadline = Instant::now() + self.stop_settle;
        let mut seen = 0usize;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            match self.source.next_record(wait) {
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(());
                    }
                    std::thread::sleep(deadline.saturating_duration_since(now).min(Duration::from_millis(5)));
                }
                Ok(Some(rec)) => {
                    seen += 1;
                    if seen > TRACE_BACKLOG_LIMIT {
                        return Err(format!("Sandboxie trace log: still not at its end after {TRACE_BACKLOG_LIMIT} records when the run ended"));
                    }
                    self.consider(rec, sink);
                }
                Err(e) => return Err(format!("Sandboxie trace log, read at the end of the run: {e}")),
            }
        }
    }

    fn consider(&mut self, rec: TraceRecord, sink: &EventSink) {
        if !rec.denied {
            return;
        }
        // Only Sandboxie-boxed processes are traced; one that already exited
        // is attributed to this box (fail-closed).
        let ours = match self.sbie.process_box(rec.pid) {
            Ok(Some(b)) => b.eq_ignore_ascii_case(&self.box_name),
            _ => true,
        };
        if !ours {
            return;
        }
        match classify_denied(&rec, &self.classes) {
            Some(ev) => {
                sink.emit(ev);
            }
            None => {
                self.other_denied.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshot watchers: box Run/RunOnce keys, Startup folders, volumes.

pub trait SnapshotSource: Send {
    /// The current set of entries; `Err` = the watcher failed.
    fn snapshot(&mut self) -> Result<Vec<String>, String>;
}

/// Reports every entry not in `baseline` (so entries written before the
/// watcher attached count too), then every new entry while it runs.
pub struct SnapshotMonitor<S: SnapshotSource> {
    name: String,
    source: S,
    known: BTreeSet<String>,
    poll: Duration,
    to_event: fn(&str, String) -> BehaviorEvent,
    label: String,
    /// The last snapshot (recorded at the end of the session).
    pub last: Arc<Mutex<Vec<String>>>,
    /// The snapshot taken by `ready`, reported first by `run`.
    first: Option<Vec<String>>,
}

impl<S: SnapshotSource> SnapshotMonitor<S> {
    pub fn new(name: &str, label: &str, source: S, baseline: Vec<String>, poll: Duration, to_event: fn(&str, String) -> BehaviorEvent) -> Self {
        SnapshotMonitor { name: name.into(), source, known: baseline.into_iter().collect(), poll, to_event, label: label.into(), last: Arc::default(), first: None }
    }

    /// Persistence: a new Run value or Startup entry.
    pub fn persistence(location: &str, entry: String) -> BehaviorEvent {
        BehaviorEvent::PersistenceWrite { path: entry, location: location.to_string() }
    }

    /// A volume that arrived during the session is not closed in the box.
    pub fn volume(_: &str, entry: String) -> BehaviorEvent {
        BehaviorEvent::LockdownGap { detail: format!("volume {entry} arrived during the session; it is not closed in the box") }
    }
}

impl<S: SnapshotSource> BehaviorMonitor for SnapshotMonitor<S> {
    fn name(&self) -> &str {
        &self.name
    }
    fn ready(&mut self) -> Result<(), String> {
        self.first = Some(self.source.snapshot().map_err(|e| format!("{} watcher failed its first check: {e}", self.name))?);
        Ok(())
    }
    fn run(&mut self, sink: &EventSink) -> Result<(), String> {
        loop {
            let snap = match self.first.take() {
                Some(s) => s,
                None => self.source.snapshot().map_err(|e| format!("{} watcher failed: {e}", self.name))?,
            };
            for e in &snap {
                if self.known.insert(e.clone()) {
                    sink.emit((self.to_event)(&self.label, e.clone()));
                }
            }
            *self.last.lock().unwrap_or_else(|p| p.into_inner()) = snap;
            // One last snapshot is always taken after the stop request.
            if sink.should_stop() {
                return Ok(());
            }
            std::thread::sleep(self.poll);
        }
    }
}

/// Which hive of the host a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    User,
    Machine,
}

/// A place in the box's registry that starts a program at logon, or with every `cmd.exe`.
#[derive(Debug, Clone, Copy)]
pub struct AutostartKey {
    /// Where it is, as the entry names it: `user`, `machine`, `machine-wow64`.
    pub label: &'static str,
    /// What it is, as the entry names it: `Run`, `RunOnce`, `Policies-Run`, `CmdAutoRun`, `LogonScript`, `Winlogon`,
    /// `Windows`.
    pub kind: &'static str,
    pub hive: Hive,
    /// The key below its hive's root.
    pub path: &'static str,
    /// The values that start something; empty = every value of the key.
    pub values: &'static [&'static str],
}

impl AutostartKey {
    /// The key inside the box hive (`user\current\…` or `machine\…`).
    pub fn box_path(&self) -> String {
        match self.hive {
            Hive::User => format!("user\\current\\{}", self.path),
            Hive::Machine => format!("machine\\{}", self.path),
        }
    }
}

const fn every(label: &'static str, kind: &'static str, hive: Hive, path: &'static str) -> AutostartKey {
    AutostartKey { label, kind, hive, path, values: &[] }
}

/// Every place the box-run-keys watcher reads in the box hive.
pub const AUTOSTART_KEYS: &[AutostartKey] = &[
    every("user", "Run", Hive::User, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    every("user", "RunOnce", Hive::User, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    every("machine", "Run", Hive::Machine, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    every("machine", "RunOnce", Hive::Machine, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    every("machine-wow64", "Run", Hive::Machine, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
    every("machine-wow64", "RunOnce", Hive::Machine, "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    every("user", "Policies-Run", Hive::User, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
    every("machine", "Policies-Run", Hive::Machine, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
    AutostartKey { label: "user", kind: "CmdAutoRun", hive: Hive::User, path: "Software\\Microsoft\\Command Processor", values: &["AutoRun"] },
    AutostartKey { label: "machine", kind: "CmdAutoRun", hive: Hive::Machine, path: "Software\\Microsoft\\Command Processor", values: &["AutoRun"] },
    AutostartKey { label: "user", kind: "LogonScript", hive: Hive::User, path: "Environment", values: &["UserInitMprLogonScript"] },
    AutostartKey { label: "machine", kind: "Winlogon", hive: Hive::Machine, path: "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", values: &["Shell", "Userinit"] },
    AutostartKey { label: "user", kind: "Winlogon", hive: Hive::User, path: "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", values: &["Shell"] },
    AutostartKey { label: "user", kind: "Windows", hive: Hive::User, path: "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", values: &["Load", "Run"] },
];

/// The watcher's entries for one key: `label\kind: name = data`. A key that lists its values keeps only those, and
/// leaves out a value exactly as the host has it (`host`: the same key on the host), because Sandboxie copies a key
/// into the box, the host's values included, when a program opens it for writing. A key of every value lists all.
pub fn autostart_lines(key: &AutostartKey, values: &[(String, String)], host: &[(String, String)]) -> Vec<String> {
    values
        .iter()
        .filter(|(n, v)| {
            key.values.is_empty()
                || (key.values.iter().any(|w| w.eq_ignore_ascii_case(n)) && !host.iter().any(|(hn, hv)| hn.eq_ignore_ascii_case(n) && hv == v))
        })
        .map(|(n, v)| format!("{}\\{}: {n} = {v}", key.label, key.kind))
        .collect()
}

/// A Startup file up to this size is identified by its SHA-256; a larger one by its size and modification time.
const STARTUP_HASH_LIMIT: u64 = 1 << 20;

/// `label\name [what]` for every entry of each folder; a missing folder has none. `what` is what the entry holds, so
/// an entry rewritten in place under the same name is a new entry: `file N bytes sha256 H` (`file N bytes modified T`
/// above [`STARTUP_HASH_LIMIT`]), `folder`, `link` (never followed) or `other`.
pub fn startup_snapshot(dirs: &[(String, std::path::PathBuf)]) -> Result<Vec<String>, String> {
    let mut v = Vec::new();
    for (label, dir) in dirs {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("listing {}: {e}", dir.display())),
        };
        for e in rd {
            let e = e.map_err(|e| format!("listing {}: {e}", dir.display()))?;
            if let Some(what) = startup_entry_line(&e.path()).map_err(|err| format!("reading {}: {err}", e.path().display()))? {
                v.push(format!("{label}\\{} [{what}]", e.file_name().to_string_lossy()));
            }
        }
    }
    v.sort();
    Ok(v)
}

/// What one Startup entry holds, without following a link; `None` = it is gone (deleted since the listing). A
/// regular file that cannot be read (held open by the title, no access) is described by size and time, marked
/// `unreadable`: the next look reads it, and either way the entry differs from what a baseline holds.
fn startup_entry_line(p: &std::path::Path) -> std::io::Result<Option<String>> {
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let ft = m.file_type();
    if ft.is_symlink() || crate::cleanup::is_reparse(&m) {
        return Ok(Some("link".into()));
    }
    if ft.is_dir() {
        return Ok(Some("folder".into()));
    }
    if !ft.is_file() {
        return Ok(Some("other".into()));
    }
    let stamp = || m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    if m.len() > STARTUP_HASH_LIMIT {
        return Ok(Some(format!("file {} bytes modified {}", m.len(), stamp())));
    }
    // Read at most one byte past the limit: a file that grew after the look is not read to its end.
    let read = std::fs::File::open(p).and_then(|f| {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(f, STARTUP_HASH_LIMIT + 1), &mut bytes).map(|_| bytes)
    });
    Ok(Some(match read {
        Ok(bytes) => format!("file {} bytes sha256 {}", bytes.len(), zts_core::hash::sha256_bytes(&bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => format!("file {} bytes modified {} unreadable", m.len(), stamp()),
    }))
}

/// A Startup baseline saved before snapshots held content lists names only (`label\name`). Such an entry that is
/// still there under the same name is taken as known once, with what it holds now, as the old check would have done;
/// every content-aware entry of `previous` stays as it was. `now` is a snapshot taken before the title starts.
pub fn carry_over_startup_baseline(previous: Vec<String>, now: &[String]) -> Vec<String> {
    let names_only: Vec<&String> = previous.iter().filter(|p| !p.ends_with(']')).collect();
    let mut out: Vec<String> = previous.iter().filter(|p| p.ends_with(']')).cloned().collect();
    for n in now {
        let name = n.rsplit_once(" [").map_or(n.as_str(), |(name, _)| name);
        if names_only.iter().any(|p| p.as_str() == name) && !out.contains(n) {
            out.push(n.clone());
        }
    }
    out
}

/// A snapshot source backed by a closure (the polling watchers).
pub struct FnSnapshot<F>(pub F);

impl<F: FnMut() -> Result<Vec<String>, String> + Send> SnapshotSource for FnSnapshot<F> {
    fn snapshot(&mut self) -> Result<Vec<String>, String> {
        (self.0)()
    }
}

// ---------------------------------------------------------------------------
// Sysmon (optional, never bundled): events 12-14 for the box's Run keys;
// events 4 / 16 (state / config change) and a stopped service are monitor loss.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysmonEvent {
    pub id: u32,
    pub target: Option<String>,
}

pub trait SysmonSource: Send {
    fn service_running(&mut self) -> Result<bool, String>;
    /// `Err` = the log subscription failed.
    fn next_event(&mut self, timeout: Duration) -> Result<Option<SysmonEvent>, String>;
}

pub struct SysmonMonitor<S: SysmonSource> {
    source: S,
    /// Folded registry prefixes of the box's hive (`HKU\Sandbox_<user>_<box>`, `\REGISTRY\USER\…`).
    box_prefixes: Vec<String>,
    /// The profile requires Sysmon; otherwise a Sysmon that is not ready is left out.
    required: bool,
}

impl<S: SysmonSource> SysmonMonitor<S> {
    pub fn new(source: S, user: &str, box_name: &str, required: bool) -> Self {
        let hive = format!("Sandbox_{user}_{box_name}");
        SysmonMonitor {
            source,
            box_prefixes: vec![winpath::fold(&format!("HKU\\{hive}\\")), winpath::fold(&format!("\\REGISTRY\\USER\\{hive}\\"))],
            required,
        }
    }
}

impl<S: SysmonSource> BehaviorMonitor for SysmonMonitor<S> {
    fn name(&self) -> &str {
        "sysmon"
    }
    fn required(&self) -> bool {
        self.required
    }
    fn ready(&mut self) -> Result<(), String> {
        match self.source.service_running() {
            Ok(true) => Ok(()),
            Ok(false) => Err("the Sysmon service is not running".into()),
            Err(e) => Err(format!("Sysmon service status unavailable: {e}")),
        }
    }
    fn run(&mut self, sink: &EventSink) -> Result<(), String> {
        let mut last_check: Option<Instant> = None;
        loop {
            if sink.should_stop() {
                return Ok(());
            }
            if last_check.map(|t| t.elapsed() >= SYSMON_CHECK_EVERY).unwrap_or(true) {
                match self.source.service_running() {
                    Ok(true) => {}
                    Ok(false) => return Err("the Sysmon service stopped".into()),
                    Err(e) => return Err(format!("Sysmon service status unavailable: {e}")),
                }
                last_check = Some(Instant::now());
            }
            let ev = match self.source.next_event(Duration::from_millis(200)) {
                Err(_) if sink.should_stop() => return Ok(()),
                Err(e) => return Err(format!("Sysmon log subscription failed: {e}")),
                Ok(None) => continue,
                Ok(Some(ev)) => ev,
            };
            match ev.id {
                4 | 16 => return Err(format!("Sysmon reported a service state or configuration change (event {})", ev.id)),
                12..=14 => {
                    if let Some(t) = ev.target {
                        let f = winpath::fold(&t);
                        if self.box_prefixes.iter().any(|p| f.starts_with(p)) && f.contains("\\currentversion\\run") {
                            sink.emit(BehaviorEvent::PersistenceWrite { path: t, location: "box-run-key (sysmon)".into() });
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::MockSystem;
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::{channel, Receiver};
    use zts_core::monitor::{spawn_monitor, MonitorMessage};
    use zts_core::policy::{Action, PolicyEngine};
    use zts_core::profile::PolicySection;

    const BOX: &str = "zts_0123456789abcdef";

    /// Plays a script, then raises the stop flag (a normal end).
    struct Script<T> {
        items: VecDeque<Result<Option<T>, String>>,
        stop: Arc<AtomicBool>,
    }
    impl<T> Script<T> {
        fn next(&mut self) -> Result<Option<T>, String> {
            match self.items.pop_front() {
                Some(x) => x,
                None => {
                    self.stop.store(true, Ordering::SeqCst);
                    Ok(None)
                }
            }
        }
    }

    struct MockEtw {
        script: Script<EtwEvent>,
        counters: VecDeque<LossCounters>,
        /// Answers of `delivered`, the last one repeating; empty = delivering.
        delivered: VecDeque<u64>,
        /// Answers of `blind_kinds` (the kinds the session reports as seen but never decoded), the last one
        /// repeating; empty = nothing is blind.
        blind: VecDeque<Vec<&'static str>>,
        /// How often the monitor asked the session to flush.
        flushes: Arc<AtomicUsize>,
    }
    impl EtwSource for MockEtw {
        fn flush(&mut self) -> Result<(), String> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn blind_kinds(&mut self) -> Vec<&'static str> {
            if self.blind.len() > 1 {
                self.blind.pop_front().unwrap()
            } else {
                self.blind.front().cloned().unwrap_or_default()
            }
        }
        fn delivered(&mut self) -> u64 {
            if self.delivered.len() > 1 {
                self.delivered.pop_front().unwrap()
            } else {
                self.delivered.front().copied().unwrap_or(1)
            }
        }
        fn next_event(&mut self, _: Duration) -> Result<Option<EtwEvent>, String> {
            std::thread::sleep(Duration::from_millis(2));
            self.script.next()
        }
        fn loss_counters(&mut self) -> Result<LossCounters, String> {
            Ok(if self.counters.len() > 1 { self.counters.pop_front().unwrap() } else { self.counters.front().copied().unwrap_or_default() })
        }
    }

    struct Ids(HashMap<String, FileId>);
    impl FileIdentity for Ids {
        fn identity(&self, path: &str) -> Option<FileId> {
            self.0.get(&winpath::fold(path)).copied()
        }
    }

    fn id(n: u128) -> FileId {
        FileId { volume_serial: 7, file_id: n }
    }

    fn run_monitor(m: Box<dyn BehaviorMonitor>, stop: Arc<AtomicBool>) -> Vec<BehaviorEvent> {
        let (tx, rx) = channel();
        spawn_monitor(m, tx, stop).unwrap().join().unwrap();
        collect(rx)
    }

    fn collect(rx: Receiver<MonitorMessage>) -> Vec<BehaviorEvent> {
        rx.try_iter().filter_map(|m| if let MonitorMessage::Event { event, .. } = m { Some(event) } else { None }).collect()
    }

    fn exec_allow() -> ExecAllow {
        let ids = Ids(HashMap::from([
            (winpath::fold("C:\\zts\\S\\apps\\t\\app\\files\\bin\\Helper.exe"), id(1)),
            (winpath::fold("\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\app\\files\\bin\\Helper.exe"), id(1)),
            (winpath::fold("\\Device\\HarddiskVolume3\\Sandbox\\alice\\zts_t\\drive\\C\\zts\\S\\apps\\t\\app\\files\\bin\\Helper.exe"), id(2)),
        ]));
        ExecAllow::new(Arc::new(ids), &[("C:\\zts\\S\\apps\\t\\app\\files\\bin\\Helper.exe".into(), "{app}\\bin\\Helper.exe".into())])
    }

    fn etw(items: Vec<Result<Option<EtwEvent>, String>>, counters: Vec<LossCounters>, stop: &Arc<AtomicBool>) -> MockEtw {
        MockEtw { script: Script { items: items.into(), stop: stop.clone() }, counters: counters.into(), delivered: VecDeque::new(), blind: VecDeque::new(), flushes: Arc::default() }
    }

    fn sys() -> MockSystem {
        let s = MockSystem::new();
        s.spawn(500, Some(BOX), 1);
        s.spawn(501, Some(BOX), 1);
        s.spawn(900, None, 1);
        s
    }

    fn engine() -> PolicyEngine {
        PolicyEngine::new(PolicySection::default()).with_syscall_gating(false)
    }

    #[test]
    fn exec_allowlist_matches_by_identity() {
        let a = exec_allow();
        assert_eq!(a.label("\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\app\\files\\bin\\Helper.exe"), "{app}\\bin\\Helper.exe");
        // Written inside the box (the box copy) and then run: a different file.
        let boxed = "\\Device\\HarddiskVolume3\\Sandbox\\alice\\zts_t\\drive\\C\\zts\\S\\apps\\t\\app\\files\\bin\\Helper.exe";
        assert_eq!(a.label(boxed), boxed);
        assert_eq!(a.label("C:\\Windows\\notepad.exe"), "C:\\Windows\\notepad.exe");
        assert_eq!(a.label("{app}\\bin\\Helper.exe"), "{app}\\bin\\Helper.exe (file identity does not match the allowlist)");
    }

    #[test]
    fn etw_reports_boxed_execs_and_decoy_opens_only() {
        let stop = Arc::new(AtomicBool::new(false));
        let s = sys();
        let src = etw(
            vec![
                Ok(Some(EtwEvent::ProcessStart { pid: 501, ppid: 500, created: 1, image: "C:\\Windows\\System32\\cmd.exe".into() })),
                Ok(Some(EtwEvent::ProcessStart { pid: 900, ppid: 4, created: 1, image: "C:\\Windows\\explorer.exe".into() })),
                // Exited before the box query: its parent is tracked.
                Ok(Some(EtwEvent::ProcessStart { pid: 777, ppid: 501, created: 1, image: "C:\\x\\short.exe".into() })),
                Ok(Some(EtwEvent::FileCreate { pid: 501, path: "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\zts.default\\logins.json".into() })),
                Ok(Some(EtwEvent::FileCreate { pid: 900, path: "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\zts.default\\logins.json".into() })),
                Ok(Some(EtwEvent::FileCreate { pid: 501, path: "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\save.dat".into() })),
                Ok(None),
            ],
            vec![LossCounters::default()],
            &stop,
        );
        let decoys = vec![("\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\zts.default\\logins.json".to_string(), "firefox-win".to_string())];
        let m = WindowsMonitor::new(src, BOX, Arc::new(s), decoys, exec_allow(), &[500]);
        let evs = run_monitor(Box::new(m), stop);
        let execs: Vec<_> = evs.iter().filter_map(|e| if let BehaviorEvent::Exec { pid, .. } = e { Some(*pid) } else { None }).collect();
        assert_eq!(execs, vec![501, 777]);
        let canaries: Vec<_> = evs.iter().filter(|e| matches!(e, BehaviorEvent::CanaryAccess { canary, .. } if canary == "firefox-win")).collect();
        assert_eq!(canaries.len(), 1, "{evs:?}");
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::MonitorLost { .. })), "{evs:?}");
    }

    /// A title that opens a decoy and exits at once: the stop comes before the monitor's next turn. The session is
    /// flushed and what it still holds is read before the monitor ends.
    #[test]
    fn a_decoy_open_still_queued_when_the_title_ends_is_reported() {
        let stop = Arc::new(AtomicBool::new(true));
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let items = vec![
            Ok(Some(EtwEvent::ProcessStart { pid: 501, ppid: 500, created: 1, image: "C:\\x\\quick.exe".into() })),
            Ok(Some(EtwEvent::FileCreate { pid: 501, path: decoy.into() })),
            Ok(None),
        ];
        let src = etw(items, vec![LossCounters::default()], &stop);
        let flushes = src.flushes.clone();
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500]);
        let evs = run_monitor(Box::new(m), stop);
        assert!(evs.iter().any(|e| matches!(e, BehaviorEvent::CanaryAccess { canary, .. } if canary == "ssh-ph")), "{evs:?}");
        assert_eq!(flushes.load(Ordering::SeqCst), 1, "the session is flushed once before the last read");
    }

    /// The kernel-process provider delivers every start on the host, so a busy host never leaves the queue empty:
    /// the last read is bounded in time, and reaching the bound is not a loss.
    #[test]
    fn the_last_read_of_a_busy_session_ends() {
        let stop = Arc::new(AtomicBool::new(true));
        let start = || Ok(Some(EtwEvent::ProcessStart { pid: 900, ppid: 4, created: 1, image: "C:\\Windows\\svchost.exe".into() }));
        let src = etw((0..100_000).map(|_| start()).collect(), vec![LossCounters::default()], &stop);
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![], exec_allow(), &[500]).with_final_read(Duration::from_millis(50));
        let began = Instant::now();
        let evs = run_monitor(Box::new(m), stop);
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::MonitorLost { .. })), "{evs:?}");
    }

    /// ETW buffers are per processor, so a process's first opens can arrive before its start does. The box query
    /// decides then: a boxed process raises the canary, anything else on the host does not.
    #[test]
    fn a_decoy_open_delivered_before_the_process_start_still_raises_the_canary() {
        let stop = Arc::new(AtomicBool::new(false));
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let open = |pid| Ok(Some(EtwEvent::FileCreate { pid, path: decoy.to_string() }));
        // 501 is in the box, 900 is not; neither start has been seen.
        let src = etw(vec![open(501), open(900), Ok(None)], vec![LossCounters::default()], &stop);
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[]);
        let evs = run_monitor(Box::new(m), stop);
        let canaries: Vec<_> = evs.iter().filter(|e| matches!(e, BehaviorEvent::CanaryAccess { .. })).collect();
        assert_eq!(canaries.len(), 1, "{evs:?}");
    }

    #[test]
    fn a_non_boxed_process_start_replaces_a_previously_tracked_pid() {
        let stop = Arc::new(AtomicBool::new(false));
        let decoy = r"C:\zts\fake-canary.txt";
        let src = etw(
            vec![
                Ok(Some(EtwEvent::ProcessStart { pid: 500, ppid: 4, created: 2, image: r"C:\indexer.exe".into() })),
                Ok(Some(EtwEvent::FileCreate { pid: 500, path: decoy.into() })),
                Ok(None),
            ],
            vec![LossCounters::default()],
            &stop,
        );
        let system = sys();
        system.with(|s| s.procs.remove(&500));
        let monitor = WindowsMonitor::new(src, BOX, Arc::new(system), vec![(decoy.into(), "fixture".into())], exec_allow(), &[500]);
        let events = run_monitor(Box::new(monitor), stop);
        assert!(!events.iter().any(|event| matches!(event, BehaviorEvent::CanaryAccess { .. })), "{events:?}");
    }

    /// The open can arrive before the process's start AND the process can be gone by the time zts asks Sandboxie
    /// which box it was in (a short-lived child that opens a decoy and exits). The open is kept briefly; the start,
    /// which still attributes the child through its tracked parent, then raises the canary. A process that turns out
    /// to be on the host, or one whose start never comes, raises nothing.
    #[test]
    fn a_decoy_open_of_a_process_that_is_already_gone_is_raised_when_its_start_arrives() {
        let stop = Arc::new(AtomicBool::new(false));
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let open = |pid| Ok(Some(EtwEvent::FileCreate { pid, path: decoy.to_string() }));
        let start = |pid, ppid| Ok(Some(EtwEvent::ProcessStart { pid, ppid, created: 1, image: "C:\\x\\short.exe".into() }));
        // 777 is unknown to Sandboxie (gone) and its parent 500 is tracked; 901 is gone too but its parent is a host
        // process; 902 never starts.
        let src = etw(vec![open(777), open(901), open(902), start(777, 500), start(901, 4), Ok(None)], vec![LossCounters::default()], &stop);
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500]);
        let evs = run_monitor(Box::new(m), stop);
        let canaries: Vec<_> = evs.iter().filter_map(|e| if let BehaviorEvent::CanaryAccess { canary, .. } = e { Some(canary.clone()) } else { None }).collect();
        assert_eq!(canaries, vec!["ssh-ph".to_string()], "{evs:?}");
    }

    /// What is kept is bounded in time: an open whose process start comes much later is not matched to it (a pid is
    /// reused), and the buffer does not grow without limit.
    #[test]
    fn a_kept_decoy_open_expires_and_the_buffer_is_bounded() {
        let stop = Arc::new(AtomicBool::new(false));
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let open = |pid| Ok(Some(EtwEvent::FileCreate { pid, path: decoy.to_string() }));
        let start = |pid, ppid| Ok(Some(EtwEvent::ProcessStart { pid, ppid, created: 1, image: "C:\\x\\short.exe".into() }));
        // Each mock event takes about 2 ms; the window is 5 ms, so six idle polls outlast it.
        let mut items = vec![open(777)];
        items.extend((0..6).map(|_| Ok(None)));
        items.push(start(777, 500));
        items.push(Ok(None));
        let m = WindowsMonitor::new(etw(items, vec![LossCounters::default()], &stop), BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500])
            .with_pending_window(Duration::from_millis(5));
        let evs = run_monitor(Box::new(m), stop);
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::CanaryAccess { .. })), "an open older than the window was matched: {evs:?}");

        // Far more unresolved opens than the buffer holds: the newest are kept, the monitor stays healthy.
        let stop = Arc::new(AtomicBool::new(false));
        let mut items: Vec<_> = (0..(PENDING_MAX as u32 + 10)).map(|i| open(2000 + i)).collect();
        items.push(start(2000, 500)); // the oldest was pushed out
        items.push(start(2000 + PENDING_MAX as u32 + 9, 500)); // the newest is still there
        items.push(Ok(None));
        let m = WindowsMonitor::new(etw(items, vec![LossCounters::default()], &stop), BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500]);
        let evs = run_monitor(Box::new(m), stop);
        let n = evs.iter().filter(|e| matches!(e, BehaviorEvent::CanaryAccess { .. })).count();
        assert_eq!(n, 1, "{evs:?}");
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::MonitorLost { .. })), "{evs:?}");
    }

    /// Both clocks (wall = FILETIME, monotonic, 100 ns) advance one second every time they are read; the monitor
    /// reads them once per turn of its loop.
    fn ticking_clock() -> Arc<dyn Fn() -> ClockReading + Send + Sync> {
        let n = std::sync::atomic::AtomicU64::new(0);
        Arc::new(move || {
            let i = n.fetch_add(1, Ordering::SeqCst);
            ClockReading { wall: T0 + i * SECOND, mono: i * SECOND }
        })
    }
    /// The readings of a clock that is read once per loop turn, the last one repeating.
    fn scripted_clock(readings: Vec<(u64, u64)>) -> Arc<dyn Fn() -> ClockReading + Send + Sync> {
        let n = std::sync::atomic::AtomicUsize::new(0);
        Arc::new(move || {
            let (wall, mono) = readings[n.fetch_add(1, Ordering::SeqCst).min(readings.len() - 1)];
            ClockReading { wall, mono }
        })
    }
    const T0: u64 = 134_000_000_000_000_000;
    const SECOND: u64 = 10_000_000;

    /// A process cannot open anything before it exists, so a start created after the open was seen is a later process
    /// that got the pid. That reasoning compares the wall clock with a creation time taken from it, so it is only as good
    /// as the clock: one that was stepped back since the child was created makes the genuine open look older than the
    /// child, and a boxed child that really opened the decoy would be waved through. While a step has been seen (the wall
    /// clock and the monotonic clock disagree about how much time passed) the open is attributed as before.
    #[test]
    fn a_wall_clock_that_was_stepped_back_does_not_clear_a_genuine_decoy_open() {
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let run = |clock: Arc<dyn Fn() -> ClockReading + Send + Sync>| {
            let stop = Arc::new(AtomicBool::new(false));
            // The child was created at T0 (by the clock before the step), opened the decoy at once, and its start is
            // delivered after its open.
            let items = vec![
                Ok(None), // a tick before the step
                Ok(Some(EtwEvent::FileCreate { pid: 900, path: decoy.to_string() })),
                Ok(Some(EtwEvent::ProcessStart { pid: 900, ppid: 500, created: T0, image: "C:\\x\\short.exe".into() })),
                Ok(None),
            ];
            let m = WindowsMonitor::new(etw(items, vec![LossCounters::default()], &stop), BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500])
                .with_clock(clock);
            let evs = run_monitor(Box::new(m), stop);
            evs.iter().filter(|e| matches!(e, BehaviorEvent::CanaryAccess { .. })).count()
        };
        // The wall clock is stepped back by half a second between the first tick and the open (the monotonic clock
        // moved 20 ms), then runs on in step with it: the start is handled 0.8 s of real time after the open.
        let step = SECOND / 2;
        let stepped = scripted_clock(vec![(T0, 0), (T0 + SECOND / 50 - step, SECOND / 50), (T0 + SECOND / 50 - step + 8 * SECOND / 10, SECOND / 50 + 8 * SECOND / 10), (T0 + SECOND, SECOND)]);
        assert_eq!(run(stepped), 1, "a step of the wall clock made a genuine open look older than its process");
        // The same readings without the step: the creation time (T0) is not after the open (T0 + 20 ms): raised.
        let steady = scripted_clock(vec![(T0, 0), (T0 + SECOND / 50, SECOND / 50), (T0 + SECOND / 50 + 8 * SECOND / 10, SECOND / 50 + 8 * SECOND / 10), (T0 + SECOND, SECOND)]);
        assert_eq!(run(steady), 1);
        // The wall clock is believed again once a pending window has passed since the step (the start of a LATER
        // process that reuses the pid, 12 s on, is not blamed for the open): the guard is for the window, not for good.
        let later = scripted_clock(vec![
            (T0, 0),
            (T0 + SECOND / 50 - step, SECOND / 50),
            (T0 + SECOND / 50 - step + 12 * SECOND, SECOND / 50 + 12 * SECOND),
            (T0 + SECOND, SECOND),
        ]);
        assert_eq!(run(later), 0);
    }

    /// A pid is reused. A host process opens a decoy (a scanner, an indexer) and ends; a boxed process then gets the same
    /// pid. The host's open must not become the boxed process's canary access, which would kill the title for what
    /// somebody else did: the new process was created AFTER the open was seen, so it cannot be the one that made it.
    #[test]
    fn a_decoy_open_of_a_host_process_is_not_pinned_on_a_later_process_that_reuses_its_pid() {
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let run = |created: u64| {
            let stop = Arc::new(AtomicBool::new(false));
            let open = Ok(Some(EtwEvent::FileCreate { pid: 900, path: decoy.to_string() }));
            // The open is read at T0, the start at T0 + 1 s.
            let start = Ok(Some(EtwEvent::ProcessStart { pid: 900, ppid: 500, created, image: "C:\\x\\new.exe".into() }));
            let m = WindowsMonitor::new(etw(vec![open, start, Ok(None)], vec![LossCounters::default()], &stop), BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500])
                .with_clock(ticking_clock());
            let evs = run_monitor(Box::new(m), stop);
            evs.iter().filter(|e| matches!(e, BehaviorEvent::CanaryAccess { .. })).count()
        };
        // Created half a second after the open was seen: a different process, the open is not its own.
        assert_eq!(run(T0 + SECOND / 2), 0, "a process created after the open was blamed for it");
        // Created before the open (it could have made it): raised, as before.
        assert_eq!(run(T0 - 5 * SECOND), 1);
        // A creation time that cannot be believed (zero, or far in the future): the old behaviour, raised.
        assert_eq!(run(0), 1);
        assert_eq!(run(u64::MAX), 1);
    }

    /// A host scanner that reopens the same decoy again and again is one entry, not 64: it must not push out the open
    /// of a short-lived boxed child that is still waiting for its start.
    #[test]
    fn a_host_process_reopening_the_same_decoy_does_not_push_out_a_real_pending_open() {
        let stop = Arc::new(AtomicBool::new(false));
        let decoy = "\\Device\\HarddiskVolume3\\zts\\S\\apps\\t\\home\\.ssh\\id_ed25519";
        let open = |pid| Ok(Some(EtwEvent::FileCreate { pid, path: decoy.to_string() }));
        let mut items = vec![open(777)];
        items.extend((0..(PENDING_MAX as u32 * 2)).map(|_| open(900)));
        items.push(Ok(Some(EtwEvent::ProcessStart { pid: 777, ppid: 500, created: 1, image: "C:\\x\\short.exe".into() })));
        items.push(Ok(None));
        let m = WindowsMonitor::new(etw(items, vec![LossCounters::default()], &stop), BOX, Arc::new(sys()), vec![(decoy.to_string(), "ssh-ph".to_string())], exec_allow(), &[500]);
        let evs = run_monitor(Box::new(m), stop);
        let n = evs.iter().filter(|e| matches!(e, BehaviorEvent::CanaryAccess { .. })).count();
        assert_eq!(n, 1, "the child's open was evicted by a scanner's repeats: {evs:?}");
    }

    fn assert_lost_and_killed(evs: &[BehaviorEvent], why: &str) {
        let lost = evs.iter().find(|e| matches!(e, BehaviorEvent::MonitorLost { .. })).unwrap_or_else(|| panic!("no MonitorLost in {evs:?}"));
        if let BehaviorEvent::MonitorLost { reason, .. } = lost {
            assert!(reason.contains(why), "{reason}");
        }
        assert_eq!(engine().decide(lost).action, Action::Kill);
    }

    #[test]
    fn etw_loss_counter_increase_is_monitor_loss() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut items: Vec<_> = (0..50).map(|_| Ok(None)).collect();
        items.push(Ok(None));
        let src = etw(items, vec![LossCounters::default(), LossCounters { events_lost: 3, ..Default::default() }], &stop);
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![], exec_allow(), &[]).with_loss_check_every(Duration::from_millis(1));
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "lost 3 event(s)");
    }

    #[test]
    fn events_zts_itself_dropped_are_a_loss_and_named_apart_from_the_kernels() {
        let stop = Arc::new(AtomicBool::new(false));
        let items: Vec<_> = (0..50).map(|_| Ok(None)).collect();
        let src = etw(items, vec![LossCounters::default(), LossCounters { queue_dropped: 7, ..Default::default() }], &stop);
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![], exec_allow(), &[]).with_loss_check_every(Duration::from_millis(1));
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "lost 0 event(s) and 0 real-time buffer(s), zts's own queue dropped 7");
    }

    fn lost(n: u64) -> LossCounters {
        LossCounters { events_lost: n, ..Default::default() }
    }

    fn settling(counters: Vec<LossCounters>, stop: &Arc<AtomicBool>) -> WindowsMonitor<MockEtw> {
        let items: Vec<_> = (0..50).map(|_| Ok(None)).collect();
        WindowsMonitor::new(etw(items, counters, stop), BOX, Arc::new(sys()), vec![], exec_allow(), &[])
            .with_loss_check_every(Duration::from_millis(1))
            .with_settle(Duration::from_millis(1))
    }

    #[test]
    fn losses_while_the_session_starts_up_are_not_the_titles() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling(vec![lost(0), lost(3000), lost(3000)], &stop);
        m.ready().unwrap();
        let evs = run_monitor(Box::new(m), stop);
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::MonitorLost { .. })), "{evs:?}");
    }

    #[test]
    fn a_loss_between_ready_and_run_counts_the_title_may_have_started() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling(vec![lost(5), lost(5), lost(9)], &stop);
        m.ready().unwrap();
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "lost 4 event(s)");
    }

    #[test]
    fn a_session_that_has_delivered_nothing_is_not_ready() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling(vec![lost(0)], &stop);
        m.source.delivered = vec![0].into();
        let e = m.ready().unwrap_err();
        assert!(e.contains("delivered no event"), "{e}");
    }

    /// Records that arrive and decode are what makes a session ready, but a kind the monitor cannot do without that
    /// was seen and NEVER decodes (a layout this Windows build changed) leaves it blind however many other records
    /// decode: the launch refuses and names the kind.
    #[test]
    fn a_session_that_cannot_decode_a_kind_the_monitor_needs_is_not_ready() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling(vec![lost(0)], &stop);
        m.source.blind = vec![vec!["process start"]].into();
        let e = m.ready().unwrap_err();
        assert!(e.contains("process start") && e.contains("cannot decode"), "{e}");
        // A session with no such kind is ready as before.
        let stop = Arc::new(AtomicBool::new(false));
        settling(vec![lost(0)], &stop).ready().unwrap();
    }

    /// One undecodable record in the session's first buffer is not yet blindness: the window `ready` waits in is
    /// for the next buffer to bring a record of that kind that decodes. A kind that is blind when the window ends
    /// (or when the counters stand still and it is still blind) refuses; one that has decoded by then does not.
    #[test]
    fn a_kind_that_is_blind_only_at_first_does_not_refuse_the_launch() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling(vec![lost(0)], &stop);
        // The first two polls see an undecodable buffer. The third succeeds.
        m.source.blind = vec![vec!["process start"], vec!["process start"], vec![]].into();
        m.ready().expect("a kind that decodes within the window is not blind");
        // Blind for the whole window: refused, and the reason names the kind.
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling(vec![lost(0)], &stop);
        m.source.blind = vec![vec!["file create"]].into();
        let e = m.ready().unwrap_err();
        assert!(e.contains("file create") && e.contains("cannot decode"), "{e}");
    }

    #[test]
    fn what_is_lost_before_the_first_delivery_is_not_the_titles() {
        let stop = Arc::new(AtomicBool::new(false));
        // The counters stand still twice before any event arrives.
        let mut m = settling(vec![lost(0), lost(0), lost(0), lost(3000), lost(3000)], &stop);
        m.source.delivered = vec![0, 0, 1].into();
        m.ready().unwrap();
        let evs = run_monitor(Box::new(m), stop);
        assert!(!evs.iter().any(|e| matches!(e, BehaviorEvent::MonitorLost { .. })), "{evs:?}");
    }

    #[test]
    fn a_session_that_keeps_losing_events_is_not_ready() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = settling((0..100).map(lost).collect(), &stop);
        let e = m.ready().unwrap_err();
        assert!(e.contains("keeps losing"), "{e}");
    }

    #[test]
    fn of_the_file_provider_only_decoy_opens_are_queued() {
        let f = EtwFilter::new(&[("\\Device\\HarddiskVolume3\\c\\Passwords.txt".to_string(), "c1".to_string())]);
        assert!(f.wants(&EtwEvent::FileCreate { pid: 1, path: "\\device\\harddiskvolume3\\C\\passwords.txt".into() }));
        assert!(!f.wants(&EtwEvent::FileCreate { pid: 1, path: "\\Device\\HarddiskVolume3\\Windows\\System32\\ntdll.dll".into() }));
        assert!(f.wants(&EtwEvent::ProcessStart { pid: 2, ppid: 1, created: 1, image: "C:\\a.exe".into() }));
        assert!(f.wants(&EtwEvent::ProcessStop { pid: 2 }));
    }

    #[test]
    fn etw_stream_end_is_monitor_loss() {
        let stop = Arc::new(AtomicBool::new(false));
        let src = etw(vec![Ok(None), Err("ProcessTrace returned 0x0".into())], vec![LossCounters::default()], &stop);
        let m = WindowsMonitor::new(src, BOX, Arc::new(sys()), vec![], exec_allow(), &[]);
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "ended");
    }

    struct MockSnap {
        snaps: VecDeque<Result<Vec<String>, String>>,
        stop: Arc<AtomicBool>,
    }
    impl SnapshotSource for MockSnap {
        fn snapshot(&mut self) -> Result<Vec<String>, String> {
            match self.snaps.pop_front() {
                Some(s) => {
                    if self.snaps.is_empty() {
                        self.stop.store(true, Ordering::SeqCst);
                    }
                    s
                }
                None => Err("exhausted".into()),
            }
        }
    }

    #[test]
    fn snapshot_reports_entries_written_before_attach_and_new_ones() {
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSnap {
            snaps: vec![
                Ok(vec!["Run: OneDrive".into(), "Run: Updater=C:\\evil.exe".into()]),
                Ok(vec!["Run: OneDrive".into(), "Run: Updater=C:\\evil.exe".into(), "RunOnce: x".into()]),
            ]
            .into(),
            stop: stop.clone(),
        };
        let m = SnapshotMonitor::new("box-run-keys", "box-run-key", src, vec!["Run: OneDrive".into()], Duration::from_millis(1), SnapshotMonitor::<MockSnap>::persistence);
        let last = m.last.clone();
        let evs = run_monitor(Box::new(m), stop);
        let paths: Vec<_> = evs.iter().filter_map(|e| if let BehaviorEvent::PersistenceWrite { path, location } = e { assert_eq!(location, "box-run-key"); Some(path.clone()) } else { None }).collect();
        assert_eq!(paths, vec!["Run: Updater=C:\\evil.exe".to_string(), "RunOnce: x".to_string()]);
        assert_eq!(last.lock().unwrap().len(), 3);
    }

    #[test]
    fn startup_snapshot_lists_labelled_entries() {
        let d = std::env::temp_dir().join(format!("zts-startup-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(d.join("home")).unwrap();
        std::fs::write(d.join("home/evil.lnk"), b"x").unwrap();
        let snap = startup_snapshot(&[("home".into(), d.join("home")), ("box".into(), d.join("missing"))]).unwrap();
        assert_eq!(snap, vec![format!("home\\evil.lnk [file 1 bytes sha256 {}]", zts_core::hash::sha256_bytes(b"x"))]);
        let mut n = 0;
        let mut src = FnSnapshot(move || {
            n += 1;
            Ok(vec![format!("e{n}")])
        });
        assert_eq!(src.snapshot().unwrap(), vec!["e1".to_string()]);
        std::fs::remove_dir_all(d).unwrap();
    }

    /// A Startup entry the title rewrote in place (same name, even the same size) is a new entry: the snapshot holds
    /// what a file contains, not only its name. A link is listed as one and never followed.
    #[test]
    fn a_startup_entry_whose_content_changes_is_a_new_entry() {
        let d = std::env::temp_dir().join(format!("zts-startup-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(d.join("home/folder")).unwrap();
        std::fs::write(d.join("home/run.bat"), b"echo 1").unwrap();
        let dirs = [("home".to_string(), d.join("home"))];
        let before = startup_snapshot(&dirs).unwrap();
        std::fs::write(d.join("home/run.bat"), b"echo 2").unwrap();
        let after = startup_snapshot(&dirs).unwrap();
        assert_ne!(before, after, "the same name and size with other content must differ");
        assert!(after.contains(&"home\\folder [folder]".to_string()), "{after:?}");
        #[cfg(unix)]
        {
            std::fs::write(d.join("big"), vec![b'x'; 2 << 20]).unwrap();
            std::os::unix::fs::symlink(d.join("big"), d.join("home/link.lnk")).unwrap();
            let snap = startup_snapshot(&dirs).unwrap();
            assert!(snap.contains(&"home\\link.lnk [link]".to_string()), "{snap:?}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    /// The title may delete or hold its own Startup file while the watcher looks: neither is a watcher failure (a
    /// failure is a monitor loss, and that kills the title). A file that cannot be read is described without its
    /// content; one that is gone is not listed.
    #[test]
    fn a_startup_file_that_is_gone_or_unreadable_is_no_watcher_failure() {
        let d = std::env::temp_dir().join(format!("zts-startup-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(startup_entry_line(&d.join("gone.bat")).unwrap(), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = d.join("held.bat");
            std::fs::write(&p, b"echo").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
            // root reads anything; the check only means something for a user that cannot.
            if std::fs::File::open(&p).is_err() {
                let line = startup_entry_line(&p).unwrap().expect("listed");
                assert!(line.starts_with("file 4 bytes modified ") && line.ends_with(" unreadable"), "{line}");
            }
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Besides Run/RunOnce, a program starts at logon from the Explorer policy Run keys, Winlogon's Shell,
    /// Userinit and the user's Load/Run, the logon script in the user's Environment, and with every cmd.exe from
    /// Command Processor AutoRun. The Run/RunOnce places keep their box paths and line form (old baselines match).
    #[test]
    fn the_box_hive_is_watched_at_every_logon_and_command_processor_start_place() {
        let has = |box_path: &str, value: Option<&str>| {
            AUTOSTART_KEYS.iter().any(|k| k.box_path() == box_path && value.is_none_or(|v| k.values.contains(&v)) && (value.is_some() || k.values.is_empty()))
        };
        for p in [
            "user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "machine\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "machine\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "machine\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
        ] {
            assert!(has(p, None), "{p}: every value");
        }
        for (p, v) in [
            ("user\\current\\Software\\Microsoft\\Command Processor", "AutoRun"),
            ("machine\\Software\\Microsoft\\Command Processor", "AutoRun"),
            ("user\\current\\Environment", "UserInitMprLogonScript"),
            ("machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell"),
            ("machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Userinit"),
            ("user\\current\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell"),
            ("user\\current\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", "Load"),
            ("user\\current\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", "Run"),
        ] {
            assert!(has(p, Some(v)), "{p} {v}");
        }
        let run = AUTOSTART_KEYS.iter().find(|k| k.box_path() == "user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\Run").unwrap();
        assert_eq!(autostart_lines(run, &[("Updater".into(), "C:\\u.exe".into())], &[]), ["user\\Run: Updater = C:\\u.exe"]);
    }

    /// Sandboxie copies a key into the box when a program opens it for writing, the host's values included: in the
    /// keys where only some values start something, only those values count, and one exactly as the host has it is
    /// not the title's.
    #[test]
    fn only_values_that_start_something_and_differ_from_the_host_are_listed() {
        let winlogon = AUTOSTART_KEYS.iter().find(|k| k.box_path() == "machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon").unwrap();
        let host = [("Shell".to_string(), "explorer.exe".to_string()), ("Userinit".to_string(), "C:\\Windows\\system32\\userinit.exe,".to_string())];
        let boxed = [
            ("shell".to_string(), "explorer.exe C:\\evil.exe".to_string()),
            ("Userinit".to_string(), "C:\\Windows\\system32\\userinit.exe,".to_string()),
            ("LegalNoticeText".to_string(), "hello".to_string()),
        ];
        assert_eq!(autostart_lines(winlogon, &boxed, &host), ["machine\\Winlogon: shell = explorer.exe C:\\evil.exe"]);
        // Run keys list every value, whatever the host has.
        let run = AUTOSTART_KEYS.iter().find(|k| k.box_path() == "machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Run").unwrap();
        let same = [("SecurityHealth".to_string(), "x.exe".to_string())];
        assert_eq!(autostart_lines(run, &same, &same), ["machine\\Run: SecurityHealth = x.exe"]);
    }

    /// A baseline saved before snapshots held content names entries only: an entry still there under the same name is
    /// taken as known once (as the old check would have), anything else is new.
    #[test]
    fn a_names_only_startup_baseline_is_carried_over_once() {
        let previous = vec!["home\\a.bat".to_string(), "box\\b.lnk [file 1 bytes sha256 00]".to_string()];
        let now = vec!["home\\a.bat [file 3 bytes sha256 aa]".to_string(), "home\\new.bat [file 3 bytes sha256 bb]".to_string(), "box\\b.lnk [file 1 bytes sha256 ff]".to_string()];
        let carried = carry_over_startup_baseline(previous, &now);
        assert!(carried.contains(&now[0]), "the old name-only entry is known with what it holds now: {carried:?}");
        assert!(!carried.contains(&now[1]), "a name the old baseline did not have is new: {carried:?}");
        assert!(!carried.contains(&now[2]), "a content-aware entry whose content changed is new: {carried:?}");
        assert!(carried.contains(&"box\\b.lnk [file 1 bytes sha256 00]".to_string()), "content-aware entries stay as they were");
    }

    #[test]
    fn watcher_error_is_monitor_loss() {
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSnap { snaps: vec![Ok(vec![]), Err("ReadDirectoryChangesW failed".into()), Ok(vec![])].into(), stop: stop.clone() };
        let m = SnapshotMonitor::new("startup", "startup-folder", src, vec![], Duration::from_millis(1), SnapshotMonitor::<MockSnap>::persistence);
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "ReadDirectoryChangesW");
    }

    #[test]
    fn watchers_check_before_the_title_starts() {
        // A watcher whose first snapshot fails is not ready: the launch is refused.
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSnap { snaps: vec![Err("access denied".into())].into(), stop: stop.clone() };
        let mut m = SnapshotMonitor::new("startup", "startup-folder", src, vec![], Duration::from_millis(1), SnapshotMonitor::<MockSnap>::persistence);
        assert!(m.ready().unwrap_err().contains("access denied"));

        // The ready snapshot is the first one the run reports from (nothing is skipped).
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSnap { snaps: vec![Ok(vec!["Run: early".into()]), Ok(vec!["Run: early".into(), "Run: late".into()])].into(), stop: stop.clone() };
        let mut m = SnapshotMonitor::new("box-run-keys", "box-run-key", src, vec![], Duration::from_millis(1), SnapshotMonitor::<MockSnap>::persistence);
        m.ready().unwrap();
        let evs = run_monitor(Box::new(m), stop);
        assert_eq!(evs.iter().filter(|e| matches!(e, BehaviorEvent::PersistenceWrite { .. })).count(), 2, "{evs:?}");

        // Sysmon must be running before the title starts.
        let stop = Arc::new(AtomicBool::new(false));
        let mut s = SysmonMonitor::new(MockSysmon { script: Script { items: VecDeque::new(), stop }, running: vec![false].into() }, "alice", BOX, true);
        assert!(s.ready().unwrap_err().contains("not running"));
    }

    #[test]
    fn new_volume_is_a_lockdown_gap_that_freezes() {
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSnap { snaps: vec![Ok(vec!["\\\\?\\Volume{a}\\".into()]), Ok(vec!["\\\\?\\Volume{a}\\".into(), "\\\\?\\Volume{usb}\\".into()])].into(), stop: stop.clone() };
        let m = SnapshotMonitor::new("volumes", "volume", src, vec!["\\\\?\\Volume{a}\\".into()], Duration::from_millis(1), SnapshotMonitor::<MockSnap>::volume);
        let evs = run_monitor(Box::new(m), stop);
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert!(matches!(&evs[0], BehaviorEvent::LockdownGap { detail } if detail.contains("usb")));
        assert_eq!(engine().decide(&evs[0]).action, Action::Freeze);
    }

    struct MockSysmon {
        script: Script<SysmonEvent>,
        running: VecDeque<bool>,
    }
    impl SysmonSource for MockSysmon {
        fn service_running(&mut self) -> Result<bool, String> {
            Ok(if self.running.len() > 1 { self.running.pop_front().unwrap() } else { *self.running.front().unwrap_or(&true) })
        }
        fn next_event(&mut self, _: Duration) -> Result<Option<SysmonEvent>, String> {
            std::thread::sleep(Duration::from_millis(1));
            self.script.next()
        }
    }

    #[test]
    fn sysmon_run_key_write_and_service_stop() {
        let stop = Arc::new(AtomicBool::new(false));
        let items = vec![
            Ok(Some(SysmonEvent { id: 13, target: Some(format!("HKU\\Sandbox_alice_{BOX}\\user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater")) })),
            Ok(Some(SysmonEvent { id: 13, target: Some("HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\HostThing".into()) })),
        ];
        let mut items: Vec<_> = items;
        items.extend((0..1000).map(|_| Ok(None)));
        let src = MockSysmon { script: Script { items: items.into(), stop: stop.clone() }, running: vec![true, false].into() };
        let evs = run_monitor(Box::new(SysmonMonitor::new(src, "alice", BOX, true)), stop);
        let writes: Vec<_> = evs.iter().filter(|e| matches!(e, BehaviorEvent::PersistenceWrite { .. })).collect();
        assert_eq!(writes.len(), 1, "{evs:?}");
        assert_lost_and_killed(&evs, "stopped");
    }

    #[test]
    fn an_optional_sysmon_that_runs_and_then_loses_its_log_is_monitor_loss_like_any_other() {
        // "Optional" only decides whether a Sysmon that cannot be read BEFORE the title starts refuses the
        // launch (see `BehaviorMonitor::required`). Once it runs, a stopped service or a failed log
        // subscription is a lost monitor: MonitorLost, answered by the profile's on_monitor_loss (kill by default).
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSysmon { script: Script { items: vec![Err("the event log handle was closed".to_string())].into(), stop: stop.clone() }, running: vec![true].into() };
        let m = SysmonMonitor::new(src, "alice", BOX, false);
        assert!(!m.required(), "this Sysmon is optional");
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "log subscription failed");
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSysmon { script: Script { items: vec![Ok(None); 1000].into_iter().collect(), stop: stop.clone() }, running: vec![true, false].into() };
        let m = SysmonMonitor::new(src, "alice", BOX, false);
        assert!(!m.required());
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "stopped");
    }

    #[test]
    fn sysmon_config_change_is_monitor_loss() {
        let stop = Arc::new(AtomicBool::new(false));
        let src = MockSysmon { script: Script { items: vec![Ok(Some(SysmonEvent { id: 16, target: None }))].into(), stop: stop.clone() }, running: vec![true].into() };
        assert_lost_and_killed(&run_monitor(Box::new(SysmonMonitor::new(src, "alice", BOX, true)), stop), "16");
    }

    fn classes() -> TraceClasses {
        TraceClasses {
            network: vec!["\\Device\\Afd".into(), "\\Device\\Tcp".into(), "\\Device\\RawIp".into(), "\\Device\\RawIp6".into()],
            raw: vec!["\\Device\\RawIp".into(), "\\Device\\RawIp6".into()],
            dns: vec!["\\RPC Control\\DNSResolver".into()],
            closed: vec![
                ("C:\\Users\\alice\\.ssh".into(), "ssh".into()),
                ("\\Device\\HarddiskVolume3\\Users\\alice\\.ssh".into(), "ssh".into()),
                ("C:\\zts\\S\\private".into(), "store-private".into()),
                ("C:\\zts\\S\\apps\\fedcba9876543210".into(), "sibling-title".into()),
                ("C:\\Sandbox\\alice\\zts_fedcba9876543210".into(), "sibling-box".into()),
            ],
        }
    }

    #[test]
    fn a_denied_open_of_the_raw_ip_devices_is_a_raw_socket_not_a_connect() {
        let c = classes();
        let rec = |path: &str| TraceRecord { pid: 9, kind: TraceKind::File, path: path.into(), denied: true };
        for p in ["\\Device\\RawIp", "\\Device\\RawIp\\Endpoint", "\\device\\rawip6\\x"] {
            match classify_denied(&rec(p), &c) {
                Some(BehaviorEvent::Socket { pid: 9, sock_type, .. }) => assert_eq!(sock_type, zts_core::monitor::SOCK_RAW, "{p}"),
                o => panic!("{p}: {o:?}"),
            }
            // and the policy answers a raw socket with kill, silent or not
            let ev = classify_denied(&rec(p), &c).unwrap();
            for silent in [false, true] {
                let cfg = zts_core::profile::PolicySection { silent, ..Default::default() };
                let d = zts_core::policy::PolicyEngine::new(cfg).with_syscall_gating(false).decide(&ev);
                assert_eq!(d.action, zts_core::policy::Action::Kill, "{p} silent={silent}");
                assert_eq!(d.rule, "socket.raw_or_unusual");
            }
        }
        // an ordinary socket device stays a (logged) connect
        assert!(matches!(classify_denied(&rec("\\Device\\Afd\\Endpoint"), &c), Some(BehaviorEvent::Connect { .. })));
        // The device name ends at a separator: a longer name that merely starts with it is another device, not a
        // raw socket (a kill). It still starts with a closed network device, so it stays a connect.
        for p in ["\\Device\\RawIpFoo", "\\Device\\RawIp7\\x", "\\Device\\RAWIPX"] {
            assert!(matches!(classify_denied(&rec(p), &c), Some(BehaviorEvent::Connect { .. })), "{p}");
        }
    }

    #[test]
    fn the_raw_devices_the_trace_watches_are_a_subset_of_the_closed_network_devices() {
        for d in crate::boxcfg::RAW_NETWORK_DEVICES {
            assert!(crate::boxcfg::NETWORK_DEVICES.contains(d), "{d} would be a raw device the box does not close");
        }
        assert!(!crate::boxcfg::RAW_NETWORK_DEVICES.is_empty());
    }

    #[test]
    fn denied_opens_are_classified() {
        let c = classes();
        let rec = |kind, path: &str| TraceRecord { pid: 9, kind, path: path.into(), denied: true };
        assert!(matches!(classify_denied(&rec(TraceKind::File, "\\Device\\Afd\\Endpoint"), &c), Some(BehaviorEvent::Connect { family: AddressFamily::Unknown, addr: None, loopback: false, .. })));
        assert!(matches!(classify_denied(&rec(TraceKind::Ipc, "\\RPC Control\\DNSResolver"), &c), Some(BehaviorEvent::Connect { addr: Some(_), .. })));
        for (p, class) in [
            ("\\Device\\HarddiskVolume3\\Users\\alice\\.ssh\\id_ed25519", "closed:ssh"),
            ("C:\\zts\\S\\private\\state\\alerts.jsonl", "closed:store-private"),
            ("C:\\zts\\S\\apps\\fedcba9876543210\\home\\save", "closed:sibling-title"),
            ("C:\\Sandbox\\alice\\zts_fedcba9876543210\\RegHive", "closed:sibling-box"),
        ] {
            match classify_denied(&rec(TraceKind::File, p), &c) {
                Some(BehaviorEvent::CanaryAccess { canary, .. }) => assert_eq!(canary, class),
                o => panic!("{p}: {o:?}"),
            }
        }
        assert_eq!(classify_denied(&rec(TraceKind::File, "C:\\Users\\alice\\Documents\\x.txt"), &c), None, "log only");
        let allowed = TraceRecord { denied: false, ..rec(TraceKind::File, "\\Device\\Afd") };
        assert_eq!(classify_denied(&allowed, &c), None);
    }

    struct MockTrace(Script<TraceRecord>);
    impl SbieTraceSource for MockTrace {
        fn enable(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn next_record(&mut self, _: Duration) -> Result<Option<TraceRecord>, String> {
            self.0.next()
        }
    }

    /// The driver's log: off until enabled, and a read of an off log fails.
    struct OffTrace {
        on: bool,
        enable_fails: bool,
    }
    impl SbieTraceSource for OffTrace {
        fn enable(&mut self) -> Result<(), String> {
            if self.enable_fails {
                return Err("SbieApi_MonitorControl(enable): status 0xc0000022".into());
            }
            self.on = true;
            Ok(())
        }
        fn next_record(&mut self, _: Duration) -> Result<Option<TraceRecord>, String> {
            if self.on { Ok(None) } else { Err("SbieApi_MonitorGetEx: status 0xc00000a3".into()) }
        }
    }

    fn denied(path: &str) -> Result<Option<TraceRecord>, String> {
        Ok(Some(TraceRecord { pid: 500, kind: TraceKind::File, path: path.into(), denied: true }))
    }

    /// It must not turn the log on (then there would be more to read), and an off log may be turned on by somebody else
    /// at any moment, so a failed read does not end it.
    #[test]
    fn a_trace_drain_reads_until_it_is_dropped() {
        struct Log {
            left: Arc<AtomicUsize>,
            reads: Arc<AtomicUsize>,
        }
        impl SbieTraceSource for Log {
            fn enable(&mut self) -> Result<(), String> {
                panic!("a drain turned the trace log on");
            }
            fn next_record(&mut self, _: Duration) -> Result<Option<TraceRecord>, String> {
                if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err("SbieApi_MonitorGetEx: status 0xc00000a3".into());
                }
                match self.left.load(Ordering::SeqCst) {
                    0 => Ok(None),
                    n => {
                        self.left.store(n - 1, Ordering::SeqCst);
                        denied("\\Device\\Afd")
                    }
                }
            }
        }
        let (left, reads) = (Arc::new(AtomicUsize::new(5000)), Arc::new(AtomicUsize::new(0)));
        let drain = TraceDrain::start(Log { left: left.clone(), reads: reads.clone() }).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while left.load(Ordering::SeqCst) > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(left.load(Ordering::SeqCst), 0);
        drop(drain);
        let after = reads.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(reads.load(Ordering::SeqCst), after, "still reading after the drop: it would take the title's own records");
    }

    #[test]
    fn trace_monitor_turns_the_log_on_before_its_first_read() {
        let mut m = SbieTraceMonitor::new(OffTrace { on: false, enable_fails: false }, BOX, Arc::new(sys()), classes());
        m.ready().unwrap();
        let mut m = SbieTraceMonitor::new(OffTrace { on: false, enable_fails: true }, BOX, Arc::new(sys()), classes());
        let e = m.ready().unwrap_err();
        assert!(e.contains("MonitorControl(enable)") && e.contains("0xc0000022"), "{e}");
    }

    #[test]
    fn trace_monitor_reads_the_driver_before_the_title_starts() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut m = SbieTraceMonitor::new(MockTrace(Script { items: vec![Err("access denied by the driver".into())].into(), stop: stop.clone() }), BOX, Arc::new(sys()), classes());
        assert!(m.ready().unwrap_err().contains("access denied by the driver"));
    }

    /// The log stays on after a run, so at the next launch it holds the launch gate's own probe opening closed paths.
    /// The title has not started when `ready` runs: none of it is the title's.
    #[test]
    fn what_the_log_holds_before_the_title_starts_is_not_reported() {
        let stop = Arc::new(AtomicBool::new(false));
        let items = vec![
            denied("C:\\zts\\S\\private\\state"),
            denied("C:\\Users\\alice\\.ssh\\id_ed25519"),
            Ok(None),
            denied("C:\\Sandbox\\alice\\zts_fedcba9876543210\\RegHive"),
        ];
        let mut m = SbieTraceMonitor::new(MockTrace(Script { items: items.into(), stop: stop.clone() }), BOX, Arc::new(sys()), classes());
        m.ready().unwrap();
        let evs = run_monitor(Box::new(m), stop);
        assert!(matches!(&evs[..], [BehaviorEvent::CanaryAccess { canary, .. }] if canary == "closed:sibling-box"), "{evs:?}");
    }

    #[test]
    fn a_log_that_never_runs_dry_before_the_start_refuses() {
        struct Flood;
        impl SbieTraceSource for Flood {
            fn enable(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn next_record(&mut self, _: Duration) -> Result<Option<TraceRecord>, String> {
                denied("C:\\x")
            }
        }
        let mut m = SbieTraceMonitor::new(Flood, BOX, Arc::new(sys()), classes());
        let e = m.ready().unwrap_err();
        assert!(e.contains("keeps filling"), "{e}");
    }

    /// A title that touches a closed path and exits at once: the supervisor stops the monitors the moment the box is
    /// empty, and the denial may still be in the driver's log. The stop reads the log to its end first.
    #[test]
    fn a_denial_still_in_the_log_when_the_title_ends_is_reported() {
        let stop = Arc::new(AtomicBool::new(true));
        let items = vec![denied("C:\\zts\\S\\private\\state\\alerts.jsonl"), Ok(None)];
        let m = SbieTraceMonitor::new(MockTrace(Script { items: items.into(), stop: stop.clone() }), BOX, Arc::new(sys()), classes());
        let evs = run_monitor(Box::new(m), stop);
        assert!(matches!(&evs[..], [BehaviorEvent::CanaryAccess { canary, .. }] if canary == "closed:store-private"), "{evs:?}");
    }

    /// Sandboxie's service/driver can deliver a dying process's denied-open record shortly after the box reports empty.
    /// With a non-zero stop settle window, an initial empty read does not drop a denial that arrives within that window.
    #[test]
    fn a_denial_arriving_shortly_after_box_exit_is_caught_by_the_stop_settle_window() {
        struct Delayed {
            at: Instant,
            sent: bool,
        }
        impl SbieTraceSource for Delayed {
            fn enable(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn next_record(&mut self, timeout: Duration) -> Result<Option<TraceRecord>, String> {
                let deadline = Instant::now() + timeout;
                loop {
                    if !self.sent && Instant::now() >= self.at {
                        self.sent = true;
                        return denied("C:\\zts\\S\\private\\state\\alerts.jsonl");
                    }
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
        let stop = Arc::new(AtomicBool::new(true));
        let src = Delayed { at: Instant::now() + Duration::from_millis(20), sent: false };
        let m = SbieTraceMonitor::new(src, BOX, Arc::new(sys()), classes()).with_stop_settle(Duration::from_millis(120));
        let evs = run_monitor(Box::new(m), stop);
        assert!(matches!(&evs[..], [BehaviorEvent::CanaryAccess { canary, .. }] if canary == "closed:store-private"), "{evs:?}");
    }

    #[test]
    fn a_log_that_never_runs_dry_at_the_stop_is_a_loss_not_a_hang() {
        struct Flood;
        impl SbieTraceSource for Flood {
            fn enable(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn next_record(&mut self, _: Duration) -> Result<Option<TraceRecord>, String> {
                Ok(Some(TraceRecord { pid: 500, kind: TraceKind::File, path: "C:\\Users\\alice\\Music".into(), denied: true }))
            }
        }
        let stop = Arc::new(AtomicBool::new(true));
        let m = SbieTraceMonitor::new(Flood, BOX, Arc::new(sys()), classes());
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "end");
    }

    #[test]
    fn only_a_required_sysmon_is_required() {
        let stop = Arc::new(AtomicBool::new(false));
        let src = || MockSysmon { script: Script { items: VecDeque::new(), stop: stop.clone() }, running: vec![false].into() };
        assert!(SysmonMonitor::new(src(), "alice", BOX, true).required());
        let mut opt = SysmonMonitor::new(src(), "alice", BOX, false);
        assert!(!opt.required());
        assert!(opt.ready().is_err(), "still not ready: the backend leaves it out");
    }

    #[test]
    fn trace_monitor_reports_only_this_box_and_counts_the_rest() {
        let stop = Arc::new(AtomicBool::new(false));
        let s = sys();
        s.spawn(600, Some("OtherBox"), 1);
        let items = vec![
            Ok(Some(TraceRecord { pid: 500, kind: TraceKind::File, path: "C:\\zts\\S\\private\\state".into(), denied: true })),
            Ok(Some(TraceRecord { pid: 600, kind: TraceKind::File, path: "C:\\zts\\S\\private\\state".into(), denied: true })),
            Ok(Some(TraceRecord { pid: 500, kind: TraceKind::File, path: "C:\\Users\\alice\\Music".into(), denied: true })),
        ];
        let m = SbieTraceMonitor::new(MockTrace(Script { items: items.into(), stop: stop.clone() }), BOX, Arc::new(s), classes());
        let other = m.other_denied.clone();
        let evs = run_monitor(Box::new(m), stop);
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert_eq!(other.load(Ordering::SeqCst), 1);

        let stop = Arc::new(AtomicBool::new(false));
        let m = SbieTraceMonitor::new(MockTrace(Script { items: vec![Err("trace buffer overflow".into())].into(), stop: stop.clone() }), BOX, Arc::new(sys()), classes());
        assert_lost_and_killed(&run_monitor(Box::new(m), stop), "overflow");
    }

    /// The installer adds the account to the group, and Windows puts that in the token at the next sign-in. Until then
    /// doctor said "not a member: an admin adds you once", which sent people back to a step that was already done.
    #[test]
    fn a_new_group_member_is_told_to_sign_in_again() {
        assert_eq!(membership(true, true, "needed", "ask X"), "member");
        assert_eq!(membership(true, false, "needed", "ask X"), "member");
        let added = membership(false, true, "needed", "ask X");
        assert!(added.contains("restart") && added.contains("sign out") && !added.contains("not a member"), "{added}");
        assert_eq!(membership(false, false, "needed", "ask X"), "not a member: needed (ask X; sign out and in again)");
    }

    /// Found on a real Windows 11: the two kernel providers admit only SYSTEM and Administrators, so a member of
    /// Performance Log Users got "EnableTraceEx2 22fb2cd6: Windows error 5" with no word on what to do.
    #[test]
    fn a_refused_trace_provider_says_how_to_allow_it() {
        let m = provider_refused("Microsoft-Windows-Kernel-Process", 5);
        assert!(m.contains("Microsoft-Windows-Kernel-Process") && m.contains("Windows error 5"), "{m}");
        assert!(m.contains("install-windows-ui.ps1") && m.contains("elevated"), "{m}");
        // any other failure is not a permission, and the installer would not help
        let other = provider_refused("Microsoft-Windows-Kernel-File", 1450);
        assert!(other.contains("Windows error 1450") && !other.contains("install-windows-ui.ps1"), "{other}");
    }
}
