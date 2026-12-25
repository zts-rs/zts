//! The reader thread behind the launch-gate probe's report pipe, without anything
//! Windows-specific, so its lifecycle is tested on every host. (The pipe's first
//! read waits for the one client to connect and be checked; it is cancelled like any read.)
//!
//! The contract the Windows pipe (`sys::proc::OverlappedPipe`) relies on:
//!
//! * the thread does not touch the pipe until the parent calls [`CaptureThread::start`]
//!   (setup confirmed); if setup fails the thread ends without ever reading;
//! * cancelling is a *persistent* signal (a manual-reset event on Windows): a cancel
//!   that arrives before the thread reads, while it is blocked, or between two reads,
//!   always makes the next or current read return [`ReadStep::Cancelled`];
//! * dropping a [`CaptureThread`] cancels and then JOINS the thread, so no reader and no
//!   pipe handle outlives it, and the join cannot hang on a blocked read.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// What one read of the pipe produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStep {
    /// This many bytes were put at the start of the buffer. Zero leaves the pipe open.
    Data(usize),
    /// Every write end is closed.
    Eof,
    /// The cancel signal is set.
    Cancelled,
}

/// A read end that can be cancelled from another thread.
pub trait PipeReader: Send + 'static {
    /// One read. Returns `Cancelled` promptly once the (persistent) cancel signal is set,
    /// including when it was set before this call.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<ReadStep>;
}

/// Read until EOF, keeping at most `limit` bytes (the rest is drained and dropped so the
/// child never blocks on a full pipe, then reported as an error).
fn drain(r: &mut dyn PipeReader, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut over = false;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match r.read(&mut buf)? {
            ReadStep::Eof => break,
            ReadStep::Cancelled => return Err(io::Error::new(io::ErrorKind::Interrupted, "reading the probe's output was cancelled")),
            ReadStep::Data(n) => {
                if out.len() + n > limit {
                    over = true;
                } else {
                    out.extend_from_slice(&buf[..n]);
                }
            }
        }
    }
    if over {
        return Err(io::Error::other(format!("the probe wrote more than {limit} bytes")));
    }
    Ok(out)
}

/// What the one report of a probe run has reached, shared by the reader thread and the waiter.
///
/// * `connected`: something connected to the pipe (set the instant the connect completed, BEFORE
///   the client is checked). It is separate from "the client passed the check": a probe that is
///   connected, or being checked right now, has its report in flight and is owed the whole
///   deadline, not the short grace for a probe that never showed up.
/// * the go-ahead gate: ONE atomic decision between "zts sends the go-ahead byte" and "zts has
///   abandoned this report". Whoever moves it first wins, so a check that finishes at the very
///   moment of a timeout can never send the byte after the report was given up, and a report that
///   was given up never gets one.
#[derive(Debug, Default)]
pub struct ReportState {
    connected: AtomicBool,
    gate: AtomicU8,
}

const GATE_WAITING: u8 = 0;
const GATE_AUTHORIZED: u8 = 1;
const GATE_ABANDONED: u8 = 2;

impl ReportState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Something connected to the pipe.
    pub fn mark_connected(&self) {
        self.connected.store(true, Ordering::SeqCst);
    }

    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Take the right to send the go-ahead byte. `false` = the report was abandoned first (or the
    /// byte was already authorized once): nothing may be sent.
    pub fn authorize(&self) -> bool {
        self.gate.compare_exchange(GATE_WAITING, GATE_AUTHORIZED, Ordering::SeqCst, Ordering::SeqCst).is_ok()
    }

    /// Give the report up (cancel, timeout, drop). `true` = it is abandoned and no go-ahead will
    /// ever be authorized; `false` = the go-ahead was authorized first (the client was checked and
    /// is being released; the cancel signal that comes with an abandon still ends the read).
    pub fn abandon(&self) -> bool {
        match self.gate.compare_exchange(GATE_WAITING, GATE_ABANDONED, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => true,
            Err(prev) => prev == GATE_ABANDONED,
        }
    }

    pub fn authorized(&self) -> bool {
        self.gate.load(Ordering::SeqCst) == GATE_AUTHORIZED
    }
}

/// How the check of a pipe's client ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindEnd {
    /// The client passed and the go-ahead is authorized: the caller sends the byte.
    Authorized,
    /// The report was abandoned (cancel signal, or the gate was taken first) before the byte
    /// could be authorized.
    Cancelled,
    /// The check refused the client (or failed): why.
    Rejected(String),
}

/// Check the client (`bind`, on a thread of its own, awaited only until `cancelled()`), then take
/// the go-ahead gate. `release_client` runs exactly once, before this returns, whenever the client
/// is NOT authorized (refused, or the report abandoned): it must end the connection (on Windows,
/// `DisconnectNamedPipe`), so a probe blocked on the go-ahead read learns at once and exits
/// instead of waiting out the deadline.
pub fn bind_then_authorize(
    bind: impl FnOnce() -> Result<(), String> + Send + 'static,
    state: &ReportState,
    cancelled: impl Fn() -> bool,
    poll: Duration,
    release_client: impl FnOnce(),
) -> BindEnd {
    let end = match bounded(bind, cancelled, poll) {
        Ok(Ok(())) => {
            if state.authorize() {
                return BindEnd::Authorized;
            }
            BindEnd::Cancelled
        }
        Ok(Err(why)) => BindEnd::Rejected(why),
        Err(BoundedEnd::Cancelled) => BindEnd::Cancelled,
        Err(BoundedEnd::Panicked) => BindEnd::Rejected("the check of the report pipe's client failed unexpectedly".into()),
    };
    release_client();
    end
}

pub struct CaptureThread {
    go: Option<Sender<bool>>,
    rx: Receiver<io::Result<Vec<u8>>>,
    /// A result already taken off `rx` by [`CaptureThread::poll_failed`].
    stash: Option<io::Result<Vec<u8>>>,
    join: Option<JoinHandle<()>>,
    cancel: Box<dyn Fn() + Send>,
}

impl CaptureThread {
    /// Creates the reader thread, parked until [`CaptureThread::start`]. `cancel` sets the
    /// persistent signal `reader` waits on.
    pub fn spawn(mut reader: impl PipeReader, limit: usize, cancel: impl Fn() + Send + 'static) -> io::Result<CaptureThread> {
        let (go, go_rx) = mpsc::channel::<bool>();
        let (tx, rx) = mpsc::channel();
        let join = std::thread::Builder::new().name("zts-capture".into()).spawn(move || {
            // Only an explicit "go" lets the thread near the pipe; a dropped or `false`
            // gate (setup failed) ends it without a single read.
            if go_rx.recv() == Ok(true) {
                let _ = tx.send(drain(&mut reader, limit));
            }
        })?;
        Ok(CaptureThread { go: Some(go), rx, stash: None, join: Some(join), cancel: Box::new(cancel) })
    }

    /// Setup succeeded: the thread may read.
    pub fn start(&mut self) {
        if let Some(go) = self.go.take() {
            let _ = go.send(true);
        }
    }

    /// Set the cancel signal (idempotent, never blocks).
    pub fn cancel(&self) {
        (self.cancel)();
    }

    /// The bytes, once every write end is closed. `Err` if reading failed, the output was
    /// longer than the limit, or the pipe did not end within `timeout`; in every case the
    /// thread is cancelled and joined before this returns.
    pub fn finish(mut self, timeout: Duration) -> io::Result<Vec<u8>> {
        if let Some(r) = self.stash.take() {
            return r;
        }
        match self.rx.recv_timeout(timeout) {
            Ok(r) => r,
            Err(_) => {
                self.cancel(); // giving the report up is one transition, taken before anything else happens
                Err(io::Error::new(io::ErrorKind::TimedOut, "the probe's report did not arrive in time (the probe never connected, or something still holds the pipe open)"))
            }
        }
    }

    /// Has the report FAILED already (a refused client, a read error, too much output)? Looks
    /// without waiting, keeps the result for [`CaptureThread::finish`], and lets the caller stop
    /// waiting for the launcher instead of masking the failure until the deadline. A report that
    /// is complete (`Ok`) or still in flight is not a failure.
    pub fn poll_failed(&mut self) -> bool {
        if self.stash.is_none() {
            if let Ok(r) = self.rx.try_recv() {
                self.stash = Some(r);
            }
        }
        matches!(self.stash, Some(Err(_)))
    }

    /// [`CaptureThread::finish`] for the moment the launcher (`Start.exe /wait`) has returned: waits
    /// as long as `deadline.report_wait_left` allows, re-reading `state` while it waits, so a probe
    /// that connects during the grace period (or is being checked right now) is given the rest of
    /// the deadline instead of being cut off with the grace.
    pub fn finish_after_launcher(mut self, deadline: &ProbeDeadline, launcher_returned: Instant, state: &ReportState) -> io::Result<Vec<u8>> {
        loop {
            if let Some(r) = self.stash.take() {
                return r;
            }
            let left = deadline.report_wait_left(state.connected(), launcher_returned.elapsed());
            if left.is_zero() {
                return match self.rx.try_recv() {
                    Ok(r) => r,
                    // (The reader is cancelled and joined first: nobody can connect after this was said.)
                    Err(_) => self.finish(Duration::ZERO).map_err(|e| if state.connected() { e } else { io::Error::new(io::ErrorKind::NotConnected, "the probe never connected") }),
                };
            }
            match self.rx.recv_timeout(left.min(Duration::from_millis(10))) {
                Ok(r) => return r,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(io::Error::other("the report reader ended without a result")),
            }
        }
    }
}

impl Drop for CaptureThread {
    fn drop(&mut self) {
        if let Some(go) = self.go.take() {
            let _ = go.send(false);
        }
        (self.cancel)();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Why a [`bounded`] call returned no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedEnd {
    /// The cancel signal was set before the work finished (the work is left behind).
    Cancelled,
    /// The work panicked.
    Panicked,
}

/// Run `work` on a thread of its own and wait for it, but only until `cancelled()` says stop
/// (polled every `poll`). A stalled call (a driver query that never returns) therefore cannot
/// hold the caller past its deadline; the stray thread owns only what `work` moved into it.
pub fn bounded<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, cancelled: impl Fn() -> bool, poll: Duration) -> Result<T, BoundedEnd> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new().name("zts-bounded".into()).spawn(move || {
        let _ = tx.send(work());
    }).map_err(|_| BoundedEnd::Panicked)?;
    loop {
        match rx.recv_timeout(poll) {
            Ok(v) => return Ok(v),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(BoundedEnd::Panicked),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancelled() {
                    return Err(BoundedEnd::Cancelled);
                }
            }
        }
    }
}

/// The one deadline of a probe run: connecting, binding the client, the whole report and the
/// probe's exit all draw on the same budget, so nothing can push the revocation of the
/// grant past it.
#[derive(Debug, Clone, Copy)]
pub struct ProbeDeadline {
    started: std::time::Instant,
    total: Duration,
    grace: Duration,
}

impl ProbeDeadline {
    pub fn new(total: Duration, grace: Duration) -> Self {
        Self::started_at(std::time::Instant::now(), total, grace)
    }

    pub fn started_at(started: std::time::Instant, total: Duration, grace: Duration) -> Self {
        ProbeDeadline { started, total, grace }
    }

    /// What is left of the budget.
    pub fn left(&self) -> Duration {
        self.total.saturating_sub(self.started.elapsed())
    }

    /// How long to keep waiting for the report, `since_launcher` after the launcher
    /// (`Start.exe /wait`) returned. Something that connected (even if it is still being checked)
    /// has its report in flight: it gets what is left of the deadline. If nobody has connected,
    /// the report may still be on its way for a moment (the probe's connect can come just after
    /// its launcher returned): only the short grace, counted from the launcher's return, and
    /// re-asked as the state changes.
    pub fn report_wait_left(&self, connected: bool, since_launcher: Duration) -> Duration {
        if connected {
            self.left()
        } else {
            self.left().min(self.grace.saturating_sub(since_launcher))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    /// A scripted pipe: the queued steps first, then it blocks until cancelled (like a read
    /// on a pipe that something still holds open).
    struct Mock {
        script: VecDeque<io::Result<ReadStep>>,
        reads: Arc<AtomicUsize>,
        signal: Arc<(Mutex<bool>, Condvar)>,
        closed: Arc<AtomicBool>,
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.closed.store(true, Ordering::SeqCst); // "the pipe handle was closed"
        }
    }

    impl PipeReader for Mock {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<ReadStep> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if let Some(step) = self.script.pop_front() {
                if let Ok(ReadStep::Data(n)) = step {
                    buf[..n].fill(b'x');
                }
                return step;
            }
            let (m, cv) = &*self.signal;
            let mut set = m.lock().unwrap();
            while !*set {
                set = cv.wait(set).unwrap();
            }
            Ok(ReadStep::Cancelled)
        }
    }

    struct Rig {
        ct: CaptureThread,
        reads: Arc<AtomicUsize>,
        closed: Arc<AtomicBool>,
    }

    fn rig(script: Vec<io::Result<ReadStep>>, limit: usize) -> Rig {
        let reads = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let mock = Mock { script: script.into(), reads: reads.clone(), signal: signal.clone(), closed: closed.clone() };
        let ct = CaptureThread::spawn(mock, limit, move || {
            *signal.0.lock().unwrap() = true;
            signal.1.notify_all();
        })
        .unwrap();
        Rig { ct, reads, closed }
    }

    fn wait_until(f: impl Fn() -> bool) {
        let t = std::time::Instant::now();
        while !f() {
            assert!(t.elapsed() < Duration::from_secs(5), "timed out waiting");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn a_reader_whose_setup_failed_never_reads_and_is_joined() {
        // DuplicateHandle / child setup failing must not leave a reader blocked in ReadFile.
        let r = rig(vec![Ok(ReadStep::Data(3)), Ok(ReadStep::Eof)], 100);
        let (reads, closed) = (r.reads.clone(), r.closed.clone());
        drop(r.ct); // never started
        assert_eq!(reads.load(Ordering::SeqCst), 0, "the pipe was never read");
        assert!(closed.load(Ordering::SeqCst), "the thread ended and released the pipe before drop returned");
    }

    #[test]
    fn a_blocked_read_is_always_cancelled_and_joined_on_timeout() {
        let mut r = rig(vec![Ok(ReadStep::Data(3))], 100);
        r.ct.start();
        wait_until(|| r.reads.load(Ordering::SeqCst) >= 2); // the second read is blocked
        let closed = r.closed.clone();
        let e = r.ct.finish(Duration::from_millis(30)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(closed.load(Ordering::SeqCst), "finish returned only after the reader ended and closed the pipe");
    }

    #[test]
    fn dropping_a_started_capture_cancels_and_joins_the_blocked_reader() {
        let mut r = rig(Vec::new(), 100);
        r.ct.start();
        wait_until(|| r.reads.load(Ordering::SeqCst) >= 1);
        let closed = r.closed.clone();
        drop(r.ct);
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn a_cancel_before_the_first_read_is_not_lost() {
        // The old CancelSynchronousIo found nothing to cancel when it came early; a persistent signal does.
        let mut r = rig(Vec::new(), 100);
        r.ct.cancel();
        r.ct.start();
        let e = r.ct.finish(Duration::from_secs(5)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Interrupted, "{e}");
        assert!(r.closed.load(Ordering::SeqCst));
    }

    #[test]
    fn the_output_is_returned_at_eof() {
        let mut r = rig(vec![Ok(ReadStep::Data(2)), Ok(ReadStep::Data(0)), Ok(ReadStep::Data(3)), Ok(ReadStep::Eof)], 100);
        r.ct.start();
        assert_eq!(r.ct.finish(Duration::from_secs(5)).unwrap(), b"xxxxx");
    }

    #[test]
    fn output_over_the_limit_is_drained_then_refused() {
        let mut r = rig(vec![Ok(ReadStep::Data(8)), Ok(ReadStep::Data(8)), Ok(ReadStep::Data(8)), Ok(ReadStep::Eof)], 10);
        r.ct.start();
        let reads = r.reads.clone();
        let e = r.ct.finish(Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains("more than 10 bytes"), "{e}");
        assert_eq!(reads.load(Ordering::SeqCst), 4, "everything was drained so the child never blocks");
    }

    #[test]
    fn a_read_error_is_reported() {
        let mut r = rig(vec![Err(io::Error::other("boom"))], 100);
        r.ct.start();
        assert!(r.ct.finish(Duration::from_secs(5)).unwrap_err().to_string().contains("boom"));
    }

    // ---- bounded work (the client check) and the one deadline ----

    #[test]
    fn bounded_work_returns_its_value_and_a_stall_ends_by_cancel_without_waiting_for_it() {
        let v = bounded(|| 7, || false, Duration::from_millis(5));
        assert_eq!(v, Ok(7));
        // Work that never finishes (a stuck driver call): the cancel ends the wait, the work is left behind.
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let r2 = release.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let c2 = cancelled.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            c2.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let v = bounded(
            move || {
                let (m, cv) = &*r2;
                let mut g = m.lock().unwrap();
                while !*g {
                    g = cv.wait(g).unwrap();
                }
            },
            || cancelled.load(Ordering::SeqCst),
            Duration::from_millis(5),
        );
        assert_eq!(v, Err(BoundedEnd::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(5), "the stalled work was not waited for");
        t.join().unwrap();
        // let the stray thread finish
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
    }

    #[test]
    fn bounded_work_that_panics_is_reported_not_propagated() {
        let v: Result<(), BoundedEnd> = bounded(|| panic!("boom"), || false, Duration::from_millis(5));
        assert_eq!(v, Err(BoundedEnd::Panicked));
    }

    #[test]
    fn the_deadline_covers_everything_and_the_grace_never_cuts_off_a_connected_probe() {
        let total = Duration::from_secs(120);
        let grace = Duration::from_secs(5);
        let at = |used: u64| ProbeDeadline::started_at(std::time::Instant::now() - Duration::from_secs(used), total, grace);
        assert!(at(0).left() > Duration::from_secs(119));
        assert!(at(100).left() <= Duration::from_secs(20) && at(100).left() > Duration::from_secs(19));
        assert_eq!(at(121).left(), Duration::ZERO);
        // Start.exe returned and nobody connected: only what is left of the grace (never more than what is left).
        let none = Duration::ZERO;
        assert!(at(10).report_wait_left(false, none) <= grace);
        assert!(at(10).report_wait_left(false, Duration::from_secs(2)) <= Duration::from_secs(3));
        assert_eq!(at(10).report_wait_left(false, Duration::from_secs(5)), Duration::ZERO);
        assert!(at(118).report_wait_left(false, none) <= Duration::from_secs(2));
        // Something connected (even if still being checked): the report is in flight, it gets the rest of the deadline.
        assert!(at(10).report_wait_left(true, Duration::from_secs(60)) > Duration::from_secs(100));
        // Nothing ever exceeds the one deadline, whatever happened before.
        assert_eq!(at(130).report_wait_left(true, none), Duration::ZERO);
        assert_eq!(at(130).report_wait_left(false, none), Duration::ZERO);
    }

    // ---- the go-ahead gate (cancel and the byte are one decision) ----

    #[test]
    fn the_go_ahead_and_the_abandon_are_one_decision() {
        let s = ReportState::new();
        assert!(s.authorize());
        assert!(!s.authorize(), "the byte is authorized once");
        assert!(!s.abandon(), "too late: the byte was authorized first");
        assert!(s.authorized());
        let s = ReportState::new();
        assert!(s.abandon());
        assert!(s.abandon(), "abandoning twice is the same");
        assert!(!s.authorize(), "an abandoned report never gets the byte");
        assert!(!s.authorized());
        // Raced from two threads: exactly one side wins, every time, and the loser knows.
        for _ in 0..500 {
            let s = Arc::new(ReportState::new());
            let (a, b) = (s.clone(), s.clone());
            let ta = std::thread::spawn(move || a.authorize());
            let tb = std::thread::spawn(move || b.abandon());
            let (auth, aband) = (ta.join().unwrap(), tb.join().unwrap());
            assert!(auth != aband, "exactly one of authorize/abandon wins (authorize={auth}, abandon={aband})");
            assert_eq!(s.authorized(), auth);
        }
    }

    #[test]
    fn a_check_that_finishes_at_the_moment_of_the_timeout_never_sends_the_go_ahead() {
        // The report is abandoned (timeout / cancel) while the check is still running; the check then
        // passes. The cancel poll in `bounded` may not have noticed yet (it looks every few ms): the
        // gate still refuses, the client is released, and no byte may be sent.
        let state = Arc::new(ReportState::new());
        let released = AtomicUsize::new(0);
        let in_bind = state.clone();
        let end = bind_then_authorize(
            move || {
                assert!(in_bind.abandon()); // the timeout wins the gate...
                Ok(()) // ...and the check passes a moment later.
            },
            &state,
            || false, // the poll has not seen the cancel signal yet
            Duration::from_millis(5),
            || {
                released.fetch_add(1, Ordering::SeqCst);
            },
        );
        assert_eq!(end, BindEnd::Cancelled);
        assert!(!state.authorized(), "the go-ahead was never authorized");
        assert_eq!(released.load(Ordering::SeqCst), 1, "the client was released exactly once");
    }

    #[test]
    fn a_client_that_passes_in_time_is_authorized_and_not_released() {
        let state = ReportState::new();
        let released = AtomicUsize::new(0);
        let end = bind_then_authorize(|| Ok(()), &state, || false, Duration::from_millis(5), || {
            released.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(end, BindEnd::Authorized);
        assert!(state.authorized());
        assert_eq!(released.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_refused_client_is_released_at_once_and_its_reason_is_kept() {
        // A refused probe was left blocked on the go-ahead read until the 120 s deadline
        // (and the reason was masked). It is released the instant the check says no.
        let state = ReportState::new();
        let released = AtomicUsize::new(0);
        let started = Instant::now();
        let end = bind_then_authorize(|| Err("runs cmd.exe, not the probe".into()), &state, || false, Duration::from_millis(5), || {
            released.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(end, BindEnd::Rejected("runs cmd.exe, not the probe".into()));
        assert_eq!(released.load(Ordering::SeqCst), 1);
        assert!(!state.authorized() && started.elapsed() < Duration::from_secs(5));
        // A check that panics is a refusal, never a pass; a cancel while it runs releases the client too.
        let end = bind_then_authorize(|| -> Result<(), String> { panic!("boom") }, &state, || false, Duration::from_millis(5), || {});
        assert!(matches!(end, BindEnd::Rejected(_)));
        let released = AtomicUsize::new(0);
        let (tx, rx) = mpsc::channel::<()>();
        let end = bind_then_authorize(move || { let _ = rx.recv(); Ok(()) }, &ReportState::new(), || true, Duration::from_millis(5), || {
            released.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(end, BindEnd::Cancelled);
        assert_eq!(released.load(Ordering::SeqCst), 1);
        drop(tx);
    }

    // ---- waiting for the report after the launcher returned ----

    /// A reader that produces its report only after `after`, unless cancelled first.
    struct Slow {
        after: Duration,
        step: u8,
        cancelled: Arc<AtomicBool>,
    }

    impl PipeReader for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<ReadStep> {
            self.step += 1;
            if self.step == 2 {
                return Ok(ReadStep::Eof);
            }
            let t = Instant::now();
            while t.elapsed() < self.after {
                if self.cancelled.load(Ordering::SeqCst) {
                    return Ok(ReadStep::Cancelled);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            buf[..3].fill(b'r');
            Ok(ReadStep::Data(3))
        }
    }

    fn slow(after: Duration) -> (CaptureThread, Arc<AtomicBool>) {
        let cancelled = Arc::new(AtomicBool::new(false));
        let c2 = cancelled.clone();
        let mut ct = CaptureThread::spawn(Slow { after, step: 0, cancelled: cancelled.clone() }, 100, move || c2.store(true, Ordering::SeqCst)).unwrap();
        ct.start();
        (ct, cancelled)
    }

    #[test]
    fn a_probe_that_connects_during_the_grace_gets_the_rest_of_the_deadline() {
        // The launcher returned, nobody was connected, so the wait was fixed at the 5 s
        // grace; a probe that connected a moment later (or was being checked) was cut off with it.
        // Here: grace 500 ms, the probe connects 20 ms after the launcher returned and reports at 1.5 s.
        let deadline = ProbeDeadline::new(Duration::from_secs(20), Duration::from_millis(500));
        let state = Arc::new(ReportState::new());
        let (ct, _) = slow(Duration::from_millis(1500));
        let launcher_returned = Instant::now();
        let s2 = state.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            s2.mark_connected();
        });
        let out = ct.finish_after_launcher(&deadline, launcher_returned, &state).expect("the connected probe is given the rest of the deadline");
        assert_eq!(out, b"rrr");
    }

    #[test]
    fn a_probe_that_never_connects_is_given_up_after_the_grace_only() {
        let deadline = ProbeDeadline::new(Duration::from_secs(20), Duration::from_millis(200));
        let state = ReportState::new();
        let (ct, cancelled) = slow(Duration::from_secs(30));
        let started = Instant::now();
        let e = ct.finish_after_launcher(&deadline, Instant::now(), &state).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected, "{e}");
        assert!(started.elapsed() < Duration::from_secs(5), "only the grace was waited: {:?}", started.elapsed());
        assert!(cancelled.load(Ordering::SeqCst), "the reader was cancelled");
    }

    #[test]
    fn a_connected_probe_is_still_bound_by_the_one_deadline() {
        let deadline = ProbeDeadline::new(Duration::from_millis(150), Duration::from_millis(20));
        let state = ReportState::new();
        state.mark_connected();
        let (ct, _) = slow(Duration::from_secs(30));
        let started = Instant::now();
        let e = ct.finish_after_launcher(&deadline, Instant::now(), &state).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn a_failed_report_is_seen_while_the_launcher_is_still_running() {
        let mut r = rig(vec![Err(io::Error::other("refused: runs cmd.exe"))], 100);
        r.ct.start();
        let t = Instant::now();
        while !r.ct.poll_failed() {
            assert!(t.elapsed() < Duration::from_secs(5), "the failure was never seen");
            std::thread::sleep(Duration::from_millis(2));
        }
        // The failure is kept for the caller: it is the error that is reported.
        assert!(r.ct.finish(Duration::from_secs(5)).unwrap_err().to_string().contains("refused: runs cmd.exe"));
        // A report still in flight, or finished cleanly, is no failure.
        let mut r = rig(vec![Ok(ReadStep::Data(2))], 100);
        r.ct.start();
        std::thread::sleep(Duration::from_millis(30));
        assert!(!r.ct.poll_failed());
        let mut r = rig(vec![Ok(ReadStep::Data(2)), Ok(ReadStep::Eof)], 100);
        r.ct.start();
        std::thread::sleep(Duration::from_millis(30));
        assert!(!r.ct.poll_failed());
        assert_eq!(r.ct.finish(Duration::from_secs(5)).unwrap(), b"xx", "a clean result survives the look");
    }
}
