//! The supervisor's control pipe: `zts resume` asks the supervisor,
//! which alone knows which processes it suspended. The pipe is user-only,
//! rejects remote clients, is closed to the box by rule, and the supervisor
//! refuses any caller that runs inside a Sandboxie box.

use crate::ctl::SbieCtl;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeRequest {
    Freeze,
    Resume,
    Status,
}

/// `\\.\pipe\zts_ctl_<tid>` (closed in every box by `\Device\NamedPipe\zts_*`).
pub fn pipe_name(tid: &str) -> String {
    format!("\\\\.\\pipe\\zts_ctl_{tid}")
}

pub fn parse_request(line: &str) -> Result<PipeRequest, String> {
    match line.trim_end_matches(['\r', '\n']) {
        "freeze" => Ok(PipeRequest::Freeze),
        "resume" => Ok(PipeRequest::Resume),
        "status" => Ok(PipeRequest::Status),
        other => Err(format!("unknown request {other:?}")),
    }
}

/// Refuse callers inside any box, or whose box membership can't be checked.
pub fn authorize(sbie: &dyn SbieCtl, client_pid: u32) -> Result<(), String> {
    match sbie.process_box(client_pid) {
        Ok(None) => Ok(()),
        Ok(Some(b)) => Err(format!("refused: the caller (pid {client_pid}) runs inside the Sandboxie box {b}")),
        Err(e) => Err(format!("refused: cannot check whether the caller (pid {client_pid}) is boxed: {e}")),
    }
}

fn one_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

pub fn format_reply(r: &Result<String, String>) -> String {
    match r {
        Ok(m) => format!("ok {}\n", one_line(m)),
        Err(m) => format!("err {}\n", one_line(m)),
    }
}

pub fn parse_reply(line: &str) -> Result<String, String> {
    let l = line.trim_end_matches(['\r', '\n']);
    if let Some(m) = l.strip_prefix("ok ") {
        Ok(m.to_string())
    } else if let Some(m) = l.strip_prefix("err ") {
        Err(m.to_string())
    } else {
        Err(format!("malformed reply from the supervisor: {l:?}"))
    }
}

/// How a pipe server's wait for the supervisor's answer ended.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplyWait {
    Answer(Result<String, String>),
    /// No answer by the deadline.
    TimedOut,
    /// The server is stopping: nothing is written back.
    Stopped,
}

/// How often [`await_reply`] looks at its stop signal.
const REPLY_SLICE: std::time::Duration = std::time::Duration::from_millis(50);

/// Wait for the supervisor's answer until `until`, in short slices: `stopped()` returning true ends the wait within
/// one slice, so a server that is being dropped is never held for the whole reply timeout.
pub fn await_reply(rx: &std::sync::mpsc::Receiver<Result<String, String>>, until: std::time::Instant, stopped: impl Fn() -> bool) -> ReplyWait {
    loop {
        // The stop flag is read BEFORE the queue. The supervisor queues the answer and only then stops the server, so
        // a stop that is seen here means every answer queued before it is visible to the `try_recv` below. Read the
        // other way round, an answer arriving between the two looks (empty queue, stop) like "nothing was carried
        // out" and is dropped.
        let stop = stopped();
        // An answer that is already there is handed on first: the request was carried out, and a stop that came
        // right after must not make the client think it was not.
        match rx.try_recv() {
            Ok(r) => return ReplyWait::Answer(r),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return ReplyWait::Answer(Err("the supervisor is shutting down".to_string())),
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
        if stop {
            return ReplyWait::Stopped;
        }
        let left = until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return ReplyWait::TimedOut;
        }
        match rx.recv_timeout(left.min(REPLY_SLICE)) {
            Ok(r) => return ReplyWait::Answer(r),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return ReplyWait::Answer(Err("the supervisor is shutting down".to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use crate::ctl::MockSystem;

    #[test]
    fn a_reply_wait_ends_promptly_when_the_server_stops() {
        // A pipe server waiting for the supervisor's answer must not hold its shutdown for the whole reply timeout.
        let (_tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            s2.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let start = Instant::now();
        let r = await_reply(&rx, start + Duration::from_secs(60), || stop.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(r, ReplyWait::Stopped);
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    }

    /// A request the supervisor already carried out (a freeze that escalated to a kill, then the supervisor exits and
    /// stops the server) has its answer in the channel: it is handed on, not thrown away because the stop came too.
    #[test]
    fn an_answer_that_is_already_there_is_returned_even_when_the_server_is_stopping() {
        let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
        tx.send(Ok("escalated to kill".into())).unwrap();
        assert_eq!(await_reply(&rx, Instant::now() + Duration::from_secs(5), || true), ReplyWait::Answer(Ok("escalated to kill".into())));
        // No answer and a stop: still stopped at once.
        let (_tx2, rx2) = std::sync::mpsc::channel::<Result<String, String>>();
        assert_eq!(await_reply(&rx2, Instant::now() + Duration::from_secs(5), || true), ReplyWait::Stopped);
    }

    /// The supervisor queues the answer and THEN stops the server. A wait that looked at the queue, found it empty and
    /// only afterwards looked at the stop flag would, if the answer arrived in between, see "stopped" and drop a
    /// request that was carried out. Here the answer arrives exactly in between (while the stop flag is read).
    #[test]
    fn an_answer_that_arrives_while_the_stop_flag_is_read_is_not_lost() {
        let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
        let r = await_reply(&rx, Instant::now() + Duration::from_secs(5), || {
            tx.send(Ok("carried out".into())).unwrap();
            true
        });
        assert_eq!(r, ReplyWait::Answer(Ok("carried out".into())));
    }

    #[test]
    fn a_reply_wait_returns_the_answer_or_times_out() {
        let (tx, rx) = std::sync::mpsc::channel::<Result<String, String>>();
        tx.send(Ok("running".into())).unwrap();
        assert_eq!(await_reply(&rx, Instant::now() + Duration::from_secs(5), || false), ReplyWait::Answer(Ok("running".into())));
        let start = Instant::now();
        assert_eq!(await_reply(&rx, start + Duration::from_millis(150), || false), ReplyWait::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(150));
        // The supervisor dropped the request without answering (it is shutting down).
        drop(tx);
        match await_reply(&rx, Instant::now() + Duration::from_secs(5), || false) {
            ReplyWait::Answer(Err(e)) => assert!(e.contains("shutting down"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn requests_and_replies() {
        assert_eq!(parse_request("resume\n").unwrap(), PipeRequest::Resume);
        assert_eq!(parse_request("freeze").unwrap(), PipeRequest::Freeze);
        assert_eq!(parse_request("status\r\n").unwrap(), PipeRequest::Status);
        assert!(parse_request("kill").is_err());
        assert!(parse_request("resume extra").is_err());
        for r in [Ok("resumed 3 process(es)".to_string()), Err("not frozen".to_string())] {
            let line = format_reply(&r);
            assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'));
            assert_eq!(parse_reply(&line), r);
        }
        assert_eq!(format_reply(&Err("a\nb".into())), "err a b\n");
        assert!(parse_reply("garbage").is_err());
        assert_eq!(pipe_name("0123456789abcdef"), "\\\\.\\pipe\\zts_ctl_0123456789abcdef");
    }

    #[test]
    fn boxed_callers_are_refused() {
        let s = MockSystem::new();
        s.spawn(1, None, 1);
        s.spawn(2, Some("zts_0123456789abcdef"), 1);
        s.spawn(3, Some("DefaultBox"), 1);
        assert!(authorize(&s, 1).is_ok());
        assert!(authorize(&s, 2).is_err());
        assert!(authorize(&s, 3).is_err());
    }
}
