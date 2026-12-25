//! Append-only JSONL alert log with a SHA-256 hash chain.
//!
//! Every line is one [`AlertRecord`]. `hash = sha256(prev_hash || "\n" || body_json)`,
//! so deleting, reordering or editing a line breaks [`AlertLog::verify_chain`].
//! Writers take an exclusive file lock, open with `O_APPEND` and read the tail
//! through that same handle; readers take a shared lock. The file is 0600.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZtsError};
use crate::hash::sha256_bytes;
use crate::monitor::BehaviorEvent;
use crate::policy::Decision;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertBody {
    pub seq: u64,
    pub ts_ms: u64,
    pub sandbox_id: String,
    pub app: String,
    pub source: String,
    pub event: BehaviorEvent,
    pub decision: Decision,
    /// What the supervisor actually did (may differ from the decision, e.g. freeze failed → kill).
    pub applied: String,
    pub prev: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRecord {
    #[serde(flatten)]
    pub body: AlertBody,
    pub hash: String,
}

pub struct AlertLog {
    path: PathBuf,
    /// The store's creator for private files (Windows), if it has one.
    creator: Option<std::sync::Arc<dyn crate::private::PrivateCreate>>,
}

pub struct NewAlert<'a> {
    pub sandbox_id: &'a str,
    pub app: &'a str,
    pub source: &'a str,
    pub event: &'a BehaviorEvent,
    pub decision: &'a Decision,
    pub applied: &'a str,
}

fn chain_hash(prev: &str, body_json: &str) -> String {
    sha256_bytes(format!("{prev}\n{body_json}").as_bytes())
}

impl AlertLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<AlertLog> {
        Self::open_with(path, None)
    }

    /// [`AlertLog::open`], creating the log and its folders through `creator`.
    pub fn open_with(path: impl Into<PathBuf>, creator: Option<std::sync::Arc<dyn crate::private::PrivateCreate>>) -> Result<AlertLog> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            create_private_dir_with(creator.as_deref(), parent)?;
        }
        // Create with 0600 if missing.
        open_append(&path, creator.as_deref())?;
        Ok(AlertLog { path, creator })
    }

    /// The log if it exists; a missing log is `None` and nothing is created
    /// (what a command that only reads alerts must use).
    pub fn open_existing(path: impl Into<PathBuf>) -> Result<Option<AlertLog>> {
        let path = path.into();
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(Some(AlertLog { path, creator: None })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ZtsError::io(format!("checking {}", path.display()), e)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, a: NewAlert<'_>) -> Result<AlertRecord> {
        let mut f = open_append(&self.path, self.creator.as_deref())?;
        f.lock().map_err(|e| ZtsError::io("locking alert log", e))?;
        // The tail is read through the locked handle itself: Windows enforces
        // the lock against every other handle, ours included.
        let (last, ends_with_newline) = last_record(&mut f)?;
        let (seq, prev) = match last {
            Some(r) => (r.body.seq + 1, r.hash),
            None => (0, GENESIS.to_string()),
        };
        let body = AlertBody {
            seq,
            ts_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            sandbox_id: a.sandbox_id.to_string(),
            app: a.app.to_string(),
            source: a.source.to_string(),
            event: bounded_event(a.event),
            decision: a.decision.clone(),
            applied: bounded_text(a.applied),
            prev,
        };
        let body_json = serde_json::to_string(&body).expect("alert serializes");
        let hash = chain_hash(&body.prev, &body_json);
        let rec = AlertRecord { body, hash };
        // A whole last record that lost its newline (the readers accept it) gets one first, so the two records do not
        // run together into one line no reader can parse.
        let mut line = if ends_with_newline { String::new() } else { "\n".to_string() };
        line.push_str(&serde_json::to_string(&rec).expect("alert serializes"));
        line.push('\n');
        if line.len() > MAX_RECORD_BYTES {
            return Err(ZtsError::Sandbox(format!("an alert record of {} bytes is over the log's bound of {MAX_RECORD_BYTES}", line.len())));
        }
        // Single write() on an O_APPEND fd: the line lands atomically at EOF.
        f.write_all(line.as_bytes()).map_err(|e| ZtsError::io("writing alert log", e))?;
        f.sync_data().map_err(|e| ZtsError::io("syncing alert log", e))?;
        Ok(rec)
    }

    pub fn read_all(&self) -> Result<Vec<AlertRecord>> {
        let Some(f) = open_shared(&self.path)? else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        for (i, line) in BufReader::new(f).lines().enumerate() {
            let line = line.map_err(|e| ZtsError::io("reading alert log", e))?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: AlertRecord = serde_json::from_str(&line)
                .map_err(|e| ZtsError::Preflight(vec![format!("alert log line {}: {e}", i + 1)]))?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Returns every chain problem found (empty = intact). Blank lines are passed over, as the writer and
    /// [`AlertLog::read_all`] do: they hold no record, and a record taken out still breaks the `seq` and `prev` links.
    pub fn verify_chain(&self) -> Result<Vec<String>> {
        let mut problems = Vec::new();
        let mut prev = GENESIS.to_string();
        let mut expected_seq = 0u64;
        let Some(f) = open_shared(&self.path)? else { return Ok(problems) };
        for (i, line) in BufReader::new(f).lines().enumerate() {
            let n = i + 1;
            let line = line.map_err(|e| ZtsError::io("reading alert log", e))?;
            if line.trim().is_empty() {
                continue;
            }
            let seq_here = expected_seq;
            expected_seq += 1;
            let rec: AlertRecord = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(e) => {
                    problems.push(format!("line {n}: unparseable ({e})"));
                    continue;
                }
            };
            if rec.body.seq != seq_here {
                problems.push(format!("line {n}: seq {} out of order", rec.body.seq));
            }
            if rec.body.prev != prev {
                problems.push(format!("line {n}: prev hash does not match previous line"));
            }
            // Hash the text as stored, not as this build would re-serialize it, so
            // records written by an older or newer schema keep verifying.
            match stored_body(&line) {
                Some((body_json, hash)) if hash == rec.hash => {
                    if chain_hash(&rec.body.prev, &body_json) != rec.hash {
                        problems.push(format!("line {n}: content does not match its hash (edited)"));
                    }
                }
                _ => problems.push(format!("line {n}: \"hash\" is not the last member of the record (edited)")),
            }
            prev = rec.hash;
        }
        Ok(problems)
    }
}

/// Split a stored record line into the exact body text that was hashed and the
/// hash. Writers always emit `hash` as the last member (`{…body…,"hash":"<hex>"}`),
/// so the body is the line with that member removed. Anything else is `None`.
fn stored_body(line: &str) -> Option<(String, &str)> {
    const KEY: &str = ",\"hash\":\"";
    let line = line.trim_end_matches(['\r', ' ', '\t']);
    let inner = line.strip_suffix("\"}")?;
    let at = inner.rfind(KEY)?;
    let hash = &inner[at + KEY.len()..];
    if !crate::hash::is_sha256_hex(hash) {
        return None;
    }
    Some((format!("{}}}", &inner[..at]), hash))
}

#[cfg(test)]
thread_local! {
    /// Opens of the log file by this thread (tests check `append` opens once).
    static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn note_open() {
    #[cfg(test)]
    OPENS.with(|c| c.set(c.get() + 1));
}

fn open_append(path: &Path, creator: Option<&dyn crate::private::PrivateCreate>) -> Result<File> {
    note_open();
    // A platform hook creates a private file with its final access list.
    match crate::private::create_file(creator, path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(ZtsError::io(format!("creating {}", path.display()), e)),
    }
    let mut o = OpenOptions::new();
    // Read access too: Windows `LockFileEx` (behind `File::lock`) refuses a
    // handle opened for append only.
    o.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(|e| ZtsError::io(format!("opening {}", path.display()), e))
}

/// Open for reading under a shared lock, so a reader waits for a writer's
/// append to finish (on Windows a locked range cannot be read through another
/// handle, so an unlocked read could fail mid-append). `None` = no log yet.
fn open_shared(path: &Path) -> Result<Option<File>> {
    note_open();
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ZtsError::io("opening alert log", e)),
    };
    f.lock_shared().map_err(|e| ZtsError::io("locking alert log for reading", e))?;
    Ok(Some(f))
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    create_private_dir_with(None, dir)
}

/// [`create_private_dir`] through a store's creator, which makes the private
/// folders it owns with their final access list.
pub(crate) fn create_private_dir_with(creator: Option<&dyn crate::private::PrivateCreate>, dir: &Path) -> Result<()> {
    match crate::private::create_dir_all(creator, dir) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => return Err(ZtsError::io(format!("creating {}", dir.display()), e)),
    }
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).map_err(|e| ZtsError::io(format!("creating {}", dir.display()), e))
}

/// The most bytes one record line this build writes may take, its newline included. [`last_record`] reads a window of
/// twice this from the end, so the last record a writer left is always whole in it: a longer record would make every
/// later append refuse the "corrupt" tail, and the title decides how long some fields are (a Windows Run value holds up
/// to about a megabyte).
pub const MAX_RECORD_BYTES: usize = 128 * 1024;
/// The tail [`last_record`] reads.
const TAIL_WINDOW: u64 = 2 * MAX_RECORD_BYTES as u64;
/// The most characters one text field of a record keeps (see [`bounded_text`]). Even escaped six bytes per character,
/// the few text fields of a record stay well below [`MAX_RECORD_BYTES`].
const MAX_FIELD_CHARS: usize = 2048;

/// `s`, cut after [`MAX_FIELD_CHARS`] characters with a note of how much was cut.
fn bounded_text(s: &str) -> String {
    match s.char_indices().nth(MAX_FIELD_CHARS) {
        None => s.to_string(),
        Some((at, _)) => format!("{}… [{} more bytes cut by zts]", &s[..at], s.len() - at),
    }
}

/// `event` with every text field cut to [`MAX_FIELD_CHARS`] characters. Only string contents change, so the event
/// still reads back as the same variant.
fn bounded_event(event: &BehaviorEvent) -> BehaviorEvent {
    fn cut(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::String(s) => *s = bounded_text(s),
            serde_json::Value::Array(a) => a.iter_mut().for_each(cut),
            serde_json::Value::Object(o) => o.values_mut().for_each(cut),
            _ => {}
        }
    }
    let mut v = serde_json::to_value(event).expect("event serializes");
    cut(&mut v);
    serde_json::from_value(v).expect("an event with shorter strings reads back")
}

/// The last record, read through `f` (the caller's locked handle), and whether the file ends with a newline. Blank
/// lines are passed over, as [`AlertLog::read_all`] and [`AlertLog::verify_chain`] do. Reads move the file position;
/// appends still land at EOF (`O_APPEND` / `FILE_APPEND_DATA`).
fn last_record(f: &mut File) -> Result<(Option<AlertRecord>, bool)> {
    let len = f.metadata().map_err(|e| ZtsError::io("stat alert log", e))?.len();
    if len == 0 {
        return Ok((None, true));
    }
    let window = len.min(TAIL_WINDOW);
    f.seek(SeekFrom::Start(len - window)).map_err(|e| ZtsError::io("seeking alert log", e))?;
    let mut buf = Vec::with_capacity(window as usize);
    f.read_to_end(&mut buf).map_err(|e| ZtsError::io("reading alert log", e))?;
    let ends_with_newline = buf.last() == Some(&b'\n');
    let text = String::from_utf8_lossy(&buf);
    let last = text.lines().rev().find(|l| !l.trim().is_empty());
    match last {
        None => Ok((None, ends_with_newline)),
        Some(l) => serde_json::from_str(l).map(|r| (Some(r), ends_with_newline)).map_err(|e| {
            ZtsError::Preflight(vec![format!("alert log tail is corrupt ({e}); refusing to extend a broken chain")])
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Action, Severity};

    fn decision() -> Decision {
        Decision { action: Action::Kill, rule: "canary".into(), severity: Severity::Critical, deny_syscall: false, enforcement: None }
    }

    #[test]
    fn append_read_verify_and_detect_tampering() {
        let dir = std::env::temp_dir().join(format!("zts-alert-{}", crate::canary::random_token()));
        let log = AlertLog::open(dir.join("alerts.jsonl")).unwrap();
        let ev = BehaviorEvent::CanaryAccess { path: "/home/zts/.ssh/id_ed25519".into(), canary: "ssh-key".into(), access: "open".into() };
        for _ in 0..3 {
            log.append(NewAlert { sandbox_id: "s1", app: "demo", source: "inotify", event: &ev, decision: &decision(), applied: "kill" }).unwrap();
        }
        let recs = log.read_all().unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].body.seq, 2);
        assert_eq!(recs[0].body.prev, GENESIS);
        assert!(log.verify_chain().unwrap().is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(log.path()).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Edit one record in place.
        let text = fs::read_to_string(log.path()).unwrap();
        fs::write(log.path(), text.replacen("\"app\":\"demo\"", "\"app\":\"evil\"", 1)).unwrap();
        let p = log.verify_chain().unwrap();
        assert!(p.iter().any(|m| m.contains("edited")), "{p:?}");

        // Delete a line.
        let lines: Vec<&str> = text.lines().collect();
        fs::write(log.path(), format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let p = log.verify_chain().unwrap();
        assert!(p.iter().any(|m| m.contains("prev hash")), "{p:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Windows enforces `LockFileEx` against every other handle, even in the
    /// same process: a second open made while the writer holds the lock cannot
    /// read the tail. So `append` must use only the handle it locked.
    #[test]
    fn append_reads_the_tail_through_its_own_locked_handle() {
        let dir = std::env::temp_dir().join(format!("zts-alert-{}", crate::canary::random_token()));
        let log = AlertLog::open(dir.join("alerts.jsonl")).unwrap();
        let ev = BehaviorEvent::CanaryAccess { path: "/x".into(), canary: "c".into(), access: "open".into() };
        for i in 0..3u64 {
            OPENS.with(|c| c.set(0));
            let r = log.append(NewAlert { sandbox_id: "s1", app: "demo", source: "t", event: &ev, decision: &decision(), applied: "kill" }).unwrap();
            assert_eq!(r.body.seq, i);
            assert_eq!(OPENS.with(|c| c.get()), 1, "append {i} opened the log more than once");
        }
        assert!(log.verify_chain().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Hash a hand-written body exactly as a writer of that schema would have.
    fn line_for(body_json: &str, prev: &str) -> String {
        let hash = chain_hash(prev, body_json);
        format!("{},\"hash\":\"{hash}\"}}", &body_json[..body_json.len() - 1])
    }

    fn log_with(lines: &[String]) -> (PathBuf, AlertLog) {
        let dir = std::env::temp_dir().join(format!("zts-alert-{}", crate::canary::random_token()));
        let log = AlertLog::open(dir.join("alerts.jsonl")).unwrap();
        fs::write(log.path(), lines.join("\n") + "\n").unwrap();
        (dir, log)
    }

    #[test]
    fn verifies_against_stored_text_not_current_struct() {
        // A record from a schema with a field this build does not know: rebuilding
        // the text from the struct would drop it and report "edited".
        let b0 = format!(r#"{{"seq":0,"ts_ms":1,"sandbox_id":"s","app":"a","source":"x","event":{{"type":"io_uring","pid":1}},"decision":{{"action":"kill","rule":"io_uring","severity":"critical","deny_syscall":true}},"applied":"kill","prev":"{GENESIS}","future_field":7}}"#);
        let l0 = line_for(&b0, GENESIS);
        let (dir, log) = log_with(&[l0]);
        assert!(log.verify_chain().unwrap().is_empty(), "{:?}", log.verify_chain().unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_phase1_log_still_verifies() {
        // Legacy log format: numeric address family, no `enforcement` field.
        let b0 = format!(r#"{{"seq":0,"ts_ms":1700000000000,"sandbox_id":"demo-1","app":"demo","source":"seccomp","event":{{"type":"socket","pid":7,"family":2,"sock_type":1}},"decision":{{"action":"log","rule":"socket.inet","severity":"info","deny_syscall":false}},"applied":"logged","prev":"{GENESIS}"}}"#);
        let l0 = line_for(&b0, GENESIS);
        let h0 = chain_hash(GENESIS, &b0);
        let b1 = format!(r#"{{"seq":1,"ts_ms":1700000000001,"sandbox_id":"demo-1","app":"demo","source":"seccomp","event":{{"type":"connect","pid":7,"family":-1,"addr":null,"loopback":false}},"decision":{{"action":"log","rule":"connect.external","severity":"warning","deny_syscall":false}},"applied":"logged","prev":"{h0}"}}"#);
        let l1 = line_for(&b1, &h0);
        let (dir, log) = log_with(&[l0, l1]);
        assert!(log.verify_chain().unwrap().is_empty(), "{:?}", log.verify_chain().unwrap());
        let recs = log.read_all().unwrap();
        assert_eq!(recs.len(), 2);
        // Appending after a legacy tail extends the chain.
        let ev = BehaviorEvent::IoUring { pid: 1, browser_engine: false };
        log.append(NewAlert { sandbox_id: "s", app: "a", source: "x", event: &ev, decision: &decision(), applied: "kill" }).unwrap();
        assert!(log.verify_chain().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hash_must_be_last_member() {
        let b0 = format!(r#"{{"seq":0,"ts_ms":1,"sandbox_id":"s","app":"a","source":"x","event":{{"type":"io_uring","pid":1}},"decision":{{"action":"kill","rule":"io_uring","severity":"critical","deny_syscall":true}},"applied":"kill","prev":"{GENESIS}"}}"#);
        let h = chain_hash(GENESIS, &b0);
        let moved = format!("{{\"hash\":\"{h}\",{}", &b0[1..]);
        let (dir, log) = log_with(&[moved]);
        assert!(!log.verify_chain().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    fn append_one(log: &AlertLog, ev: &BehaviorEvent) {
        log.append(NewAlert { sandbox_id: "s", app: "a", source: "x", event: ev, decision: &decision(), applied: "kill" }).unwrap();
    }

    #[test]
    fn a_last_record_without_its_newline_is_continued_on_a_new_line() {
        let dir = std::env::temp_dir().join(format!("zts-alert-nl-{}", crate::canary::random_token()));
        let log = AlertLog::open(dir.join("alerts.jsonl")).unwrap();
        append_one(&log, &BehaviorEvent::IoUring { pid: 1, browser_engine: false });
        let text = fs::read(log.path()).unwrap();
        fs::write(log.path(), &text[..text.len() - 1]).unwrap();
        append_one(&log, &BehaviorEvent::IoUring { pid: 2, browser_engine: false });
        assert_eq!(log.read_all().unwrap().len(), 2);
        assert!(log.verify_chain().unwrap().is_empty(), "{:?}", log.verify_chain().unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn blank_lines_are_passed_over_alike_by_the_writer_and_the_verifier() {
        let dir = std::env::temp_dir().join(format!("zts-alert-blank-{}", crate::canary::random_token()));
        let log = AlertLog::open(dir.join("alerts.jsonl")).unwrap();
        append_one(&log, &BehaviorEvent::IoUring { pid: 1, browser_engine: false });
        let mut text = fs::read(log.path()).unwrap();
        text.extend_from_slice(b"\n  \n");
        fs::write(log.path(), &text).unwrap();
        append_one(&log, &BehaviorEvent::IoUring { pid: 2, browser_engine: false });
        assert_eq!(log.read_all().unwrap().len(), 2);
        assert!(log.verify_chain().unwrap().is_empty(), "{:?}", log.verify_chain().unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A title decides how long some fields are (a Windows Run value holds up to about a megabyte). A record longer
    /// than the window `append` reads its tail from would make every later append refuse the "corrupt" tail.
    #[test]
    fn a_field_the_title_made_huge_is_cut_so_the_log_can_still_be_extended() {
        let dir = std::env::temp_dir().join(format!("zts-alert-big-{}", crate::canary::random_token()));
        let log = AlertLog::open(dir.join("alerts.jsonl")).unwrap();
        let huge = BehaviorEvent::PersistenceWrite { path: format!("rt-run={}", "\u{1}".repeat(600_000)), location: "box-run".into() };
        log.append(NewAlert { sandbox_id: "s", app: "a", source: "x", event: &huge, decision: &decision(), applied: &"y".repeat(500_000) }).unwrap();
        append_one(&log, &BehaviorEvent::IoUring { pid: 2, browser_engine: false });
        let text = fs::read_to_string(log.path()).unwrap();
        assert!(text.lines().all(|l| l.len() < MAX_RECORD_BYTES), "every line fits the bound");
        let recs = log.read_all().unwrap();
        assert_eq!(recs.len(), 2);
        match &recs[0].body.event {
            BehaviorEvent::PersistenceWrite { path, .. } => assert!(path.starts_with("rt-run=") && path.contains("cut by zts"), "{}", &path[..64]),
            other => panic!("{other:?}"),
        }
        assert!(recs[0].body.applied.contains("cut by zts"));
        assert!(log.verify_chain().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }
}
