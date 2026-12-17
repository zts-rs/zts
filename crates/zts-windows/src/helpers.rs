//! The helper-process journal: every Sandboxie helper zts starts
//! (Start.exe terminate, SbieIni) is written down on disk, per title, before it
//! starts, gets its identity right after, and is removed only once its exit is
//! confirmed. Any later zts process (a new launch, a standalone `zts kill`)
//! reads the journal and refuses to treat the title as free while an entry
//! names a process that may still be running.
//!
//! One file per helper, `private\titles\<name>\helpers\<id>.json`, made
//! through the store's protected creator, so the supervisor, the kill-retry
//! worker and `zts kill` never read-modify-write the same file.

use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zts_core::canary::random_token;
use zts_core::store::Store;
use zts_core::{Result, ZtsError};

use crate::ctl::{HelperLog, Liveness, ProcessCtl};
use crate::platform::ProcId;

const DIR: &str = "helpers";

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    pid: Option<u32>,
    created: Option<u64>,
}

/// The journal of one title.
pub struct TitleHelperLog {
    store: Store,
    app: String,
}

impl TitleHelperLog {
    pub fn new(store: &Store, app: &str) -> TitleHelperLog {
        TitleHelperLog { store: store.clone(), app: app.to_string() }
    }

    fn dir(&self) -> Result<PathBuf> {
        Ok(self.store.title_state_dir(&self.app)?.join(DIR))
    }

    fn write(&self, id: &str, e: &Entry) -> io::Result<()> {
        let dir = self.dir().map_err(|e| io::Error::other(e.to_string()))?;
        self.store.create_private_dirs(&dir).map_err(|e| io::Error::other(e.to_string()))?;
        let body = serde_json::to_string(e).expect("serializes") + "\n";
        self.store.write_private_file(&dir.join(format!("{id}.json")), body.as_bytes()).map_err(|e| io::Error::other(e.to_string()))
    }
}

impl HelperLog for TitleHelperLog {
    fn begin(&self) -> io::Result<String> {
        let id = random_token()[..16].to_string();
        self.write(&id, &Entry { pid: None, created: None })?;
        Ok(id)
    }

    fn spawned(&self, id: &str, pid: u32, created: u64) -> io::Result<()> {
        self.write(id, &Entry { pid: Some(pid), created: Some(created) })
    }

    fn done(&self, id: &str) -> io::Result<()> {
        let dir = self.dir().map_err(|e| io::Error::other(e.to_string()))?;
        match fs::remove_file(dir.join(format!("{id}.json"))) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// How an attempt to start a helper process ended.
#[derive(Debug)]
pub enum Spawned {
    /// No process exists: `CreateProcessW` failed, or a process it made was ended
    /// and its exit confirmed.
    NotStarted(io::Error),
    /// `CreateProcessW` succeeded, but the process could not be named (its
    /// creation time could not be read) and its exit could not be confirmed: it
    /// may be running.
    Unnamed { pid: u32, error: io::Error },
    /// A process, named by pid + creation time.
    Started(ProcId),
}

/// A helper that was started under the journal.
pub struct Journalled {
    pub jid: String,
    pub id: ProcId,
    /// Whether the entry now names the process. If not, the entry stays as it
    /// was (no pid): the caller must not remove it, and ends the helper.
    pub named: io::Result<()>,
}

/// Write the entry, start the helper with `spawn`, name it. The entry is removed
/// only when it is known that no process exists (`NotStarted`); when a process
/// may exist but cannot be named (`Unnamed`) it is left in place, so every later
/// launch or kill treats the title as busy until it is deleted by hand.
pub fn start_journalled(log: &dyn HelperLog, spawn: impl FnOnce() -> Spawned) -> io::Result<Journalled> {
    let jid = log.begin().map_err(|e| io::Error::other(format!("cannot record the helper process before starting it ({e}); it was not started")))?;
    match spawn() {
        Spawned::NotStarted(e) => {
            let _ = log.done(&jid);
            Err(e)
        }
        Spawned::Unnamed { pid, error } => Err(crate::ctl::helper_unconfirmed(format!(
            "helper process {pid} was started but could not be identified or confirmed ended ({error}); its journal entry {jid} is kept and the title stays unavailable until it is gone"
        ))),
        Spawned::Started(id) => {
            let named = log.spawned(&jid, id.pid, id.created);
            Ok(Journalled { jid, id, named })
        }
    }
}

/// What still blocks `app`: one line for every journal entry whose helper may
/// still be running (alive, not queryable, never recorded, or unreadable).
/// Entries whose helper has exited are removed here. An empty list = nothing
/// blocks.
pub fn blocking(store: &Store, app: &str, procs: &dyn ProcessCtl) -> Result<Vec<String>> {
    let dir = store.title_state_dir(app)?.join(DIR);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(ZtsError::io(format!("reading {}", dir.display()), e)),
    };
    let mut out = Vec::new();
    for e in rd {
        let e = e.map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
        let path = e.path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let entry: std::result::Result<Entry, String> = fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()));
        let line = match entry {
            Ok(Entry { pid: Some(pid), created: Some(created) }) => match procs.liveness(pid, created) {
                Liveness::Exited => {
                    fs::remove_file(&path).map_err(|e| ZtsError::io(format!("removing {}", path.display()), e))?;
                    continue;
                }
                Liveness::Alive => format!("helper process {pid}:{created} is still running"),
                Liveness::Indeterminate(why) => format!("helper process {pid}:{created} cannot be checked ({why})"),
            },
            Ok(_) => format!("a helper process start was interrupted before it was recorded ({})", path.display()),
            Err(why) => format!("the helper journal entry {} cannot be read ({why})", path.display()),
        };
        out.push(line);
    }
    out.sort();
    Ok(out)
}

/// The refusal text for a launch or a kill.
pub fn blocked_message(app: &str, lines: &[String]) -> String {
    format!(
        "{app}: a Sandboxie helper process may still be running and could act on the box; the title stays unavailable until it has exited: {}. \
         (If a listed entry is stale — the process is known to be gone — delete its file from private\\titles\\{app}\\helpers in the store.)",
        lines.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::NoHelperLog;

    #[test]
    fn only_a_helper_known_not_to_exist_loses_its_entry() {
        use std::sync::Mutex;
        #[derive(Default)]
        struct Rec(Mutex<Vec<String>>);
        impl HelperLog for Rec {
            fn begin(&self) -> io::Result<String> {
                self.0.lock().unwrap().push("begin".into());
                Ok("j1".into())
            }
            fn spawned(&self, id: &str, pid: u32, created: u64) -> io::Result<()> {
                self.0.lock().unwrap().push(format!("spawned {id} {pid}:{created}"));
                Ok(())
            }
            fn done(&self, id: &str) -> io::Result<()> {
                self.0.lock().unwrap().push(format!("done {id}"));
                Ok(())
            }
        }
        let r = Rec::default();
        assert!(start_journalled(&r, || Spawned::NotStarted(io::Error::other("CreateProcessW failed"))).is_err());
        assert_eq!(*r.0.lock().unwrap(), ["begin", "done j1"], "nothing was started: the entry goes");
        let r = Rec::default();
        let e = start_journalled(&r, || Spawned::Unnamed { pid: 6000, error: io::Error::other("GetProcessTimes failed") }).err().unwrap().to_string();
        assert!(e.contains("6000") && e.contains("kept"), "{e}");
        assert_eq!(*r.0.lock().unwrap(), ["begin"], "a process may exist: the entry is neither removed nor rewritten");
        let r = Rec::default();
        let j = start_journalled(&r, || Spawned::Started(ProcId { pid: 7, created: 8 })).unwrap();
        assert_eq!((j.jid.as_str(), j.id, j.named.is_ok()), ("j1", ProcId { pid: 7, created: 8 }, true));
        assert_eq!(*r.0.lock().unwrap(), ["begin", "spawned j1 7:8"]);
        // The no-op journal never blocks a start.
        assert!(start_journalled(&NoHelperLog, || Spawned::Started(ProcId { pid: 1, created: 1 })).is_ok());
    }
}
