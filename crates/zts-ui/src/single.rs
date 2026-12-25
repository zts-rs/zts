//! One launcher per account.
//!
//! Two launchers side by side would each start titles and track them on their own: closing one would not know about
//! the other's titles, and a "Run in zts" from Explorer would open a second window instead of the Add flow of the one
//! the user has. The first launcher holds an exclusive lock on a file in a private folder; a later start finds it held,
//! hands its request (the file to add, or only "come to the front") to the first one through that folder, and exits.
//! The request is data: an "open" path is checked again by the first launcher exactly as its own command line is.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const LOCK: &str = "zts-ui.lock";
const HANDOFF: &str = "handoff.json";
const TAKEN: &str = "handoff.taken";
/// A request is a path or a short notice; anything larger is not one.
const HANDOFF_LIMIT: u64 = 64 * 1024;

/// What a start found.
pub enum Start {
    /// No other launcher holds the lock: this one runs, and keeps the guard for as long as it does.
    First(Guard),
    /// Another launcher of this account is running.
    Running,
}

/// The held lock of the running launcher; dropped with it.
pub struct Guard {
    _lock: File,
    dir: PathBuf,
}

/// What a later start asked the running launcher for.
#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    /// Only to come to the front.
    Focus,
    /// To open the Add flow with this file or folder (already checked again).
    Open(String),
    /// To show this notice (the later start could not take its argument).
    Notice(String),
}

#[derive(Default, Deserialize, Serialize)]
struct Message {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    open: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notice: Option<String>,
}

/// The launcher's private folder: `%LOCALAPPDATA%\zts-ui` on Windows, `$XDG_RUNTIME_DIR/zts-ui` elsewhere (or
/// `~/.local/state/zts-ui` without one). `None` when none of them is known: the start is then not guarded.
pub fn default_dir() -> Option<PathBuf> {
    let absolute = |value: std::ffi::OsString| Some(PathBuf::from(value)).filter(|p| p.is_absolute());
    if cfg!(windows) {
        return std::env::var_os("LOCALAPPDATA").and_then(absolute).map(|p| p.join("zts-ui"));
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").and_then(absolute) {
        return Some(runtime.join("zts-ui"));
    }
    std::env::var_os("HOME").and_then(absolute).map(|home| home.join(".local").join("state").join("zts-ui"))
}

/// Takes the lock in `dir` (created, private to the user, if missing).
pub fn acquire(dir: &Path) -> io::Result<Start> {
    create_private_dir(dir)?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join(LOCK))?;
    match lock.try_lock() {
        Ok(()) => Ok(Start::First(Guard { _lock: lock, dir: dir.to_path_buf() })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Start::Running),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Hands this start's request to the running launcher: `handoff` is what the command line asked for
/// ([`crate::startup::Target::handoff`]); `None` only brings that launcher to the front. A later request replaces one
/// that was not taken yet. The file appears whole or not at all.
pub fn hand_over(dir: &Path, handoff: Option<Result<String, String>>) -> io::Result<()> {
    let message = match handoff {
        None => Message::default(),
        Some(Ok(path)) => Message { open: Some(path), notice: None },
        Some(Err(text)) => Message { open: None, notice: Some(text) },
    };
    let tmp = dir.join(format!("handoff.{}.tmp", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec(&message).map_err(io::Error::other)?)?;
    std::fs::rename(&tmp, dir.join(HANDOFF))
}

impl Guard {
    /// The request a later start handed over, once; `None` when there is none. It is claimed by renaming it first, so a
    /// request that arrives while one is being read is kept for the next call. An "open" path is checked again as the
    /// launcher's own command line is; a request that cannot be read still brings the window to the front.
    pub fn take(&self) -> Option<Handoff> {
        let taken = self.dir.join(TAKEN);
        std::fs::rename(self.dir.join(HANDOFF), &taken).ok()?;
        let mut bytes = Vec::new();
        let read = File::open(&taken).and_then(|f| f.take(HANDOFF_LIMIT + 1).read_to_end(&mut bytes));
        let _ = std::fs::remove_file(&taken);
        if read.is_err() || bytes.len() as u64 > HANDOFF_LIMIT {
            return Some(Handoff::Focus);
        }
        let Ok(message) = serde_json::from_slice::<Message>(&bytes) else { return Some(Handoff::Focus) };
        Some(match (message.open, message.notice) {
            (Some(path), _) => match crate::startup::target([std::ffi::OsString::from("zts-ui"), path.into()]).handoff() {
                Some(Ok(path)) => Handoff::Open(path),
                Some(Err(text)) => Handoff::Notice(text),
                None => Handoff::Focus,
            },
            (None, Some(text)) => Handoff::Notice(text),
            (None, None) => Handoff::Focus,
        })
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zts-ui-single-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_second_start_finds_the_first_and_a_start_after_it_ended_is_first_again() {
        let dir = scratch("lock");
        let first = acquire(&dir).unwrap();
        assert!(matches!(first, Start::First(_)));
        assert!(matches!(acquire(&dir).unwrap(), Start::Running), "the first launcher holds the lock");
        drop(first);
        assert!(matches!(acquire(&dir).unwrap(), Start::First(_)), "a launcher that ended let go of it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_request_reaches_the_running_launcher_once() {
        let dir = scratch("handoff");
        let Start::First(guard) = acquire(&dir).unwrap() else { panic!("first") };
        assert_eq!(guard.take(), None, "nothing handed over yet");
        let app = dir.join("game.exe");
        std::fs::write(&app, b"MZ").unwrap();
        let path = app.to_str().unwrap().to_owned();
        hand_over(&dir, Some(Ok(path.clone()))).unwrap();
        assert_eq!(guard.take(), Some(Handoff::Open(path)));
        assert_eq!(guard.take(), None, "taken once");
        hand_over(&dir, None).unwrap();
        assert_eq!(guard.take(), Some(Handoff::Focus));
        hand_over(&dir, Some(Err("Open one app at a time".into()))).unwrap();
        assert_eq!(guard.take(), Some(Handoff::Notice("Open one app at a time".into())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The running launcher does not trust the path it is handed: it goes through the same checks as its own
    /// command line (here: it must exist), so the file in the folder can never open more than a start could.
    #[test]
    fn a_handed_over_path_is_checked_again_by_the_running_launcher() {
        let dir = scratch("recheck");
        let Start::First(guard) = acquire(&dir).unwrap() else { panic!("first") };
        hand_over(&dir, Some(Ok(dir.join("gone.exe").to_str().unwrap().to_owned()))).unwrap();
        match guard.take() {
            Some(Handoff::Notice(text)) => assert!(text.contains("not found"), "{text}"),
            other => panic!("{other:?}"),
        }
        // a request that cannot be read is still a start: it only brings the window to the front
        std::fs::write(dir.join(HANDOFF), b"{not json").unwrap();
        assert_eq!(guard.take(), Some(Handoff::Focus));
        std::fs::write(dir.join(HANDOFF), vec![b' '; HANDOFF_LIMIT as usize + 2]).unwrap();
        assert_eq!(guard.take(), Some(Handoff::Focus), "an oversized request is not read");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let _start = acquire(&dir).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
