use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::tools::ToolStatus;

pub type Result<T, E = ZtsError> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum ZtsError {
    Io { context: String, source: io::Error },
    ProfileParse(String),
    /// Every validation problem found, not just the first.
    Validation(Vec<String>),
    /// Integrity / preflight failure (hash or manifest mismatch, bad PE).
    Preflight(Vec<String>),
    /// One or more external tools needed for this operation are missing.
    ToolsMissing(Vec<ToolStatus>),
    /// The backend or a feature is not available on this platform/kernel.
    Unsupported(String),
    NotFound(String),
    AlreadyExists(PathBuf),
    Usage(String),
    /// A sandbox-level failure (spawn, cgroup, seccomp, ...).
    Sandbox(String),
    /// A refusal that is known to have come BEFORE the operation changed anything outside zts (a backend's
    /// `release_title` says so for a refusal that precedes its first change). Any other error from such an operation
    /// may have changed something already, and the caller keeps what protects against half-done work (the
    /// removal marker). Displays, and exits, as the error it wraps.
    NothingChanged(Box<ZtsError>),
    /// A launch refused only because the program zts starts first in the box did not answer. The title has not started
    /// and nothing of the try is left, so it may be tried again.
    NoAnswer(String),
    /// Why an archive could not be unpacked.
    Archive(String),
    /// The archive needs a password; `wrong`: the one that was given is not it.
    Password { archive: String, wrong: bool },
}

impl ZtsError {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        ZtsError::Io { context: context.into(), source }
    }

    /// Process exit code for this error (sysexits.h conventions).
    pub fn exit_code(&self) -> i32 {
        match self {
            ZtsError::NothingChanged(inner) => inner.exit_code(),
            ZtsError::ToolsMissing(_) | ZtsError::Unsupported(_) | ZtsError::NoAnswer(_) => crate::EX_UNAVAILABLE,
            ZtsError::Archive(_) | ZtsError::Validation(_) | ZtsError::ProfileParse(_) | ZtsError::Preflight(_) => {
                crate::EX_DATAERR
            }
            ZtsError::Usage(_) => crate::EX_USAGE,
            ZtsError::Password { .. } => crate::EX_PASSWORD,
            ZtsError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied => {
                crate::EX_NOPERM
            }
            _ => 1,
        }
    }
}

/// What happened to a file that the antivirus took away or holds back, and what a user can do (a sentence after "The").
pub const ANTIVIRUS: &str = "antivirus of this PC took it for a virus, which it often does with files that change a game, rightly or not. Its list says what it found (Windows Security, Protection history). To use the file all the same, allow it there and try again";

impl fmt::Display for ZtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZtsError::Io { context, source } => {
                write!(f, "{context}: {source}")?;
                // ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED (no other system has these numbers)
                match source.raw_os_error() {
                    Some(225 | 226) => write!(f, ". The {ANTIVIRUS}"),
                    _ => Ok(()),
                }
            }
            ZtsError::ProfileParse(m) => write!(f, "profile parse error: {m}"),
            ZtsError::Validation(errs) => {
                write!(f, "profile validation failed:")?;
                for e in errs {
                    write!(f, "\n  - {e}")?;
                }
                Ok(())
            }
            ZtsError::Preflight(errs) => {
                write!(f, "preflight failed:")?;
                for e in errs {
                    write!(f, "\n  - {e}")?;
                }
                Ok(())
            }
            ZtsError::ToolsMissing(tools) => {
                write!(f, "required external tools are missing:")?;
                for t in tools.iter().filter(|t| t.path.is_none()) {
                    write!(
                        f,
                        "\n  - {} ({}) needed for {}; to install it: {}",
                        t.req.binary, t.req.name, t.req.purpose, t.req.install_hint()
                    )?;
                }
                Ok(())
            }
            ZtsError::Unsupported(m) => write!(f, "unsupported: {m}"),
            ZtsError::NoAnswer(m) | ZtsError::Archive(m) => f.write_str(m),
            ZtsError::Password { archive, wrong: false } => write!(f, "{archive} needs a password: it is usually on the page the file came from, or in a text file next to it"),
            ZtsError::Password { archive, wrong: true } => write!(f, "that is not the password of {archive} (capital and small letters count, and so does a space at the end)"),
            ZtsError::NotFound(m) => write!(f, "not found: {m}"),
            ZtsError::AlreadyExists(p) => write!(f, "already exists: {}", p.display()),
            ZtsError::Usage(m) => write!(f, "usage: {m}"),
            ZtsError::Sandbox(m) => write!(f, "sandbox error: {m}"),
            ZtsError::NothingChanged(inner) => fmt::Display::fmt(inner, f),
        }
    }
}

impl std::error::Error for ZtsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ZtsError::Io { source, .. } => Some(source),
            ZtsError::NothingChanged(inner) => Some(&**inner),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows' own words for it name neither the antivirus nor a way out.
    #[test]
    fn a_file_the_antivirus_holds_back_is_said_to_be_that() {
        for code in [225, 226] {
            let e = ZtsError::io("copying C:\\Games\\fix.dll", io::Error::from_raw_os_error(code)).to_string();
            assert!(e.starts_with("copying C:\\Games\\fix.dll: ") && e.contains("antivirus") && e.contains("Protection history"), "{e}");
        }
        assert!(!ZtsError::io("copying a", io::Error::from_raw_os_error(5)).to_string().contains("antivirus"));
    }
}
