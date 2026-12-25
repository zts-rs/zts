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
            ZtsError::Validation(_) | ZtsError::ProfileParse(_) | ZtsError::Preflight(_) => {
                crate::EX_DATAERR
            }
            ZtsError::Usage(_) => crate::EX_USAGE,
            ZtsError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied => {
                crate::EX_NOPERM
            }
            _ => 1,
        }
    }
}

impl fmt::Display for ZtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZtsError::Io { context, source } => write!(f, "{context}: {source}"),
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
            ZtsError::NoAnswer(m) => f.write_str(m),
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
