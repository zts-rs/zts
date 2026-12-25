//! Platform-neutral core of the Zero-Trust Sandbox Launcher (`zts`).
//!
//! Nothing in this crate touches kernel sandboxing primitives; it defines the
//! profile schema, the policy engine, preflight integrity checks, the canary
//! catalog, the append-only alert log and external-tool diagnostics. Backends
//! (`zts-linux`, `zts-windows`) implement [`backend::SandboxBackend`].

pub mod alert;
pub mod backend;
pub mod canary;
pub mod disk;
pub mod error;
pub mod hash;
#[cfg(unix)]
pub mod homeprep;
pub mod monitor;
pub mod needs;
pub mod ownfile;
pub mod policy;
pub mod preflight;
pub mod private;
pub mod profile;
pub mod programs;
pub mod report;
pub mod store;
pub mod tools;

pub use error::{Result, ZtsError};

/// sysexits.h `EX_USAGE`.
pub const EX_USAGE: i32 = 64;
/// sysexits.h `EX_DATAERR` (invalid profile / failed verification).
pub const EX_DATAERR: i32 = 65;
/// sysexits.h `EX_UNAVAILABLE` (missing external tool or unsupported platform).
pub const EX_UNAVAILABLE: i32 = 69;
/// sysexits.h `EX_SOFTWARE`.
pub const EX_SOFTWARE: i32 = 70;
/// sysexits.h `EX_NOPERM`.
pub const EX_NOPERM: i32 = 77;
