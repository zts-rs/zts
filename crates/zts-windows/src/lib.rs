//! Windows backend: Sandboxie-Plus boxes with audited, probe-verified rules.
//! In-memory mocks exercise the platform-independent logic on every OS.
//! The platform bindings (`sys`) build only on Windows
//! (or with `--cfg zts_win_typecheck`, which type-checks it anywhere).

pub mod audit;
pub mod backend;
pub mod boxcfg;
pub mod capture;
pub mod cleanup;
pub mod control;
pub mod ctl;
pub mod drives;
pub mod folders;
pub mod freeze;
pub mod helpers;
pub mod host;
pub mod layout;
pub mod monitors;
pub mod pipe;
pub mod platform;
pub mod preflight;
pub mod probe;
pub mod programs;
#[cfg(any(windows, zts_win_typecheck))]
pub mod sys;
#[cfg(test)]
pub(crate) mod testplat;
pub mod unpack;
pub mod winpath;
pub mod wire;

pub use backend::SandboxieBackend;
