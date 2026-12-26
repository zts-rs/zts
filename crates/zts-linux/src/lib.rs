//! Linux backend for the Zero-Trust Sandbox Launcher.
//!
//! Containment layers (each independent of the telemetry layers):
//! * `bwrap`: user/pid/ipc/uts/net/cgroup namespaces, private `/proc`, tmpfs
//!   `/run` and `/tmp`, a private `$HOME`, read-only `/usr`, no host home,
//!   no session sockets (Wayland, PipeWire, D-Bus), loopback-only network.
//! * cgroup v2 subtree: freeze (`cgroup.freeze` → `frozen 1`) and kill
//!   (`cgroup.kill` → `populated 0`), optional memory/pids limits.
//!
//! Telemetry layers (feed the policy engine):
//! * `zts-init` installs a seccomp filter with a user-notify listener for
//!   socket/connect/execve/execveat/io_uring and hands the listener to the
//!   supervisor; if the supervisor goes away those syscalls fail (fail-closed).
//! * `inotify` on planted canaries and persistence locations.

#![cfg(target_os = "linux")]

pub mod allowed;
pub mod audio;
pub mod backend;
pub mod bwrap;
pub mod cgroup;
pub mod display;
pub mod dos;
pub mod fdpass;
pub mod gamepad;
pub mod gpu;
pub mod inotify;
pub mod init;
pub mod landlock;
pub mod language;
pub mod layer;
pub mod leftover;
pub mod native;
pub mod prefix;
pub mod programs;
mod said;
pub mod seccomp;
pub mod starter;
pub mod sys;
pub mod tty;
pub mod unpack;
pub mod video;
pub mod vulkan;

pub use backend::LinuxBackend;
