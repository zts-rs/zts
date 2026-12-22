//! Minimal `bwrap` argument builder with a host-exposure guard.
//!
//! Every host path that is bound into the sandbox goes through
//! [`HostGuard::check`]: the host home (except the zts store and the
//! `zts-init` binary), session sockets under `/run/user`, D-Bus, `/proc`,
//! most of `/sys` and `/dev`, and credential directories are refused, so a
//! mistake in a caller cannot quietly expose them.

use std::path::{Component, Path, PathBuf};

use zts_core::{Result, ZtsError};

/// Directory names that never get bound, wherever they appear.
const SECRET_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
    "keyrings",
    ".mozilla",
    "BraveSoftware",
    "google-chrome",
    "chromium",
    ".claude",
    ".codex",
];

/// Exact host paths (or path prefixes, for the `*_PREFIX` list) that are refused.
const FORBIDDEN_EXACT: &[&str] = &["/", "/home", "/root", "/etc", "/var", "/run", "/tmp", "/dev", "/sys", "/proc", "/boot"];
const FORBIDDEN_PREFIX: &[&str] = &[
    "/run/user",
    "/var/run",
    "/run/dbus",
    "/run/systemd",
    "/run/pipewire",
    "/run/pulse",
    "/run/media",
    "/proc",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/ssh",
    "/etc/sudoers",
    "/var/lib",
    "/boot",
    "/root",
];
/// The only /sys subtrees that may be exposed (read-only, GPU allowlist mode).
const SYS_ALLOWED: &[&str] = &["/sys/dev/char", "/sys/devices", "/sys/bus/pci"];

#[derive(Debug, Clone)]
pub struct HostGuard {
    home: Option<PathBuf>,
    allowed: Vec<PathBuf>,
}

impl HostGuard {
    /// `allowed` = narrow host roots that may be exposed even though they sit
    /// under the host home or `/run/user` (the zts store, the instance
    /// runtime dir, the zts-init binary). Broad roots (`/`, `/home`, the home
    /// itself or any ancestor of it, ...) are dropped, never honoured.
    pub fn new(home: Option<PathBuf>, allowed: Vec<PathBuf>) -> Self {
        let canon = |p: PathBuf| std::fs::canonicalize(&p).unwrap_or(p);
        let home = home.map(canon);
        let allowed = allowed
            .into_iter()
            .map(canon)
            .filter(|a| {
                a.is_absolute()
                    && a.components().count() >= 3
                    && !FORBIDDEN_EXACT.contains(&a.to_string_lossy().as_ref())
                    && home.as_ref().map(|h| !h.starts_with(a)).unwrap_or(true)
                    && !a.starts_with("/proc")
                    && !a.starts_with("/sys")
            })
            .collect();
        HostGuard { home, allowed }
    }

    pub fn from_env(allowed: Vec<PathBuf>) -> Self {
        HostGuard::new(std::env::var_os("HOME").map(PathBuf::from), allowed)
    }

    pub fn check(&self, src: &Path) -> std::result::Result<(), String> {
        if !src.is_absolute() {
            return Err("source must be absolute".into());
        }
        if src.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
            return Err("source must not contain '.' or '..'".into());
        }
        // Resolve symlinks when the path exists so a link cannot smuggle a forbidden target.
        let real = std::fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
        for p in [src, real.as_path()] {
            let s = p.to_string_lossy();
            if self.allowed.iter().any(|a| p.starts_with(a)) {
                continue;
            }
            if FORBIDDEN_EXACT.contains(&s.as_ref()) {
                return Err(format!("{s} may not be exposed"));
            }
            for pre in FORBIDDEN_PREFIX {
                if p.starts_with(pre) {
                    return Err(format!("{s} is under {pre}"));
                }
            }
            if p.starts_with("/sys") && !SYS_ALLOWED.iter().chain(crate::gpu::NVIDIA_SYS).any(|a| p.starts_with(a)) {
                return Err(format!("{s}: only {SYS_ALLOWED:?} may be exposed from /sys"));
            }
            for c in p.components() {
                if let Component::Normal(n) = c {
                    if SECRET_COMPONENTS.iter().any(|s| n == *s) {
                        return Err(format!("{s} looks like a credential store"));
                    }
                }
            }
            if let Some(home) = &self.home {
                if p.starts_with(home) {
                    return Err(format!("{s} is inside the host home directory"));
                }
            }
            if p.starts_with("/home") {
                return Err(format!("{s} is inside /home"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BwrapCommand {
    pub argv: Vec<String>,
    /// Human-readable mount table.
    pub mounts: Vec<String>,
    /// Environment set inside the sandbox.
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct BwrapBuilder {
    bwrap: PathBuf,
    guard: HostGuard,
    args: Vec<String>,
    mounts: Vec<String>,
    env: Vec<(String, String)>,
}

fn s(p: &Path) -> Result<String> {
    p.to_str()
        .map(str::to_string)
        .ok_or_else(|| ZtsError::Sandbox(format!("non-UTF-8 path {}", p.display())))
}

impl BwrapBuilder {
    pub fn new(bwrap: PathBuf, guard: HostGuard) -> Self {
        BwrapBuilder { bwrap, guard, args: Vec::new(), mounts: Vec::new(), env: Vec::new() }
    }

    fn push(&mut self, items: &[&str]) {
        self.args.extend(items.iter().map(|s| s.to_string()));
    }

    fn checked(&self, src: &Path) -> Result<String> {
        self.guard
            .check(src)
            .map_err(|e| ZtsError::Sandbox(format!("refusing to expose host path: {e}")))?;
        s(src)
    }

    /// Namespaces and process hygiene. The network namespace is new and
    /// therefore contains only loopback (bwrap brings `lo` up).
    pub fn isolation(&mut self, disable_userns: bool) -> &mut Self {
        self.push(&[
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--unshare-cgroup-try",
            "--die-with-parent",
            "--new-session",
            "--hostname",
            "zts-sandbox",
            "--clearenv",
        ]);
        if disable_userns {
            self.push(&["--disable-userns"]);
        }
        self
    }

    pub fn ro_bind(&mut self, src: &Path, dst: &str) -> Result<&mut Self> {
        let src_s = self.checked(src)?;
        self.args.extend(["--ro-bind".into(), src_s.clone(), dst.into()]);
        self.mounts.push(format!("ro   {dst} <- {src_s}"));
        Ok(self)
    }

    /// Read-only bind, silently skipped if the source does not exist.
    pub fn ro_bind_if_exists(&mut self, src: &Path, dst: &str) -> Result<&mut Self> {
        if src.exists() {
            self.ro_bind(src, dst)?;
        }
        Ok(self)
    }

    pub fn bind(&mut self, src: &Path, dst: &str) -> Result<&mut Self> {
        let src_s = self.checked(src)?;
        self.args.extend(["--bind".into(), src_s.clone(), dst.into()]);
        self.mounts.push(format!("rw   {dst} <- {src_s}"));
        Ok(self)
    }

    /// Device bind for an already-validated character device (see `gpu`).
    pub fn dev_bind(&mut self, dev: &Path) -> Result<&mut Self> {
        let d = s(dev)?;
        zts_core::profile::validate_device_path(&d)
            .map_err(|e| ZtsError::Sandbox(format!("refusing device {d}: {e}")))?;
        self.args.extend(["--dev-bind".into(), d.clone(), d.clone()]);
        self.mounts.push(format!("dev  {d}"));
        Ok(self)
    }

    pub fn tmpfs(&mut self, dst: &str) -> &mut Self {
        self.push(&["--tmpfs", dst]);
        self.mounts.push(format!("tmp  {dst} (private tmpfs)"));
        self
    }

    pub fn proc(&mut self, dst: &str) -> &mut Self {
        self.push(&["--proc", dst]);
        self.mounts.push(format!("proc {dst} (private, sandbox pid namespace)"));
        self
    }

    pub fn dev(&mut self, dst: &str) -> &mut Self {
        self.push(&["--dev", dst]);
        self.mounts.push(format!("dev  {dst} (minimal: null zero full random urandom tty shm pts)"));
        self
    }

    pub fn dir(&mut self, dst: &str) -> &mut Self {
        self.push(&["--dir", dst]);
        self
    }

    pub fn perms_dir(&mut self, mode: &str, dst: &str) -> &mut Self {
        self.push(&["--perms", mode, "--dir", dst]);
        self
    }

    pub fn symlink(&mut self, target: &str, dst: &str) -> &mut Self {
        self.push(&["--symlink", target, dst]);
        self
    }

    pub fn setenv(&mut self, k: &str, v: &str) -> &mut Self {
        self.env.retain(|(ek, _)| ek != k);
        self.env.push((k.into(), v.into()));
        self
    }

    pub fn chdir(&mut self, dir: &str) -> &mut Self {
        self.push(&["--chdir", dir]);
        self
    }

    /// Read-only `/usr`, merged-usr symlinks and the few `/etc` files
    /// dynamic programs and fonts need. No `/etc/passwd` from the host.
    pub fn system_base(&mut self) -> Result<&mut Self> {
        self.ro_bind(Path::new("/usr"), "/usr")?;
        self.symlink("usr/bin", "/bin")
            .symlink("usr/bin", "/sbin")
            .symlink("usr/lib", "/lib")
            .symlink("usr/lib", "/lib64");
        for etc in [
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/fonts",
            "/etc/localtime",
            "/etc/locale.conf",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/vulkan",
            "/etc/alsa",
        ] {
            self.ro_bind_if_exists(Path::new(etc), etc)?;
        }
        Ok(self)
    }

    pub fn finish(mut self, command: &[String]) -> Result<BwrapCommand> {
        if command.is_empty() {
            return Err(ZtsError::Sandbox("empty sandbox command".into()));
        }
        let mut argv = vec![s(&self.bwrap)?];
        argv.append(&mut self.args);
        for (k, v) in &self.env {
            argv.extend(["--setenv".into(), k.clone(), v.clone()]);
        }
        argv.push("--".into());
        argv.extend(command.iter().cloned());
        Ok(BwrapCommand { argv, mounts: self.mounts, env: self.env })
    }
}

/// Feature probe of the installed bwrap (`--help` text).
pub fn bwrap_supports(bwrap: &Path, flag: &str) -> bool {
    std::process::Command::new(bwrap)
        .arg("--help")
        .env_clear()
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(flag) || String::from_utf8_lossy(&o.stderr).contains(flag))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> HostGuard {
        HostGuard::new(
            Some("/home/alice".into()),
            vec!["/home/alice/.local/share/zts".into(), "/run/user/1000/zts/instances".into(), "/".into(), "/home".into()],
        )
    }

    #[test]
    fn broad_allow_roots_are_dropped() {
        let g = guard();
        assert_eq!(g.allowed.len(), 2, "{:?}", g.allowed);
        assert!(g.check(Path::new("/run/user/1000/zts/instances/x.d/ctl.sock")).is_ok());
        assert!(g.check(Path::new("/run/user/1000/bus")).is_err());
    }

    #[test]
    fn guard_rejects_host_secrets() {
        let g = guard();
        for bad in [
            "/",
            "/home",
            "/home/alice",
            "/home/alice/Documents",
            "/home/bob/x",
            "/run/user/1000",
            "/run/user/1000/wayland-1",
            "/run/dbus/system_bus_socket",
            "/var/run/dbus",
            "/etc/shadow",
            "/proc/1/root",
            "/sys/fs/cgroup",
            "/opt/x/.ssh",
            "/usr/../home/alice",
            "relative",
        ] {
            assert!(g.check(Path::new(bad)).is_err(), "{bad} accepted");
        }
        for ok in ["/usr", "/etc/fonts", "/home/alice/.local/share/zts/apps/x/home", "/sys/dev/char", "/tmp/.X11-unix/X1"] {
            assert!(g.check(Path::new(ok)).is_ok(), "{ok} refused");
        }
    }

    #[test]
    fn builds_isolated_command() {
        let mut b = BwrapBuilder::new("/usr/bin/bwrap".into(), guard());
        b.isolation(true);
        b.system_base().unwrap();
        b.proc("/proc").dev("/dev").tmpfs("/run").tmpfs("/tmp");
        b.bind(Path::new("/home/alice/.local/share/zts/apps/x/home"), "/home/zts").unwrap();
        assert!(b.bind(Path::new("/home/alice"), "/home/zts").is_err());
        assert!(b.dev_bind(Path::new("/dev/sda")).is_err());
        b.setenv("HOME", "/home/zts");
        let cmd = b.finish(&["/app/game".into()]).unwrap();
        let a = cmd.argv.join(" ");
        for needle in ["--unshare-net", "--unshare-pid", "--clearenv", "--proc /proc", "--tmpfs /run", "--die-with-parent", "--disable-userns", "--setenv HOME /home/zts"] {
            assert!(a.contains(needle), "missing {needle}: {a}");
        }
        assert!(!a.contains("/run/user"));
        assert!(a.ends_with("-- /app/game"));
        // `--` must come after every option so the command cannot be parsed as options.
        let dd = cmd.argv.iter().position(|x| x == "--").unwrap();
        assert_eq!(&cmd.argv[dd + 1..], ["/app/game"]);
    }
}
