//! Minimal `bwrap` argument builder with a host-exposure guard.
//!
//! Every host path that is bound into the sandbox goes through
//! [`HostGuard::check`]: the host home (except the zts store and the
//! `zts-init` binary), session sockets under `/run/user`, D-Bus, `/proc`,
//! most of `/sys` and `/dev`, and credential directories are refused, so a
//! mistake in a caller cannot quietly expose them.

use std::path::{Component, Path, PathBuf};

use zts_core::{Result, ZtsError};

use crate::layer::{before_bwrap, Layer};

/// The name of the computer in the sandbox.
pub const HOSTNAME: &str = "zts-sandbox";

/// See [`BwrapBuilder::wine_waits`].
const NTSYNC: &str = "/dev/ntsync";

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
    /// Words before bubblewrap's own.
    before: Vec<String>,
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

/// The folders next to `/usr` that programs and their loader are named by, as this computer has them: the place in `/usr`
/// that one is a link to, or `None` for a folder of its own. They differ: a 64-bit program asks for
/// `/lib64/ld-linux-x86-64.so.2`, which is in `/usr/lib` on Arch and in `/usr/lib64` on Debian, Ubuntu and Fedora.
fn root_folders(root: &Path) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    for name in ["bin", "sbin", "lib", "lib64", "lib32", "libx32"] {
        let at = root.join(name);
        let Ok(m) = std::fs::symlink_metadata(&at) else { continue };
        if m.is_dir() {
            found.push((format!("/{name}"), None));
        } else if let Some(target) = std::fs::read_link(&at).ok().filter(|_| m.is_symlink()) {
            // (Elsewhere than in /usr there is nothing in the sandbox.)
            let target = target.to_string_lossy().trim_start_matches('/').to_string();
            if target.starts_with("usr/") && !target.contains("..") {
                found.push((format!("/{name}"), Some(target)));
            }
        }
    }
    found
}

impl BwrapBuilder {
    pub fn new(bwrap: PathBuf, guard: HostGuard) -> Self {
        BwrapBuilder { before: Vec::new(), bwrap, guard, args: Vec::new(), mounts: Vec::new(), env: Vec::new() }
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
            HOSTNAME,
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

    /// `lower` stays as it is and `upper` takes what the sandbox changes in it (overlayfs; `work` is its own folder and
    /// lies on the file system of `upper`).
    pub fn overlay(&mut self, lower: &Path, upper: &Path, work: &Path, dst: &str) -> Result<&mut Self> {
        let (l, u, w) = (self.checked(lower)?, self.checked(upper)?, self.checked(work)?);
        self.args.extend(["--overlay-src".into(), l.clone(), "--overlay".into(), u.clone(), w, dst.into()]);
        self.mounts.push(format!("rw   {dst} <- {l} (unchanged; the app's changes go to {u})"));
        Ok(self)
    }

    /// [`BwrapBuilder::overlay`] for a bubblewrap that cannot: `zts` mounts the layer on `at` before it becomes bubblewrap.
    pub fn own_overlay(&mut self, zts: &Path, layer: &Layer, at: &Path, dst: &str) -> Result<&mut Self> {
        for p in [&layer.lower, &layer.upper, &layer.work] {
            self.checked(p)?;
        }
        let at_s = self.checked(at)?;
        self.before = before_bwrap(zts, layer, at)
            .into_iter()
            .map(|w| w.into_string().map_err(|w| ZtsError::Sandbox(format!("non-UTF-8 path {}", w.display()))))
            .collect::<Result<_>>()?;
        self.args.extend(["--bind".into(), at_s, dst.into()]);
        self.mounts.push(format!("rw   {dst} <- {} (unchanged; the app's changes go to {})", layer.lower.display(), layer.upper.display()));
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

    /// The event device of a game controller (see `gamepad`). Bubblewrap can only pass it on for writing too: that is
    /// `zts-init`'s to refuse (`landlock`).
    pub fn controller(&mut self, dev: &Path) -> Result<&mut Self> {
        let d = s(dev)?;
        if !d.strip_prefix("/dev/input/event").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            return Err(ZtsError::Sandbox(format!("refusing device {d}: not the event device of a controller")));
        }
        self.args.extend(["--dev-bind".into(), d.clone(), d.clone()]);
        self.mounts.push(format!("dev  {d} (controller, read only)"));
        Ok(self)
    }

    /// What Windows programs wait with, done by the kernel: Wine asks its server for each wait of a thread without this
    /// device, at less than half the speed. Whoever opens it gets waits of its own and sees nobody else's.
    pub fn wine_waits(&mut self) -> &mut Self {
        use std::os::unix::fs::FileTypeExt;
        if std::fs::symlink_metadata(NTSYNC).is_ok_and(|m| m.file_type().is_char_device()) {
            self.push(&["--dev-bind", NTSYNC, NTSYNC]);
            self.mounts.push(format!("dev  {NTSYNC}"));
        }
        self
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
        for (name, target) in root_folders(Path::new("/")) {
            match target {
                Some(target) => self.symlink(&target, &name),
                None => self.ro_bind(Path::new(&name), &name)?,
            };
        }
        for etc in [
            // Debian and Fedora: `awk`, `which`, `java`, `wine` and more in /usr/bin are links that go through here.
            "/etc/alternatives",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/fonts",
            "/etc/localtime",
            "/etc/locale.conf",
            "/etc/ssl",
            "/etc/ca-certificates",
            // Fedora: Java does not start without the first; `/etc/ssl` is links to the others.
            "/etc/crypto-policies",
            "/etc/pki/ca-trust/extracted",
            "/etc/pki/java",
            "/etc/pki/tls/certs",
            "/etc/pki/tls/openssl.cnf",
            "/etc/vulkan",
            "/etc/glvnd",
            "/etc/drirc",
            "/etc/OpenCL",
            "/etc/alsa",
            "/etc/mono",
            // Where .NET is, if not where Microsoft's own setup puts it (Ubuntu, Debian).
            "/etc/dotnet",
            // What start scripts and programs ask about the system in general.
            "/etc/os-release",
            "/etc/lsb-release",
            "/etc/debian_version",
            "/etc/fedora-release",
            "/etc/redhat-release",
            "/etc/timezone",
            "/etc/services",
            "/etc/protocols",
            "/etc/mime.types",
        ] {
            self.ro_bind_if_exists(Path::new(etc), etc)?;
        }
        // Java keeps its settings there (`/etc/java-17-openjdk`), and starts without them on no system.
        for entry in std::fs::read_dir("/etc").into_iter().flatten().flatten() {
            if entry.file_name().to_str().is_some_and(|n| n.starts_with("java")) {
                self.ro_bind(&entry.path(), &entry.path().to_string_lossy())?;
            }
        }
        Ok(self)
    }

    /// Makes sure that `program` of this computer is there, also when it is not in `/usr`.
    pub fn program(&mut self, program: &Path) -> Result<&mut Self> {
        if let Some(folder) = folder_of(Path::new("/"), program).map_err(ZtsError::Unsupported)? {
            let at = folder.to_string_lossy().into_owned();
            if !self.mounts.iter().any(|m| m.ends_with(&format!(" <- {at}"))) {
                self.ro_bind(&folder, &at)?;
            }
        }
        Ok(self)
    }

    pub fn finish(mut self, command: &[String]) -> Result<BwrapCommand> {
        if command.is_empty() {
            return Err(ZtsError::Sandbox("empty sandbox command".into()));
        }
        let mut argv = self.before;
        argv.push(s(&self.bwrap)?);
        argv.append(&mut self.args);
        for (k, v) in &self.env {
            argv.extend(["--setenv".into(), k.clone(), v.clone()]);
        }
        argv.push("--".into());
        argv.extend(command.iter().cloned());
        Ok(BwrapCommand { argv, mounts: self.mounts, env: self.env })
    }
}

/// The folder that `program` needs beside `/usr`: its own one in `/opt`. Nothing else is shown to the sandbox.
fn folder_of(root: &Path, program: &Path) -> std::result::Result<Option<PathBuf>, String> {
    let Ok(at) = std::fs::canonicalize(program) else { return Ok(None) };
    if at.starts_with(root.join("usr")) {
        return Ok(None);
    }
    let opt = root.join("opt");
    match at.strip_prefix(&opt).ok().map(|rest| rest.components().collect::<Vec<_>>()) {
        Some(parts) if parts.len() > 1 => Ok(Some(opt.join(parts[0]))),
        _ => Err(format!("{} is outside the folders an app can see (/usr and /opt); install it from your system's packages", at.display())),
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

    /// With the links of one distribution, no program at all started on the others: the loader was not where it is.
    #[test]
    fn the_sandbox_has_the_root_folders_of_this_computer() {
        let root = std::env::temp_dir().join(format!("zts-root-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(root.join("usr/lib64")).unwrap();
        // Debian and its like; `/lib32` is a folder on a system whose folders were never merged into /usr.
        for (name, to) in [("bin", "usr/bin"), ("sbin", "/usr/sbin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")] {
            std::os::unix::fs::symlink(to, root.join(name)).unwrap();
        }
        std::fs::create_dir(root.join("lib32")).unwrap();
        std::os::unix::fs::symlink("home/alice/x", root.join("libx32")).unwrap();
        let link = |name: &str, to: &str| (name.to_string(), Some(to.to_string()));
        assert_eq!(root_folders(&root), [link("/bin", "usr/bin"), link("/sbin", "usr/sbin"), link("/lib", "usr/lib"), link("/lib64", "usr/lib64"), ("/lib32".into(), None)]);
        std::fs::remove_dir_all(&root).unwrap();

        // And on this computer, whichever it is, the loader is where a program looks for it.
        let mut b = BwrapBuilder::new("/usr/bin/bwrap".into(), guard());
        b.system_base().unwrap();
        let args = b.args.join(" ");
        let lib64 = std::fs::read_link("/lib64").unwrap();
        assert!(args.contains(&format!("--symlink {} /lib64", lib64.display())), "{args}");
    }

    /// The imported files stay below, the title's changes go on top.
    #[test]
    fn an_overlay_keeps_the_lower_folder_and_writes_to_the_upper() {
        let app = "/home/alice/.local/share/zts/apps/x";
        let mut b = BwrapBuilder::new("/usr/bin/bwrap".into(), guard());
        b.overlay(Path::new(&format!("{app}/files")), Path::new(&format!("{app}/changes/files")), Path::new(&format!("{app}/changes/work")), "/app").unwrap();
        for bad in ["/home/alice/.ssh", "/etc", "/home/alice"] {
            let ok = Path::new("/home/alice/.local/share/zts/apps/x/files");
            for (a, b_, c) in [(Path::new(bad), ok, ok), (ok, Path::new(bad), ok), (ok, ok, Path::new(bad))] {
                assert!(b.overlay(a, b_, c, "/app").is_err(), "{bad}");
            }
        }
        let cmd = b.finish(&["/app/game".into()]).unwrap();
        assert!(cmd.argv.join(" ").contains(&format!("--overlay-src {app}/files --overlay {app}/changes/files {app}/changes/work /app")), "{:?}", cmd.argv);
        assert!(cmd.mounts.iter().any(|m| m.starts_with("rw   /app <- ") && m.contains("/files")), "{:?}", cmd.mounts);
    }

    #[test]
    fn broad_allow_roots_are_dropped() {
        let g = guard();
        assert_eq!(g.allowed.len(), 2, "{:?}", g.allowed);
        assert!(g.check(Path::new("/run/user/1000/zts/instances/x.d/ctl.sock")).is_ok());
        assert!(g.check(Path::new("/run/user/1000/bus")).is_err());
    }

    /// The official Wine packages (WineHQ) and some Java ones are in `/opt`, with a link in `/usr/bin`.
    #[test]
    fn a_program_that_is_not_in_usr_brings_its_folder() {
        let root = std::env::temp_dir().join(format!("zts-opt-{}", zts_core::canary::random_token()));
        for dir in ["usr/bin", "opt/wine-stable/bin", "home/alice/wine/bin"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let root = std::fs::canonicalize(&root).unwrap();
        for file in ["usr/bin/cat", "opt/wine-stable/bin/wine", "opt/loose", "home/alice/wine/bin/wine"] {
            std::fs::write(root.join(file), "").unwrap();
        }
        std::os::unix::fs::symlink(root.join("opt/wine-stable/bin/wine"), root.join("usr/bin/wine")).unwrap();
        let of = |program: &str| folder_of(&root, &root.join(program));
        assert_eq!(of("usr/bin/cat"), Ok(None));
        assert_eq!(of("usr/bin/wine"), Ok(Some(root.join("opt/wine-stable"))));
        assert_eq!(of("usr/bin/no-such-program"), Ok(None), "bubblewrap says that itself");
        for not_seen in ["opt/loose", "home/alice/wine/bin/wine"] {
            let e = of(not_seen).unwrap_err();
            assert!(e.contains(not_seen) && e.contains("install"), "{e}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_kernels_waits_are_passed_on_where_it_has_them() {
        let argv = BwrapBuilder::new("/usr/bin/bwrap".into(), guard()).wine_waits().clone().finish(&["x".to_string()]).unwrap().argv;
        assert_eq!(argv.windows(3).any(|a| a == ["--dev-bind", NTSYNC, NTSYNC]), Path::new(NTSYNC).exists(), "{argv:?}");
    }

    #[test]
    fn a_controller_is_one_event_device_and_nothing_else() {
        let mut b = BwrapBuilder::new("/usr/bin/bwrap".into(), guard());
        for bad in ["/dev/input", "/dev/input/event", "/dev/input/event1x", "/dev/input/js0", "/dev/input/mice", "/dev/input/event1/../event2", "/dev/uinput", "/dev/hidraw0", "event1"] {
            assert!(b.controller(Path::new(bad)).is_err(), "{bad}");
        }
        let argv = b.controller(Path::new("/dev/input/event24")).unwrap().clone().finish(&["x".to_string()]).unwrap().argv;
        let at = argv.iter().position(|a| a == "--dev-bind").unwrap();
        assert_eq!(argv[at + 1..at + 3], ["/dev/input/event24", "/dev/input/event24"]);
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
        // What names this computer or its users stays outside.
        for kept in ["/etc/machine-id", "/etc/hostname", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/fstab", "/etc/resolv.conf"] {
            assert!(!cmd.argv.iter().any(|x| x == kept), "{kept}: {a}");
        }
        // Start scripts read it, and every distribution has it.
        assert!(cmd.argv.iter().any(|x| x == "/etc/os-release"), "{a}");
        assert!(a.ends_with("-- /app/game"));
        // `--` must come after every option so the command cannot be parsed as options.
        let dd = cmd.argv.iter().position(|x| x == "--").unwrap();
        assert_eq!(&cmd.argv[dd + 1..], ["/app/game"]);
    }
}
