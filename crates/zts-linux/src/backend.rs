//! `LinuxBackend`: plan, launch, supervise, freeze/thaw/kill.
//!
//! Launch sequence (fail-closed at every step):
//! 1. prepare the instance dir (synthetic passwd/group, control socket,
//!    audio FIFO), plant canaries, prepare persistence locations;
//! 2. create the `zts-<id>` cgroup; the child joins it in `pre_exec`
//!    (spawn fails if it cannot, so nothing ever runs outside it);
//! 3. start the inotify monitor *before* the sandbox starts;
//! 4. spawn bwrap (or gamescope → `zts __display-child` → bwrap);
//! 5. `zts-init` connects, installs seccomp, sends the listener; we verify
//!    the peer is in our cgroup, start the seccomp monitor, then say "go";
//! 6. supervise: policy decisions → verified freeze / kill → alert log;
//! 7. on exit: stop monitors, kill + remove the cgroup, remove state.

use std::collections::HashMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zts_core::alert::{AlertLog, NewAlert};
use zts_core::backend::{Diagnostic, LaunchOutcome, LaunchPlan, LaunchRequest, SandboxBackend};
use zts_core::canary::{random_token, CanaryCatalog, CanaryScope, SANDBOX_USER};
use zts_core::monitor::{spawn_monitor, BehaviorEvent, MonitorMessage};
use zts_core::needs;
use zts_core::policy::{announce, say_stderr, Action, PolicyEngine, Repeats, Tally};
use zts_core::profile::{validate_name, AppChanges, AppKind, AudioMode, DisplayMode, Profile};
use zts_core::programs::{windows_file, WindowsFile};
use zts_core::store::InstanceRecord;
use zts_core::tools::{self, ToolCheck, ToolRequirement};
use zts_core::{Result, ZtsError};

use crate::allowed;
use crate::audio::{self, AudioRelay, Player, StreamServer, FIFO_IN_SANDBOX};
use crate::bwrap::{bwrap_supports, BwrapBuilder, HostGuard, HOSTNAME};
use crate::cgroup::{self, Cgroup};
use crate::display::{self, DisplayChildSpec, Session};
use crate::fdpass::{self, MSG_ERROR, MSG_NOTIFY_FD, REPLY_ABORT, REPLY_GO};
use crate::gpu;
use crate::inotify::InotifyMonitor;
use crate::native;
use crate::layer::{self, Layer, MadeBy};
use crate::programs;
use crate::starter::{self, Start};
use crate::said::Said;
use crate::seccomp::{SeccompMonitor, BROWSER_ENGINE_FILES};
use crate::tty::{self, Terminal};

pub const INIT_IN_SANDBOX: &str = "/run/zts/init";
pub const CTL_IN_SANDBOX: &str = "/run/zts/ctl.sock";
pub const HOME_IN_SANDBOX: &str = "/home/zts";
pub const APP_IN_SANDBOX: &str = "/app";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const FREEZE_TIMEOUT: Duration = Duration::from_secs(3);
const KILL_TIMEOUT: Duration = Duration::from_secs(5);
/// How many times a kill is repeated before it counts as failed ([`Cgroup::kill_confirmed`]).
const KILL_ATTEMPTS: usize = 3;
/// A sandbox that ended before it checked in is started again this often, if it has an [`AppFolder::Layer`].
const LAYER_RETRIES: usize = 3;
const LAYER_PAUSE: Duration = Duration::from_millis(150);

/// Fault injection for the lab. Only settable with the `test-hooks` feature.
#[derive(Debug, Clone, Default)]
pub struct TestHooks {
    /// Let the sandbox run if seccomp user-notify cannot be installed
    /// (containment-only lab runs on kernels/hosts without it).
    pub allow_unmonitored: bool,
    /// Close the seccomp listener after this long (T7: monitor loss).
    pub drop_listener_after: Option<Duration>,
}

pub struct LinuxBackend {
    init_path: PathBuf,
    self_exe: Option<PathBuf>,
    tools: ToolCheck,
    hooks: TestHooks,
}

/// `<app>-<8 hex>`; always a valid name.
pub fn new_instance_id(app: &str) -> String {
    let app: String = app.chars().take(40).collect();
    format!("{app}-{}", &random_token()[..8])
}

struct Built {
    plan: LaunchPlan,
    display_spec: Option<(PathBuf, DisplayChildSpec)>,
    inst_dir: PathBuf,
    ctl_path: PathBuf,
    fifo_path: PathBuf,
    cgroup_parent: PathBuf,
    tool_paths: HashMap<&'static str, PathBuf>,
    target_exec: String,
    host_env: Vec<(String, String)>,
    /// The app's own folder is an [`AppFolder::Layer`].
    layered: bool,
    /// The program that is started, outside the sandbox.
    program: PathBuf,
    /// What the user should know about this run: said when it starts.
    hints: Vec<String>,
    /// What shows the app's window, and what else can in case it cannot: each one's name and command.
    screens: Vec<(String, Vec<String>)>,
    /// What plays the sound.
    player: Option<Player>,
}

impl LinuxBackend {
    /// `init_path`: the `zts-init` binary; `self_exe`: the `zts` binary
    /// (needed only for gamescope's display child).
    pub fn new(init_path: PathBuf, self_exe: Option<PathBuf>) -> Self {
        LinuxBackend { init_path, self_exe, tools: ToolCheck::from_env(), hooks: TestHooks::default() }
    }

    #[cfg(feature = "test-hooks")]
    pub fn with_hooks(mut self, hooks: TestHooks) -> Self {
        zts_core::say_err!("zts: WARNING: test hooks active ({hooks:?}) — lab use only");
        self.hooks = hooks;
        self
    }

    /// `$ZTS_INIT`, else `zts-init` next to the running executable.
    pub fn locate_init() -> Result<PathBuf> {
        if let Some(p) = std::env::var_os("ZTS_INIT") {
            let p = PathBuf::from(p);
            if p.is_absolute() && p.is_file() {
                return Ok(p);
            }
            return Err(ZtsError::NotFound(format!("ZTS_INIT={} is not an absolute path to a file", p.display())));
        }
        let exe = std::env::current_exe().map_err(|e| ZtsError::io("current_exe", e))?;
        let cand = exe.parent().map(|d| d.join("zts-init"));
        match cand {
            Some(p) if p.is_file() => Ok(p),
            _ => Err(ZtsError::NotFound("zts-init (expected next to the zts binary, or set ZTS_INIT)".into())),
        }
    }

    fn build(&self, req: &LaunchRequest<'_>) -> Result<Built> {
        let profile = req.profile;
        let store = req.store;
        let id = req.instance_id.as_str();
        validate_name(id).map_err(|e| ZtsError::Usage(format!("instance id: {e}")))?;
        let name = profile.app.name.as_str();

        let statuses = self.tools.require(&self.required_tools(profile))?;
        let tool_paths: HashMap<&'static str, PathBuf> =
            statuses.into_iter().filter_map(|s| s.path.map(|p| (s.req.binary, p))).collect();
        let bwrap = tool_paths["bwrap"].clone();

        let app_dir = store.app_dir(name)?;
        let files = store.files_dir(name)?;
        let home = store.home_dir(name)?;
        let mods = store.mods_dir(name)?;
        let inst_dir = store.instances_dir().join(format!("{id}.d"));
        let ctl_path = inst_dir.join("ctl.sock");
        let fifo_path = inst_dir.join("audio.fifo");
        let cgroup_parent = cgroup::own_cgroup_dir().map_err(|e| ZtsError::Unsupported(format!("cgroup v2: {e}")))?;
        let control = cgroup_parent.join(format!("{}{id}", cgroup::NAME_PREFIX));

        let sound_sock = inst_dir.join("audio.sock");
        let sound_plugins = audio::find_plugins(&self.init_path);
        let mut exposed = vec![app_dir.clone(), inst_dir.clone(), self.init_path.clone()];
        exposed.extend(sound_plugins.iter().flat_map(|(a, b)| std::iter::once(a).chain(b)).cloned());

        let guard = HostGuard::from_env(exposed);
        let mut b = BwrapBuilder::new(bwrap.clone(), guard);
        b.isolation(bwrap_supports(&bwrap, "--disable-userns"));
        b.system_base()?;
        for (name, _) in own_etc(0, 0) {
            b.ro_bind(&inst_dir.join(name), &format!("/etc/{name}"))?;
        }
        b.proc("/proc").dev("/dev").tmpfs("/run").tmpfs("/tmp");
        // Where every system has it: some programs do not ask `XDG_RUNTIME_DIR` (and Ubuntu's Wine 9 crashes without it).
        let session = format!("/run/user/{}", crate::sys::getuid());
        b.dir("/run/zts").dir("/run/user").perms_dir("0700", &session);
        b.ro_bind(&self.init_path, INIT_IN_SANDBOX)?;
        no_web_pages(&mut b, &self.init_path, Path::new("/usr/bin/xdg-open"))?;
        b.bind(&ctl_path, CTL_IN_SANDBOX)?;
        b.bind(&home, HOME_IN_SANDBOX)?;
        let changes = store.changes_dir(name)?;
        let mut notes = Vec::new();
        let mut hints = Vec::new();
        let layer = Layer { lower: files.clone(), upper: changes.join(CHANGED_FILES), work: changes.join("work") };
        let app_folder = app_folder(profile, || layer::who_can(&bwrap, self.self_exe.as_deref(), &layer, &changes));
        match &app_folder {
            AppFolder::Layer(by) => layer.add_to(&mut b, by, &inst_dir.join(LAYER_AT))?,
            AppFolder::Writable => {
                b.bind(&files, APP_IN_SANDBOX)?;
            }
            AppFolder::ReadOnly(why) => {
                hints.extend(why.clone());
                b.ro_bind(&files, APP_IN_SANDBOX)?;
            }
        };
        if !profile.mods.is_empty() {
            b.ro_bind(&mods, "/mods")?;
        }
        if profile.audio.mode == AudioMode::OutputOnly {
            b.bind(&fifo_path, FIFO_IN_SANDBOX)?;
            if let Some((p64, p32)) = &sound_plugins {
                b.bind(&sound_sock, audio::SOCKET_IN_SANDBOX)?;
                let (lib64, lib32) = audio::lib_names(Path::new("/"));
                let at = |lib: &str| format!("{}/{lib}/zts.so", audio::PLUGIN_DIR_IN_SANDBOX);
                b.ro_bind(p64, &at(lib64))?;
                match p32 {
                    Some(p) => {
                        b.ro_bind(p, &at(lib32))?;
                    }
                    // A 32-bit program finds ALSA's own `plug` there, which goes to the FIFO.
                    None => {
                        b.symlink(&format!("/usr/{lib32}/libasound.so.2"), &at(lib32));
                    }
                }
            }
        }
        let gpu = gpu::resolve(&profile.gpu)?;
        for d in &gpu.devices {
            b.dev_bind(d)?;
        }
        for s in &gpu.sys_ro {
            let dst = s.to_string_lossy().into_owned();
            b.ro_bind_if_exists(s, &dst)?;
        }

        b.setenv("HOME", HOME_IN_SANDBOX)
            .setenv("USER", SANDBOX_USER)
            .setenv("LOGNAME", SANDBOX_USER)
            .setenv("SHELL", "/bin/sh")
            // (Debian has `ldconfig`, which start scripts ask for libraries, in the second one.)
            .setenv("PATH", "/usr/bin:/usr/sbin")
            .setenv("LANG", "C.UTF-8")
            .setenv("TMPDIR", &if profile.app.kind == AppKind::Linux { format!("{HOME_IN_SANDBOX}/{TEMP_IN_HOME}") } else { "/tmp".into() })
            .setenv("XDG_RUNTIME_DIR", &session)
            .setenv("ZTS_SANDBOX", "1")
            .setenv("ZTS_INSTANCE", id);
        for (k, v) in &gpu.env {
            b.setenv(k, v);
        }
        if profile.app.kind == AppKind::Linux {
            // An AppImage mounts itself with FUSE, which the sandbox does not have: this has it unpack into its
            // temporary folder instead.
            b.setenv("APPIMAGE_EXTRACT_AND_RUN", "1");
            // For an Electron program that is started by a script of its own (see `linux_args`).
            b.setenv("ELECTRON_DISABLE_SANDBOX", "1");
        }
        if profile.app.kind == AppKind::Windows {
            b.setenv("WINEPREFIX", &format!("{HOME_IN_SANDBOX}/.wine"))
                .setenv("WINEDEBUG", WINE_SAYS)
                .setenv("WINEDLLOVERRIDES", WINE_WITHOUT);
        }
        if profile.audio.mode == AudioMode::OutputOnly {
            b.setenv("ZTS_AUDIO_FIFO", FIFO_IN_SANDBOX);
        }
        if let Some(kind) = terminal_kind(std::env::var("TERM").ok()).filter(|_| io::stdout().is_terminal()) {
            b.setenv("TERM", &kind);
        }
        for (k, v) in &profile.sandbox.env {
            b.setenv(k, v);
        }

        let started = started_file(profile, &files, &home, &changes.join(CHANGED_FILES))?;
        b.chdir(&started.folder);
        let program = started.on_host.join(started.path.rsplit('/').next().unwrap_or_default());
        let (target, target_exec) = match profile.app.kind {
            AppKind::Linux => {
                let mut t = match starter::start_here(&program).map_err(ZtsError::Unsupported)? {
                    Start::Itself => Vec::new(),
                    Start::With(words) => words,
                };
                t.push(started.path.clone());
                t.extend(linux_args(&started.on_host, &started.args));
                let first = t[0].clone();
                if t.len() > 1 && first.starts_with('/') && first != started.path {
                    b.program(Path::new(&first))?;
                }
                (t, first)
            }
            AppKind::Windows => {
                b.program(&tool_paths["wine"])?.program(&tool_paths["wineserver"])?;
                let wine = tool_paths["wine"].display().to_string();
                let mut t = vec![wine.clone()];
                t.extend(wine_starts(&started.path));
                t.extend(started.args.iter().cloned());
                (t, wine)
            }
        };
        let mut command = vec![INIT_IN_SANDBOX.to_string(), "--ctl".into(), CTL_IN_SANDBOX.into()];
        if profile.app.kind == AppKind::Windows {
            command.extend(["--wineserver".into(), tool_paths["wineserver"].display().to_string()]);
        }
        command.push("--".into());
        command.extend(target);
        let cmd = b.finish(&command)?;

        let mut host_env = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
        notes.extend([
            "network: private namespace with loopback only (offline)".to_string(),
            "host home, /run/user (Wayland, PipeWire, D-Bus) and credentials are not mounted".to_string(),
            "fail-closed: seccomp user-notify on socket/connect/execve/execveat/io_uring; monitor loss → policy.on_monitor_loss".to_string(),
        ]);
        notes.extend(gpu.notes.iter().cloned());
        let mut display_spec = None;
        let mut all_screens = Vec::new();
        let argv = match profile.display.mode {
            DisplayMode::None => {
                notes.push("display: none (no X11/Wayland socket in the sandbox)".into());
                cmd.argv.clone()
            }
            DisplayMode::Native => {
                return Err(ZtsError::Unsupported(
                    "display mode \"native\" is Windows-only; use \"gamescope\" or \"none\" on Linux".into(),
                ))
            }
            DisplayMode::Gamescope => {
                let self_exe = self.self_exe.clone().ok_or_else(|| {
                    ZtsError::Unsupported("display mode gamescope needs the zts binary path for its display child".into())
                })?;
                let opts_len = cmd.argv.len() - command.len() - 1;
                let spec = DisplayChildSpec { bwrap_options: cmd.argv[..opts_len].to_vec(), command: command.clone() };
                let spec_path = inst_dir.join("display.json");
                for k in ["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DISPLAY", "XAUTHORITY"] {
                    if let Ok(v) = std::env::var(k) {
                        host_env.push((k.into(), v));
                    }
                }
                host_env.push((display::XWAYLAND_VARIABLE.into(), self_exe.display().to_string()));
                let screens = display::screens(|name| self.tools.find(name), Session::from_env());
                all_screens = screens.iter().map(|s| (s.name().to_string(), s.argv(&profile.display, &self_exe, &spec_path))).collect::<Vec<_>>();
                let Some((first, argv)) = all_screens.first() else {
                    return Err(ZtsError::Unsupported("nothing here can show the app's window".into()));
                };
                if first == "Xephyr" {
                    hints.push(display::XEPHYR_IS_SLOW.into());
                }
                notes.push(format!("display: nested {first}; only its own X11 socket is bound into the sandbox"));
                display_spec = Some((spec_path, spec));
                argv.clone()
            }
        };
        let mut player = None;
        if profile.audio.mode == AudioMode::OutputOnly {
            player = Player::of_this_computer(|name| self.tools.find(name));
            match &player {
                Some(p) => notes.push(format!(
                    "audio: output-only FIFO {} → host {} ({} Hz, {} ch); no capture device",
                    FIFO_IN_SANDBOX, p.name(), profile.audio.rate, profile.audio.channels
                )),
                None => hints.push(format!("no sound: zts plays it with pw-cat, which is not installed ({})", tools::PW_CAT.install_hint())),
            }
        }
        if profile.sandbox.memory_max.is_some() || profile.sandbox.pids_max.is_some() {
            notes.push("limits: memory.max / pids.max applied if the cgroup delegates those controllers".into());
        }

        let cat = CanaryCatalog::standard();
        let n_can = cat.canaries.iter().filter(|c| c.scope == CanaryScope::Home || profile.app.kind == AppKind::Windows).count();
        let monitors = vec![
            "seccomp user-notify: socket, connect, execve, execveat, io_uring_setup (io_uring always denied)".to_string(),
            format!("inotify: {n_can} canaries + persistence locations (autostart, systemd --user, shell rc, Wine Startup/Run keys)"),
        ];

        notes.extend(hints.iter().cloned());
        Ok(Built {
            plan: LaunchPlan {
                backend: self.name().into(),
                instance_id: id.into(),
                argv,
                sandbox_env: cmd.env.clone(),
                mounts: cmd.mounts.clone(),
                control: control.display().to_string(),
                monitors,
                notes,
            },
            display_spec,
            inst_dir,
            ctl_path,
            fifo_path,
            cgroup_parent,
            tool_paths,
            target_exec,
            host_env,
            layered: matches!(app_folder, AppFolder::Layer(_)),
            program,
            hints,
            screens: all_screens,
            player,
        })
    }

    fn prepare_instance(&self, req: &LaunchRequest<'_>, built: &Built) -> Result<()> {
        let p = req.profile;
        let mut db = fs::DirBuilder::new();
        db.recursive(true);
        std::os::unix::fs::DirBuilderExt::mode(&mut db, 0o700);
        db.create(built.inst_dir.join(LAYER_AT)).map_err(|e| ZtsError::io("creating instance dir", e))?;
        let (uid, gid) = (crate::sys::getuid(), crate::sys::getgid());
        for (name, holds) in own_etc(uid, gid) {
            fs::write(built.inst_dir.join(name), holds).map_err(|e| ZtsError::io(format!("writing the sandbox's /etc/{name}"), e))?;
        }
        let home = req.store.home_dir(&p.app.name)?;
        db.create(&home).map_err(|e| ZtsError::io("creating sandbox home", e))?;
        if p.app.kind == AppKind::Linux {
            fresh_temp(&home).map_err(|e| ZtsError::io("emptying the app's temporary folder", e))?;
        }
        if p.audio.mode == AudioMode::OutputOnly {
            audio::create_fifo(&built.fifo_path).map_err(|e| ZtsError::io("creating audio FIFO", e))?;
            let sound = if audio::find_plugins(&self.init_path).is_some() { audio::asoundrc_with_plugin } else { audio::asoundrc }(p.audio.rate, p.audio.channels);
            // The home is the title's to write: a link it left at `.asoundrc` is replaced itself, never written through.
            zts_core::canary::replace_managed_file(&home, Path::new(".asoundrc"), sound.as_bytes())
                .map_err(|e| ZtsError::io("writing .asoundrc", e))?;
        }
        if let Some((path, spec)) = &built.display_spec {
            fs::write(path, serde_json::to_string(spec).expect("serializes")).map_err(|e| ZtsError::io("writing display spec", e))?;
        }
        Ok(())
    }

    /// Accept zts-init's connection, check it, and obtain the seccomp listener.
    fn handshake(&self, listener: &UnixListener, child: &mut Child, cg: &Cgroup) -> Result<(UnixStream, Option<OwnedFd>)> {
        let start = Instant::now();
        let sock = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Some(st) = child.try_wait().map_err(|e| ZtsError::io("waiting for sandbox", e))? {
                        return Err(ZtsError::Sandbox(format!("the sandbox ended before the app could start ({st})")));
                    }
                    if start.elapsed() > HANDSHAKE_TIMEOUT {
                        return Err(ZtsError::Sandbox("zts-init did not check in within 60 s".into()));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(ZtsError::io("accepting control connection", e)),
            }
        };
        sock.set_nonblocking(false).map_err(|e| ZtsError::io("control socket", e))?;
        sock.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| ZtsError::io("control socket", e))?;

        // Only a process inside *this* sandbox's cgroup, running as us, may check in.
        let peer = fdpass::peer_cred(&sock).map_err(|e| ZtsError::io("SO_PEERCRED", e))?;
        let peer_cg = fs::read_to_string(format!("/proc/{}/cgroup", peer.pid))
            .ok()
            .and_then(|s| cgroup::parse_proc_cgroup(&s))
            .map(|rel| Path::new(cgroup::CGROUP_ROOT).join(rel.trim_start_matches('/')));
        if peer.uid != crate::sys::getuid() || peer_cg.as_deref() != Some(cg.path()) {
            let _ = (&sock).write_all(&[REPLY_ABORT]);
            return Err(ZtsError::Sandbox(format!("control connection from unexpected peer {peer:?} in {peer_cg:?}")));
        }

        let mut buf = [0u8; 8];
        let (n, fd) = fdpass::recv_with_fd(&sock, &mut buf).map_err(|e| ZtsError::io("receiving seccomp listener", e))?;
        match (n, buf[0], fd) {
            (1.., MSG_NOTIFY_FD, Some(fd)) => Ok((sock, Some(fd))),
            (5.., MSG_ERROR, _) => {
                let errno = i32::from_ne_bytes(buf[1..5].try_into().unwrap());
                let why = io::Error::from_raw_os_error(errno);
                if self.hooks.allow_unmonitored {
                    zts_core::say_err!("zts: WARNING: seccomp user-notify unavailable ({why}); running UNMONITORED (test hook)");
                    Ok((sock, None))
                } else {
                    let _ = (&sock).write_all(&[REPLY_ABORT]);
                    Err(ZtsError::Unsupported(format!(
                        "seccomp user-notify could not be installed in the sandbox ({why}); refusing to run unmonitored"
                    )))
                }
            }
            _ => {
                let _ = (&sock).write_all(&[REPLY_ABORT]);
                Err(ZtsError::Sandbox("malformed handshake from zts-init".into()))
            }
        }
    }
}

/// A sandbox that could not be made says why on stderr (`bwrap: Can't …`), and only there.
fn with_last_words(error: ZtsError, said: &str) -> ZtsError {
    let ZtsError::Sandbox(what) = error else { return error };
    let last = |marked: &str| said.lines().rev().map(str::trim).find(|l| !l.is_empty() && l.contains(marked) && !l.contains("[Info]"));
    match last("bwrap: ").or_else(|| last("[Error]")).or_else(|| last("")) {
        Some(line) => ZtsError::Sandbox(format!("{what}; {}", line.chars().filter(|c| !c.is_control()).take(300).collect::<String>())),
        None => ZtsError::Sandbox(what),
    }
}

/// What a run starts, as the sandbox sees it.
#[derive(Debug, PartialEq, Eq)]
struct Started {
    path: String,
    /// Its own folder: where games look for their data.
    folder: String,
    args: Vec<String>,
    /// That folder outside the sandbox.
    on_host: PathBuf,
}

/// A program that cannot start says there which .dll it did not find, or that it needs Mono; everything else is quiet.
const WINE_SAYS: &str = "-all,err+module,err+mscoree";

/// What Wine does without: menu and desktop integration, Pulse (ALSA instead), and `appwiz.cpl`, which offers to download
/// Mono and Gecko. `mscoree` itself must stay: Wine loads no .NET library without it, not even for a game that brings
/// its own .NET (most games made with MonoGame, FNA or Godot's C#).
const WINE_WITHOUT: &str = "winemenubuilder.exe=d;appwiz.cpl=;winepulse.drv=d";

/// The files in `/etc` that are the sandbox's own. Without `hosts`, a game that talks to a server of its own finds neither
/// `localhost` nor the computer's name, and Java programs stop there.
fn own_etc(uid: u32, gid: u32) -> [(&'static str, String); 4] {
    [
        ("passwd", format!("{SANDBOX_USER}:x:{uid}:{gid}:zts sandbox:{HOME_IN_SANDBOX}:/bin/sh\n")),
        ("group", format!("{SANDBOX_USER}:x:{gid}:\n")),
        ("hosts", format!("127.0.0.1 localhost {HOSTNAME}\n::1 localhost {HOSTNAME}\n")),
        ("nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n".into()),
    ]
}

/// How the sandbox sees the app's own folder.
#[derive(Debug, PartialEq, Eq)]
enum AppFolder {
    /// The app changes it in a layer of its own that is kept; the imported files stay as they are.
    Layer(MadeBy),
    /// Read-only. The note is for the user if the layer was wanted.
    ReadOnly(Option<String>),
    /// The imported files themselves are writable.
    Writable,
}

/// The app's own new and changed files, below [`zts_core::store::Store::changes_dir`].
const CHANGED_FILES: &str = "files";
/// Where zts mounts the layer itself, in the folder of the run (see [`crate::layer`]).
const LAYER_AT: &str = "app";

/// `layer`: whether this computer can make the layer.
fn app_folder(profile: &Profile, layer: impl FnOnce() -> std::result::Result<MadeBy, String>) -> AppFolder {
    match (profile.sandbox.app_writable, profile.sandbox.app_changes) {
        (true, _) => AppFolder::Writable,
        (false, AppChanges::Refuse) => AppFolder::ReadOnly(None),
        (false, AppChanges::Keep) => match layer() {
            Ok(by) => AppFolder::Layer(by),
            Err(e) => AppFolder::ReadOnly(Some(format!("the app cannot save into its own folder on this computer (it can in its home): {e}"))),
        },
    }
}

/// A native program's temporary folder, below its home: on the disk, because `/tmp` in the sandbox is memory and a big
/// game unpacks gigabytes. (Wine keeps its own on drive C.)
const TEMP_IN_HOME: &str = ".zts-tmp";

/// Empty that folder before a launch. The title can write its home, so a link in its place is removed itself.
fn fresh_temp(home: &Path) -> std::io::Result<()> {
    let dir = home.join(TEMP_IN_HOME);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&dir)?,
        Ok(_) => fs::remove_file(&dir)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(&dir)
}

/// What opens web pages for programs (Wine included) is `zts-init` in the sandbox, which only says that nothing was
/// opened: the user's browser has no network there, and it would read the decoys in its own place and end the title.
fn no_web_pages(b: &mut BwrapBuilder, init: &Path, opener: &Path) -> Result<()> {
    // Bound over the real file: a link cannot be a mount point, and nothing can be created below the read-only /usr.
    match fs::canonicalize(opener) {
        Ok(real) if real.starts_with("/usr") && real.is_file() => b.ro_bind(init, &real.to_string_lossy()).map(|_| ()),
        _ => Ok(()),
    }
}

/// The added file (in `files`), or the program the user chose from what the title's installer put in its `home` or into its
/// own folder (`changed`); that one is checked again here, at every launch.
/// The added file's arguments are its own; the chosen program gets none.
fn started_file(profile: &Profile, files: &Path, home: &Path, changed: &Path) -> Result<Started> {
    let (path, args, file) = match &profile.app.program {
        Some(program) => {
            let placed = match profile.app.kind {
                AppKind::Windows => programs::place(home, changed, program),
                AppKind::Linux => native::place(home, changed, program).map(|_| program.clone()),
            };
            let path = placed.map_err(|e| {
                ZtsError::NotFound(format!("{e}; choose another program with `zts programs {}`, or run its installer again", profile.app.name))
            })?;
            let file = match (path.strip_prefix(HOME_IN_SANDBOX), path.strip_prefix(APP_IN_SANDBOX)) {
                (Some(rest), _) => home.join(rest.trim_start_matches('/')),
                (_, rest) => changed.join(rest.unwrap_or_default().trim_start_matches('/')),
            };
            (path, Vec::new(), file)
        }
        None => (format!("{APP_IN_SANDBOX}/{}", profile.app.executable), profile.app.args.clone(), files.join(&profile.app.executable)),
    };
    let folder = Path::new(&path).parent().map(|p| p.display().to_string()).unwrap_or_else(|| APP_IN_SANDBOX.into());
    Ok(Started { path, folder, args, on_host: file.parent().map(Path::to_path_buf).unwrap_or(file) })
}

/// What a native program needs to hear to start in the sandbox at all; `folder` is its own one, outside the sandbox.
fn linux_args(folder: &Path, given: &[String]) -> Vec<String> {
    let mut args = given.to_vec();
    let chromium = BROWSER_ENGINE_FILES.iter().any(|file| folder.join(file).is_file());
    if chromium && !args.iter().any(|a| a == "--no-sandbox") {
        args.push("--no-sandbox".into());
    }
    args
}

/// What an app cannot be started without, of all it can use: one of several programs shows its window (`shown`: there is
/// one), and without a player it has no sound.
fn needed(mut all: Vec<ToolRequirement>, session: Session, shown: bool) -> Vec<ToolRequirement> {
    all.retain(|t| *t != tools::PW_CAT && !(shown && *t == tools::GAMESCOPE));
    all.iter_mut().filter(|t| **t == tools::GAMESCOPE).for_each(|t| *t = display::to_install(session));
    all
}

/// What Wine is given to start the file at `path` in the sandbox: a program itself, or what opens it.
fn wine_starts(path: &str) -> Vec<String> {
    let opener: &[&str] = match windows_file(path) {
        Some(WindowsFile::Installer) => &["msiexec", "/i"],
        Some(WindowsFile::Script) => &["cmd", "/c"],
        Some(WindowsFile::Program) | None => return vec![path.into()],
    };
    // Both would take `/app` for one of their options.
    opener.iter().map(|word| word.to_string()).chain([format!("Z:{}", path.replace('/', "\\"))]).collect()
}

/// What a title says: on its own terminal, or in the file for its errors.
#[derive(Default)]
struct Heard {
    terminal: Option<Terminal>,
    file: Option<Said>,
}

impl Heard {
    /// The end of it, once the sandbox has ended.
    fn end(self) -> String {
        self.terminal.map(Terminal::end).unwrap_or_default() + &self.file.map(Said::end).unwrap_or_default()
    }
}

/// A terminal for the title, connected with the one zts was started from. A run in the background is not typed for.
fn title_terminal() -> io::Result<(fs::File, Terminal)> {
    let copy = |fd: std::os::fd::BorrowedFd<'_>| fd.try_clone_to_owned().map(fs::File::from);
    let stdin = io::stdin();
    let typed = if stdin.is_terminal() && tty::in_foreground(stdin.as_raw_fd()) { Some(copy(stdin.as_fd())?) } else { None };
    Terminal::open(typed, copy(io::stdout().as_fd())?, move || tty::in_foreground(libc::STDIN_FILENO))
}

/// The kind of terminal the title's own one is: the user's (`xterm-256color`), if that is a plain name.
fn terminal_kind(term: Option<String>) -> Option<String> {
    term.filter(|t| !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b)))
}

/// Removes everything a launch created, even on early errors.
struct Cleanup<'a> {
    cg: Option<Cgroup>,
    inst_dir: PathBuf,
    store: &'a zts_core::store::Store,
    id: String,
    /// How long each kill attempt waits for `populated 0` ([`KILL_TIMEOUT`] outside tests).
    kill_wait: Duration,
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if let Some(cg) = &self.cg {
            // Kill first, thaw only an empty cgroup. A kill the kernel never confirmed keeps the cgroup, the
            // instance record and its folder, so `zts kill` can find and end what may still be running.
            if let Err(e) = cg.kill_confirmed(KILL_ATTEMPTS, self.kill_wait) {
                zts_core::say_err!(
                    "zts: WARNING: cleanup kill of {} was not confirmed: {e}; instance {} is kept, end it with `zts kill {}`",
                    cg.path().display(),
                    self.id,
                    self.id
                );
                return;
            }
            let _ = cg.thaw(Duration::from_millis(200));
            let _ = cg.remove();
        }
        self.store.remove_instance(&self.id);
        let _ = fs::remove_dir_all(&self.inst_dir);
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// Events that are pure noise at `log` level (Wine talks to wineserver over
/// Unix sockets constantly); counted, not written to the alert log.
fn is_noise(rule: &str) -> bool {
    matches!(rule, "socket.unix" | "connect.local")
}

impl SandboxBackend for LinuxBackend {
    fn name(&self) -> &'static str {
        "linux"
    }

    fn required_tools(&self, profile: &Profile) -> Vec<ToolRequirement> {
        let session = Session::from_env();
        let shown = !display::screens(|name| self.tools.find(name), session).is_empty();
        needed(tools::requirements_for(profile), session, shown)
    }

    fn plan(&self, req: &LaunchRequest<'_>) -> Result<LaunchPlan> {
        Ok(self.build(req)?.plan)
    }

    fn run(&self, req: &LaunchRequest<'_>, plan: LaunchPlan, alerts: &AlertLog) -> Result<LaunchOutcome> {
        // The title's use lock: no remove or add of this name while the sandbox runs (the CLI already holds it from
        // before the profile was read; shared, so taking it again here is fine and covers other callers).
        let _use = req.store.lock_use(&req.profile.app.name)?;
        // One run per title: runs share the title's home (canaries, persistence baselines, the Wine prefix), and a
        // second one would re-plant and re-baseline under the first. Held until the run has cleaned up.
        let _title = req.store.lock_title(&req.profile.app.name)?;
        // A store of an older zts holds files without the write right; all of them, so one says it.
        let entry = req.store.files_dir(&req.profile.app.name)?.join(&req.profile.app.executable);
        if fs::metadata(&entry).is_ok_and(|m| m.permissions().readonly()) {
            req.store.unlock_files(&req.profile.app.name)?;
        }
        let built = self.build(req)?;
        if built.plan.argv != plan.argv {
            return Err(ZtsError::Sandbox("launch plan changed between planning and launch".into()));
        }
        let profile = req.profile;
        let id = req.instance_id.clone();
        let app = profile.app.name.clone();
        for hint in &built.hints {
            zts_core::say_err!("zts: note: {hint}");
        }
        // An end of zts is the end of the app, and of all that this run keeps outside the store.
        let asked = crate::sys::EndRequests::catch().map_err(|e| ZtsError::io("handling signals", e))?;
        let mut cleanup = Cleanup { cg: None, inst_dir: built.inst_dir.clone(), store: req.store, id: id.clone(), kill_wait: KILL_TIMEOUT };

        self.prepare_instance(req, &built)?;
        let home = req.store.home_dir(&app)?;
        let cat = CanaryCatalog::standard();
        let canaries = cat.plant(&home, profile.app.kind, &random_token()).map_err(|e| ZtsError::io("planting canaries", e))?;
        let persistence = cat.prepare_persistence(&home, profile.app.kind).map_err(|e| ZtsError::io("preparing persistence watch", e))?;

        let listener = UnixListener::bind(&built.ctl_path).map_err(|e| ZtsError::io("binding control socket", e))?;
        let _ = fs::set_permissions(&built.ctl_path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true).map_err(|e| ZtsError::io("control socket", e))?;

        let cg = Cgroup::create(&built.cgroup_parent, &id).map_err(|e| {
            ZtsError::Unsupported(format!(
                "cannot create cgroup under {} ({e}); freeze/kill need a delegated cgroup v2 subtree — try `systemd-run --user --scope -p Delegate=yes zts run …`",
                built.cgroup_parent.display()
            ))
        })?;
        cleanup.cg = Some(cg.clone());
        for w in cg.apply_limits(profile.memory_max_bytes(), profile.sandbox.pids_max) {
            zts_core::say_err!("zts: note: {w}");
        }

        let (tx, rx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        let mut ino = InotifyMonitor::new().map_err(|e| ZtsError::io("inotify", e))?;
        ino.watch_canaries(&canaries).map_err(|e| ZtsError::io("watching canaries", e))?;
        ino.watch_persistence(&home, &persistence).map_err(|e| ZtsError::io("watching persistence locations", e))?;
        handles.push(spawn_monitor(Box::new(ino), tx.clone(), stop.clone()).map_err(|e| ZtsError::io("spawning monitor", e))?);

        let streams = if profile.audio.mode == AudioMode::OutputOnly && audio::find_plugins(&self.init_path).is_some() {
            Some(StreamServer::start(built.player.as_ref(), &built.inst_dir.join("audio.sock")).map_err(|e| ZtsError::io("starting the sound server for the sandbox", e))?)
        } else {
            None
        };
        let relay = if profile.audio.mode == AudioMode::OutputOnly {
            Some(
                AudioRelay::start(built.player.as_ref(), &built.fifo_path, profile.audio.rate, profile.audio.channels)
                    .map_err(|e| ZtsError::io("starting the sound relay", e))?,
            )
        } else {
            None
        };

        let procs = cg.procs_file().map_err(|e| ZtsError::io("opening cgroup.procs", e))?;
        let procs_fd = procs.as_raw_fd();
        // The user's terminal stays with zts: the title gets one of its own, or a file for its errors.
        let own_terminal = io::stdout().is_terminal();
        let start = |argv: &[String]| -> Result<(Child, Heard)> {
            if let Some((spec, _)) = &built.display_spec {
                display::forget_exit_code(spec);
            }
            let mut cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..]).env_clear().envs(built.host_env.iter().cloned()).stdin(Stdio::null());
            // SAFETY: only write(2) between fork and exec. A failure aborts the
            // spawn, so the sandbox can never start outside its cgroup.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::write(procs_fd, b"0".as_ptr().cast(), 1) == 1 {
                        Ok(())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                });
            }
            let mut said = Heard::default();
            if own_terminal {
                let (theirs, terminal) = title_terminal().map_err(|e| ZtsError::io("making a terminal for the title", e))?;
                if terminal.is_typed() {
                    cmd.stdin(theirs.try_clone().map_err(|e| ZtsError::io("handing out the title's terminal", e))?);
                }
                if io::stderr().is_terminal() {
                    cmd.stderr(theirs.try_clone().map_err(|e| ZtsError::io("handing out the title's terminal", e))?);
                }
                cmd.stdout(theirs);
                said.terminal = Some(terminal);
            }
            if !(own_terminal && io::stderr().is_terminal()) {
                let (file, following) = Said::follow(&built.inst_dir.join("said"), io::stderr()).map_err(|e| ZtsError::io("following what the sandbox says", e))?;
                cmd.stderr(file);
                said.file = Some(following);
            }
            Ok((cmd.spawn().map_err(|e| ZtsError::io(format!("spawning {}", argv[0]), e))?, said))
        };
        let mut argv = &plan.argv;
        let mut screens = built.screens.iter().peekable();
        let mut layer_tries = 0;
        let (mut child, mut said) = start(argv)?;
        let handshake = loop {
            let handshake = self.handshake(&listener, &mut child, &cg);
            if handshake.is_ok() || !matches!(child.try_wait(), Ok(Some(_))) {
                break handshake;
            }
            // What shows the window ended before it had anything started in it (gamescope needs Vulkan, for example).
            let no_window = built.display_spec.as_ref().is_some_and(|(spec, _)| display::app_exit_code(spec).is_none());
            let (failed, other) = if no_window { (screens.next(), screens.peek()) } else { (None, None) };
            if let (Some((failed, _)), Some((name, other))) = (failed, other) {
                // (The user's terminal is put back before it is connected again.)
                drop(std::mem::take(&mut said));
                zts_core::say_err!("zts: note: {failed} could not open the app's window; trying {name}");
                argv = other;
            } else if !no_window && built.layered && layer_tries < LAYER_RETRIES {
                // The kernel may still be taking down the layer of this app's last run, and refuses a second one until then.
                drop(std::mem::take(&mut said));
                layer_tries += 1;
                std::thread::sleep(LAYER_PAUSE);
            } else {
                break handshake;
            }
            (child, said) = start(argv)?;
        };
        drop(procs);
        drop(listener);
        let _ = fs::remove_file(&built.ctl_path);
        let (ctl, listener_fd) = match handshake {
            Ok(x) => x,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                stop.store(true, Ordering::SeqCst);
                // A computer that lets no sandbox be made says so better than bubblewrap does.
                return Err(match allowed::sandbox(&built.tool_paths["bwrap"], self.self_exe.as_deref()) {
                    Ok(()) => with_last_words(e, &said.end()),
                    Err(why) => ZtsError::Unsupported(why),
                });
            }
        };

        let mut policy = PolicyEngine::for_run(profile);
        policy.allow_exec(built.target_exec.clone());
        if let Some(fd) = listener_fd {
            #[allow(unused_mut)]
            let mut mon = SeccompMonitor::new(fd, policy.clone());
            #[cfg(feature = "test-hooks")]
            {
                mon = mon.with_fault_after(self.hooks.drop_listener_after);
            }
            handles.push(spawn_monitor(Box::new(mon), tx.clone(), stop.clone()).map_err(|e| ZtsError::io("spawning monitor", e))?);
        }
        drop(tx);
        (&ctl).write_all(&[REPLY_GO]).map_err(|e| ZtsError::io("releasing zts-init", e))?;
        drop(ctl);
        let went = Instant::now();

        req.store.write_instance(&InstanceRecord {
            id: id.clone(),
            app: app.clone(),
            backend: self.name().into(),
            supervisor_pid: std::process::id(),
            control: cg.path().display().to_string(),
            started_ms: now_ms(),
            supervisor_started: None,
        })?;

        let mut strongest: Option<Action> = None;
        let mut alert_count = 0usize;
        let mut tally = Tally::default();
        let silent = profile.policy.silent;
        let mut repeats = Repeats::default();
        let mut noise = 0usize;
        let mut killed = false;
        let mut status: Option<ExitStatus> = None;
        let mut handle_event = |source: &str, event: BehaviorEvent| -> Result<()> {
            // The exit record says whether policy ended the run (what makes `zts run` exit 3), so that it can be told
            // from the title's own exit 3 without finding the kill record in the log.
            let event = match event {
                BehaviorEvent::SandboxExited { code, signal, .. } => BehaviorEvent::SandboxExited { code, signal, policy_stop: strongest == Some(Action::Kill) },
                other => other,
            };
            let d = policy.decide(&event);
            if is_noise(&d.rule) && d.action == Action::Log {
                noise += 1;
                return Ok(());
            }
            // What is in effect can be stronger than what was decided: a failed freeze became a kill, and the run must
            // end as a policy kill then (exit 3, `policy_stop` in the exit record).
            let mut effective = d.action;
            // Read before this event's own reaction: a decision that comes after the kill is its echo.
            let after_kill = killed;
            let applied = if killed {
                "none (sandbox already killed)".to_string()
            } else {
                match d.action {
                    Action::Log => "logged".to_string(),
                    Action::Freeze => match cg.freeze(FREEZE_TIMEOUT) {
                        Ok(()) => "frozen (cgroup reports frozen 1); `zts resume` or `zts kill`".to_string(),
                        Err(e) => {
                            effective = Action::Kill;
                            killed = cg.kill_confirmed(KILL_ATTEMPTS, KILL_TIMEOUT).is_ok();
                            format!("freeze failed ({e}); escalated to kill: {}", if killed { "populated 0" } else { "KILL FAILED" })
                        }
                    },
                    Action::Kill => match cg.kill_confirmed(KILL_ATTEMPTS, KILL_TIMEOUT) {
                        Ok(()) => {
                            killed = true;
                            "killed (cgroup reports populated 0)".to_string()
                        }
                        Err(e) => format!("KILL FAILED: {e}"),
                    },
                }
            };
            strongest = strongest.max(Some(effective));
            alert_count += 1;
            let Some(applied) = repeats.applied(&event, &d, &applied) else {
                if !(silent && after_kill) {
                    tally.record(&d);
                }
                return Ok(());
            };
            // Said before it is logged: a log that cannot be written must not hide which threat fired.
            announce(
                &mut tally,
                silent,
                &d,
                after_kill,
                || format!("zts: [{:?}] {} ({}) → {applied}", d.severity, event.kind(), d.rule),
                &mut say_stderr,
                || alerts.append(NewAlert { sandbox_id: &id, app: &app, source, event: &event, decision: &d, applied: &applied }),
            )?;
            Ok(())
        };

        let mut ended_on_request = false;
        loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(MonitorMessage::Event { source, event }) => handle_event(&source, event)?,
                Ok(MonitorMessage::Finished { .. }) | Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {}
            }
            if asked.signal().is_some() && !ended_on_request {
                ended_on_request = true;
                cg.kill_confirmed(KILL_ATTEMPTS, KILL_TIMEOUT).map_err(|e| ZtsError::io("ending the app", e))?;
            }
            if status.is_none() {
                status = child.try_wait().map_err(|e| ZtsError::io("waiting for sandbox", e))?;
            }
            if status.is_some() {
                stop.store(true, Ordering::SeqCst);
                for h in handles.drain(..) {
                    let _ = h.join();
                }
                while let Ok(m) = rx.try_recv() {
                    if let MonitorMessage::Event { source, event } = m {
                        handle_event(&source, event)?;
                    }
                }
                break;
            }
        }
        let st = status.expect("loop exits only with a status");
        let ran_ms = u64::try_from(went.elapsed().as_millis()).unwrap_or(u64::MAX);
        let code = built.display_spec.as_ref().filter(|_| st.success()).and_then(|(spec, _)| display::app_exit_code(spec)).or(st.code());
        handle_event("supervisor", BehaviorEvent::SandboxExited { code, signal: st.signal(), policy_stop: false })?;
        if noise > 0 && !silent {
            zts_core::say_err!("zts: {noise} local socket events (unix/loopback) were counted but not logged");
        }
        drop(streams);
        if let Some(r) = relay {
            r.stop();
        }
        drop(cleanup);
        let said = said.end();
        // Wine names the .dll files it did not find; what brings them depends on the app.
        let clue = match zts_core::report::missing_dlls(&said) {
            none if none.is_empty() => zts_core::report::clue(&said),
            dlls => needs::why(&needs::named(&built.program, dlls), &req.store.added_programs(&app).unwrap_or_default()),
        };
        if let Some(signal) = asked.signal().filter(|_| ended_on_request) {
            zts_core::say_err!("zts: asked to end (signal {signal}); {app} was closed");
            return Ok(LaunchOutcome { exit_code: Some(128 + signal), signal: None, strongest_action: strongest, alerts: alert_count, tally, ran_ms, clue: None, hint: None });
        }
        let clue = if profile.display.mode == DisplayMode::None && code != Some(0) { clue.or_else(|| zts_core::report::no_window_clue(&said)) } else { clue };
        Ok(LaunchOutcome { exit_code: code, signal: st.signal(), strongest_action: strongest, alerts: alert_count, tally, ran_ms, clue, hint: None })
    }

    fn freeze(&self, inst: &InstanceRecord) -> Result<()> {
        let cg = Cgroup::existing(&inst.control).map_err(|e| ZtsError::io("instance cgroup", e))?;
        cg.freeze(FREEZE_TIMEOUT).map_err(|e| ZtsError::io("freezing", e))
    }

    fn thaw(&self, inst: &InstanceRecord) -> Result<()> {
        let cg = Cgroup::existing(&inst.control).map_err(|e| ZtsError::io("instance cgroup", e))?;
        cg.thaw(FREEZE_TIMEOUT).map_err(|e| ZtsError::io("resuming", e))
    }

    fn kill(&self, inst: &InstanceRecord) -> Result<()> {
        let cg = Cgroup::existing(&inst.control).map_err(|e| ZtsError::io("instance cgroup", e))?;
        // A frozen cgroup still dies on cgroup.kill; the thaw comes only after `populated 0`.
        cg.kill_confirmed(KILL_ATTEMPTS, KILL_TIMEOUT).map_err(|e| ZtsError::io("killing", e))?;
        let _ = cg.thaw(Duration::from_millis(200));
        Ok(())
    }

    fn supervisor_alive(&self, inst: &InstanceRecord) -> bool {
        crate::sys::pid_alive(inst.supervisor_pid)
    }

    fn control_state(&self, inst: &InstanceRecord) -> String {
        match Cgroup::existing(&inst.control).and_then(|c| c.events()) {
            Ok(e) if !e.populated => "empty".into(),
            Ok(e) if e.frozen => "FROZEN".into(),
            Ok(_) => "running".into(),
            // (A systemd scope takes its cgroup with it.)
            Err(e) if e.kind() == io::ErrorKind::NotFound => "empty".into(),
            Err(e) => format!("unknown ({e})"),
        }
    }

    fn installed_programs(&self, store: &zts_core::store::Store, profile: &Profile) -> Result<Vec<String>> {
        let (name, files) = (&profile.app.name, store.files_dir(&profile.app.name)?);
        let (home, changes) = (store.home_dir(name)?, store.changes_dir(name)?.join(CHANGED_FILES));
        let (mut found, app) = match profile.app.kind {
            AppKind::Windows => (programs::find_all(&home, &changes), programs::APP_FOLDER),
            AppKind::Linux => (native::find_all(&home, &changes), APP_IN_SANDBOX),
        };
        // An added program that changed itself is still the added one.
        found.retain(|p| !p.strip_prefix(app).is_some_and(|rest| files.join(rest.replace('\\', "/").trim_start_matches('/')).exists()));
        Ok(found)
    }

    fn check_program(&self, store: &zts_core::store::Store, profile: &Profile, program: &str) -> Result<()> {
        let name = &profile.app.name;
        let (home, changes) = (store.home_dir(name)?, store.changes_dir(name)?.join(CHANGED_FILES));
        match profile.app.kind {
            AppKind::Windows => programs::place(&home, &changes, program).map(|_| ()),
            AppKind::Linux => native::place(&home, &changes, program).map(|_| ()),
        }
        .map_err(ZtsError::NotFound)
    }

    fn resumed_note(&self) -> &'static str {
        "cgroup reports frozen 0"
    }

    fn killed_note(&self) -> &'static str {
        "cgroup reports populated 0"
    }

    fn probe(&self) -> Vec<Diagnostic> {
        let mut v = Vec::new();
        let mut add = |check: &str, ok: bool, required: bool, detail: String| {
            v.push(Diagnostic { check: check.into(), ok, required, detail })
        };
        let cg2 = cgroup::is_cgroup2_mounted();
        add("cgroup v2 at /sys/fs/cgroup", cg2, true, if cg2 { "mounted".into() } else { "not cgroup2 (hybrid/v1 unsupported)".into() });
        match cgroup::own_cgroup_dir() {
            Ok(dir) => {
                let writable = crate::sys::cstring(&dir).map(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0).unwrap_or(false);
                add("delegated cgroup (create zts-* children)", writable, true, format!("{} {}", dir.display(), if writable { "writable" } else { "NOT writable" }));
                let kill = dir.join("cgroup.kill").exists();
                add("cgroup.kill (Linux ≥ 5.14)", kill, true, if kill { "available".into() } else { "missing".into() });
            }
            Err(e) => add("own cgroup", false, true, e.to_string()),
        }
        // (Without bubblewrap there is nothing to try; that it is missing is said among the tools.)
        if let Some(bwrap) = self.tools.find(tools::BWRAP.binary) {
            let made = allowed::sandbox(&bwrap, self.self_exe.as_deref());
            add("making a sandbox", made.is_ok(), true, made.err().unwrap_or_else(|| "works".into()));
        }
        let session = Session::from_env();
        let (shown, how) = display::check(&display::screens(|name| self.tools.find(name), session), session);
        add("app windows", shown, false, how);
        let player = Player::of_this_computer(|name| self.tools.find(name));
        add("app sound", player.is_some(), false, player.map_or_else(|| format!("nothing to play it with; install: {}", tools::PW_CAT.install_hint()), |p| p.name().into()));
        let notif = fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail").map(|s| s.contains("user_notif")).unwrap_or(false);
        add("seccomp user_notif", notif, true, if notif { "available".into() } else { "missing (no syscall telemetry; zts refuses to run)".into() });
        let uring = fs::read_to_string("/proc/sys/kernel/io_uring_disabled").map(|s| s.trim().to_string()).unwrap_or_else(|_| "n/a".into());
        add("io_uring (denied inside sandboxes regardless)", true, false, format!("kernel.io_uring_disabled = {uring}"));
        let init = self.init_path.is_file();
        add("zts-init binary", init, true, self.init_path.display().to_string());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A systemd scope takes its cgroup with it, also when zts was killed: that run has ended, and its record can go.
    #[test]
    fn a_run_whose_cgroup_is_gone_has_ended() {
        let left = InstanceRecord {
            id: "g-1".into(),
            app: "g".into(),
            backend: "linux".into(),
            supervisor_pid: u32::MAX,
            control: "/sys/fs/cgroup/no-such-scope/zts-g-1".into(),
            started_ms: 0,
            supervisor_started: None,
        };
        let b = LinuxBackend::new("/nonexistent/zts-init".into(), None);
        assert_eq!(b.control_state(&left), "empty");
        b.kill(&left).expect("there is nothing left to end");
        assert!(b.control_state(&InstanceRecord { control: "/sys/fs/cgroup/other".into(), ..left }).starts_with("unknown"));
    }

    /// "exited before zts-init checked in" is what zts sees; why is what bwrap (or gamescope around it) said.
    #[test]
    fn a_sandbox_that_could_not_be_made_says_what_it_was_refused() {
        let error = || ZtsError::Sandbox("the sandbox exited".into());
        let said = "[gamescope] [Info]  console: gamescope version 3.16\nbwrap: Can't mkdir /app/x: Read-only file system\n[gamescope] [Info]  launch: Primary child shut down!\n";
        assert_eq!(with_last_words(error(), said).to_string(), "sandbox error: the sandbox exited; bwrap: Can't mkdir /app/x: Read-only file system");
        assert_eq!(with_last_words(error(), "").to_string(), "sandbox error: the sandbox exited");
        let gamescope = "[gamescope] [Info]  vulkan: x\n[gamescope] [Error] vulkan: physical device doesn't support VK_EXT_physical_device_drm\n";
        assert!(with_last_words(error(), gamescope).to_string().ends_with("VK_EXT_physical_device_drm"));
        let other = ZtsError::Unsupported("no user namespaces".into());
        assert!(matches!(with_last_words(other, said), ZtsError::Unsupported(m) if m == "no user namespaces"), "an answer that is clear by itself stays as it is");
    }

    /// Electron and NW.js (every RPG Maker MV and MZ game has the latter) bring Chromium, which wants to make a sandbox of
    /// its own, cannot make one inside this one, and then ends: "The SUID sandbox helper binary was found, but is not
    /// configured correctly. Rather than run without sandboxing I'm aborting now."
    #[test]
    fn a_game_made_with_a_browser_engine_does_without_the_engines_own_sandbox() {
        let dir = std::env::temp_dir().join(format!("zts-chromium-{}", random_token()));
        fs::create_dir_all(&dir).unwrap();
        let given = ["--level".to_string(), "2".to_string()];
        assert_eq!(linux_args(&dir, &given), given, "any other program gets what the profile says");
        for engine in ["chrome_100_percent.pak", "nw_100_percent.pak"] {
            fs::write(dir.join(engine), b"").unwrap();
            assert_eq!(linux_args(&dir, &given), ["--level", "2", "--no-sandbox"], "{engine}");
            assert_eq!(linux_args(&dir, &["--no-sandbox".into()]), ["--no-sandbox"], "once is enough");
            fs::remove_file(dir.join(engine)).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Disabling `mscoree` was the usual way to keep Wine from offering a Mono download, and it broke every program that
    /// has a .NET library: osu! ended with "mscoree.dll not found, IL-only binary L"System.Runtime.dll" cannot be loaded".
    #[test]
    fn wine_can_load_dotnet_libraries_and_offers_no_downloads() {
        let off: Vec<&str> = WINE_WITHOUT.split(';').flat_map(|rule| rule.split('=').next().unwrap().split(',')).collect();
        assert!(!off.contains(&"mscoree") && !off.contains(&"mshtml"), "{off:?}");
        assert!(off.contains(&"appwiz.cpl"), "{off:?}");
    }

    #[test]
    fn a_web_page_is_never_opened_with_the_users_browser() {
        let init = std::env::current_exe().unwrap();
        let build = |opener: &str| {
            let mut b = BwrapBuilder::new("/usr/bin/bwrap".into(), HostGuard::from_env(vec![init.clone()]));
            no_web_pages(&mut b, &init, Path::new(opener)).unwrap();
            b.finish(&["x".to_string()]).unwrap().argv
        };
        let argv = build("/usr/bin/env");
        let at = argv.iter().position(|a| a == "/usr/bin/env" || a.ends_with("/coreutils")).expect("bound over the opener");
        assert_eq!(argv[at - 2..at], ["--ro-bind".to_string(), init.display().to_string()]);
        assert!(!build("/usr/bin/zts-no-such-opener").contains(&"--ro-bind".to_string()), "nothing to replace, nothing to bind");
    }

    /// What a program unpacks into its temporary folder goes to the disk: `/tmp` in the sandbox is memory, and a big
    /// game's installer would fill it.
    #[test]
    fn a_native_program_gets_an_empty_temporary_folder_on_the_disk() {
        let root = std::env::temp_dir().join(format!("zts-tmpdir-{}", random_token()));
        let (home, outside) = (root.join("home"), root.join("outside"));
        fs::create_dir_all(home.join(TEMP_IN_HOME).join("left/over")).unwrap();
        fs::create_dir_all(outside.join("keep")).unwrap();
        fresh_temp(&home).unwrap();
        assert_eq!(fs::read_dir(home.join(TEMP_IN_HOME)).unwrap().count(), 0, "what the last run left is gone");
        // The home is the title's to write: a link it put there goes itself, never what it points to.
        fs::remove_dir(home.join(TEMP_IN_HOME)).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(TEMP_IN_HOME)).unwrap();
        fresh_temp(&home).unwrap();
        assert!(outside.join("keep").is_dir());
        assert!(fs::symlink_metadata(home.join(TEMP_IN_HOME)).unwrap().is_dir());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Not every distribution has gamescope, and not every computer a player for the sound.
    #[test]
    fn an_app_does_not_need_what_something_else_can_do() {
        let mut p = Profile::new("g", AppKind::Linux, "game", &"0".repeat(64));
        p.display.mode = DisplayMode::Gamescope;
        p.audio.mode = AudioMode::OutputOnly;
        let all = tools::requirements_for(&p);
        let names = |session, shown| needed(all.clone(), session, shown).iter().map(|t| t.binary).collect::<Vec<_>>();
        let on = |wayland, x11| Session { wayland, x11 };
        assert_eq!(names(on(true, true), true), ["bwrap"]);
        assert_eq!(names(on(true, true), false), ["bwrap", "Xwayland"], "to be installed where there is nothing");
        assert_eq!(names(on(false, true), false), ["bwrap", "Xephyr"]);
        assert_eq!(names(on(false, false), false), ["bwrap", "gamescope"], "it can use a text console as well");
    }

    #[test]
    fn instance_ids_are_valid_names() {
        let id = new_instance_id(&"a".repeat(64));
        assert!(validate_name(&id).is_ok(), "{id}");
        assert_ne!(new_instance_id("x"), new_instance_id("x"));
    }

    /// The app's own folder: writable through a layer of its own, the imported files themselves only where the profile says
    /// so. A computer that cannot make the layer still runs the app, and says what is missing.
    #[test]
    fn the_apps_own_folder_is_changed_in_its_own_layer() {
        let mut p = Profile::new("g", AppKind::Linux, "game", &"0".repeat(64));
        assert_eq!(app_folder(&p, || Ok(MadeBy::Bwrap)), AppFolder::Layer(MadeBy::Bwrap));
        match app_folder(&p, || Err("bwrap: Unknown option --overlay-src".into())) {
            AppFolder::ReadOnly(Some(note)) => assert!(note.contains("cannot save") && note.contains("--overlay-src"), "{note}"),
            other => panic!("{other:?}"),
        }
        p.sandbox.app_changes = AppChanges::Refuse;
        assert_eq!(app_folder(&p, || panic!("not needed")), AppFolder::ReadOnly(None));
        p.sandbox.app_writable = true;
        assert_eq!(app_folder(&p, || panic!("not needed")), AppFolder::Writable);
    }

    #[test]
    fn wine_gets_what_opens_an_installer_package_or_a_script() {
        assert_eq!(wine_starts("/app/bin/Game.exe"), ["/app/bin/Game.exe"]);
        assert_eq!(wine_starts("/app/my tool.msi"), ["msiexec", "/i", "Z:\\app\\my tool.msi"]);
        assert_eq!(wine_starts("/app/sub/play.BAT"), ["cmd", "/c", "Z:\\app\\sub\\play.BAT"]);
    }

    /// Looked up for real with this computer's libraries in the lab (`t2_…`); here: that both names are there.
    #[test]
    fn the_sandbox_knows_localhost_and_its_own_name() {
        let own = own_etc(1000, 1000);
        let of = |name: &str| own.iter().find(|(n, _)| *n == name).map(|(_, holds)| holds.clone()).unwrap();
        assert!(of("hosts").lines().any(|l| l.starts_with("127.0.0.1 ") && l.contains(" localhost") && l.contains(HOSTNAME)));
        assert!(of("nsswitch.conf").contains("hosts: files"));
        assert!(of("passwd").starts_with("zts:x:1000:1000:"));
    }

    #[test]
    fn a_run_starts_the_added_file_or_the_program_chosen_from_the_prefix() {
        let home = std::env::temp_dir().join(format!("zts-started-{}", random_token()));
        let game = home.join(".wine/drive_c/Games/My Game");
        fs::create_dir_all(&game).unwrap();
        fs::write(game.join("game.exe"), b"MZ").unwrap();
        let mut p = Profile::new("g", AppKind::Windows, "sub/setup.exe", &"0".repeat(64));
        p.app.args = vec!["/S".into()];
        let (files, changed) = (home.join("files"), home.join("changed"));
        assert_eq!(started_file(&p, &files, &home, &changed).unwrap(), Started { path: "/app/sub/setup.exe".into(), folder: "/app/sub".into(), args: vec!["/S".into()], on_host: files.join("sub") });

        // The installer's arguments are not the game's, and the game starts in its own folder.
        p.app.program = Some("C:\\Games\\My Game\\game.exe".into());
        let folder = format!("{HOME_IN_SANDBOX}/.wine/drive_c/Games/My Game");
        assert_eq!(started_file(&p, &files, &home, &changed).unwrap(), Started { path: format!("{folder}/game.exe"), folder, args: vec![], on_host: game.clone() });

        // Uninstalled since it was chosen: the run is refused and says what to do.
        fs::remove_file(game.join("game.exe")).unwrap();
        let e = started_file(&p, &files, &home, &changed).unwrap_err().to_string();
        assert!(e.contains("is not in this app's box") && e.contains("zts programs g"), "{e}");
        fs::remove_dir_all(&home).unwrap();
    }

    /// GOG's installers for Linux put the game into the title's home; Play starts it there, in its own folder.
    #[test]
    fn a_run_starts_what_a_linux_installer_put_in_place() {
        let home = std::env::temp_dir().join(format!("zts-started-native-{}", random_token()));
        let game = home.join("GOG Games/Some Game");
        fs::create_dir_all(&game).unwrap();
        fs::write(game.join("start.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(game.join("start.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let mut p = Profile::new("g", AppKind::Linux, "some_game_1_2_12345.sh", &"0".repeat(64));
        p.app.args = vec!["--noreadme".into()];
        p.app.program = Some("/home/zts/GOG Games/Some Game/start.sh".into());
        let folder = format!("{HOME_IN_SANDBOX}/GOG Games/Some Game");
        assert_eq!(
            started_file(&p, &home.join("files"), &home, &home.join("changed")).unwrap(),
            Started { path: format!("{folder}/start.sh"), folder, args: vec![], on_host: game.clone() }
        );
        fs::remove_file(game.join("start.sh")).unwrap();
        let e = started_file(&p, &home.join("files"), &home, &home.join("changed")).unwrap_err().to_string();
        assert!(e.contains("is not in this app's box") && e.contains("zts programs g"), "{e}");
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_kind_of_terminal_is_a_plain_name() {
        for good in ["xterm-256color", "foot", "screen.xterm-256color", "rxvt+pcfkeys"] {
            assert_eq!(terminal_kind(Some(good.into())).as_deref(), Some(good));
        }
        for bad in ["", "../../x", "a b", "x\u{1b}[31m", &"x".repeat(65)] {
            assert_eq!(terminal_kind(Some(bad.into())), None, "{bad:?}");
        }
        assert_eq!(terminal_kind(None), None);
    }

    #[test]
    fn noise_filter_is_narrow() {
        assert!(is_noise("socket.unix") && is_noise("connect.local"));
        assert!(!is_noise("connect.external") && !is_noise("exec"));
    }

    /// A store, a frozen populated fake cgroup with its instance record, and the cleanup for it.
    fn frozen_run(tag: &str) -> (PathBuf, zts_core::store::Store, Cgroup) {
        let root = std::env::temp_dir().join(format!("zts-cleanup-{tag}-{}", random_token()));
        let cg_root = root.join("cg");
        fs::create_dir_all(&cg_root).unwrap();
        let store = zts_core::store::Store::under(&root.join("store"));
        let cg = Cgroup::create(&cg_root, "t1").unwrap();
        fs::write(cg.path().join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        fs::write(cg.path().join("cgroup.freeze"), "1").unwrap();
        fs::write(cg.path().join("cgroup.kill"), "").unwrap();
        let cg = Cgroup::existing_under(&cg_root, cg.path().to_path_buf()).unwrap();
        store
            .write_instance(&InstanceRecord { id: "i1".into(), app: "demo".into(), backend: "linux".into(), supervisor_pid: 1, control: cg.path().display().to_string(), started_ms: 0, supervisor_started: None })
            .unwrap();
        fs::create_dir_all(root.join("inst")).unwrap();
        (root, store, cg)
    }

    #[test]
    fn a_cleanup_whose_kill_is_not_confirmed_keeps_the_record_and_never_thaws() {
        // Nobody plays the kernel: `cgroup.kill` is written but `populated` stays 1. The frozen title must stay
        // frozen (a thaw before a confirmed kill lets it run again), and the record must stay for `zts kill`.
        let (root, store, cg) = frozen_run("unconfirmed");
        drop(Cleanup { cg: Some(cg.clone()), inst_dir: root.join("inst"), store: &store, id: "i1".into(), kill_wait: Duration::from_millis(30) });
        assert!(store.read_instance("i1").unwrap().is_some(), "the record stays while the kill is unconfirmed");
        assert_eq!(fs::read_to_string(cg.path().join("cgroup.freeze")).unwrap().trim(), "1", "never thawed");
        assert!(cg.path().exists(), "the cgroup is kept for `zts kill`");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cleanup_kills_before_it_thaws_and_retries_an_unconfirmed_kill() {
        // The fake kernel ignores the first `cgroup.kill` and honours the second; it records whether the cgroup
        // was still frozen when the kill that worked arrived.
        let (root, store, cg) = frozen_run("order");
        let p = cg.path().to_path_buf();
        let kernel = std::thread::spawn(move || {
            let mut kills = 0;
            for _ in 0..2000 {
                if fs::read_to_string(p.join("cgroup.kill")).unwrap_or_default().trim() == "1" {
                    kills += 1;
                    let _ = fs::write(p.join("cgroup.kill"), "");
                    if kills == 2 {
                        let frozen_at_kill = fs::read_to_string(p.join("cgroup.freeze")).unwrap_or_default().trim() == "1";
                        let _ = fs::write(p.join("cgroup.events"), "populated 0\nfrozen 0\n");
                        return frozen_at_kill;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            panic!("the cleanup never retried the kill");
        });
        drop(Cleanup { cg: Some(cg.clone()), inst_dir: root.join("inst"), store: &store, id: "i1".into(), kill_wait: Duration::from_millis(150) });
        assert!(kernel.join().unwrap(), "the kill came while the cgroup was still frozen");
        assert!(store.read_instance("i1").unwrap().is_none(), "a confirmed kill removes the record");
        let _ = fs::remove_dir_all(&root);
    }
}
