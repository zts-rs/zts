//! TOML profile schema and strict validation.
//!
//! Parsing uses `deny_unknown_fields` everywhere, so a typo is an error instead
//! of a silently ignored (and therefore unenforced) setting. Validation
//! collects *all* problems and reports them together.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZtsError};
use crate::hash::is_sha256_hex;
use crate::policy::Action;
use crate::programs::WindowsFile;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub app: AppSection,
    #[serde(default)]
    pub sandbox: SandboxSection,
    #[serde(default)]
    pub display: DisplaySection,
    #[serde(default)]
    pub audio: AudioSection,
    #[serde(default)]
    pub gpu: GpuSection,
    #[serde(default, skip_serializing_if = "InputSection::is_default")]
    pub input: InputSection,
    #[serde(default)]
    pub policy: PolicySection,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mods: Vec<ModEntry>,
    /// Settings only the Windows backend reads.
    #[serde(default, skip_serializing_if = "WindowsSection::is_default")]
    pub windows: WindowsSection,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsSection {
    /// Make Sysmon a required monitor (it is never bundled with zts).
    #[serde(default)]
    pub require_sysmon: bool,
}

impl WindowsSection {
    pub fn is_default(&self) -> bool {
        *self == WindowsSection::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Linux,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSection {
    pub name: String,
    pub kind: AppKind,
    /// Path of the entry point, relative to the app's file root.
    pub executable: String,
    /// Expected SHA-256 of `executable` (lowercase hex).
    pub sha256: String,
    /// Arguments of `executable`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// A program that the title's own installer put inside its box (Windows titles: an absolute path as the title sees
    /// it). When set, a run starts it instead of `executable`, without `args`. It has no recorded hash: the title can
    /// change its own files, and the program runs in the same box as they do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// Arguments of `program`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub program_args: Vec<String>,
    /// A second program that is started with that one, in the same box, and closed when it has ended: a trainer, a mod
    /// loader, a stand-in for a server. One of the added files (`tools/trainer.exe`), or an absolute path as `program` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beside: Option<String>,
    /// The language of the Windows it finds (`ja_JP`; see [`crate::language`]), for a Windows title on Linux. Not set:
    /// English.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

impl AppSection {
    /// What a run starts: `program`, or the added file.
    pub fn started(&self) -> &str {
        self.program.as_ref().unwrap_or(&self.executable)
    }

    fn starts(&self, program: &str) -> bool {
        if self.kind == AppKind::Windows { self.started().eq_ignore_ascii_case(program) } else { self.started() == program }
    }

    /// What a run starts has changed: it is not started a second time beside itself.
    pub(crate) fn once_is_enough(&mut self) {
        if self.beside.as_ref().is_some_and(|beside| self.starts(beside)) {
            self.beside = None;
        }
    }

    /// The arguments of what a run starts.
    pub fn started_args(&self) -> &Vec<String> {
        if self.program.is_some() { &self.program_args } else { &self.args }
    }

    pub fn set_started_args(&mut self, args: Vec<String>) {
        *(if self.program.is_some() { &mut self.program_args } else { &mut self.args }) = args;
    }

    /// Makes `program` (one in the title's box) what a run starts, or the added file again. Arguments are of one program.
    pub fn start_program(&mut self, program: Option<String>) {
        if program.is_some() && self.program != program {
            self.program_args.clear();
        }
        self.program = program;
        self.once_is_enough();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// Private network namespace containing only loopback. The only supported mode.
    #[default]
    Offline,
}

/// What happens when a title writes into its own app folder. The imported files are never changed either way: they are what
/// is checked before each launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppChanges {
    /// The write goes to a layer of the title's own that only it sees and that is kept across runs. Many games keep their
    /// settings and saves next to their program.
    #[default]
    Keep,
    /// The write is refused.
    Refuse,
}

impl AppChanges {
    fn is_default(&self) -> bool {
        *self == AppChanges::default()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSection {
    #[serde(default)]
    pub network: NetworkMode,
    #[serde(default, skip_serializing_if = "AppChanges::is_default")]
    pub app_changes: AppChanges,
    /// Linux: mount the imported files themselves read-write, so that a change fails the next check. `app_changes` is
    /// what a title that writes into its own folder needs.
    #[serde(default)]
    pub app_writable: bool,
    /// cgroup `memory.max`, e.g. "4G", "512M" or "max".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max: Option<String>,
    /// cgroup `pids.max`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u32>,
    /// Extra environment for the sandboxed program (host env is never inherited).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl Default for SandboxSection {
    fn default() -> Self {
        SandboxSection {
            network: NetworkMode::Offline,
            app_changes: AppChanges::default(),
            app_writable: false,
            memory_max: None,
            pids_max: Some(4096),
            env: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DisplayMode {
    /// No display at all (CLI programs).
    #[default]
    None,
    /// Nested gamescope; the sandbox only sees gamescope's own Xwayland socket.
    /// Linux only.
    Gamescope,
    /// The app draws on the user's desktop (Windows; Sandboxie boxes share the
    /// desktop). Rejected by the Linux backend.
    Native,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplaySection {
    #[serde(default)]
    pub mode: DisplayMode,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<u32>,
    #[serde(default)]
    pub fullscreen: bool,
}

fn default_width() -> u32 {
    1280
}
fn default_height() -> u32 {
    720
}

impl Default for DisplaySection {
    fn default() -> Self {
        DisplaySection {
            mode: DisplayMode::None,
            width: default_width(),
            height: default_height(),
            refresh: None,
            fullscreen: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AudioMode {
    #[default]
    None,
    /// PCM written to a FIFO inside the sandbox, played on the host by `pw-cat`.
    /// No capture device and no PipeWire/Pulse socket is ever exposed.
    OutputOnly,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudioSection {
    #[serde(default)]
    pub mode: AudioMode,
    #[serde(default = "default_rate")]
    pub rate: u32,
    #[serde(default = "default_channels")]
    pub channels: u8,
}

fn default_rate() -> u32 {
    48_000
}
fn default_channels() -> u8 {
    2
}

impl Default for AudioSection {
    fn default() -> Self {
        AudioSection { mode: AudioMode::None, rate: default_rate(), channels: default_channels() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuMode {
    /// Software rendering only (llvmpipe / lavapipe). No device nodes exposed.
    #[default]
    Software,
    /// Exactly the character devices listed in `devices`, nothing else.
    Allowlist,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuSection {
    #[serde(default)]
    pub mode: GpuMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    /// A Windows app draws with DXVK where a card is allowed and zts has it (see [`crate::dxvk`]), not with Wine's own.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub dxvk: bool,
}

fn yes() -> bool {
    true
}
fn is_yes(on: &bool) -> bool {
    *on
}

impl Default for GpuSection {
    fn default() -> Self {
        GpuSection { mode: GpuMode::default(), devices: Vec::new(), dxvk: true }
    }
}

/// What the title gets from the user's hands besides its own window (Linux).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSection {
    /// The game controllers that are connected when it starts, to look at only. Never a keyboard or a mouse: those would
    /// tell it what is typed in other windows.
    #[serde(default)]
    pub controllers: bool,
}

impl InputSection {
    pub fn is_default(&self) -> bool {
        *self == InputSection::default()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    #[serde(default = "Action::log")]
    pub on_exec: Action,
    /// Absolute paths whose exec is always only logged (exact match, no wildcards).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec_allow: Vec<String>,
    /// AF_INET / AF_INET6 socket creation (the netns is offline either way).
    #[serde(default = "Action::log")]
    pub on_inet_socket: Action,
    /// connect() to a non-loopback address.
    #[serde(default = "Action::log")]
    pub on_external_connect: Action,
    /// AF_PACKET / AF_NETLINK / SOCK_RAW and other unusual families.
    #[serde(default = "Action::kill")]
    pub on_raw_socket: Action,
    /// io_uring bypasses per-syscall monitoring; it is always denied, this sets the response.
    #[serde(default = "Action::kill")]
    pub on_io_uring: Action,
    #[serde(default = "Action::kill")]
    pub on_canary: Action,
    #[serde(default = "Action::freeze")]
    pub on_persistence: Action,
    /// Must be `freeze` or `kill`: monitoring loss is fail-closed.
    #[serde(default = "Action::kill")]
    pub on_monitor_loss: Action,
    /// Set-and-forget mode. Containment is unchanged (network, files, sibling boxes, decoys); only the
    /// reactions and the output change: a `freeze` on exec / inet socket / external connect becomes a
    /// quiet `log`, real threats (canary, monitor loss, raw sockets, io_uring) are always `kill`, and
    /// only critical events are printed (see [`PolicySection::effective`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub silent: bool,
    #[serde(default, skip_serializing_if = "WindowsPolicy::is_empty")]
    pub windows: WindowsPolicy,
}

impl PolicySection {
    /// The reactions the supervisor really applies. Without `silent` they are the profile's own. With it:
    /// * `exec`, `socket.inet` and `connect.external` never freeze (an unwatched freeze is a hang that no
    ///   one explains); a `freeze` there is a `log`. A `kill` the profile asked for stays a kill.
    /// * the real threats are never weaker than `kill`: `on_canary`, `on_io_uring`, `on_raw_socket`,
    ///   `on_monitor_loss` (a frozen title nobody is watching is not a safe stop).
    /// * persistence keeps whatever the profile says (`on_persistence`, a `freeze` by default; a profile that
    ///   says `log` still only logs), and a lockdown gap is always a freeze: neither is changed here, and a
    ///   freeze or kill is shown to the user.
    pub fn effective(&self) -> PolicySection {
        if !self.silent {
            return self.clone();
        }
        let quiet = |a: Action| if a == Action::Freeze { Action::Log } else { a };
        PolicySection {
            on_exec: quiet(self.on_exec),
            on_inet_socket: quiet(self.on_inet_socket),
            on_external_connect: quiet(self.on_external_connect),
            on_raw_socket: Action::Kill,
            on_io_uring: Action::Kill,
            on_canary: Action::Kill,
            on_monitor_loss: Action::Kill,
            ..self.clone()
        }
    }
}

/// `[policy.windows]`
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPolicy {
    /// Windows programs whose start is only logged. Each entry is an absolute
    /// drive path (`C:\Windows\System32\WerFault.exe`) or `{app}\<relative>`
    /// inside the title's own files. Matched by file identity, not by string.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec_allow: Vec<String>,
}

impl WindowsPolicy {
    pub fn is_empty(&self) -> bool {
        self.exec_allow.is_empty()
    }
}

/// Prefix of a `[policy.windows] exec_allow` entry that names a file in the title's own files.
pub const APP_PREFIX: &str = "{app}\\";

impl Default for PolicySection {
    fn default() -> Self {
        PolicySection {
            on_exec: Action::Log,
            exec_allow: Vec::new(),
            on_inet_socket: Action::Log,
            on_external_connect: Action::Log,
            on_raw_socket: Action::Kill,
            on_io_uring: Action::Kill,
            on_canary: Action::Kill,
            on_persistence: Action::Freeze,
            on_monitor_loss: Action::Kill,
            silent: false,
            windows: WindowsPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModEntry {
    pub name: String,
    /// Path relative to the app's `mods/<name>/` directory.
    pub path: String,
    pub sha256: String,
}

impl Profile {
    /// A minimal valid profile with secure defaults.
    pub fn new(name: &str, kind: AppKind, executable: &str, sha256: &str) -> Profile {
        Profile {
            app: AppSection {
                name: name.to_string(),
                kind,
                executable: executable.to_string(),
                sha256: sha256.to_string(),
                args: Vec::new(),
                program_args: Vec::new(),
                beside: None,
                language: None,
                program: None,
            },
            sandbox: SandboxSection::default(),
            display: DisplaySection::default(),
            audio: AudioSection::default(),
            gpu: GpuSection::default(),
            input: InputSection::default(),
            policy: PolicySection::default(),
            mods: Vec::new(),
            windows: WindowsSection::default(),
        }
    }

    /// Parse and validate. Never returns an unvalidated profile.
    pub fn from_toml_str(s: &str) -> Result<Profile> {
        let p: Profile = toml::from_str(s).map_err(|e| ZtsError::ProfileParse(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    pub fn load(path: &Path) -> Result<Profile> {
        let s = std::fs::read_to_string(path)
            .map_err(|e| ZtsError::io(format!("reading profile {}", path.display()), e))?;
        Profile::from_toml_str(&s)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| ZtsError::ProfileParse(e.to_string()))
    }

    pub fn validate(&self) -> Result<()> {
        let mut errs = Vec::new();

        if let Err(e) = validate_name(&self.app.name) {
            errs.push(format!("app.name: {e}"));
        }
        if let Err(e) = validate_relative_path(&self.app.executable) {
            errs.push(format!("app.executable: {e}"));
        }
        if self.app.kind == AppKind::Windows && !crate::programs::runs_once(&self.app.executable) {
            errs.push("app.executable: windows apps must point at a .exe, .msi, .bat or .cmd file".into());
        }
        if let Some(p) = &self.app.program {
            let valid = match self.app.kind {
                AppKind::Windows => validate_windows_program(p),
                AppKind::Linux => validate_absolute_path(p),
            };
            if let Err(e) = valid {
                errs.push(format!("app.program: {e}"));
            }
        }
        if let Some(p) = &self.app.beside {
            let place = match (crate::programs::is_in_the_box(p), self.app.kind) {
                (true, AppKind::Windows) => validate_windows_path(p),
                (true, AppKind::Linux) => validate_absolute_path(p),
                (false, _) => validate_relative_path(p),
            };
            let runs = |name: &str| matches!(crate::programs::windows_file(name), Some(WindowsFile::Program | WindowsFile::Script));
            if let Err(e) = place {
                errs.push(format!("app.beside: {e}"));
            } else if self.app.kind == AppKind::Windows && !runs(p) {
                errs.push("app.beside: must name an .exe, .bat or .cmd".into());
            } else if self.app.starts(p) {
                errs.push("app.beside: is what the app starts already".into());
            }
        }
        if let Some(l) = &self.app.language {
            if self.app.kind != AppKind::Windows {
                errs.push("app.language: is for Windows apps".into());
            } else if !crate::language::LANGUAGES.iter().any(|known| known.id == l) {
                errs.push(format!("app.language: {l:?} is not one zts knows (ja_JP, for example)"));
            }
        }
        if !is_sha256_hex(&self.app.sha256) {
            errs.push("app.sha256: must be 64 lowercase hex characters".into());
        }
        for (i, a) in self.app.args.iter().chain(&self.app.program_args).enumerate() {
            if a.contains('\0') {
                errs.push(format!("app.args[{i}]: contains NUL"));
            }
        }

        if let Some(m) = &self.sandbox.memory_max {
            if parse_size(m).is_none() {
                errs.push(format!("sandbox.memory_max: {m:?} is not a size like 512M, 4G or max"));
            }
        }
        if let Some(p) = self.sandbox.pids_max {
            if !(16..=1_000_000).contains(&p) {
                errs.push("sandbox.pids_max: must be between 16 and 1000000".into());
            }
        }
        for (k, v) in &self.sandbox.env {
            if let Err(e) = validate_env(k, v) {
                errs.push(format!("sandbox.env.{k}: {e}"));
            }
        }

        let d = &self.display;
        if !(320..=7680).contains(&d.width) || !(200..=4320).contains(&d.height) {
            errs.push("display: width must be 320..=7680 and height 200..=4320".into());
        }
        if let Some(r) = d.refresh {
            if !(1..=500).contains(&r) {
                errs.push("display.refresh: must be 1..=500".into());
            }
        }

        let a = &self.audio;
        if !(8_000..=192_000).contains(&a.rate) {
            errs.push("audio.rate: must be 8000..=192000".into());
        }
        if !(1..=8).contains(&a.channels) {
            errs.push("audio.channels: must be 1..=8".into());
        }

        match self.gpu.mode {
            GpuMode::Software => {
                if !self.gpu.devices.is_empty() {
                    errs.push(
                        "gpu.devices: listed but gpu.mode = \"software\"; set mode = \"allowlist\" to expose devices".into(),
                    );
                }
            }
            GpuMode::Allowlist => {
                if self.gpu.devices.is_empty() {
                    errs.push("gpu.devices: allowlist mode needs at least one device".into());
                }
            }
        }
        let mut seen = BTreeSet::new();
        for dev in &self.gpu.devices {
            if let Err(e) = validate_device_path(dev) {
                errs.push(format!("gpu.devices: {dev:?}: {e}"));
            } else if !seen.insert(dev) {
                errs.push(format!("gpu.devices: {dev:?} listed twice"));
            }
        }

        if self.policy.on_monitor_loss == Action::Log {
            errs.push(
                "policy.on_monitor_loss: must be \"freeze\" or \"kill\" (monitor loss is fail-closed)".into(),
            );
        }
        if self.policy.silent {
            // The engine makes these `kill` while silent; a profile that says `log` there contradicts the mode, so it is refused.
            for (key, action) in [
                ("on_canary", self.policy.on_canary),
                ("on_io_uring", self.policy.on_io_uring),
                ("on_raw_socket", self.policy.on_raw_socket),
            ] {
                if action == Action::Log {
                    errs.push(format!(
                        "policy.{key}: must be \"freeze\" or \"kill\" while policy.silent is on (a real threat is never only logged; silent mode ends it)"
                    ));
                }
            }
        }
        for p in &self.policy.exec_allow {
            if let Err(e) = validate_posix_absolute_path(p) {
                errs.push(format!("policy.exec_allow: {}: {e}", crate::quoted(p)));
            }
        }
        for p in &self.policy.windows.exec_allow {
            let r = match p.strip_prefix(APP_PREFIX) {
                Some(rel) => validate_windows_relative_path(rel),
                None => validate_windows_path(p),
            };
            if let Err(e) = r {
                errs.push(format!("policy.windows.exec_allow: {}: {e} (use an absolute drive path or {{app}}\\<relative path>)", crate::quoted(p)));
            }
        }

        let mut mod_names = BTreeSet::new();
        for m in &self.mods {
            if let Err(e) = validate_name(&m.name) {
                errs.push(format!("mods[{}].name: {e}", m.name));
            }
            if !mod_names.insert(&m.name) {
                errs.push(format!("mods: duplicate mod name {:?}", m.name));
            }
            if let Err(e) = validate_relative_path(&m.path) {
                errs.push(format!("mods[{}].path: {e}", m.name));
            }
            if !is_sha256_hex(&m.sha256) {
                errs.push(format!("mods[{}].sha256: must be 64 lowercase hex characters", m.name));
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(ZtsError::Validation(errs))
        }
    }

    pub fn memory_max_bytes(&self) -> Option<SizeLimit> {
        self.sandbox.memory_max.as_deref().and_then(parse_size)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeLimit {
    Max,
    Bytes(u64),
}

/// Parse "512M", "4G", "1024K", "123" (bytes) or "max".
pub fn parse_size(s: &str) -> Option<SizeLimit> {
    let s = s.trim();
    if s == "max" {
        return Some(SizeLimit::Max);
    }
    let (num, mult) = match s.char_indices().last()? {
        (i, 'K') | (i, 'k') => (&s[..i], 1u64 << 10),
        (i, 'M') | (i, 'm') => (&s[..i], 1 << 20),
        (i, 'G') | (i, 'g') => (&s[..i], 1 << 30),
        (_, c) if c.is_ascii_digit() => (s, 1),
        _ => return None,
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = num.parse().ok()?;
    let bytes = n.checked_mul(mult)?;
    // Refuse absurdly small limits that would just OOM-kill the sandbox at start.
    if bytes < 16 << 20 {
        return None;
    }
    Some(SizeLimit::Bytes(bytes))
}

/// `[a-z0-9][a-z0-9_-]{0,63}`
pub fn validate_name(name: &str) -> std::result::Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!("{name:?} must match [a-z0-9][a-z0-9_-]{{0,63}}"))
    }
}

/// What a shell or a rule would read as a pattern.
const WILDCARD_CHARS: &[char] = &['*', '?', '[', ']', '{', '}'];

fn has_wildcard(s: &str) -> bool {
    s.contains(WILDCARD_CHARS)
}

/// A relative path that stays inside its root: no absolute paths, no `..`,
/// no `.`-only or empty components, no NUL, no `*` or `?`. (Brackets are plain letters of a name: `Game [v1.2]`.)
pub fn validate_relative_path(p: &str) -> std::result::Result<(), String> {
    if p.is_empty() {
        return Err("empty path".into());
    }
    if p.chars().any(char::is_control) {
        return Err("contains control characters".into());
    }
    if p.contains(['*', '?']) {
        return Err("wildcards are not allowed".into());
    }
    if p.contains('\\') {
        return Err("use '/' as separator".into());
    }
    if p.starts_with('/') {
        return Err("must be relative".into());
    }
    for c in p.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return Err("must not contain empty, '.' or '..' components".into());
        }
    }
    Ok(())
}

/// A relative path a NEW title or mod is copied to: [`validate_relative_path`], and on top of it every rule that
/// keeps a Windows join inside its root, on every OS (a store is copied to by name before any check could see where
/// a name went). Refused: a drive prefix (`C:x`, which `Path::join` on Windows reads as a drive-relative path and
/// uses INSTEAD of the base), a `:` anywhere (alternate data streams), a reserved device name (`CON`, `nul.txt`), a
/// component ending in `.` or ` ` (Win32 strips them, so two names reach one file), and `< > " |`.
///
/// Only the add paths use it, and not for a Linux app's program on Linux: a profile already in the store is still loaded under [`validate_relative_path`], so a
/// title added by an older build stays loadable and removable.
pub fn validate_import_path(p: &str) -> std::result::Result<(), String> {
    validate_relative_path(p)?;
    validate_windows_relative_path(&p.replace('/', "\\"))
}

/// An absolute POSIX path, judged by POSIX rules on every OS (unlike
/// `Path::is_absolute`, which disagrees between Linux and Windows).
pub fn validate_posix_absolute_path(p: &str) -> std::result::Result<(), String> {
    if p.chars().any(char::is_control) {
        return Err("contains control characters".into());
    }
    if has_wildcard(p) {
        return Err("wildcards are not allowed".into());
    }
    if !p.starts_with('/') {
        return Err("must be absolute".into());
    }
    if p.len() > 1 && p.ends_with('/') {
        return Err("must not end with '/'".into());
    }
    if p.contains("//") {
        return Err("must not contain '//'".into());
    }
    if p.split('/').skip(1).any(|c| c == "." || c == "..") {
        return Err("must not contain '.' or '..' components".into());
    }
    Ok(())
}

/// Compatibility alias using POSIX rules on every OS.
pub fn validate_absolute_path(p: &str) -> std::result::Result<(), String> {
    validate_posix_absolute_path(p)
}

/// Characters Win32 treats as wildcards or forbids in names.
const WIN_FORBIDDEN: &[char] = &['*', '?', '<', '>', '"', '|'];

fn is_reserved_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$") {
        return true;
    }
    // COM0-9 / LPT0-9, including the superscript digits Win32 also reserves.
    match stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")) {
        Some(n) => matches!(n, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"),
        None => false,
    }
}

fn validate_windows_components(rest: &str) -> std::result::Result<(), String> {
    for c in rest.split('\\') {
        if c.is_empty() {
            return Err("must not contain empty components (\\\\) or end with '\\'".into());
        }
        if c == "." || c == ".." {
            return Err("must not contain '.' or '..' components".into());
        }
        if c.contains(':') {
            return Err("':' after the drive (alternate data stream) is not allowed".into());
        }
        if c.ends_with('.') || c.ends_with(' ') {
            return Err("components must not end with '.' or ' ' (Win32 strips them, creating aliases)".into());
        }
        if is_reserved_device_name(c) {
            return Err(format!("{c:?} is a reserved device name"));
        }
    }
    Ok(())
}

fn windows_common_checks(p: &str) -> std::result::Result<(), String> {
    if p.is_empty() {
        return Err("empty path".into());
    }
    if p.chars().any(char::is_control) {
        return Err("contains control characters".into());
    }
    if p.contains(WIN_FORBIDDEN) {
        return Err("wildcards and the characters < > \" | are not allowed".into());
    }
    if p.contains('/') {
        return Err("use '\\' as separator".into());
    }
    if p.starts_with("\\\\") {
        return Err("\\\\?\\, \\\\.\\ and UNC paths are not allowed".into());
    }
    Ok(())
}

/// An absolute Windows drive path (`C:\dir\file.exe`), judged the same way on
/// every OS. Rejects `..`, alternate data streams, wildcards, reserved device
/// names, `\\?\` / `\\.\` prefixes and UNC paths.
pub fn validate_windows_path(p: &str) -> std::result::Result<(), String> {
    windows_common_checks(p)?;
    let b = p.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err("must be an absolute drive path like C:\\dir\\file".into());
    }
    if p.len() == 3 {
        return Ok(());
    }
    validate_windows_components(&p[3..])
}

/// An absolute Windows path that names what Windows can start, or entries for its registry.
pub fn validate_windows_program(p: &str) -> std::result::Result<(), String> {
    validate_windows_path(p)?;
    if !crate::programs::runs_once(p) {
        return Err("must name an .exe, .msi, .bat or .cmd".into());
    }
    Ok(())
}

/// A relative Windows path that stays inside its root.
pub fn validate_windows_relative_path(p: &str) -> std::result::Result<(), String> {
    windows_common_checks(p)?;
    if p.starts_with('\\') || p.as_bytes().get(1) == Some(&b':') {
        return Err("must be relative".into());
    }
    validate_windows_components(p)
}

/// Device nodes that may ever be placed on the GPU allowlist. Each entry is
/// matched exactly or as `<prefix><decimal number>`; there are no globs.
const DEVICE_EXACT: &[&str] =
    &["/dev/nvidiactl", "/dev/nvidia-modeset", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools"];
const DEVICE_NUMBERED: &[&str] = &["/dev/dri/renderD", "/dev/dri/card", "/dev/nvidia"];

/// Strict validation of an allowlisted GPU device path. Wildcards are
/// rejected with an explicit message before any other check.
pub fn validate_device_path(p: &str) -> std::result::Result<(), String> {
    if has_wildcard(p) {
        return Err("wildcard device paths are rejected; list each device explicitly".into());
    }
    validate_absolute_path(p)?;
    if DEVICE_EXACT.contains(&p) {
        return Ok(());
    }
    for prefix in DEVICE_NUMBERED {
        if let Some(rest) = p.strip_prefix(prefix) {
            if !rest.is_empty() && rest.len() <= 4 && rest.bytes().all(|b| b.is_ascii_digit()) {
                return Ok(());
            }
        }
    }
    Err("not a recognised GPU character device (allowed: /dev/dri/renderD<N>, /dev/dri/card<N>, /dev/nvidia<N>, /dev/nvidiactl, /dev/nvidia-modeset, /dev/nvidia-uvm, /dev/nvidia-uvm-tools)".into())
}

/// Environment names the launcher controls itself.
pub const RESERVED_ENV: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "PULSE_SERVER",
    "PIPEWIRE_REMOTE",
    "WINEPREFIX",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

fn validate_env(k: &str, v: &str) -> std::result::Result<(), String> {
    let name_ok = !k.is_empty()
        && (k.as_bytes()[0].is_ascii_uppercase() || k.as_bytes()[0] == b'_')
        && k.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !name_ok {
        return Err("name must match [A-Z_][A-Z0-9_]*".into());
    }
    // ZTS_LAB is the one ZTS_* variable a profile may set: the lab decoys require it.
    if RESERVED_ENV.contains(&k) || (k.starts_with("ZTS_") && k != "ZTS_LAB") {
        return Err("reserved; set by the launcher".into());
    }
    if v.contains('\0') {
        return Err("value contains NUL".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn base() -> String {
        format!(
            r#"
[app]
name = "demo"
kind = "windows"
executable = "bin/Game.exe"
sha256 = "{SHA}"
"#
        )
    }

    #[test]
    fn a_windows_title_can_be_given_the_language_it_was_made_for() {
        let mut p = Profile::new("g", AppKind::Windows, "g.exe", &"0".repeat(64));
        assert!(!toml::to_string(&p).unwrap().contains("language"), "a profile without one stays as it was");
        p.app.language = Some("ja_JP".into());
        p.validate().unwrap();
        assert_eq!(toml::from_str::<Profile>(&toml::to_string(&p).unwrap()).unwrap(), p);
        for bad in ["", "ja", "Japanese", "ja_JP.UTF-8", "xx_YY", "../ja_JP"] {
            p.app.language = Some(bad.into());
            assert!(p.validate().unwrap_err().to_string().contains("app.language"), "{bad}");
        }
        let linux = Profile { app: AppSection { kind: AppKind::Linux, executable: "g".into(), language: Some("ja_JP".into()), ..p.app.clone() }, ..p };
        assert!(linux.validate().unwrap_err().to_string().contains("Windows"));
    }

    /// A trainer, a mod loader, a stand-in for a server: it runs beside the game, in the same sandbox.
    #[test]
    fn a_second_program_can_be_named_that_starts_with_the_app() {
        let mut p = Profile::new("g", AppKind::Windows, "bin/game.exe", &"0".repeat(64));
        assert!(!toml::to_string(&p).unwrap().contains("beside"), "a profile without one stays as it was");
        for good in ["trainer.exe", "extra/start server.bat", "C:\\Games\\trainer.exe"] {
            p.app.beside = Some(good.into());
            p.validate().unwrap_or_else(|e| panic!("{good}: {e}"));
            assert_eq!(toml::from_str::<Profile>(&toml::to_string(&p).unwrap()).unwrap(), p);
        }
        for bad in ["", "../x.exe", "readme.txt", "fix.reg", "update.msi", "C:\\a\\..\\b.exe", "C:\\a\\fix.reg", "\\\\server\\x.exe", "bin/game.exe"] {
            p.app.beside = Some(bad.into());
            assert!(p.validate().unwrap_err().to_string().contains("app.beside"), "{bad}");
        }
        // Once it is what a run starts itself, there is nothing beside it any more.
        p.app.beside = Some("C:\\Games\\trainer.exe".into());
        p.app.start_program(Some("C:\\Games\\game.exe".into()));
        assert!(p.app.beside.is_some());
        p.app.start_program(Some("c:\\games\\Trainer.exe".into()));
        assert_eq!(p.app.beside, None);

        let mut p = Profile::new("g", AppKind::Linux, "game", &"0".repeat(64));
        for (path, good) in [("tools/server", true), ("/home/zts/x/server", true), ("/home/../x", false), ("game", false)] {
            p.app.beside = Some(path.into());
            assert_eq!(p.validate().is_ok(), good, "{path}");
        }
    }

    #[test]
    fn minimal_profile_gets_secure_defaults() {
        let p = Profile::from_toml_str(&base()).unwrap();
        assert_eq!(p.sandbox.network, NetworkMode::Offline);
        assert_eq!(p.gpu.mode, GpuMode::Software);
        assert_eq!(p.audio.mode, AudioMode::None);
        assert_eq!(p.policy.on_monitor_loss, Action::Kill);
        assert_eq!(p.policy.on_io_uring, Action::Kill);
        assert!(!p.sandbox.app_writable);
    }

    /// Games keep settings and saves next to their program. A title may change its own folder unless its profile says no;
    /// a profile written by an older zts has no such key and gets it too, and the default is not written out, so an older
    /// zts still reads the profile.
    #[test]
    fn an_app_may_change_its_own_folder_unless_the_profile_refuses() {
        let mut p = Profile::from_toml_str(&base()).unwrap();
        assert_eq!(p.sandbox.app_changes, AppChanges::Keep);
        assert!(!p.to_toml_string().unwrap().contains("app_changes"));
        p.sandbox.app_changes = AppChanges::Refuse;
        let s = p.to_toml_string().unwrap();
        assert!(s.contains("app_changes = \"refuse\""), "{s}");
        assert_eq!(Profile::from_toml_str(&s).unwrap(), p);
    }

    #[test]
    fn roundtrip() {
        let p = Profile::from_toml_str(&base()).unwrap();
        let s = p.to_toml_string().unwrap();
        assert_eq!(Profile::from_toml_str(&s).unwrap(), p);
    }

    #[test]
    fn unknown_fields_rejected() {
        let s = base() + "\n[sandbox]\nnetwrk = \"offline\"\n";
        assert!(matches!(Profile::from_toml_str(&s), Err(ZtsError::ProfileParse(_))));
    }

    #[test]
    fn only_offline_network() {
        let s = base() + "\n[sandbox]\nnetwork = \"host\"\n";
        assert!(matches!(Profile::from_toml_str(&s), Err(ZtsError::ProfileParse(_))));
    }

    #[test]
    fn a_windows_app_starts_from_what_windows_can_start() {
        for (exe, ok) in [("Game.exe", true), ("Tool.msi", true), ("bin/play.bat", true), ("Game.dll", false), ("game", false)] {
            let mut p = Profile::new("g", AppKind::Windows, exe, &"0".repeat(64));
            assert_eq!(p.validate().is_ok(), ok, "{exe}: {:?}", p.validate());
            // The same for a program in its box.
            p.app.executable = "Game.exe".into();
            p.app.program = Some(format!("C:\\Games\\{}", exe.replace('/', "\\")));
            assert_eq!(p.validate().is_ok(), ok, "{:?}: {:?}", p.app.program, p.validate());
        }
    }

    /// Downloaded games are full of them (`Game [v1.2] {GOG}`): they are plain letters of a name, and only a name on
    /// its own is ever made of this. What zts itself would match with (`*`, `?`) stays out.
    #[test]
    fn brackets_are_part_of_a_file_name() {
        for ok in ["Game [v1.2]/Game.exe", "{GOG} Game/bin [x64]/Game.exe", "[Setup].exe"] {
            assert!(validate_relative_path(ok).is_ok() && validate_import_path(ok).is_ok(), "{ok}");
        }
        for bad in ["*/Game.exe", "Gam?.exe"] {
            assert!(validate_relative_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn wildcard_devices_rejected() {
        for dev in ["/dev/dri/*", "/dev/dri/renderD12?", "/dev/nvidia[0-9]", "/dev/{a,b}"] {
            let s = base() + &format!("\n[gpu]\nmode = \"allowlist\"\ndevices = [\"{dev}\"]\n");
            match Profile::from_toml_str(&s) {
                Err(ZtsError::Validation(e)) => {
                    assert!(e.iter().any(|m| m.contains("wildcard")), "{dev}: {e:?}")
                }
                other => panic!("{dev} accepted: {other:?}"),
            }
        }
    }

    #[test]
    fn device_allowlist_is_strict() {
        for ok in ["/dev/dri/renderD128", "/dev/dri/card0", "/dev/nvidia0", "/dev/nvidiactl"] {
            assert!(validate_device_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "/dev/dri",
            "/dev/dri/",
            "/dev/dri/renderD",
            "/dev/dri/../sda",
            "/dev/sda",
            "/dev/dri/renderD128/",
            "dev/dri/card0",
            "/dev/dri/card0x",
            "/dev/input/event0",
            "/dev/kvm",
        ] {
            assert!(validate_device_path(bad).is_err(), "{bad}");
        }
    }

    /// Faster 3D is on unless someone turned it off, and a profile that has nothing to say about it stays as it was.
    #[test]
    fn dxvk_is_on_unless_it_was_turned_off() {
        let p = Profile::from_toml_str(&base()).unwrap();
        assert!(p.gpu.dxvk && !p.to_toml_string().unwrap().contains("dxvk"));
        let p = Profile::from_toml_str(&(base() + "\n[gpu]\ndxvk = false\n")).unwrap();
        assert!(!p.gpu.dxvk && p.to_toml_string().unwrap().contains("dxvk = false"));
    }

    #[test]
    fn software_mode_with_devices_rejected() {
        let s = base() + "\n[gpu]\ndevices = [\"/dev/dri/renderD128\"]\n";
        assert!(matches!(Profile::from_toml_str(&s), Err(ZtsError::Validation(_))));
    }

    #[test]
    fn monitor_loss_cannot_be_log() {
        let s = base() + "\n[policy]\non_monitor_loss = \"log\"\n";
        assert!(matches!(Profile::from_toml_str(&s), Err(ZtsError::Validation(_))));
    }

    #[test]
    fn silent_is_off_by_default_and_stays_out_of_a_default_profile() {
        let p = Profile::from_toml_str(&base()).unwrap();
        assert!(!p.policy.silent);
        // An untouched profile serializes exactly as before the option existed.
        assert!(!p.to_toml_string().unwrap().contains("silent"));
    }

    #[test]
    fn silent_round_trips_through_toml() {
        let p = Profile::from_toml_str(&(base() + "\n[policy]\nsilent = true\n")).unwrap();
        assert!(p.policy.silent);
        let again = Profile::from_toml_str(&p.to_toml_string().unwrap()).unwrap();
        assert!(again.policy.silent);
        assert_eq!(again, p);
    }

    #[test]
    fn silent_never_lets_a_real_threat_be_only_logged() {
        // monitor loss is already refused as `log`; silent adds the other three fail-closed rules.
        for key in ["on_canary", "on_io_uring", "on_raw_socket", "on_monitor_loss"] {
            let s = base() + &format!("\n[policy]\nsilent = true\n{key} = \"log\"\n");
            match Profile::from_toml_str(&s) {
                Err(ZtsError::Validation(e)) => assert!(e.iter().any(|m| m.contains(key)), "{key}: {e:?}"),
                other => panic!("{key}: {other:?}"),
            }
        }
        // Without silent the three keep their old meaning (a profile may log a canary hit on purpose).
        for key in ["on_canary", "on_io_uring", "on_raw_socket"] {
            let s = base() + &format!("\n[policy]\n{key} = \"log\"\n");
            assert!(Profile::from_toml_str(&s).is_ok(), "{key}");
        }
        // `freeze` is accepted: the engine strengthens it to kill while silent (see policy.rs).
        let s = base() + "\n[policy]\nsilent = true\non_canary = \"freeze\"\n";
        assert!(Profile::from_toml_str(&s).is_ok());
    }

    #[test]
    fn path_traversal_rejected() {
        // Note: these are TOML basic-string sources, so `\\\\` is one backslash and `\\b` a backspace.
        for bad in ["../x.exe", "/abs/x.exe", "a//b.exe", "a/./b.exe", "a\\\\b.exe", "a\\b.exe", "a\\tb.exe", "*.exe"] {
            let s = base().replace("bin/Game.exe", bad);
            assert!(Profile::from_toml_str(&s).is_err(), "{bad}");
        }
    }

    #[test]
    fn collects_all_errors() {
        let s = base().replace("demo", "Bad Name").replace(SHA, "nope")
            + "\n[policy]\non_monitor_loss = \"log\"\n";
        match Profile::from_toml_str(&s) {
            Err(ZtsError::Validation(e)) => assert!(e.len() >= 3, "{e:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reserved_env_rejected() {
        let s = base() + "\n[sandbox.env]\nLD_PRELOAD = \"/x.so\"\n";
        assert!(Profile::from_toml_str(&s).is_err());
        let s = base() + "\n[sandbox.env]\nDXVK_HUD = \"fps\"\n";
        assert!(Profile::from_toml_str(&s).is_ok());
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4G"), Some(SizeLimit::Bytes(4 << 30)));
        assert_eq!(parse_size("max"), Some(SizeLimit::Max));
        assert_eq!(parse_size("1K"), None); // too small
        assert_eq!(parse_size("G"), None);
        assert_eq!(parse_size("-1G"), None);
    }

    #[test]
    fn posix_validator_is_os_independent() {
        for ok in ["/usr/bin/wine", "/a", "/opt/x y/z"] {
            assert!(validate_posix_absolute_path(ok).is_ok(), "{ok}");
        }
        for bad in ["C:\\Windows\\x.exe", "usr/bin", "/a/../b", "/a/./b", "/a//b", "/a/", "/a/*", ""] {
            assert!(validate_posix_absolute_path(bad).is_err(), "{bad}");
        }
        // The profile field keeps using the POSIX rules on every OS.
        let s = base() + "\n[policy]\nexec_allow = [\"/usr/bin/wine\"]\n";
        assert!(Profile::from_toml_str(&s).is_ok());
        let s = base() + "\n[policy]\nexec_allow = ['C:\\Windows\\x.exe']\n";
        assert!(Profile::from_toml_str(&s).is_err());
    }

    #[test]
    fn windows_path_validator() {
        for ok in ["C:\\Windows\\System32\\WerFault.exe", "D:\\games\\zts", "c:\\a b\\c.d.exe", "C:\\", "C:\\[x]\\{y}.exe"] {
            assert!(validate_windows_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Windows\\x.exe",          // relative
            "C:Windows\\x.exe",         // drive-relative
            "C:\\a\\..\\b.exe",         // ..
            "C:\\a\\.\\b.exe",          // .
            "C:\\a\\\\b.exe",           // empty component
            "C:\\a\\b.exe:stream",      // alternate data stream
            "C:\\a\\b.exe::$DATA",
            "C:\\a\\*.exe",             // wildcard
            "C:\\a\\b?.exe",
            "C:\\a\\<b>.exe",
            "C:\\a\\CON",               // reserved device names, with or without extension
            "C:\\a\\nul.txt",
            "C:\\a\\com1.exe",
            "C:\\a\\LPT9",
            "\\\\?\\C:\\a.exe",         // \\?\ prefix
            "\\\\.\\C:\\a.exe",
            "\\\\server\\share\\a.exe", // UNC
            "C:/a/b.exe",               // forward slashes
            "C:\\a\\b.exe.",            // trailing dot / space are stripped by Win32 (aliases)
            "C:\\a\\b.exe ",
            "C:\\a\\",                  // trailing separator
            "C:\\a\\b\tc",              // control characters
            "1:\\a",
        ] {
            assert!(validate_windows_path(bad).is_err(), "{bad:?}");
        }
        assert!(validate_windows_relative_path("bin\\Game.exe").is_ok());
        assert!(validate_windows_relative_path("C:\\bin").is_err());
        assert!(validate_windows_relative_path("..\\x").is_err());
        assert!(validate_windows_relative_path("\\x").is_err());
    }

    #[test]
    fn windows_policy_section() {
        let s = base()
            + "\n[policy.windows]\nexec_allow = ['{app}\\bin\\Helper.exe', 'C:\\Windows\\System32\\WerFault.exe']\n\n[windows]\nrequire_sysmon = true\n";
        let p = Profile::from_toml_str(&s).unwrap();
        assert_eq!(p.policy.windows.exec_allow.len(), 2);
        assert!(p.windows.require_sysmon);
        assert_eq!(Profile::from_toml_str(&p.to_toml_string().unwrap()).unwrap(), p);
        for bad in ["{app}\\..\\x.exe", "{app}/bin/x.exe", "{app}", "{app}\\", "{APP}\\x.exe", "/usr/bin/x", "C:\\x\\*.exe", "{app}\\x.exe:ads"] {
            let s = base() + &format!("\n[policy.windows]\nexec_allow = ['{bad}']\n");
            assert!(Profile::from_toml_str(&s).is_err(), "{bad}");
        }
        // Defaults stay out of the serialized profile.
        let plain = Profile::from_toml_str(&base()).unwrap().to_toml_string().unwrap();
        assert!(!plain.contains("windows") || plain.contains("kind = \"windows\""), "{plain}");
        assert!(!plain.contains("require_sysmon") && !plain.contains("[policy.windows]"), "{plain}");
    }

    #[test]
    fn native_display_mode_parses() {
        let s = base() + "\n[display]\nmode = \"native\"\n";
        assert_eq!(Profile::from_toml_str(&s).unwrap().display.mode, DisplayMode::Native);
    }

    /// A title that is an installer puts the real program inside its own box; the profile remembers which one Play starts.
    #[test]
    fn a_windows_title_can_name_a_program_its_installer_put_in_the_box() {
        let mut p = Profile::new("demo", AppKind::Windows, "setup.exe", &"a".repeat(64));
        assert!(!p.to_toml_string().unwrap().contains("program"), "an older zts still reads a profile without a choice");
        p.app.program = Some("C:\\Program Files\\Game\\game.exe".into());
        let back = Profile::from_toml_str(&p.to_toml_string().unwrap()).unwrap();
        assert_eq!(back.app.program.as_deref(), Some("C:\\Program Files\\Game\\game.exe"));
        for bad in ["game.exe", "C:\\Game\\..\\x.exe", "\\\\host\\x.exe", "C:\\Game\\readme.txt", "C:\\Game\\x.exe:s.exe", "C:\\*.exe", ""] {
            p.app.program = Some(bad.into());
            assert!(p.validate().unwrap_err().to_string().contains("app.program"), "{bad:?}");
        }
        let mut linux = Profile::new("demo", AppKind::Linux, "game.sh", &"a".repeat(64));
        for bad in ["C:\\Game\\game.exe", "game/start.sh", "/home/zts/../x", "/home/zts/a\nb", ""] {
            linux.app.program = Some(bad.into());
            assert!(linux.validate().unwrap_err().to_string().contains("app.program"), "{bad:?}");
        }
        // Where a Linux installer puts it.
        linux.app.program = Some("/home/zts/GOG Games/Game/start.sh".into());
        linux.validate().unwrap();
    }
}
