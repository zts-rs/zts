//! Box configuration generator: a pure function from host facts to the
//! Sandboxie settings of one title's box.
//!
//! Rules of the design:
//! - every path is resolved by zts and written as a literal (no Sandboxie
//!   variables); every closed tree gets two rules, `T` (so its names can't be
//!   listed) and `T\*`;
//! - nothing the title needs lives inside a closed tree, so there are **no
//!   exceptions**: no `!` program exclusions and no `Open*` rules; the only
//!   `Read*` rule is the title's own `app\` folder. A `Write*` rule closes the
//!   host's folder just the same and only lets the box have one of its own with
//!   that name (see [`CLOSED_DRIVE_DIRS`]);
//! - only free-edition settings are used, and rules are matched the classic way,
//!   where a closed rule always wins (see [`OFF_SWITCHES`]).

use std::io;

use zts_core::profile::AppChanges;
use zts_core::{Result, ZtsError};

use crate::audit::driver_spelling;
use crate::host::{HostFs, HostInfo, Volume, VolumeKind};
use crate::winpath;

/// Folders left open at the top of the system drive (`ProgramData` and the
/// Sandbox root are closed further below).
pub const SYSTEM_DRIVE_ALLOW: &[&str] = &["Windows", "Program Files", "Program Files (x86)", "ProgramData"];
/// Folders left open inside `ProgramData` by default.
pub const PROGRAMDATA_ALLOW: &[&str] = &["Microsoft"];
/// Links Windows keeps in `ProgramData` that point back into it. Sandboxie applies a closed rule on a link to the
/// link's target, so closing `Application Data` closed all of `ProgramData`. They need no rule: what is opened
/// through one is checked at its real path (measured on Sandboxie-Plus 1.19.1).
pub const PROGRAMDATA_LINKS: &[&str] = &["Application Data", "Start Menu", "Templates"];
/// Folders at the top of a drive that stay closed: what Windows keeps for itself (so does every name that starts with
/// `$`), and where stores and boxes are. Every other plain folder there, and in `ProgramData`, is write-only: the driver
/// hides what the host keeps in it, exactly as for a closed one (a direct system call finds no file either), but the box
/// gets its own copy. Closed instead, an installer that uses a folder the PC already has fails: `C:\Games`, or the
/// `ProgramData\Package Cache` of Microsoft's runtimes.
pub const CLOSED_DRIVE_DIRS: &[&str] = &["System Volume Information", "Recovery", "zts", "Sandbox"];

/// Network devices: offline means no sockets at all, loopback included.
pub const NETWORK_DEVICES: &[&str] = &["\\Device\\Afd", "\\Device\\Tcp", "\\Device\\Tcp6", "\\Device\\Udp", "\\Device\\Udp6", "\\Device\\RawIp", "\\Device\\RawIp6"];
/// The raw-IP devices among them: a denied open of one is a raw socket attempt (a kill), not an ordinary connect.
pub const RAW_NETWORK_DEVICES: &[&str] = &["\\Device\\RawIp", "\\Device\\RawIp6"];
/// UNC / redirector access (`\\localhost\C$\…` and network shares).
pub const REDIRECTOR_DEVICES: &[&str] = &["\\Device\\Mup", "\\Device\\LanmanRedirector"];
/// Removable media classes closed by device-name pattern.
pub const REMOVABLE_DEVICE_PATTERNS: &[&str] = &["\\Device\\CdRom*", "\\Device\\Floppy*"];

/// IPC endpoints for host services that could act on behalf of the box.
pub const CLOSED_IPC: &[&str] = &[
    "\\RPC Control\\DNSResolver",
    "\\RPC Control\\BITS*",
    "\\RPC Control\\WinHttpAutoProxySvc*",
    "\\RPC Control\\ubpmtaskhostchannel",
    "\\RPC Control\\atsvc",
    "\\RPC Control\\WMsgKRpc*",
    // zts's job objects (named `zts_<tid>_<n>`).
    "\\Sessions\\*\\BaseNamedObjects\\zts_*",
    "\\BaseNamedObjects\\zts_*",
];
/// Named pipes of the same services, plus zts's own control pipe.
pub const CLOSED_PIPES: &[&str] = &["\\Device\\NamedPipe\\atsvc", "\\Device\\NamedPipe\\zts_*"];

/// Registry keys holding credentials, session tokens or the user's own environment.
pub const CLOSED_KEYS: &[&str] = &[
    "HKEY_LOCAL_MACHINE\\SECURITY",
    "HKEY_LOCAL_MACHINE\\SAM",
    "HKEY_CURRENT_USER\\Software\\Google\\Chrome",
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Edge",
    "HKEY_CURRENT_USER\\Software\\BraveSoftware",
    "HKEY_CURRENT_USER\\Software\\Mozilla",
    "HKEY_CURRENT_USER\\Software\\Discord",
    "HKEY_CURRENT_USER\\Software\\Telegram Desktop",
    "HKEY_CURRENT_USER\\Software\\Valve\\Steam",
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Protected Storage System Provider",
    // The title runs with an environment zts builds, so the user's own variables (tokens kept in user variables
    // included) and the session's details (user, domain, logon server, real profile folders) are reachable only here.
    "HKEY_CURRENT_USER\\Environment",
    "HKEY_CURRENT_USER\\Volatile Environment",
    // Saved sessions and proxy passwords (PuTTY), stored session passwords (WinSCP), site managers (FileZilla),
    // the Windows ssh-agent's keys (OpenSSH\Agent\Keys), Git's helpers' settings, VPN and game-launcher accounts.
    "HKEY_CURRENT_USER\\Software\\SimonTatham",
    "HKEY_CURRENT_USER\\Software\\Martin Prikryl",
    "HKEY_CURRENT_USER\\Software\\FileZilla",
    "HKEY_CURRENT_USER\\Software\\FileZilla Client",
    "HKEY_CURRENT_USER\\Software\\OpenSSH",
    "HKEY_CURRENT_USER\\Software\\GitForWindows",
    "HKEY_CURRENT_USER\\Software\\GitCredentialManager",
    "HKEY_CURRENT_USER\\Software\\NordVPN",
    "HKEY_CURRENT_USER\\Software\\Blizzard Entertainment",
    "HKEY_CURRENT_USER\\Software\\Riot Games",
    "HKEY_CURRENT_USER\\Software\\Epic Games",
];

/// The places the driver reads `Sandboxie.ini` from: the Windows folder, else Sandboxie's own. It names every box of
/// this PC with its rules, zts's included, and no title needs it (a program in a box asks the driver).
pub fn sandboxie_inis(host: &HostInfo) -> Vec<String> {
    let mut v = vec![winpath::join(&host.system_root(), "Windows\\Sandboxie.ini")];
    v.extend(host.sandboxie_dir.iter().map(|d| winpath::join(d, "Sandboxie.ini")));
    v
}

/// Steam's folder holds its login tokens (`ssfn*`, `config\loginusers.vdf`, `config\config.vdf`) outside every
/// profile. It is closed where Steam installs by default and where the host's `SteamPath` names it (another
/// volume is closed anyway). A title is copied into the store, so a game that Steam installed is not run from here.
pub fn steam_dirs(host: &HostInfo) -> Vec<String> {
    let sys = host.system_root();
    let mut v = vec![winpath::join(&sys, "Program Files (x86)\\Steam"), winpath::join(&sys, "Program Files\\Steam")];
    if let Some(p) = &host.steam_path {
        if !v.iter().any(|d| winpath::eq(d, p)) {
            v.push(winpath::norm(p));
        }
    }
    v
}

/// Settings whose values are paths (or path patterns) and can open, close or
/// redirect access. The audit reads all of them back.
pub const PATH_SETTINGS: &[&str] = &[
    "OpenFilePath", "ClosedFilePath", "ReadFilePath", "WriteFilePath", "NormalFilePath",
    "OpenKeyPath", "ClosedKeyPath", "ReadKeyPath", "WriteKeyPath", "NormalKeyPath",
    "OpenIpcPath", "ClosedIpcPath", "NormalIpcPath",
    "OpenPipePath", "ClosedPipePath", "OpenConfPath",
    "OpenWinClass", "OpenClsid",
];

/// Scalar settings zts writes and the audit checks.
pub const SCALAR_SETTINGS: &[&str] = &[
    "ConfigLevel", "Enabled", "FileRootPath", "AutoDelete", "DropAdminRights", "FakeAdminRights",
    "NotifyInternetAccessDenied", "SeparateUserFolders", "BlockNetworkFiles", "OpenClipboard", "FileTrace", "PipeTrace", "KeyTrace", "IpcTrace", "Template",
];

/// Settings zts writes as `n`, so that no `y` in `[GlobalSettings]` reaches the
/// box, and reads back. In Sandboxie-Plus 1.19.1 (`core/drv/process.c`):
/// - `UseSecurityMode`, `RestrictDevices`, `UsePrivacyMode` and
///   `UseRuleSpecificity` rank rules by specificity, where a closed rule can
///   lose; without them a closed match ends the lookup;
/// - those, `SysCallLockDown`, `ProtectHostImages` and `NoSecurityIsolation`
///   need a supporter certificate: without one the driver ends each boxed
///   process after five minutes;
/// - the rest turn a filter off.
pub const OFF_SWITCHES: &[&str] = &[
    "UseSecurityMode", "SysCallLockDown", "RestrictDevices", "UseRuleSpecificity", "UsePrivacyMode",
    "NoSecurityIsolation", "ProtectHostImages", "NoSecurityFiltering", "DisableFileFilter", "DisableKeyFilter",
    "DisableObjectFilter",
];

pub fn box_name(tid: &str) -> String {
    format!("zts_{tid}")
}

/// Prefix of a launch-gate report pipe's name. It is deliberately NOT `zts_`: the box closes
/// `\Device\NamedPipe\zts_*` (the control pipe), and the report pipe is the one pipe the box
/// may open, so the two name spaces must never overlap.
pub const REPORT_PIPE_PREFIX: &str = "zrp-";
/// Length of the random part of a report pipe's name (lowercase hex, 128 bits).
pub const REPORT_PIPE_TOKEN_LEN: usize = 32;

/// The Win32 name of the report pipe for `token` (`\\.\pipe\zrp-<token>`).
pub fn report_pipe_path(token: &str) -> String {
    format!("\\\\.\\pipe\\{REPORT_PIPE_PREFIX}{token}")
}

/// The `OpenPipePath` value that lets the box open exactly this run's report pipe:
/// `\Device\NamedPipe\zrp-<32 lowercase hex>`. Only a name of exactly that shape is accepted
/// (no wildcard, no `!` program prefix, no path separator in the token), so the rule can never
/// reach a second pipe, `zts_*` included.
pub fn report_pipe_grant(pipe_path: &str) -> std::result::Result<String, String> {
    let head = format!("\\\\.\\pipe\\{REPORT_PIPE_PREFIX}");
    let Some(token) = pipe_path.strip_prefix(&head) else {
        return Err(format!("{pipe_path:?} is not a report pipe name (\\\\.\\pipe\\{REPORT_PIPE_PREFIX}<{REPORT_PIPE_TOKEN_LEN} hex>)"));
    };
    if token.len() != REPORT_PIPE_TOKEN_LEN || !token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("the report pipe's random part must be {REPORT_PIPE_TOKEN_LEN} lowercase hex digits (found {token:?})"));
    }
    Ok(format!("\\Device\\NamedPipe\\{REPORT_PIPE_PREFIX}{token}"))
}

/// `C:\Sandbox\<user>\zts_<tid>`.
pub fn box_root(host: &HostInfo, tid: &str) -> String {
    winpath::join(&host.user_sandbox_dir(), &box_name(tid))
}

/// Everything the generator needs.
#[derive(Debug, Clone)]
pub struct BoxInput<'a> {
    pub host: &'a HostInfo,
    /// `%SystemDrive%\zts\<SID>` or `ZTS_HOME`, as a canonical drive path.
    pub store_root: String,
    pub tid: String,
    /// Every other title id present under `apps\` (including a temporary probe sibling).
    pub siblings: Vec<String>,
    pub programdata_allow: Vec<String>,
    /// What the title may do in its own `app\\`.
    pub app_changes: AppChanges,
    /// The disc drive (`\Device\CdRom0`) with the title's own disc in it: old games look for theirs before they start.
    /// What is on it was compared with the added files ([`zts_core::disc::has_only`]), so it tells the title nothing new.
    pub disc: Option<String>,
}

/// The devices to close whole: every volume but the system's and the store's, and but the title's own disc.
pub(crate) fn closed_volumes<'a>(input: &'a BoxInput<'_>, chain: &'a StoreChain) -> impl Iterator<Item = &'a String> {
    let system = input.host.system_volume().map(|v| &v.device);
    let is_own = move |device: &String| Some(device) == system || *device == chain.volume_device || Some(device) == input.disc.as_ref();
    input.host.volumes.iter().map(|v| &v.device).filter(move |device| !is_own(device))
}

/// The rules that close every disc and floppy drive, also those that are not there yet, but the one with `disc` in it. (A
/// closed rule cannot be taken back by another one, so all the others are named.)
pub(crate) fn closed_removable(disc: Option<&str>) -> Vec<String> {
    let number = disc.and_then(|d| d.strip_prefix("\\Device\\CdRom")).filter(|n| n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()));
    let Some(own) = number else { return REMOVABLE_DEVICE_PATTERNS.iter().map(|p| p.to_string()).collect() };
    let others = ('0'..='9').filter(|n| !own.starts_with(*n)).map(|n| format!("\\Device\\CdRom{n}*"));
    let longer = ('0'..='9').map(|n| format!("\\Device\\CdRom{own}{n}*"));
    others.chain(longer).chain(["\\Device\\Floppy*".to_string()]).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxConfig {
    pub name: String,
    /// In write order; multi-valued settings repeat their key.
    pub settings: Vec<(String, String)>,
    /// Every tree closed in both forms (for the audit).
    pub closed_trees: Vec<String>,
    /// Every tree that is write-only in both forms (for the audit).
    pub write_only: Vec<String>,
    /// The title's own folders.
    pub app_dir: String,
    pub home_dir: String,
    pub box_root: String,
}

impl BoxConfig {
    pub fn values<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a str> + 'a {
        let key = key.to_string();
        self.settings.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(&key)).map(|(_, v)| v.as_str())
    }

    pub fn value(&self, key: &str) -> Option<&str> {
        self.values(key).next()
    }

    /// This configuration plus one extra setting (used for the one-run report-pipe grant;
    /// the original is left as it is, so revoking is writing the original again).
    pub fn with_setting(&self, key: &str, value: &str) -> BoxConfig {
        let mut c = self.clone();
        c.settings.push((key.to_string(), value.to_string()));
        c
    }

    /// `Sandboxie.ini` section text (for `zts run --dry-run` and the docs).
    pub fn render_ini(&self) -> String {
        let mut s = format!("[{}]\n", self.name);
        for (k, v) in &self.settings {
            s.push_str(&format!("{k}={v}\n"));
        }
        s
    }
}

/// One change of the box section, named after the `SbieIni` call that makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IniOp {
    /// `set <box> <key> <value>`: the key holds this one value.
    Set(String, String),
    /// `append <box> <key> <value>`.
    Append(String, String),
    /// `delete <box> <key> <value>`: removes one value from a multi-value key.
    Delete(String, String),
    /// `set <box> <key> ""`: the key is gone.
    Clear(String),
}

/// The changes that turn the box section currently stored (`old`) into `cfg`. A change may cost a process of its own
/// (see [`write_changes`]), so unchanged keys are skipped and a multi-value key where only a few entries changed (such
/// as `ClosedFilePath` swapping the per-run probe directory) is patched with `delete` + `append` whenever that takes
/// fewer calls than rewriting the whole key (`set` then `append`). `same(key, written, existing)` compares one value in the driver's
/// spelling; order does not matter because the audit compares multi-value keys as multisets. Duplicate collapse or an
/// empty existing value falls back to a full rewrite so `SbieIni delete` never removes a kept copy. Nothing is trusted
/// to this: the driver's expanded view is read back and audited after the reload anyway.
pub fn plan_box_write(old: &[(String, String)], cfg: &BoxConfig, same: &dyn Fn(&str, &str, &str) -> bool) -> Vec<IniOp> {
    let mut ops = Vec::new();
    let mut cleared: Vec<&str> = Vec::new();
    for (k, _) in old {
        if !cfg.settings.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) && !cleared.iter().any(|c| c.eq_ignore_ascii_case(k)) {
            cleared.push(k);
            ops.push(IniOp::Clear(k.clone()));
        }
    }
    let mut done: Vec<&str> = Vec::new();
    for (k, _) in &cfg.settings {
        if done.iter().any(|d| d.eq_ignore_ascii_case(k)) {
            continue;
        }
        done.push(k);
        let want: Vec<&str> = cfg.values(k).collect();
        let have: Vec<&str> = old.iter().filter(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str()).collect();
        let mut matched_have = vec![false; have.len()];
        let mut to_append: Vec<&str> = Vec::new();
        for &w in &want {
            if let Some(pos) = have.iter().enumerate().position(|(i, &h)| !matched_have[i] && same(k, w, h)) {
                matched_have[pos] = true;
            } else {
                to_append.push(w);
            }
        }
        let to_delete: Vec<&str> = have.iter().enumerate().filter(|&(i, _)| !matched_have[i]).map(|(_, &h)| h).collect();
        if to_delete.is_empty() && to_append.is_empty() {
            continue;
        }
        let incremental_safe = !have.is_empty()
            && to_delete.len() < have.len()
            && to_delete.len() + to_append.len() < want.len()
            && to_delete.iter().all(|d| !d.is_empty() && !want.iter().any(|w| same(k, w, d)));
        if incremental_safe {
            for d in to_delete {
                ops.push(IniOp::Delete(k.clone(), d.to_string()));
            }
            for a in to_append {
                ops.push(IniOp::Append(k.clone(), a.to_string()));
            }
        } else {
            for (i, v) in want.iter().enumerate() {
                ops.push(if i == 0 { IniOp::Set(k.clone(), v.to_string()) } else { IniOp::Append(k.clone(), v.to_string()) });
            }
        }
    }
    ops
}

/// Sends all changes of a box in one go.
pub type SendAll<'a> = &'a dyn Fn(&[IniOp]) -> io::Result<()>;

/// Write the changes `left()` still finds: first all of them in one go (`together`: one save, one reload), and what is
/// not in the settings after that one by one (`each`). Saving once instead of once per rule is what makes a first
/// launch take seconds: a new box has some 200 rules, and every save rewrites `Sandboxie.ini` and reloads the driver.
/// The one-by-one way stays for what the first one lost, such as another program that made Sandboxie read its file again
/// in between. A refusal is an error and is not tried the other way: `SbieIni.exe` ends with 0 for a refused change too.
pub fn write_changes(mut left: impl FnMut() -> io::Result<Vec<IniOp>>, together: Option<SendAll<'_>>, mut each: impl FnMut(&IniOp) -> io::Result<()>) -> io::Result<()> {
    let mut ops = left()?;
    if let (Some(together), false) = (together, ops.is_empty()) {
        together(&ops)?;
        ops = left()?;
    }
    ops.iter().try_for_each(&mut each)
}

/// The checked store root and the chain of folders from its volume root down to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreChain {
    pub store_root: String,
    pub volume_device: String,
    pub volume_root: String,
    /// `(folder, next folder name)` for every level from the volume root down to
    /// the store root's parent.
    pub levels: Vec<(String, String)>,
}

fn refuse(msg: String) -> ZtsError {
    ZtsError::Unsupported(msg)
}

/// The volume of a store root, if it is one that can hold a store: a fixed local NTFS one.
pub(crate) fn check_store_volume<'a>(host: &'a HostInfo, store_root: &str) -> Result<&'a Volume> {
    let vol = host
        .volume_of(store_root)
        .ok_or_else(|| refuse(format!("store root {store_root} is not on a mounted local volume")))?;
    match vol.kind {
        VolumeKind::Fixed => {}
        VolumeKind::Removable => return Err(refuse(format!("store root {store_root} is on a removable volume"))),
        VolumeKind::Remote => return Err(refuse(format!("store root {store_root} is on a network volume"))),
        VolumeKind::RamDisk => return Err(refuse(format!("store root {store_root} is on a RAM disk"))),
        VolumeKind::CdRom => return Err(refuse(format!("store root {store_root} is on an optical drive"))),
        VolumeKind::Unknown => return Err(refuse(format!("store root {store_root} is on a volume of unknown type"))),
    }
    if !vol.fs_name.eq_ignore_ascii_case("NTFS") {
        return Err(refuse(format!("store root {store_root} must be on NTFS (found {:?})", vol.fs_name)));
    }
    Ok(vol)
}

/// The store root must be an absolute drive path outside every
/// profile and the Sandbox root, on a fixed local NTFS volume, with no reparse
/// point anywhere in its chain of folders.
pub fn check_store_root(host: &HostInfo, fs: &dyn HostFs, store_root: &str) -> Result<StoreChain> {
    zts_core::profile::validate_windows_path(store_root)
        .map_err(|e| refuse(format!("store root {store_root:?} must be an absolute drive path: {e}")))?;
    let store_root = winpath::norm(store_root);
    if winpath::components(&store_root).is_empty() {
        return Err(refuse(format!("store root {store_root} must be a folder, not a drive root")));
    }
    let profiles = std::iter::once(&host.users_dir).chain(std::iter::once(&host.profile_dir)).chain(&host.profiles);
    for p in profiles {
        if winpath::within(&store_root, p) || winpath::within(p, &store_root) {
            return Err(refuse(format!("store root {store_root} is inside (or contains) the user profile {p}")));
        }
    }
    if winpath::within(&store_root, &host.sandbox_root) || winpath::within(&host.sandbox_root, &store_root) {
        return Err(refuse(format!("store root {store_root} is inside (or contains) the Sandbox root {}", host.sandbox_root)));
    }
    let vol = check_store_volume(host, &store_root)?;
    let volume_root = vol
        .mount_points
        .iter()
        .filter(|m| winpath::within(&store_root, m))
        .max_by_key(|m| m.len())
        .cloned()
        .expect("volume_of matched a mount point");
    // A volume mounted in a folder is reached through that folder, which is a
    // mount-point reparse point on the parent volume (no reparse point
    // anywhere on the chain), and the walk below would start past it.
    if !(volume_root.len() == 3 && volume_root.ends_with(":\\")) {
        return Err(refuse(format!(
            "store root {store_root} is on a volume mounted in a folder ({volume_root}); that folder is a reparse point — use a drive-letter volume"
        )));
    }
    let below: Vec<String> = winpath::components(&store_root).into_iter().skip(winpath::components(&volume_root).len()).collect();
    let mut levels = Vec::new();
    let mut cur = winpath::norm(&volume_root);
    for name in &below {
        levels.push((cur.clone(), name.clone()));
        cur = winpath::join(&cur, name);
        let e = fs.stat(&cur).map_err(|e| {
            refuse(format!("{cur}: {e} (the zts installer creates it)"))
        })?;
        if e.reparse {
            return Err(refuse(format!("{cur} is a reparse point (junction, symlink or mount point); the store chain must be real folders")));
        }
        if !e.is_dir {
            return Err(refuse(format!("{cur} is not a folder")));
        }
    }
    Ok(StoreChain { store_root, volume_device: vol.device.clone(), volume_root, levels })
}

/// The name of the next folder from `dir` toward `target`, if `target` is below `dir`.
fn next_toward(dir: &str, target: &str) -> Option<String> {
    if !winpath::within(target, dir) || winpath::eq(target, dir) {
        return None;
    }
    winpath::components(target).get(winpath::components(dir).len()).cloned()
}

/// What the current entries of the listed folders need.
pub(crate) struct LevelRules {
    pub closed: Vec<String>,
    /// Plain folders an installer may use as well (see [`CLOSED_DRIVE_DIRS`]).
    pub write_only: Vec<String>,
}

/// List the current entries to close at the system drive root, each level
/// of the store chain, the Sandbox folders and `ProgramData`.
pub(crate) fn level_rules(input: &BoxInput<'_>, chain: &StoreChain, fs: &dyn HostFs) -> Result<LevelRules> {
    let host = input.host;
    let root = box_root(host, &input.tid);
    let sys_root = host.system_root();
    let mut levels: Vec<(String, Vec<String>)> = Vec::new();
    let mut keep_sys: Vec<String> = SYSTEM_DRIVE_ALLOW.iter().map(|s| s.to_string()).collect();
    keep_sys.extend([&chain.store_root, &root, &host.program_data].iter().filter_map(|t| next_toward(&sys_root, t)));
    levels.push((sys_root.clone(), keep_sys));
    for (dir, next) in &chain.levels {
        if !winpath::eq(dir, &sys_root) {
            // (The boxes are on the store's drive: see `drives`.)
            levels.push((dir.clone(), std::iter::once(next.clone()).chain(next_toward(dir, &root)).collect()));
        }
    }
    levels.push((host.sandbox_root.clone(), vec![host.user.clone()]));
    levels.push((host.user_sandbox_dir(), vec![box_name(&input.tid)]));
    levels.push((host.program_data.clone(), input.programdata_allow.clone()));
    let mut out = LevelRules { closed: Vec::new(), write_only: Vec::new() };
    // A folder that is or holds one of these stays closed as a whole.
    let private: Vec<String> = [&host.users_dir, &host.profile_dir].into_iter().chain(&host.profiles).cloned().chain(steam_dirs(host)).collect();
    let for_installers = |dir: &str| [&sys_root, &chain.volume_root, &host.program_data].iter().any(|d| winpath::eq(dir, d));
    let listed = |names: &[&str], e: &str| names.iter().any(|n| winpath::fold(n) == winpath::fold(e));
    for (dir, keep) in &levels {
        let entries = match fs.list_dir(dir) {
            Ok(e) => e,
            // The Sandbox folders appear when Sandboxie first uses them.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && winpath::within(dir, &host.sandbox_root) => continue,
            Err(e) => return Err(refuse(format!("listing {dir}: {e}"))),
        };
        for e in entries {
            if keep.iter().any(|k| winpath::fold(k) == winpath::fold(&e.name)) {
                continue;
            }
            if e.reparse && winpath::eq(dir, &host.program_data) && listed(PROGRAMDATA_LINKS, &e.name) {
                continue;
            }
            let path = winpath::join(dir, &e.name);
            let own_copy = e.is_dir && !e.reparse && for_installers(dir) && !e.name.starts_with('$') && !listed(CLOSED_DRIVE_DIRS, &e.name) && !private.iter().any(|p| winpath::within(p, &path));
            if own_copy { &mut out.write_only } else { &mut out.closed }.push(path);
        }
    }
    Ok(out)
}

struct Builder {
    settings: Vec<(String, String)>,
    trees: Vec<String>,
}

impl Builder {
    fn set(&mut self, k: &str, v: impl Into<String>) {
        self.settings.push((k.to_string(), v.into()));
    }
    fn close(&mut self, tree: impl Into<String>) {
        let tree = winpath::norm(&tree.into());
        if !self.trees.iter().any(|t| winpath::eq(t, &tree)) {
            self.trees.push(tree);
        }
    }
}

/// Refuse if the bare rule of a closed tree also closes a needed path. Sandboxie
/// adds `*` to a rule that has none and compares it with the device path, so the
/// rule is a prefix of the text, not a folder: `C:\Win` closes `C:\Windows`, and
/// `\Device\HarddiskVolume1` closes `\Device\HarddiskVolume10`. (The `T\*` rule
/// stops at a folder boundary.) A prefix of a needed path is a prefix of
/// everything below it, so checking a path covers what it contains.
fn check_no_rule_reaches(host: &HostInfo, trees: &[String], needed: &[String]) -> Result<()> {
    let spelled = |p: &str| winpath::fold(&driver_spelling("ClosedFilePath", p, host));
    for t in trees {
        let rule = spelled(t);
        if let Some(need) = needed.iter().find(|n| spelled(n).starts_with(&rule)) {
            return Err(refuse(format!(
                "closing {t} would also close {need}: Sandboxie matches a closed rule as a prefix of the path text; rename {t} (or the folder zts needs) and run again"
            )));
        }
    }
    Ok(())
}

/// Generate the box settings, or refuse (exit 69) if the store root is unsafe.
pub fn generate(input: &BoxInput<'_>, fs: &dyn HostFs) -> Result<BoxConfig> {
    let host = input.host;
    if !zts_core::store::is_title_id(&input.tid) {
        return Err(ZtsError::Validation(vec![format!("title id {:?}", input.tid)]));
    }
    if let Some(bad) = input.siblings.iter().find(|s| !zts_core::store::is_title_id(s) || **s == input.tid) {
        return Err(ZtsError::Validation(vec![format!("sibling title id {bad:?}")]));
    }
    let chain = check_store_root(host, fs, &input.store_root)?;
    let store = chain.store_root.clone();
    if host.system_volume().is_none() {
        return Err(refuse(format!("no volume is mounted at {}", host.system_root())));
    }
    let name = box_name(&input.tid);
    let root = box_root(host, &input.tid);
    let own = winpath::join(&winpath::join(&store, zts_core::store::WIN_APPS), &input.tid);
    let app_dir = winpath::join(&own, "app");
    let home_dir = winpath::join(&own, "home");

    let mut b = Builder { settings: Vec::new(), trees: Vec::new() };
    // First, before `Enabled` makes the section a box: Sandboxie's manager (SandMan, or SbieCtrl) adds default
    // templates to a box whose `ConfigLevel` is below 10, and the gate refuses a box with templates.
    b.set("ConfigLevel", "10");
    b.set("Enabled", "y");
    b.set("FileRootPath", root.clone());
    b.set("AutoDelete", "n");
    for k in OFF_SWITCHES {
        b.set(k, "n");
    }
    b.set("DropAdminRights", "y");
    // The rights stay dropped; a program that asks for them in its manifest (most installers do) is told it has them.
    // Without this its start asks for a real elevation, which Sandboxie refuses (error 1223), and it never runs.
    b.set("FakeAdminRights", "y");
    // Sandboxie's own window for a refused connection (SBIE1307): zts's probe makes one at every launch, and the title's
    // are in zts's alerts.
    b.set("NotifyInternetAccessDenied", "n");
    // One layout for every copy in the box: `drive\C\…`. The box's profile is the private home (`folders::reg_file`),
    // and with the default (`y`) Sandboxie keeps the copy of what is in the profile under `user\current` instead.
    b.set("SeparateUserFolders", "n");
    b.set("BlockNetworkFiles", "y");
    b.set("OpenClipboard", "n");
    // What the trace log gets. The driver logs an open of a closed path whatever these say. With `d`, `FileTrace` adds every
    // CreateFile, Close and attribute query of the title, allowed or not, and `KeyTrace` every key it writes to in the box:
    // thousands of records in a moment, more than the log holds. The other two are the opposite: without `d` the driver
    // logs every pipe and every named object that is opened.
    for (t, v) in [("FileTrace", "n"), ("KeyTrace", "n"), ("PipeTrace", "d"), ("IpcTrace", "d")] {
        b.set(t, v);
    }
    // A file the title changes is copied into the box first, whatever its size: older versions of Sandboxie stop at 80 MB,
    // and one resource archive of a game is larger.
    b.set("CopyLimitKb", "-1");
    // Without a rule Sandboxie keeps the title's changes to its own folder in the box, like those anywhere else.
    if input.app_changes == AppChanges::Refuse {
        b.set("ReadFilePath", app_dir.clone());
        b.set("ReadFilePath", format!("{app_dir}\\*"));
    }

    // Whole profiles, no exceptions.
    b.close(host.users_dir.clone());
    b.close(host.profile_dir.clone());
    for p in &host.profiles {
        b.close(p.clone());
    }
    b.close(winpath::join(&host.system_root(), "Documents and Settings"));
    // Credential folders outside the profiles.
    for d in steam_dirs(host) {
        b.close(d);
    }

    for f in sandboxie_inis(host) {
        b.close(f);
    }
    // A browser shows nothing in the offline box, and it reads the logins of every browser as it starts: in the private
    // home those are zts's decoys, and an installer that opened its "thank you" page was killed for it.
    for program in &host.browsers {
        b.close(program.clone());
    }

    // The store.
    b.close(winpath::join(&store, zts_core::store::WIN_PRIVATE));
    // (Also when it is not there: an archive may be taken apart while the title runs.)
    b.close(winpath::join(&store, zts_core::store::WIN_UNPACKED));
    for sib in &input.siblings {
        b.close(winpath::join(&winpath::join(&store, zts_core::store::WIN_APPS), sib));
        // Its box too, whether or not it exists yet: a title that has not run has no folder for the listing
        // below to find. No title is added while one runs, so these are all of them.
        b.close(box_root(host, sib));
    }

    let levels = level_rules(input, &chain, fs)?;
    for t in &levels.closed {
        b.close(t.clone());
    }

    // Every other volume by device name; removable classes; network.
    for device in closed_volumes(input, &chain) {
        b.close(device.clone());
    }
    for d in NETWORK_DEVICES.iter().chain(REDIRECTOR_DEVICES) {
        b.close(d.to_string());
    }

    // Nothing the title needs may be reached by a closed rule.
    let sys_root = host.system_root();
    let mut needed = vec![store.clone(), app_dir.clone(), home_dir.clone(), root.clone()];
    needed.extend(SYSTEM_DRIVE_ALLOW.iter().map(|d| winpath::join(&sys_root, d)));
    needed.extend(input.programdata_allow.iter().map(|d| winpath::join(&host.program_data, d)));
    check_no_rule_reaches(host, &b.trees, &needed)?;
    check_no_rule_reaches(host, &levels.write_only, &needed)?;
    let trees = b.trees.clone();
    for t in &trees {
        b.set("ClosedFilePath", t.clone());
        b.set("ClosedFilePath", format!("{t}\\*"));
    }
    for p in closed_removable(input.disc.as_deref()).into_iter().chain(CLOSED_PIPES.iter().map(|p| p.to_string())) {
        b.set("ClosedFilePath", p);
    }
    for t in &levels.write_only {
        b.set("WriteFilePath", t.clone());
        b.set("WriteFilePath", format!("{t}\\*"));
    }
    for p in CLOSED_IPC {
        b.set("ClosedIpcPath", p.to_string());
    }
    for k in CLOSED_KEYS {
        b.set("ClosedKeyPath", k.to_string());
        b.set("ClosedKeyPath", format!("{k}\\*"));
    }
    Ok(BoxConfig { name, settings: b.settings, closed_trees: trees, write_only: levels.write_only, app_dir, home_dir, box_root: root })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::host::{MockFs, Volume};

    pub const SID: &str = "S-1-5-21-1000";
    pub const TID: &str = "0123456789abcdef";
    pub const SIB: &str = "fedcba9876543210";

    pub fn vol(dev: &str, mounts: &[&str], kind: VolumeKind, fs: &str) -> Volume {
        let guid = format!("\\\\?\\Volume{{{}}}\\", dev.rsplit('\\').next().unwrap_or(dev));
        Volume { guid, device: dev.into(), mount_points: mounts.iter().map(|s| s.to_string()).collect(), kind, fs_name: fs.into() }
    }

    pub fn host() -> HostInfo {
        HostInfo {
            user: "alice".into(),
            sid: SID.into(),
            system_drive: 'C',
            users_dir: "C:\\Users".into(),
            profile_dir: "C:\\Users\\alice".into(),
            profiles: vec!["C:\\Users\\alice".into(), "C:\\Users\\bob".into(), "D:\\Profiles\\carol".into()],
            program_data: "C:\\ProgramData".into(),
            sandbox_root: "C:\\Sandbox".into(),
            volumes: vec![
                vol("\\Device\\HarddiskVolume3", &["C:\\"], VolumeKind::Fixed, "NTFS"),
                vol("\\Device\\HarddiskVolume4", &["D:\\"], VolumeKind::Fixed, "NTFS"),
                vol("\\Device\\HarddiskVolume7", &["E:\\"], VolumeKind::Removable, "FAT32"),
                vol("\\Device\\HarddiskVolume1", &[], VolumeKind::Fixed, "NTFS"),
                vol("\\Device\\HarddiskVolume9", &["R:\\"], VolumeKind::RamDisk, "NTFS"),
            ],
            steam_path: None,
            sandboxie_dir: Some("C:\\Program Files\\Sandboxie-Plus".into()),
            link_classes: vec!["ChromeHTML".into()],
            browsers: vec!["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe".into()],
        }
    }

    /// A mock system drive (and D:) with the awkward entries the design must close.
    pub fn mock_fs() -> MockFs {
        let fs = MockFs::new();
        for d in ["Windows", "Program Files", "Program Files (x86)", "ProgramData\\Microsoft", "ProgramData\\Package Cache", "ProgramData\\SteamStuff", "Users\\alice", "Users\\bob", "Users\\Public", "$Recycle.Bin", "System Volume Information", "Games", "Sandbox\\alice\\DefaultBox", "Sandbox\\bob"] {
            fs.dir(&format!("C:\\{d}"));
        }
        fs.dir(&format!("C:\\Sandbox\\alice\\zts_{TID}")).dir(&format!("C:\\Sandbox\\alice\\zts_{SIB}"));
        fs.file("C:\\pagefile.sys").file("C:\\secret.txt");
        fs.reparse_dir("C:\\Documents and Settings").reparse_dir("C:\\ProgramData\\Application Data");
        fs.dir(&format!("C:\\zts\\{SID}\\private\\state")).dir(&format!("C:\\zts\\{SID}\\apps\\{TID}\\app\\files"));
        fs.dir(&format!("C:\\zts\\{SID}\\apps\\{TID}\\home")).dir(&format!("C:\\zts\\{SID}\\apps\\{SIB}\\home"));
        fs.dir("C:\\zts\\S-1-5-21-2000");
        fs.dir("D:\\games\\zts\\private").dir("D:\\games\\zts\\apps").dir("D:\\games\\other2").dir("D:\\other").dir("D:\\$Recycle.Bin").dir("D:\\Profiles\\carol");
        fs.file("D:\\top.txt").file("D:\\games\\notes.txt");
        fs
    }

    pub fn input(h: &HostInfo, store: &str) -> BoxInput<'static> {
        BoxInput {
            host: Box::leak(Box::new(h.clone())),
            store_root: store.into(),
            tid: TID.into(),
            siblings: vec![SIB.into()],
            programdata_allow: PROGRAMDATA_ALLOW.iter().map(|s| s.to_string()).collect(),
            app_changes: AppChanges::Keep,
            disc: None,
        }
    }

    pub fn default_store() -> String {
        format!("C:\\zts\\{SID}")
    }

    fn closed(cfg: &BoxConfig, tree: &str) -> bool {
        let both = |t: &str| {
            cfg.values("ClosedFilePath").any(|v| winpath::eq(v, t))
                && cfg.values("ClosedFilePath").any(|v| winpath::eq(v, &format!("{t}\\*")))
        };
        both(tree)
    }

    fn any_rule_mentions(cfg: &BoxConfig, path: &str) -> bool {
        cfg.settings.iter().any(|(k, v)| k != "FileRootPath" && winpath::within(v.trim_end_matches("\\*"), path))
    }

    /// Any of these on makes the driver rank rules by specificity (a closed rule can then lose), ask for a
    /// supporter certificate (and end the process after five minutes without one), or stop filtering. They are
    /// written as `n` so that a `y` in `[GlobalSettings]` does not reach the box.
    #[test]
    fn the_box_uses_classic_matching_and_asks_for_no_certificate() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        for key in [
            "UseSecurityMode", "SysCallLockDown", "RestrictDevices", "UseRuleSpecificity", "UsePrivacyMode",
            "NoSecurityIsolation", "ProtectHostImages", "NoSecurityFiltering", "DisableFileFilter", "DisableKeyFilter",
            "DisableObjectFilter",
        ] {
            assert_eq!(cfg.values(key).collect::<Vec<_>>(), ["n"], "{key}");
        }
        assert_eq!(cfg.values("DropAdminRights").collect::<Vec<_>>(), ["y"]);
    }

    /// Most installers ask for administrator rights in their manifest. With them dropped and nothing else said, the
    /// start inside the box asks for a real elevation, which Sandboxie refuses: "The operation was canceled by the
    /// user (1223)". The box keeps the rights dropped and only tells its programs that they have them.
    #[test]
    fn a_program_that_asks_for_administrator_rights_is_told_it_has_them_and_never_gets_them() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        assert_eq!(cfg.values("DropAdminRights").collect::<Vec<_>>(), ["y"]);
        assert_eq!(cfg.values("FakeAdminRights").collect::<Vec<_>>(), ["y"]);
        assert!(SCALAR_SETTINGS.contains(&"FakeAdminRights"), "the audit reads it back");
    }

    /// zts's own probe tries the network at every launch: Sandboxie's window about it is not for the user.
    #[test]
    fn a_launch_does_not_pop_up_sandboxies_window_about_the_refused_network() {
        let c = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        assert!(c.settings.contains(&("NotifyInternetAccessDenied".into(), "n".into())));
    }

    /// Sandboxie matches a rule without `*` as a prefix of the path text, not by folder.
    #[test]
    fn a_closed_name_that_is_a_prefix_of_a_needed_path_refuses() {
        let sid_store = default_store();
        // (entry on the host, what its rule would also close)
        for (entry, need) in [
            ("C:\\zt", sid_store.as_str()),
            ("C:\\Win", "C:\\Windows"),
            ("C:\\WIN", "C:\\Windows"),
            ("C:\\Program", "C:\\Program Files"),
            ("C:\\ProgramData\\Micro", "C:\\ProgramData\\Microsoft"),
            ("C:\\Sandbox\\al", "C:\\Sandbox\\alice"),
            ("C:\\Sandbox\\alice\\zts", "C:\\Sandbox\\alice\\zts_"),
        ] {
            let fs = mock_fs();
            fs.file(entry);
            let e = generate(&input(&host(), &sid_store), &fs).unwrap_err();
            let m = e.to_string();
            assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE, "{entry}: {m}");
            assert!(winpath::fold(&m).contains(&winpath::fold(&format!("closing {entry} would also close"))), "{entry}: {m}");
            assert!(winpath::fold(&m).contains(&winpath::fold(need)), "{entry} vs {need}: {m}");
        }
        // A longer name beside a needed one is closed like any other entry.
        let fs = mock_fs();
        fs.file("C:\\zts-old").file("C:\\Windows.old");
        let cfg = generate(&input(&host(), &sid_store), &fs).unwrap();
        assert!(closed(&cfg, "C:\\zts-old") && closed(&cfg, "C:\\Windows.old"));
    }

    /// The driver compares device paths, where volume 1 is a prefix of volume 10.
    #[test]
    fn a_closed_volume_whose_device_name_prefixes_a_needed_volume_refuses() {
        let mut h = host();
        h.volumes[0].device = "\\Device\\HarddiskVolume10".into();
        let e = generate(&input(&h, &default_store()), &mock_fs()).unwrap_err().to_string();
        assert!(e.contains("closing \\Device\\HarddiskVolume1 would also close"), "{e}");
        // The same for a store on another volume.
        let mut h = host();
        h.volumes[1].device = "\\Device\\HarddiskVolume12".into();
        let e = generate(&input(&h, "D:\\games\\zts"), &mock_fs()).unwrap_err().to_string();
        assert!(e.contains("closing \\Device\\HarddiskVolume1 would also close D:\\games\\zts"), "{e}");
    }

    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn cfg_of(pairs: &[(&str, &str)]) -> BoxConfig {
        BoxConfig { name: "zts_x".into(), settings: kv(pairs), closed_trees: vec![], write_only: vec![], app_dir: String::new(), home_dir: String::new(), box_root: String::new() }
    }

    fn exact(_: &str, w: &str, r: &str) -> bool {
        w == r
    }

    /// Every launch writes the box three times (rules, report pipe grant, its revoke): only what differs from what the driver applies now is written.
    #[test]
    fn a_box_write_touches_only_the_keys_that_differ() {
        let base = [("ConfigLevel", "10"), ("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\a\\*"), ("ClosedKeyPath", "HKEY_LOCAL_MACHINE\\SAM")];
        let cfg = cfg_of(&base);
        assert_eq!(plan_box_write(&kv(&base), &cfg, &exact), vec![], "nothing differs: nothing is written");

        // The grant is one value of a key the rules do not have; its revoke clears that key.
        let granted = cfg.with_setting("OpenPipePath", "\\Device\\NamedPipe\\zrp-0");
        assert_eq!(plan_box_write(&kv(&base), &granted, &exact), vec![IniOp::Set("OpenPipePath".into(), "\\Device\\NamedPipe\\zrp-0".into())]);
        assert_eq!(plan_box_write(&granted.settings, &cfg, &exact), vec![IniOp::Clear("OpenPipePath".into())]);

        // One more closed tree only appends that value instead of rewriting the whole key.
        let more = cfg_of(&[("ConfigLevel", "10"), ("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\a\\*"), ("ClosedFilePath", "C:\\b"), ("ClosedKeyPath", "HKEY_LOCAL_MACHINE\\SAM")]);
        assert_eq!(plan_box_write(&kv(&base), &more, &exact), vec![IniOp::Append("ClosedFilePath".into(), "C:\\b".into())]);
        // Swapping one entry in a larger multi-value key (e.g. a per-run probe dir) deletes the old and appends the new.
        let swapped_old = kv(&[("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\b"), ("ClosedFilePath", "C:\\zts-probe-old")]);
        let swapped_new = cfg_of(&[("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\b"), ("ClosedFilePath", "C:\\zts-probe-new")]);
        assert_eq!(
            plan_box_write(&swapped_old, &swapped_new, &exact),
            vec![IniOp::Delete("ClosedFilePath".into(), "C:\\zts-probe-old".into()), IniOp::Append("ClosedFilePath".into(), "C:\\zts-probe-new".into())]
        );
        // A key the driver has and the config has not is cleared, before anything is written.
        let old = kv(&[("Template", "qWave"), ("ConfigLevel", "10"), ("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\a\\*"), ("ClosedKeyPath", "HKEY_LOCAL_MACHINE\\SAM")]);
        assert_eq!(plan_box_write(&old, &cfg, &exact), vec![IniOp::Clear("Template".into())]);
    }

    /// The settings as Sandboxie keeps them, changed the way its service does it.
    fn apply(section: &mut Vec<(String, String)>, op: &IniOp) {
        match op {
            IniOp::Set(k, v) => {
                section.retain(|(n, _)| n != k);
                section.push((k.clone(), v.clone()));
            }
            IniOp::Append(k, v) => section.push((k.clone(), v.clone())),
            IniOp::Delete(k, v) => section.retain(|(n, x)| n != k || x != v),
            IniOp::Clear(k) => section.retain(|(n, _)| n != k),
        }
    }

    /// Run [`write_changes`] on a store that loses the changes `lost` picks when they are sent together. Returns what is
    /// stored at the end, how often a whole lot was sent, and the changes made one by one.
    fn written(cfg: &BoxConfig, lost: impl Fn(&IniOp) -> bool, can_batch: bool) -> (Vec<(String, String)>, usize, Vec<IniOp>) {
        let store = std::cell::RefCell::new(kv(&[("Template", "old")]));
        let (lots, single) = (std::cell::Cell::new(0), std::cell::RefCell::new(vec![]));
        let together = |ops: &[IniOp]| {
            lots.set(lots.get() + 1);
            ops.iter().filter(|o| !lost(o)).for_each(|o| apply(&mut store.borrow_mut(), o));
            Ok(())
        };
        write_changes(
            || Ok(plan_box_write(&store.borrow(), cfg, &exact)),
            can_batch.then_some(&together as SendAll<'_>),
            |o| {
                single.borrow_mut().push(o.clone());
                apply(&mut store.borrow_mut(), o);
                Ok(())
            },
        )
        .unwrap();
        (store.into_inner(), lots.get(), single.into_inner())
    }

    #[test]
    fn a_box_is_written_with_one_save_and_what_that_lost_one_by_one() {
        let cfg = cfg_of(&[("ConfigLevel", "10"), ("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\b")]);
        assert_eq!(written(&cfg, |_| false, true), (cfg.settings.clone(), 1, vec![]));

        // Something made Sandboxie forget a change before it was saved: only that one is written again.
        let b = IniOp::Append("ClosedFilePath".into(), "C:\\b".into());
        assert_eq!(written(&cfg, |o| *o == b, true), (cfg.settings.clone(), 1, vec![b]));

        // A Sandboxie without the call: every change one by one, as before.
        let (stored, lots, single) = written(&cfg, |_| false, false);
        assert_eq!((stored, lots, single.len()), (cfg.settings.clone(), 0, 4));

        // Nothing to change: nothing is sent.
        let calls = std::cell::Cell::new(0);
        let together = |_: &[IniOp]| -> io::Result<()> {
            calls.set(calls.get() + 1);
            Ok(())
        };
        write_changes(|| Ok(vec![]), Some(&together), |_| panic!("nothing to write")).unwrap();
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn every_rule_of_a_box_can_be_sent_to_the_service() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        let ops = plan_box_write(&[], &cfg, &exact);
        assert!(ops.len() > 50, "{}", ops.len());
        for op in ops {
            crate::wire::ini_request(&cfg.name, &op, false).unwrap();
        }
    }

    #[test]
    fn a_refused_box_write_is_an_error_and_is_not_tried_the_other_way() {
        let refuse = |_: &[IniOp]| -> io::Result<()> { Err(io::Error::other("protected by a password")) };
        let e = write_changes(|| Ok(vec![IniOp::Clear("A".into())]), Some(&refuse), |_| panic!("SbieIni.exe would end with 0")).unwrap_err();
        assert!(e.to_string().contains("password"));
    }

    #[test]
    fn incremental_patch_handles_order_duplicates_and_fallback_safely() {
        let cfg = cfg_of(&[("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\b")]);
        let rewrite = vec![IniOp::Set("ClosedFilePath".into(), "C:\\a".into()), IniOp::Append("ClosedFilePath".into(), "C:\\b".into())];
        // Same multiset in another order needs no SbieIni call (the audit compares multisets).
        assert_eq!(plan_box_write(&kv(&[("ClosedFilePath", "C:\\b"), ("ClosedFilePath", "C:\\a")]), &cfg, &exact), vec![]);
        // Missing one value appends only it.
        assert_eq!(plan_box_write(&kv(&[("ClosedFilePath", "C:\\a")]), &cfg, &exact), vec![IniOp::Append("ClosedFilePath".into(), "C:\\b".into())]);
        // One extra distinct value deletes only it.
        assert_eq!(
            plan_box_write(&kv(&[("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\b"), ("ClosedFilePath", "C:\\c")]), &cfg, &exact),
            vec![IniOp::Delete("ClosedFilePath".into(), "C:\\c".into())]
        );
        // A duplicate of a kept value cannot be deleted with `SbieIni delete` (which removes all copies): rewrite instead.
        assert_eq!(plan_box_write(&kv(&[("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\a")]), &cfg, &exact), rewrite);
        assert_eq!(plan_box_write(&kv(&[("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\a"), ("ClosedFilePath", "C:\\b")]), &cfg, &exact), rewrite);
        // The driver's spelling of a value is compared through `same`, and key names ignore case.
        let driver = kv(&[("closedfilepath", "\\Device\\HarddiskVolume3\\a"), ("closedfilepath", "\\Device\\HarddiskVolume3\\b")]);
        let spelled = |_: &str, w: &str, r: &str| w.replacen("C:", "\\Device\\HarddiskVolume3", 1) == r;
        assert_eq!(plan_box_write(&driver, &cfg, &spelled), vec![]);
        assert_eq!(plan_box_write(&driver, &cfg, &exact), rewrite, "a spelling the comparison does not know is rewritten");
    }

    /// Steam keeps its login tokens (`ssfn*`, `config\loginusers.vdf`, `config\config.vdf`) in its own folder, outside
    /// every profile: that folder is closed where Steam installs by default and where the host's `SteamPath` says it is.
    #[test]
    fn no_browser_of_this_pc_starts_in_a_box() {
        let h = host();
        let cfg = generate(&input(&h, &default_store()), &mock_fs()).unwrap();
        let edge = &h.browsers[0];
        assert!(closed(&cfg, edge) && !closed(&cfg, &winpath::parent(edge).unwrap()), "{:#?}", cfg.settings);
    }

    #[test]
    fn steams_folder_is_closed_where_it_installs_and_where_the_host_says_it_is() {
        let mut h = host();
        h.steam_path = Some("D:\\Games\\Steam".into());
        let cfg = generate(&input(&h, &default_store()), &mock_fs()).unwrap();
        for t in ["C:\\Program Files (x86)\\Steam", "C:\\Program Files\\Steam", "D:\\Games\\Steam"] {
            assert!(closed(&cfg, t), "{t} not closed in both forms");
        }
        assert!(!closed(&cfg, "C:\\Program Files (x86)") && !closed(&cfg, "C:\\Program Files"), "the folders around it stay open");
        // Without a SteamPath the default places are still closed.
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        assert!(closed(&cfg, "C:\\Program Files (x86)\\Steam") && closed(&cfg, "C:\\Program Files\\Steam"));
    }

    /// `Sandboxie.ini` lists every box and its rules. A title could read it, and its writes looked like they worked
    /// (they went to the box's copy).
    #[test]
    fn sandboxies_configuration_is_closed_and_the_folders_around_it_are_not() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        for f in ["C:\\Windows\\Sandboxie.ini", "C:\\Program Files\\Sandboxie-Plus\\Sandboxie.ini"] {
            assert!(closed(&cfg, f), "{f}");
        }
        assert!(!closed(&cfg, "C:\\Windows") && !closed(&cfg, "C:\\Program Files\\Sandboxie-Plus"));
        let mut h = host();
        h.sandboxie_dir = None;
        assert!(closed(&generate(&input(&h, &default_store()), &mock_fs()).unwrap(), "C:\\Windows\\Sandboxie.ini"));
    }

    /// The title gets an environment zts builds (`folders::box_env`), so the user's own variables (tokens kept in
    /// user variables included) and session details are reachable only through these keys; the rest hold saved
    /// sessions, agent keys or account ids of remote-access tools and game launchers.
    #[test]
    fn the_users_environment_and_tool_credential_keys_are_closed() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        for k in [
            "HKEY_CURRENT_USER\\Environment",
            "HKEY_CURRENT_USER\\Volatile Environment",
            "HKEY_CURRENT_USER\\Software\\SimonTatham",
            "HKEY_CURRENT_USER\\Software\\Martin Prikryl",
            "HKEY_CURRENT_USER\\Software\\FileZilla",
            "HKEY_CURRENT_USER\\Software\\FileZilla Client",
            "HKEY_CURRENT_USER\\Software\\OpenSSH",
            "HKEY_CURRENT_USER\\Software\\GitForWindows",
            "HKEY_CURRENT_USER\\Software\\GitCredentialManager",
            "HKEY_CURRENT_USER\\Software\\NordVPN",
            "HKEY_CURRENT_USER\\Software\\Blizzard Entertainment",
            "HKEY_CURRENT_USER\\Software\\Riot Games",
            "HKEY_CURRENT_USER\\Software\\Epic Games",
        ] {
            let both = cfg.values("ClosedKeyPath").any(|v| v == k) && cfg.values("ClosedKeyPath").any(|v| v == format!("{k}\\*"));
            assert!(both, "{k} not closed in both forms");
        }
    }

    #[test]
    fn closes_profiles_store_private_siblings_and_other_volumes() {
        let h = host();
        let cfg = generate(&input(&h, &default_store()), &mock_fs()).unwrap();
        for t in ["C:\\Users", "C:\\Users\\alice", "C:\\Users\\bob", "D:\\Profiles\\carol", "C:\\Documents and Settings"] {
            assert!(closed(&cfg, t), "{t} not closed in both forms");
        }
        let store = default_store();
        assert!(closed(&cfg, &format!("{store}\\private")));
        assert!(closed(&cfg, &format!("{store}\\unpacked")), "an archive may be taken apart while a title runs");
        assert!(closed(&cfg, &format!("{store}\\apps\\{SIB}")));
        for sib_box in [format!("C:\\Sandbox\\alice\\zts_{SIB}"), "C:\\Sandbox\\alice\\DefaultBox".into(), "C:\\Sandbox\\bob".into()] {
            assert!(closed(&cfg, &sib_box), "{sib_box}");
        }
        for dev in ["\\Device\\HarddiskVolume4", "\\Device\\HarddiskVolume7", "\\Device\\HarddiskVolume1", "\\Device\\HarddiskVolume9"] {
            assert!(closed(&cfg, dev), "{dev}");
        }
        assert!(!cfg.values("ClosedFilePath").any(|v| v.starts_with("\\Device\\HarddiskVolume3")), "system volume must not be closed by device");
        for d in NETWORK_DEVICES.iter().chain(REDIRECTOR_DEVICES) {
            assert!(closed(&cfg, d), "{d}");
        }
        assert!(cfg.values("ClosedFilePath").any(|v| v == "\\Device\\CdRom*"));
        assert!(cfg.values("ClosedIpcPath").any(|v| v == "\\RPC Control\\DNSResolver"));
        assert!(cfg.values("ClosedKeyPath").any(|v| v == "HKEY_LOCAL_MACHINE\\SAM\\*"));
    }

    /// An old game asks for its disc. The user opened the image, and what is on it is what the title has.
    #[test]
    fn only_the_drive_with_the_titles_own_disc_is_open() {
        let mut h = host();
        for (device, letter) in [("\\Device\\CdRom0", "G:\\"), ("\\Device\\CdRom1", "H:\\")] {
            h.volumes.push(vol(device, &[letter], VolumeKind::CdRom, "UDF"));
        }
        let cfg = generate(&input(&h, &default_store()), &mock_fs()).unwrap();
        assert!(closed(&cfg, "\\Device\\CdRom0") && closed(&cfg, "\\Device\\CdRom1"));
        let with = BoxInput { disc: Some("\\Device\\CdRom1".into()), ..input(&h, &default_store()) };
        let cfg = generate(&with, &mock_fs()).unwrap();
        // The way Sandboxie compares: a rule without a star is one for everything that begins so.
        let is_closed = |path: &str| {
            cfg.values("ClosedFilePath").any(|rule| match rule.strip_suffix('*') {
                Some(begin) => path.starts_with(begin),
                None => path.starts_with(rule),
            })
        };
        for n in (0..=120).filter(|n| *n != 1) {
            assert!(is_closed(&format!("\\Device\\CdRom{n}\\setup.exe")), "{n}");
        }
        for open in ["\\Device\\CdRom1", "\\Device\\CdRom1\\", "\\Device\\CdRom1\\DATA\\film.avi"] {
            assert!(!is_closed(open), "{open}");
        }
        assert!(is_closed("\\Device\\Floppy0\\a") && is_closed("\\Device\\HarddiskVolume4\\a"));
        // Anything else is no disc drive, or one there is no rule for: all of them stay closed.
        for odd in ["\\Device\\CdRom12", "\\Device\\CdRom", "\\Device\\CdRom*", "\\Device\\HarddiskVolume4", ""] {
            assert_eq!(closed_removable(Some(odd)), REMOVABLE_DEVICE_PATTERNS, "{odd}");
        }
    }

    /// Sandboxie's trace log is small, and it tells the user in a window of its own when it is full. With any trace of
    /// files on, the driver also logs every file call that is allowed: an ordinary program filled the log at its start.
    #[test]
    fn the_trace_log_gets_refused_opens_only() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        let traces = ["FileTrace", "KeyTrace", "PipeTrace", "IpcTrace"].map(|t| cfg.value(t).unwrap());
        assert_eq!(traces, ["n", "n", "d", "d"]);
    }

    /// A title that has never run has no box folder, so the listing of `C:\Sandbox\<user>` cannot find it. Its box
    /// would appear while this title runs, with no rule against it.
    #[test]
    fn a_sibling_box_is_closed_before_it_exists() {
        let h = host();
        let later = "00112233445566aa";
        let mut i = input(&h, &default_store());
        i.siblings.push(later.into());
        let cfg = generate(&i, &mock_fs()).unwrap();
        assert!(closed(&cfg, &format!("C:\\Sandbox\\alice\\zts_{later}")), "{:#?}", cfg.settings);
        // The same before Sandboxie has made any folder of its own.
        let fs = MockFs::new();
        for d in ["Windows", "Users\\alice", "ProgramData"] {
            fs.dir(&format!("C:\\{d}"));
        }
        fs.dir(&format!("C:\\zts\\{SID}\\private")).dir(&format!("C:\\zts\\{SID}\\apps"));
        let cfg = generate(&i, &fs).unwrap();
        for sib in [SIB, later] {
            assert!(closed(&cfg, &format!("C:\\Sandbox\\alice\\zts_{sib}")), "{sib}: {:#?}", cfg.settings);
        }
        assert!(!closed(&cfg, &format!("C:\\Sandbox\\alice\\zts_{TID}")), "the title's own box stays open");
    }

    #[test]
    fn own_title_folders_are_neither_closed_nor_opened_and_app_is_read_only_if_the_profile_says_so() {
        let h = host();
        let mut i = input(&h, &default_store());
        let own = format!("{}\\apps\\{TID}", default_store());
        let rules = |cfg: &BoxConfig| -> Vec<_> { cfg.settings.iter().filter(|(_, v)| winpath::within(v.trim_end_matches("\\*"), &own)).cloned().collect() };
        // Without a rule Sandboxie keeps what the title changes there in the box, whatever its size.
        let cfg = generate(&i, &mock_fs()).unwrap();
        assert_eq!(rules(&cfg), vec![]);
        assert_eq!(cfg.value("CopyLimitKb"), Some("-1"));
        i.app_changes = AppChanges::Refuse;
        let cfg = generate(&i, &mock_fs()).unwrap();
        assert_eq!(rules(&cfg), vec![("ReadFilePath".to_string(), format!("{own}\\app")), ("ReadFilePath".to_string(), format!("{own}\\app\\*"))]);
        assert!(!any_rule_mentions(&cfg, &format!("{own}\\home")));
        assert_eq!(cfg.app_dir, format!("{own}\\app"));
        assert_eq!(cfg.home_dir, format!("{own}\\home"));
    }

    #[test]
    fn config_level_is_written_before_enabled_so_the_manager_never_sees_a_new_box() {
        let cfg = generate(&input(&host(), &default_store()), &mock_fs()).unwrap();
        // `write_box` writes keys in this order, one SbieIni call at a time.
        let first: Vec<_> = cfg.settings.iter().take(2).map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(first, [("ConfigLevel", "10"), ("Enabled", "y")]);
    }

    #[test]
    fn no_exclusions_no_open_rules_literal_box_root() {
        let h = host();
        let cfg = generate(&input(&h, &default_store()), &mock_fs()).unwrap();
        assert!(cfg.settings.iter().all(|(_, v)| !v.starts_with('!') && !v.contains(",")), "no program-scoped or ! rules");
        for (k, _) in cfg.settings.iter().filter(|(k, _)| PATH_SETTINGS.contains(&k.as_str())) {
            assert!(!k.starts_with("Open") && !k.starts_with("Normal"), "{k}");
            assert_ne!(k, "Template");
        }
        assert!(cfg.settings.iter().all(|(_, v)| !v.contains('%')), "no Sandboxie variables");
        assert_eq!(cfg.value("FileRootPath"), Some(format!("C:\\Sandbox\\alice\\zts_{TID}").as_str()));
        assert_eq!(cfg.box_root, format!("C:\\Sandbox\\alice\\zts_{TID}"));
        assert_eq!(cfg.value("AutoDelete"), Some("n"));
        assert_eq!(cfg.value("BlockNetworkFiles"), Some("y"));
        assert_eq!(cfg.value("SeparateUserFolders"), Some("n"));
        assert_eq!(cfg.value("OpenClipboard"), Some("n"));
        assert_eq!(cfg.name, format!("zts_{TID}"));
        // The Read rule for app\ is not inside any closed tree.
        for t in &cfg.closed_trees {
            assert!(!winpath::within(&cfg.app_dir, t) && !winpath::within(&cfg.home_dir, t), "{t}");
        }
    }

    #[test]
    fn default_store_chain_lockdown() {
        let h = host();
        let cfg = generate(&input(&h, &default_store()), &mock_fs()).unwrap();
        for t in ["C:\\$Recycle.Bin", "C:\\System Volume Information", "C:\\pagefile.sys", "C:\\secret.txt", "C:\\zts\\S-1-5-21-2000"] {
            assert!(closed(&cfg, t), "{t}");
        }
        for open in ["C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData", "C:\\Sandbox", "C:\\zts", &default_store(), "C:\\ProgramData\\Microsoft", "C:\\Sandbox\\alice"] {
            assert!(!cfg.closed_trees.iter().any(|t| winpath::eq(t, open)), "{open} must stay open");
        }
        assert!(!cfg.closed_trees.iter().any(|t| winpath::eq(t, &format!("C:\\Sandbox\\alice\\zts_{TID}"))));
    }

    /// Sandboxie applies a closed rule on a link to what the link points at, so closing Windows' own links into
    /// `ProgramData` closed all of `ProgramData`, and with it the Start menu every installer writes to.
    #[test]
    fn the_links_windows_keeps_into_programdata_are_not_closed() {
        let h = host();
        let fs = mock_fs();
        fs.reparse_dir("C:\\ProgramData\\Start Menu").reparse_dir("C:\\ProgramData\\Templates").reparse_dir("C:\\ProgramData\\Documents").reparse_dir("C:\\ProgramData\\elsewhere");
        let cfg = generate(&input(&h, &default_store()), &fs).unwrap();
        for t in ["Application Data", "Start Menu", "Templates"] {
            assert!(!any_rule_mentions(&cfg, &format!("C:\\ProgramData\\{t}")), "{t}");
        }
        for t in ["Documents", "elsewhere"] {
            assert!(closed(&cfg, &format!("C:\\ProgramData\\{t}")), "{t}");
        }
        // A real folder of that name is an unlisted folder like any other.
        fs.dir("C:\\ProgramData\\Templates");
        let cfg = generate(&input(&h, &default_store()), &fs).unwrap();
        assert!(write_only(&cfg, "C:\\ProgramData\\Templates"));
    }

    fn write_only(cfg: &BoxConfig, d: &str) -> bool {
        [d.to_string(), format!("{d}\\*")].iter().all(|w| cfg.values("WriteFilePath").any(|v| v == w)) && !closed(cfg, d) && cfg.write_only.contains(&d.to_string())
    }

    /// Installers put games in `C:\Games`, `C:\GOG Games` or a folder the user already has, and Microsoft's runtimes keep
    /// their installers in `ProgramData\Package Cache`. Closed, each of them fails on every PC that already has the folder.
    /// Write-only, the box gets its own copy of the folder and never sees what the PC keeps there.
    #[test]
    fn a_plain_folder_an_installer_may_use_is_write_only() {
        let h = host();
        let fs = mock_fs();
        fs.dir("C:\\My stuff");
        let cfg = generate(&input(&h, &default_store()), &fs).unwrap();
        for d in ["C:\\Games", "C:\\My stuff", "C:\\ProgramData\\Package Cache", "C:\\ProgramData\\SteamStuff"] {
            assert!(write_only(&cfg, d), "{d}: {:#?}", cfg.settings);
        }
        assert_eq!(cfg.values("WriteFilePath").count(), 8, "only a folder that exists needs the rule");
        // A link or a file of that name, and what Windows or zts keeps for itself, stays closed.
        for make in [|fs: &MockFs| { fs.reparse_dir("C:\\GOG Games"); }, |fs: &MockFs| { fs.file("C:\\GOG Games"); }] {
            let fs = mock_fs();
            make(&fs);
            let cfg = generate(&input(&h, &default_store()), &fs).unwrap();
            assert!(closed(&cfg, "C:\\GOG Games") && !write_only(&cfg, "C:\\GOG Games"));
        }
        let fs = mock_fs();
        fs.dir("C:\\$WinREAgent").dir("C:\\Recovery").dir("C:\\Steam");
        let mut h2 = host();
        h2.steam_path = Some("C:\\Steam".into());
        let cfg = generate(&input(&h2, &default_store()), &fs).unwrap();
        for d in ["C:\\$WinREAgent", "C:\\Recovery", "C:\\$Recycle.Bin", "C:\\System Volume Information", "C:\\Users", "C:\\Steam"] {
            assert!(closed(&cfg, d) && !cfg.write_only.contains(&d.to_string()), "{d}");
        }
    }

    /// On the drive the store was moved to, the same; but beside a folder of the store's own chain everything stays closed.
    #[test]
    fn the_store_is_never_inside_a_write_only_folder() {
        let h = host();
        let cfg = generate(&input(&h, "D:\\games\\zts"), &mock_fs()).unwrap();
        assert!(write_only(&cfg, "C:\\Games") && write_only(&cfg, "D:\\other"));
        assert!(!cfg.write_only.iter().any(|d| winpath::within("D:\\games\\zts", d)), "{:?}", cfg.write_only);
        assert!(closed(&cfg, "D:\\games\\other2") && closed(&cfg, "C:\\zts"));
        let fs = mock_fs();
        fs.dir("C:\\Games\\zts\\private").dir("C:\\Games\\zts\\apps");
        let cfg = generate(&input(&h, "C:\\Games\\zts"), &fs).unwrap();
        assert!(!cfg.write_only.contains(&"C:\\Games".to_string()), "the store's own folder is not hidden from the title");
        // Sandboxie matches a rule without a wildcard as a prefix: it would hide the folder the title needs.
        let fs = mock_fs();
        fs.dir("C:\\Program");
        let e = generate(&input(&h, &default_store()), &fs).unwrap_err().to_string();
        assert!(e.contains("C:\\Program") && e.contains("rename"), "{e}");
    }

    #[test]
    fn zts_home_on_d_chain_lockdown() {
        let h = host();
        let cfg = generate(&input(&h, "D:\\games\\zts"), &mock_fs()).unwrap();
        for t in ["D:\\$Recycle.Bin", "D:\\top.txt", "D:\\Profiles", "D:\\games\\notes.txt", "D:\\games\\other2", "D:\\games\\zts\\private", "C:\\zts"] {
            assert!(closed(&cfg, t), "{t}");
        }
        assert!(!cfg.values("ClosedFilePath").any(|v| v.starts_with("\\Device\\HarddiskVolume4")), "no device rule for the store's volume");
        for open in ["D:\\games", "D:\\games\\zts", "D:\\"] {
            assert!(!cfg.closed_trees.iter().any(|t| winpath::eq(t, open)), "{open}");
        }
        assert_eq!(cfg.app_dir, format!("D:\\games\\zts\\apps\\{TID}\\app"));
    }

    /// Big games do not fit on every system drive: with the store on another one, the boxes are there too, and what
    /// other titles and accounts keep on either drive stays hidden.
    #[test]
    fn a_store_on_another_drive_has_its_boxes_there() {
        let mut h = host();
        h.sandbox_root = "D:\\Sandbox".into();
        let fs = mock_fs();
        for dir in [format!("D:\\Sandbox\\alice\\zts_{TID}"), "D:\\Sandbox\\alice\\zts_ffffffffffffffff".into(), "D:\\Sandbox\\bob".into(), "D:\\Big Games".into(), "C:\\Sandbox\\alice\\zts_eeeeeeeeeeeeeeee".into()] {
            fs.dir(&dir);
        }
        let cfg = generate(&input(&h, "D:\\games\\zts"), &fs).unwrap();
        assert_eq!(cfg.box_root, format!("D:\\Sandbox\\alice\\zts_{TID}"));
        assert_eq!(cfg.value("FileRootPath"), Some(cfg.box_root.as_str()));
        for t in ["D:\\Sandbox\\alice\\zts_ffffffffffffffff", "D:\\Sandbox\\bob", "C:\\Sandbox", "D:\\Profiles", "D:\\games\\other2"] {
            assert!(closed(&cfg, t), "{t}");
        }
        for open in ["D:\\Sandbox", "D:\\Sandbox\\alice", cfg.box_root.as_str(), "D:\\"] {
            assert!(!cfg.closed_trees.iter().any(|t| winpath::eq(t, open)) && !write_only(&cfg, open), "{open}");
        }
        assert!(write_only(&cfg, "D:\\Big Games"), "an installer may use it");
    }

    #[test]
    fn refuses_unsafe_store_roots() {
        let h = host();
        let fs = mock_fs();
        fs.reparse_dir("D:\\linked\\zts");
        for (store, why) in [
            ("D:\\linked\\zts", "reparse"),
            ("E:\\zts", "removable"),
            ("R:\\zts", "RAM"),
            ("C:\\Users\\alice\\zts", "profile"),
            ("D:\\Profiles\\carol\\zts", "profile"),
            ("C:\\Sandbox\\x", "Sandbox"),
            ("Z:\\zts", "volume"),
            ("relative\\zts", "drive"),
        ] {
            let e = generate(&input(&h, store), &fs).unwrap_err();
            assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE, "{store}");
            assert!(e.to_string().contains(why), "{store}: {e}");
        }
        let mut net = h.clone();
        net.volumes.push(vol("\\Device\\Mup\\srv\\share", &["N:\\"], VolumeKind::Remote, "NTFS"));
        assert!(generate(&input(&net, "N:\\zts"), &fs).unwrap_err().to_string().contains("network"));
        let mut fat = h.clone();
        fat.volumes[1].fs_name = "exFAT".into();
        assert!(generate(&input(&fat, "D:\\games\\zts"), &fs).unwrap_err().to_string().contains("NTFS"));

        // A volume mounted in a folder: the mount folder is itself a reparse
        // point on the parent volume, and the walk below it would never see it.
        let mut mnt = h.clone();
        mnt.volumes.push(vol("\\Device\\HarddiskVolume8", &["C:\\mnt\\fast\\"], VolumeKind::Fixed, "NTFS"));
        fs.dir("C:\\mnt\\fast\\zts");
        let e = generate(&input(&mnt, "C:\\mnt\\fast\\zts"), &fs).unwrap_err();
        assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
        assert!(e.to_string().contains("mounted in a folder"), "{e}");
    }
}

#[cfg(test)]
mod report_pipe_tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn the_report_pipe_name_and_its_grant_have_one_exact_shape() {
        let path = report_pipe_path(TOKEN);
        assert_eq!(path, format!("\\\\.\\pipe\\zrp-{TOKEN}"));
        assert_eq!(report_pipe_grant(&path).unwrap(), format!("\\Device\\NamedPipe\\zrp-{TOKEN}"));
        for bad in [
            "\\\\.\\pipe\\zrp-*".to_string(),
            "\\\\.\\pipe\\zts_abc".to_string(),
            "\\\\.\\pipe\\zrp-0123".to_string(),
            format!("\\\\.\\pipe\\zrp-{}", TOKEN.to_uppercase()),
            format!("\\\\.\\pipe\\zrp-{TOKEN}\\x"),
            format!("\\\\.\\pipe\\zrp-{TOKEN}*"),
            format!("\\\\.\\pipe\\ZRP-{TOKEN}"),
            format!("\\Device\\NamedPipe\\zrp-{TOKEN}"),
            format!("!x.exe,\\\\.\\pipe\\zrp-{TOKEN}"),
            String::new(),
        ] {
            assert!(report_pipe_grant(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_report_pipe_name_space_is_disjoint_from_the_closed_control_pipes() {
        // `\Device\NamedPipe\zts_*` is closed in every box; the grant must not fall under it.
        let grant = report_pipe_grant(&report_pipe_path(TOKEN)).unwrap();
        for closed in CLOSED_PIPES {
            let stem = closed.trim_end_matches('*');
            assert!(!grant.to_ascii_lowercase().starts_with(&stem.to_ascii_lowercase()), "{grant} falls under {closed}");
        }
        assert!(!REPORT_PIPE_PREFIX.starts_with("zts"));
    }

    #[test]
    fn with_setting_adds_one_setting_and_leaves_the_original_alone() {
        let cfg = BoxConfig { name: "zts_x".into(), settings: vec![("Enabled".into(), "y".into())], closed_trees: vec![], write_only: vec![], app_dir: String::new(), home_dir: String::new(), box_root: String::new() };
        let g = cfg.with_setting("OpenPipePath", "\\Device\\NamedPipe\\zrp-x");
        assert_eq!(g.settings.len(), 2);
        assert_eq!(cfg.settings.len(), 1);
        assert_eq!(g.value("OpenPipePath"), Some("\\Device\\NamedPipe\\zrp-x"));
    }
}
