//! What the backend needs to know about the host, behind narrow traits so the
//! rule generator, audits and store checks run against in-memory mocks.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use crate::winpath;

/// One directory entry, including hidden and system entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    /// `FILE_ATTRIBUTE_REPARSE_POINT`: symlink, junction, mount point, cloud
    /// placeholder, app execution alias, …
    pub reparse: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    Fixed,
    Removable,
    Remote,
    CdRom,
    RamDisk,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Volume GUID path, e.g. `\\?\Volume{…}\` (what `FindFirstVolumeW` lists).
    pub guid: String,
    /// NT device name, e.g. `\Device\HarddiskVolume3`.
    pub device: String,
    /// DOS mount points (`C:\`, or a folder for volumes mounted in a folder).
    pub mount_points: Vec<String>,
    pub kind: VolumeKind,
    /// File system name (`NTFS`, `FAT32`, …); empty if unknown.
    pub fs_name: String,
}

/// Facts about the host gathered once per launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub user: String,
    pub sid: String,
    /// `C` for `C:`.
    pub system_drive: char,
    /// Usually `C:\Users` (`ProfilesDirectory` in ProfileList).
    pub users_dir: String,
    /// `GetUserProfileDirectoryW`.
    pub profile_dir: String,
    /// Every `ProfileImagePath` under `HKLM\...\ProfileList`.
    pub profiles: Vec<String>,
    /// `C:\ProgramData`.
    pub program_data: String,
    /// Parent of every box root: `C:\Sandbox`.
    pub sandbox_root: String,
    pub volumes: Vec<Volume>,
    /// Steam's folder as `HKCU\Software\Valve\Steam\SteamPath` names it ([`steam_dir_from_registry`]), if it does.
    pub steam_path: Option<String>,
    /// Where Sandboxie is installed (its `Sandboxie.ini` can be there instead of in the Windows folder).
    pub sandboxie_dir: Option<String>,
    /// What the user's Windows starts for `http` and `https` links (`...\UrlAssociations\http\UserChoice`), as checked
    /// by [`link_class_from_registry`].
    pub link_classes: Vec<String>,
    /// The programs of the browsers installed here (`...\Clients\StartMenuInternet`), as checked by
    /// [`browser_from_registry`].
    pub browsers: Vec<String>,
}

/// A program id (`MSEdgeHTM`) that may name a key below `HKCU\Software\Classes`, or `None` for anything else.
pub fn link_class_from_registry(raw: &str) -> Option<String> {
    let ok = !raw.is_empty() && raw.len() <= 128 && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    ok.then(|| raw.to_string())
}

/// The program that the command a browser registered for itself starts, as a drive path, or `None` for anything else.
pub fn browser_from_registry(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let end = |s: &str| s.to_ascii_lowercase().find(".exe").map(|i| i + 4);
    let program = match raw.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => &raw[..end(raw)?],
    };
    zts_core::profile::validate_windows_path(program).ok()?;
    (end(program) == Some(program.len())).then(|| program.to_string())
}

/// The folder a `SteamPath` value names, as a drive path with backslashes, or `None` when the value is no folder
/// below a drive root (a drive root itself would close the whole drive). Steam writes it with forward slashes.
pub fn steam_dir_from_registry(raw: &str) -> Option<String> {
    let p = raw.trim().replace('/', "\\");
    // A drive root loses its backslash here and is then no absolute drive path (`C:`), so it is refused below.
    let p = p.trim_end_matches('\\');
    zts_core::profile::validate_windows_path(p).ok()?;
    Some(p.to_string())
}

impl HostInfo {
    pub fn system_root(&self) -> String {
        format!("{}:\\", self.system_drive)
    }

    /// The volume a drive path lives on (longest mount point wins).
    pub fn volume_of(&self, path: &str) -> Option<&Volume> {
        self.volumes
            .iter()
            .flat_map(|v| v.mount_points.iter().map(move |m| (v, m)))
            .filter(|(_, m)| winpath::within(path, m))
            .max_by_key(|(_, m)| m.len())
            .map(|(v, _)| v)
    }

    pub fn system_volume(&self) -> Option<&Volume> {
        self.volume_of(&self.system_root())
    }

    /// `C:\Sandbox\<user>`.
    pub fn user_sandbox_dir(&self) -> String {
        winpath::join(&self.sandbox_root, &self.user)
    }
}

/// One access-control entry of a DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ace {
    Allow { sid: String, mask: u32, flags: u8 },
    Deny { sid: String, mask: u32, flags: u8 },
    /// Any other ACE type (object, callback, …), by its type number.
    Other(u8),
}

/// Owner and access list of a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityInfo {
    pub owner_sid: String,
    /// `SE_DACL_PROTECTED`: no inherited entries.
    pub dacl_protected: bool,
    /// The DACL's entries; `None` = a NULL DACL (everyone has full access).
    pub dacl: Option<Vec<Ace>>,
}

/// `NT AUTHORITY\SYSTEM`.
pub const SID_SYSTEM: &str = "S-1-5-18";
/// `CREATOR OWNER` (stands for whoever creates a child; inherit-only).
pub const SID_CREATOR_OWNER: &str = "S-1-3-0";

impl SecurityInfo {
    /// Owned by `sid`, protected, full access for SYSTEM, Administrators and `sid` only.
    pub fn private_to(sid: &str) -> Self {
        let allow = |s: &str| Ace::Allow { sid: s.into(), mask: 0x001F_01FF, flags: 0x03 };
        SecurityInfo { owner_sid: sid.into(), dacl_protected: true, dacl: Some(vec![allow(SID_SYSTEM), allow(SID_ADMINISTRATORS), allow(sid)]) }
    }
    /// What zts sets on everything under `private\` (the 0600
    /// equivalent): owned by `sid`, protected, full access for SYSTEM and `sid` only.
    pub fn user_and_system(sid: &str) -> Self {
        let allow = |s: &str| Ace::Allow { sid: s.into(), mask: 0x001F_01FF, flags: 0x03 };
        SecurityInfo { owner_sid: sid.into(), dacl_protected: true, dacl: Some(vec![allow(SID_SYSTEM), allow(sid)]) }
    }
}

/// `BUILTIN\Administrators`.
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// The error kind of a failed attribute query. `ERROR_ACCESS_DENIED` (5) and
/// `ERROR_SHARING_VIOLATION` (32: the files the kernel holds, such as
/// `pagefile.sys`) both mean the entry cannot be queried.
pub fn attribute_error_kind(code: u32, other: io::ErrorKind) -> io::ErrorKind {
    match code {
        5 | 32 => io::ErrorKind::PermissionDenied,
        _ => other,
    }
}

/// Read-only file-system queries on Windows path strings.
pub trait HostFs {
    /// Every entry (files too, hidden and system included). `NotFound` if missing.
    fn list_dir(&self, path: &str) -> io::Result<Vec<Entry>>;
    /// Hand each entry to `f` as it is enumerated; `f` returning `false`
    /// stops the enumeration (a bounded walk never materializes a huge folder).
    fn visit_dir(&self, path: &str, f: &mut dyn FnMut(Entry) -> bool) -> io::Result<()> {
        for e in self.list_dir(path)? {
            if !f(e) {
                break;
            }
        }
        Ok(())
    }
    /// The entry itself (`name` is its last component).
    fn stat(&self, path: &str) -> io::Result<Entry>;
    fn security(&self, path: &str) -> io::Result<SecurityInfo>;
    /// Give `path` a protected access list: full access for `sid` and SYSTEM
    /// only (inheritable on a folder), keeping its owner.
    fn protect_private(&self, path: &str, sid: &str, is_dir: bool) -> io::Result<()>;
}

/// Per-file probes the Windows preflight needs, on host paths.
pub trait FileProbe {
    /// `FILE_ATTRIBUTE_REPARSE_POINT` is set (any reparse tag).
    fn is_reparse_point(&self, path: &Path) -> io::Result<bool>;
    /// Named alternate data streams (`FindFirstStreamW`), without the default `::$DATA`.
    fn alternate_streams(&self, path: &Path) -> io::Result<Vec<String>>;
}

/// Volume serial number + file id: what Windows uses as file identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId {
    pub volume_serial: u64,
    pub file_id: u128,
}

pub trait FileIdentity: Send + Sync {
    /// Identity of the file at a DOS or `\Device\…` path; `None` if it can't be opened.
    fn identity(&self, path: &str) -> Option<FileId>;
}

type MockNode = (String, bool, bool, Option<SecurityInfo>);

/// In-memory [`HostFs`] for tests.
#[derive(Debug, Default)]
pub struct MockFs {
    nodes: Mutex<BTreeMap<String, MockNode>>,
    /// `protect_private` fails.
    pub fail_protect: std::sync::atomic::AtomicBool,
    /// What `protect_private` leaves behind instead of the real list (a repair
    /// that did not work out); `None` = the real result.
    pub protect_result: Mutex<Option<SecurityInfo>>,
}

impl MockFs {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&self, path: &str, is_dir: bool, reparse: bool) {
        let path = winpath::norm(path);
        // Create parents as plain folders.
        let comps = winpath::components(&path);
        if let Some(root) = winpath::drive_root(&path) {
            let mut cur = root;
            for c in comps.iter().take(comps.len().saturating_sub(1)) {
                cur = winpath::join(&cur, c);
                self.nodes.lock().unwrap().entry(winpath::fold(&cur)).or_insert((cur.clone(), true, false, None));
            }
        }
        self.nodes.lock().unwrap().insert(winpath::fold(&path), (path, is_dir, reparse, None));
    }

    pub fn dir(&self, path: &str) -> &Self {
        self.insert(path, true, false);
        self
    }
    pub fn file(&self, path: &str) -> &Self {
        self.insert(path, false, false);
        self
    }
    pub fn reparse_dir(&self, path: &str) -> &Self {
        self.insert(path, true, true);
        self
    }
    pub fn set_security(&self, path: &str, sec: SecurityInfo) -> &Self {
        let key = winpath::fold(&winpath::norm(path));
        self.nodes.lock().unwrap().get_mut(&key).expect("mock node exists").3 = Some(sec);
        self
    }
    pub fn remove(&self, path: &str) {
        let key = winpath::fold(&winpath::norm(path));
        self.nodes.lock().unwrap().retain(|k, _| !(k == &key || winpath::within(k, &key)));
    }
}

fn not_found(p: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("{p}: not found"))
}

impl HostFs for MockFs {
    fn list_dir(&self, path: &str) -> io::Result<Vec<Entry>> {
        let key = winpath::fold(&winpath::norm(path));
        let nodes = self.nodes.lock().unwrap();
        let is_root = winpath::drive_root(path).map(|r| winpath::eq(&r, path)).unwrap_or(false);
        if !is_root && !nodes.get(&key).map(|n| n.1).unwrap_or(false) {
            return Err(not_found(path));
        }
        let depth = winpath::components(path).len() + 1;
        let mut out: Vec<Entry> = nodes
            .iter()
            .filter(|(k, _)| winpath::within(k, &key) && **k != key && winpath::components(k).len() == depth)
            .map(|(_, (orig, is_dir, reparse, _))| Entry {
                name: winpath::file_name(orig).unwrap_or_default(),
                is_dir: *is_dir,
                reparse: *reparse,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn stat(&self, path: &str) -> io::Result<Entry> {
        let key = winpath::fold(&winpath::norm(path));
        let nodes = self.nodes.lock().unwrap();
        let (orig, is_dir, reparse, _) = nodes.get(&key).ok_or_else(|| not_found(path))?;
        Ok(Entry { name: winpath::file_name(orig).unwrap_or_default(), is_dir: *is_dir, reparse: *reparse })
    }

    fn security(&self, path: &str) -> io::Result<SecurityInfo> {
        let key = winpath::fold(&winpath::norm(path));
        let nodes = self.nodes.lock().unwrap();
        nodes.get(&key).and_then(|n| n.3.clone()).ok_or_else(|| not_found(path))
    }

    fn protect_private(&self, path: &str, sid: &str, _: bool) -> io::Result<()> {
        if self.fail_protect.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{path}: access denied")));
        }
        let key = winpath::fold(&winpath::norm(path));
        let mut nodes = self.nodes.lock().unwrap();
        let n = nodes.get_mut(&key).ok_or_else(|| not_found(path))?;
        if let Some(r) = self.protect_result.lock().unwrap().clone() {
            n.3 = Some(r);
            return Ok(());
        }
        let owner = n.3.as_ref().map(|s| s.owner_sid.clone()).unwrap_or_else(|| sid.to_string());
        n.3 = Some(SecurityInfo { owner_sid: owner, ..SecurityInfo::user_and_system(sid) });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sharing_violation_and_access_denied_both_mean_the_entry_cannot_be_queried() {
        use io::ErrorKind::{NotFound, Other, PermissionDenied};
        assert_eq!(attribute_error_kind(32, Other), PermissionDenied);
        assert_eq!(attribute_error_kind(5, Other), PermissionDenied);
        // Every other failure keeps the kind it had.
        assert_eq!(attribute_error_kind(2, NotFound), NotFound);
        assert_eq!(attribute_error_kind(1117, Other), Other);
    }

    /// Steam writes its folder to `HKCU\Software\Valve\Steam\SteamPath` with forward slashes and in lower case.
    #[test]
    fn the_steam_folder_the_registry_names_is_taken_only_as_a_folder_below_a_drive() {
        assert_eq!(steam_dir_from_registry("c:/program files (x86)/steam").as_deref(), Some("c:\\program files (x86)\\steam"));
        assert_eq!(steam_dir_from_registry("D:\\Games\\Steam\\").as_deref(), Some("D:\\Games\\Steam"));
        assert_eq!(steam_dir_from_registry("  E:/Steam  ").as_deref(), Some("E:\\Steam"));
        // A drive root would close the whole drive; anything that is not a drive path names no folder zts can close.
        for bad in ["", "C:/", "C:\\", "steam", "\\\\server\\share\\Steam", "C:/Steam/../Windows", "C:Steam", "\\\\?\\C:\\Steam"] {
            assert_eq!(steam_dir_from_registry(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_browser_is_found_by_the_command_it_registered() {
        let edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
        for ok in [format!("\"{edge}\""), edge.to_string(), format!("\"{edge}\" --single-argument %1"), format!(" {edge} -new")] {
            assert_eq!(browser_from_registry(&ok).as_deref(), Some(edge), "{ok}");
        }
        for bad in ["", "msedge.exe", "\"\"", "C:\\Program Files\\Browser", "\\\\server\\b.exe", "C:\\a\\..\\b.exe", "C:\\a*.exe", "\"C:\\Program Files\\b.exe.dll\""] {
            assert_eq!(browser_from_registry(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_a_plain_program_id_names_a_link_class() {
        for ok in ["MSEdgeHTM", "ChromeHTML", "FirefoxURL-308046B0AF4A39CB", "Opera.Protocol"] {
            assert_eq!(link_class_from_registry(ok).as_deref(), Some(ok));
        }
        for bad in ["", "a\\b", "a\"b", "a]b", "a b", "a\r\n[HKEY_LOCAL_MACHINE", &"x".repeat(129)] {
            assert_eq!(link_class_from_registry(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn mock_lists_one_level_with_files() {
        let fs = MockFs::new();
        fs.dir("C:\\zts\\S-1\\apps").file("C:\\pagefile.sys").reparse_dir("C:\\Documents and Settings");
        let root = fs.list_dir("C:\\").unwrap();
        let names: Vec<_> = root.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Documents and Settings", "pagefile.sys", "zts"]);
        assert!(root.iter().any(|e| e.name == "Documents and Settings" && e.reparse));
        assert_eq!(fs.list_dir("c:\\ZTS").unwrap().len(), 1);
        assert!(fs.list_dir("C:\\nope").is_err());
    }
}
