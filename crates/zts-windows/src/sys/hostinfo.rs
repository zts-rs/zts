//! Host facts: user, SID, profiles (`ProfileList`), system folders, volumes.

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NO_MORE_ITEMS, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::Storage::FileSystem::{FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDriveTypeW, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, QueryDosDeviceW};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

use super::{from_wide, last_code, last_error, wide, win_error, Handle};
use crate::host::{browser_from_registry, link_class_from_registry, steam_dir_from_registry, HostInfo, Volume, VolumeKind};

const PROFILE_LIST: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
/// Where Steam writes its folder (`SteamPath`), under HKCU.
const STEAM_KEY: &str = "Software\\Valve\\Steam";
/// The browsers installed on this PC, each with the command that starts it.
const BROWSERS: &str = "SOFTWARE\\Clients\\StartMenuInternet";
const BROWSERS_32: &str = "SOFTWARE\\WOW6432Node\\Clients\\StartMenuInternet";
const LINK_CHOICES: &str = "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations";

/// A string value (REG_SZ, or REG_EXPAND_SZ expanded).
pub(crate) fn reg_string(root: HKEY, sub: &str, value: &str) -> io::Result<String> {
    let (s, v) = (wide(sub), wide(value));
    let mut size: u32 = 0;
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
    // SAFETY: size query.
    let r = unsafe { RegGetValueW(root, s.as_ptr(), v.as_ptr(), flags, null_mut(), null_mut(), &mut size) };
    if r != 0 {
        return Err(win_error(&format!("reading {sub}\\{value}"), r));
    }
    let mut buf = vec![0u16; size as usize / 2 + 1];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: buffer of `bytes` bytes.
    let r = unsafe { RegGetValueW(root, s.as_ptr(), v.as_ptr(), flags, null_mut(), buf.as_mut_ptr() as *mut c_void, &mut bytes) };
    if r != 0 {
        return Err(win_error(&format!("reading {sub}\\{value}"), r));
    }
    Ok(from_wide(&buf))
}

/// Names of the subkeys of `root\sub`.
pub(crate) fn reg_subkeys(root: HKEY, sub: &str) -> io::Result<Vec<String>> {
    let s = wide(sub);
    let mut key: HKEY = null_mut();
    // SAFETY: valid out-pointer.
    let r = unsafe { RegOpenKeyExW(root, s.as_ptr(), 0, KEY_READ, &mut key) };
    if r != 0 {
        return Err(win_error(&format!("opening {sub}"), r));
    }
    let mut out = Vec::new();
    for i in 0.. {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: valid key and buffer.
        let r = unsafe { RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut()) };
        if r == ERROR_NO_MORE_ITEMS {
            break;
        }
        if r != 0 {
            // SAFETY: our key.
            unsafe { RegCloseKey(key) };
            return Err(win_error(&format!("listing {sub}"), r));
        }
        out.push(from_wide(&name));
    }
    // SAFETY: our key.
    unsafe { RegCloseKey(key) };
    Ok(out)
}

/// The makers of the installed display drivers, one per adapter. Empty when that cannot be read.
pub(crate) fn display_drivers() -> Vec<String> {
    const ADAPTERS: &str = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let keys = reg_subkeys(HKEY_LOCAL_MACHINE, ADAPTERS).unwrap_or_default();
    // (`0000`, `0001`, …; the other keys there are no adapters.)
    keys.iter().filter(|k| k.len() == 4 && k.bytes().all(|b| b.is_ascii_digit())).filter_map(|k| reg_string(HKEY_LOCAL_MACHINE, &format!("{ADAPTERS}\\{k}"), "ProviderName").ok()).collect()
}

pub(crate) fn windows_dir() -> io::Result<String> {
    let mut buf = [0u16; 260];
    // SAFETY: valid buffer.
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        return Err(last_error("GetWindowsDirectoryW"));
    }
    Ok(from_wide(&buf))
}

fn token() -> io::Result<Handle> {
    let mut t: HANDLE = null_mut();
    // SAFETY: pseudo-handle of this process; valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    Ok(Handle(t))
}

/// `S-1-5-21-…` of the user running zts.
pub(crate) fn user_sid() -> io::Result<String> {
    let t = token()?;
    let mut need = 0u32;
    // SAFETY: size query.
    unsafe { GetTokenInformation(t.0, TokenUser, null_mut(), 0, &mut need) };
    let mut buf = vec![0u8; need as usize];
    // SAFETY: buffer of `need` bytes.
    if unsafe { GetTokenInformation(t.0, TokenUser, buf.as_mut_ptr() as *mut c_void, need, &mut need) } == 0 {
        return Err(last_error("GetTokenInformation(TokenUser)"));
    }
    // SAFETY: the buffer holds a TOKEN_USER.
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    super::fsx::sid_string(tu.User.Sid)
}

fn user_name() -> io::Result<String> {
    let mut buf = [0u16; 257];
    let mut n = buf.len() as u32;
    // SAFETY: valid buffer.
    if unsafe { GetUserNameW(buf.as_mut_ptr(), &mut n) } == 0 {
        return Err(last_error("GetUserNameW"));
    }
    Ok(from_wide(&buf))
}

fn profile_dir() -> io::Result<String> {
    let t = token()?;
    let mut buf = vec![0u16; 1024];
    let mut n = buf.len() as u32;
    // SAFETY: valid token and buffer.
    if unsafe { GetUserProfileDirectoryW(t.0, buf.as_mut_ptr(), &mut n) } == 0 {
        return Err(last_error("GetUserProfileDirectoryW"));
    }
    Ok(from_wide(&buf))
}

/// Every volume GUID path (`\\?\Volume{…}\`).
pub(crate) fn volume_names() -> io::Result<Vec<String>> {
    let mut buf = [0u16; 64];
    // SAFETY: valid buffer.
    let h = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), buf.len() as u32) };
    if h == INVALID_HANDLE_VALUE {
        return Err(last_error("FindFirstVolumeW"));
    }
    let mut out = vec![from_wide(&buf)];
    loop {
        // SAFETY: valid handle and buffer.
        if unsafe { FindNextVolumeW(h, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
            let code = last_code();
            // SAFETY: our handle.
            unsafe { FindVolumeClose(h) };
            if code == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(win_error("FindNextVolumeW", code));
        }
        out.push(from_wide(&buf));
    }
    Ok(out)
}

fn volume(guid: &str) -> io::Result<Volume> {
    let g = wide(guid);
    // Every mount point is closed in the box, so a cut-short list is never
    // used: grow the buffer to the size the API asks for.
    let mut mounts = vec![0u16; 1024];
    loop {
        let mut len = 0u32;
        // SAFETY: valid buffers.
        let ok = unsafe { GetVolumePathNamesForVolumeNameW(g.as_ptr(), mounts.as_mut_ptr(), mounts.len() as u32, &mut len) };
        if ok != 0 {
            break;
        }
        if last_code() != ERROR_MORE_DATA || len as usize <= mounts.len() || len > 1 << 20 {
            return Err(last_error("GetVolumePathNamesForVolumeNameW"));
        }
        mounts = vec![0u16; len as usize];
    }
    let mount_points: Vec<String> = mounts.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
    // SAFETY: valid root path.
    let kind = match unsafe { GetDriveTypeW(g.as_ptr()) } {
        2 => VolumeKind::Removable,
        3 => VolumeKind::Fixed,
        4 => VolumeKind::Remote,
        5 => VolumeKind::CdRom,
        6 => VolumeKind::RamDisk,
        _ => VolumeKind::Unknown,
    };
    let mut fs = [0u16; 64];
    // SAFETY: valid buffers; unused outputs are null.
    let have_fs = unsafe { GetVolumeInformationW(g.as_ptr(), null_mut(), 0, null_mut(), null_mut(), null_mut(), fs.as_mut_ptr(), fs.len() as u32) } != 0;
    // QueryDosDevice takes "Volume{…}" without the \\?\ prefix and trailing \.
    let short = guid.trim_start_matches("\\\\?\\").trim_end_matches('\\');
    let s = wide(short);
    let mut dev = [0u16; 512];
    // SAFETY: valid buffers.
    let n = unsafe { QueryDosDeviceW(s.as_ptr(), dev.as_mut_ptr(), dev.len() as u32) };
    if n == 0 {
        return Err(last_error(&format!("QueryDosDeviceW {short}")));
    }
    Ok(Volume { guid: guid.to_string(), device: from_wide(&dev), mount_points, kind, fs_name: if have_fs { from_wide(&fs) } else { String::new() } })
}

/// What this PC is. (`sandbox_root` is the default store's; see [`crate::drives::sandbox_root`].)
pub fn gather() -> io::Result<HostInfo> {
    let windir = windows_dir()?;
    let system_drive = windir.chars().next().filter(|c| c.is_ascii_alphabetic()).ok_or_else(|| io::Error::other(format!("odd Windows folder {windir}")))?.to_ascii_uppercase();
    let users_dir = reg_string(HKEY_LOCAL_MACHINE, PROFILE_LIST, "ProfilesDirectory")?;
    let program_data = reg_string(HKEY_LOCAL_MACHINE, PROFILE_LIST, "ProgramData")?;
    let mut profiles = Vec::new();
    for sid in reg_subkeys(HKEY_LOCAL_MACHINE, PROFILE_LIST)? {
        if let Ok(p) = reg_string(HKEY_LOCAL_MACHINE, &format!("{PROFILE_LIST}\\{sid}"), "ProfileImagePath") {
            profiles.push(p);
        }
    }
    let mut volumes = Vec::new();
    for g in volume_names()? {
        volumes.push(volume(&g)?);
    }
    Ok(HostInfo {
        user: user_name()?,
        sid: user_sid()?,
        system_drive,
        users_dir,
        profile_dir: profile_dir()?,
        profiles,
        program_data,
        sandbox_root: format!("{system_drive}:\\Sandbox"),
        volumes,
        // No Steam (or no readable value) leaves only the default places closed; a value that names no folder below a
        // drive is passed over the same way.
        steam_path: reg_string(HKEY_CURRENT_USER, STEAM_KEY, "SteamPath").ok().and_then(|s| steam_dir_from_registry(&s)),
        sandboxie_dir: super::sbie::install_dir().ok(),
        link_classes: ["http", "https"]
            .iter()
            .flat_map(|scheme| [format!("{LINK_CHOICES}\\{scheme}\\UserChoice"), format!("{LINK_CHOICES}\\{scheme}\\UserChoiceLatest\\ProgId")])
            .filter_map(|key| reg_string(HKEY_CURRENT_USER, &key, "ProgId").ok().and_then(|id| link_class_from_registry(&id)))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect(),
        browsers: [(HKEY_LOCAL_MACHINE, BROWSERS), (HKEY_LOCAL_MACHINE, BROWSERS_32), (HKEY_CURRENT_USER, BROWSERS)]
            .into_iter()
            .flat_map(|(root, list)| reg_subkeys(root, list).unwrap_or_default().into_iter().map(move |name| (root, format!("{list}\\{name}\\shell\\open\\command"))))
            .filter_map(|(root, key)| reg_string(root, &key, "").ok().and_then(|command| browser_from_registry(&command)))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect(),
    })
}
