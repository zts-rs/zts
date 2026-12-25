//! What a folder's drive is: how much room it has, and whether it is a disc.

use std::path::Path;

/// The free space, in bytes, for this user on the drive that holds the existing folder `dir`. `None`: it is not known.
#[cfg(unix)]
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut now: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a struct of the type the call fills in.
    (unsafe { libc::statvfs(path.as_ptr(), &mut now) } == 0).then(|| (now.f_bavail as u64).saturating_mul(now.f_frsize as u64))
}

/// Whether a copy on the drive of `dir` can share its data with the original, so its size says nothing about the room
/// it takes (Btrfs, XFS, bcachefs, ZFS).
#[cfg(target_os = "linux")]
pub fn copies_share_data(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
    let mut now: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    unsafe { libc::statfs(path.as_ptr(), &mut now) == 0 && [0x9123_683E, 0x5846_5342, 0xCA45_1A4E, 0x2FC1_2FC1].contains(&(now.f_type as u64 & 0xFFFF_FFFF)) }
}

#[cfg(not(target_os = "linux"))]
pub fn copies_share_data(_: &Path) -> bool {
    false
}

/// The path with a NUL at its end, and with a `\` before it: the calls below want a folder.
#[cfg(any(windows, zts_win_typecheck))]
fn wide_folder(dir: &Path) -> Vec<u16> {
    let mut path: Vec<u16> = dir.to_string_lossy().encode_utf16().collect();
    if path.last() != Some(&u16::from(b'\\')) {
        path.push(b'\\'.into());
    }
    path.push(0);
    path
}

#[cfg(windows)]
pub fn free_space(dir: &Path) -> Option<u64> {
    windows_free_space(dir)
}

#[cfg(any(windows, zts_win_typecheck))]
pub fn windows_free_space(dir: &Path) -> Option<u64> {
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path, one number to fill in, and two that are not wanted.
    let ok = unsafe { windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(wide_folder(dir).as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    (ok != 0).then_some(free)
}

/// Whether the drive root `root` is a CD/DVD drive: a disc, or the image of one that was opened as a drive.
#[cfg(any(windows, zts_win_typecheck))]
pub fn windows_is_disc_drive(root: &Path) -> bool {
    const DRIVE_CDROM: u32 = 5;
    // SAFETY: a NUL-terminated path.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(wide_folder(root).as_ptr()) == DRIVE_CDROM }
}

pub fn is_disc_drive(root: &Path) -> bool {
    #[cfg(windows)]
    return windows_is_disc_drive(root);
    #[cfg(not(windows))]
    {
        let _ = root;
        false
    }
}

/// `bytes` for a person: `734 MB`, `45.2 GB`.
pub fn readable_size(bytes: u64) -> String {
    const GB: u64 = 1_000_000_000;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else {
        format!("{} MB", bytes.div_ceil(1_000_000))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_on_a_drive_is_known_and_a_folder_that_is_not_there_has_none() {
        let here = std::env::temp_dir();
        assert!(free_space(&here).is_some_and(|free| free > 0));
        assert_eq!(free_space(&here.join("zts-not-there").join("x")), None);
        assert!(!is_disc_drive(&here));
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(readable_size(1), "1 MB");
        assert_eq!(readable_size(734_000_000), "734 MB");
        assert_eq!(readable_size(45_240_000_000), "45.2 GB");
    }
}
